//! Coalesce chunk updates across a whole phase, including concurrent uploads.
//! The counters reflect bytes read/hashed, handed to HTTP, or written to the
//! receiver's temporary file. Only sent/received acknowledge a committed file.
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::mpsc::UnboundedSender, time::Instant};

const INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Counter {
    bytes: u64,
    emitted: Option<Instant>,
}

#[derive(Clone)]
pub(crate) struct Progress {
    events: UnboundedSender<Value>,
    phase: &'static str,
    session_id: Option<String>,
    count: usize,
    total: u64,
    shared: Arc<Mutex<Counter>>,
}

impl Progress {
    pub fn new(
        events: &UnboundedSender<Value>,
        phase: &'static str,
        session_id: Option<&str>,
        count: usize,
        total: u64,
    ) -> Self {
        Self {
            events: events.clone(),
            phase,
            session_id: session_id.map(str::to_owned),
            count,
            total,
            shared: Default::default(),
        }
    }

    /// Use one callback per file. Every call after construction reports a delta.
    pub fn file(&self, index: usize, name: &str, size: u64) -> impl FnMut(usize) + Send + 'static {
        let this = self.clone();
        let name = name.to_owned();
        let mut file_bytes = 0;
        let mut update = move |amount: usize| {
            let now = Instant::now();
            // Never hold this lock across .await. Serialize emit and increment to
            // prevent out-of-order progress when two writers finish together.
            let mut counter = this.shared.lock().unwrap_or_else(|p| p.into_inner());
            file_bytes += amount as u64;
            counter.bytes += amount as u64;
            let last_chunk = amount > 0 && counter.bytes == this.total;
            if !last_chunk
                && counter
                    .emitted
                    .is_some_and(|last| now.duration_since(last) < INTERVAL)
            {
                return;
            }
            counter.emitted = Some(now);
            let mut event = json!({
                "type":"progress","phase":this.phase,"count":this.count,"total":this.total,
                "bytes":counter.bytes,"index":index,"name":name,"fileBytes":file_bytes,"fileTotal":size
            });
            if let Some(id) = &this.session_id {
                event["id"] = json!(id);
            }
            let _ = this.events.send(event);
        };
        update(0);
        update
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throttles_globally_but_always_reports_completion() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let progress = Progress::new(&tx, "receive", Some("session"), 2, 6);
        let mut first = progress.file(0, "a", 2);
        let mut second = progress.file(1, "b", 4);
        first(1);
        second(2);
        first(1);
        second(2);
        let start = rx.try_recv().unwrap();
        let end = rx.try_recv().unwrap();
        assert_eq!(start["bytes"], 0);
        assert_eq!(end["bytes"], 6);
        assert_eq!(end["index"], 1);
        assert_eq!(end["fileBytes"], 4);
        assert_eq!(end["id"], "session");
        assert!(rx.try_recv().is_err());
    }
}
