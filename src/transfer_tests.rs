//! Full HTTPS loopback over the same sender, receiver and certificate logic
//! used by Flutter. Unit-test builds don't announce the listeners over the LAN.
use crate::{receiver, sender, Peer};
use anyhow::{Context, Result};
use localsend::{
    crypto::cert,
    http::{
        client::LsHttpClientV2,
        dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2},
    },
    model::{discovery::ProtocolType, transfer::FileDto},
};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(30);

struct Inbox {
    commands: mpsc::UnboundedSender<Value>,
    events: mpsc::UnboundedReceiver<Value>,
    server: JoinHandle<Result<()>>,
    port: u16,
    pin: String,
}

impl Inbox {
    async fn start() -> Result<Self> {
        let (commands, rx) = mpsc::unbounded_channel();
        let (tx, mut events) = mpsc::unbounded_channel();
        let server = tokio::spawn(receiver::listen("电脑".into(), tx, rx));
        let event = timeout(WAIT, events.recv()).await?.unwrap();
        assert_eq!(event["type"], "listening");
        Ok(Self {
            commands,
            events,
            server,
            port: event["port"].as_u64().unwrap() as u16,
            pin: event["fingerprint"].as_str().unwrap().into(),
        })
    }

    async fn next(&mut self) -> Result<Value> {
        timeout(WAIT, self.events.recv())
            .await?
            .context("接收端提前退出")
    }

    fn send_files(
        &self,
        files: Vec<PathBuf>,
        events: mpsc::UnboundedSender<Value>,
        cancel: CancellationToken,
    ) -> JoinHandle<Result<()>> {
        self.send_mode(files, events, cancel, false)
    }
    fn send_mode(
        &self,
        files: Vec<PathBuf>,
        events: mpsc::UnboundedSender<Value>,
        cancel: CancellationToken,
        streaming: bool,
    ) -> JoinHandle<Result<()>> {
        let peer = Peer {
            alias: "电脑".into(),
            endpoint: ([127, 0, 0, 1], self.port).into(),
            mobile: false,
            fingerprint: self.pin.clone(),
        };
        tokio::spawn(sender::send_cancellable(
            "手机".into(),
            Default::default(),
            peer,
            files,
            events,
            cancel,
            streaming,
        ))
    }

    async fn stop(self) -> Result<()> {
        drop(self.commands);
        timeout(WAIT, self.server).await??
    }
}

fn phases(events: &[Value], phase: &str, total: usize) {
    let updates: Vec<_> = events.iter().filter(|e| e["phase"] == phase).collect();
    assert_eq!(updates.first().unwrap()["bytes"], 0);
    assert_eq!(updates.last().unwrap()["bytes"], total);
    let mut last = 0;
    for e in updates {
        assert_eq!(e["type"], "progress");
        assert_eq!(e["total"], total);
        assert_eq!(e["count"], 2);
        let current = e["bytes"].as_u64().unwrap();
        assert!(current >= last && current <= total as u64);
        assert!(e["fileBytes"].as_u64().unwrap() <= e["fileTotal"].as_u64().unwrap());
        last = current;
    }
}

#[tokio::test]
async fn duplicate_names_roundtrip_with_independent_indices_and_acks() -> Result<()> {
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let files = vec![
        first.path().join("相册📷.bin"),
        second.path().join("相册📷.bin"),
    ];
    let payloads = [vec![33; 300_000], vec![]];
    for (path, body) in files.iter().zip(&payloads) {
        std::fs::write(path, body)?;
    }
    let mut receiver = Inbox::start().await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let send = receiver.send_files(files, tx, CancellationToken::new());
    let offer = receiver.next().await?;
    assert_eq!(offer["type"], "offer");
    receiver
        .commands
        .send(json!({"action":"accept","id":offer["id"],"directory":destination.path()}))?;
    let mut incoming = Vec::new();
    loop {
        let event = receiver.next().await?;
        assert_eq!(event["id"], offer["id"]);
        match event["type"].as_str() {
            Some("done") => break,
            Some("progress" | "received") => incoming.push(event),
            _ => panic!("unexpected event {event}"),
        }
    }
    let saved: Vec<_> = incoming
        .iter()
        .filter(|e| e["type"] == "received")
        .collect();
    assert_eq!(saved.len(), 2);
    assert_ne!(saved[0]["index"], saved[1]["index"]);
    for item in &saved {
        let i = usize::from(offer["files"][item["index"].as_u64().unwrap() as usize]["size"] == 0);
        assert_eq!(std::fs::read(item["path"].as_str().unwrap())?, payloads[i]);
        assert_eq!(
            offer["files"][item["index"].as_u64().unwrap() as usize]["size"],
            payloads[i].len()
        );
    }
    timeout(WAIT, send).await???;
    let mut outgoing = Vec::new();
    while let Ok(event) = rx.try_recv() {
        outgoing.push(event);
    }
    let mut confirmed: Vec<_> = outgoing
        .iter()
        .filter(|e| e["type"] == "sent")
        .map(|e| e["index"].as_u64().unwrap())
        .collect();
    confirmed.sort_unstable();
    assert_eq!(confirmed, vec![0, 1]);
    phases(&outgoing, "hash", 300_000);
    phases(&outgoing, "send", 300_000);
    phases(&incoming, "receive", 300_000);
    receiver.stop().await
}

#[tokio::test]
async fn sender_cancel_clears_pending_then_active_session_and_removes_tempfiles() -> Result<()> {
    let source = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let path = source.path().join("large.bin");
    std::fs::write(&path, vec![2; 8 * 1024 * 1024])?;
    let mut receiver = Inbox::start().await?;
    for accept in [false, true] {
        let (tx, mut events) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let send = receiver.send_files(vec![path.clone()], tx, cancel.clone());
        let offer = receiver.next().await?;
        assert_eq!(offer["type"], "offer");
        if accept {
            receiver
                .commands
                .send(json!({"action":"accept","id":offer["id"],"directory":destination.path()}))?;
            assert_eq!(receiver.next().await?["phase"], "receive");
        }
        cancel.cancel();
        assert!(timeout(WAIT, send).await??.is_err());
        let terminal = loop {
            let e = timeout(Duration::from_secs(8), receiver.next()).await??;
            if e["type"] != "progress" {
                break e;
            }
        };
        assert_eq!(terminal["type"], "error");
        assert_eq!(terminal["id"], offer["id"]);
        while let Ok(event) = events.try_recv() {
            assert_ne!(event["type"], "sent");
        }
        assert_eq!(std::fs::read_dir(destination.path())?.count(), 0);
    }
    receiver.stop().await
}

#[tokio::test]
async fn oversized_offer_declined_before_any_bytes_are_uploaded() -> Result<()> {
    let destination = tempfile::tempdir()?;
    let mut receiver = Inbox::start().await?;
    let identity = tokio::task::spawn_blocking(cert::generate_self_signed).await??;
    let client = LsHttpClientV2::try_new(
        &identity.private_key_pem,
        &identity.certificate_pem,
        Some(receiver.pin.clone()),
        Some(WAIT),
    )?;
    let request = PrepareUploadRequestDtoV2 {
        info: RegisterDtoV2 {
            alias: "手机".into(),
            version: "2.2".into(),
            device_model: None,
            device_type: None,
            fingerprint: identity.fingerprint,
            port: 53317,
            protocol: ProtocolType::Https,
            download: false,
        },
        files: [(
            "one".into(),
            FileDto {
                id: "one".into(),
                file_name: "超大.bin".into(),
                size: i64::MAX as u64,
                file_type: "application/octet-stream".into(),
                metadata: None,
                preview: None,
                sha256: None,
            },
        )]
        .into(),
    };
    // A self-reported sender fingerprint cannot override the one verified
    // in the TLS handshake, even if all other metadata look plausible.
    let mut spoofed = request.clone();
    spoofed.info.fingerprint = "00".repeat(32);
    let rejected = timeout(
        WAIT,
        client.prepare_upload(
            ProtocolType::Https,
            "127.0.0.1",
            receiver.port,
            None,
            spoofed,
            None,
            CancellationToken::new(),
        ),
    )
    .await?;
    assert!(
        matches!(rejected, Err(localsend::http::client::ClientError::StatusCode(s)) if s.status == 403)
    );
    assert!(receiver.events.try_recv().is_err());
    let prepare = client.prepare_upload(
        ProtocolType::Https,
        "127.0.0.1",
        receiver.port,
        None,
        request,
        None,
        CancellationToken::new(),
    );
    let decide = async {
        let offer = receiver.next().await.unwrap();
        assert_eq!(offer["type"], "offer");
        receiver
            .commands
            .send(json!({"action":"accept","id":offer["id"],"directory":destination.path()}))
            .unwrap();
        let e = receiver.next().await.unwrap();
        assert_eq!(e["code"], "insufficient_space");
        assert_eq!(e["required"], i64::MAX);
        assert!(e["available"].as_u64().unwrap() < i64::MAX as u64);
    };
    let (status, _) = tokio::join!(prepare, decide);
    assert!(status.is_err());
    assert_eq!(std::fs::read_dir(destination.path())?.count(), 0);
    receiver.stop().await
}

#[tokio::test]
async fn recover_interrupted_and_corrupt_blocks_over_https() -> Result<()> {
    recover(false).await?;
    recover(true).await
}
async fn recover(streaming: bool) -> Result<()> {
    use crate::resume::{Plan, BLOCK};
    use sha2::{Digest, Sha256};
    use std::io::{Seek, Write};
    let root = tempfile::tempdir()?;
    let destination = tempfile::tempdir()?;
    let src = tempfile::tempdir()?;
    let path = src.path().join("movie.bin");
    let block = BLOCK as usize;
    let mut payload = vec![23u8; 2 * block + 19];
    payload[block..].fill(19);
    std::fs::write(&path, &payload)?;
    let mut inbox = Inbox::start().await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let send = inbox.send_mode(vec![path], tx, CancellationToken::new(), streaming);
    let offer = inbox.next().await?;
    let sender = offer["fingerprint"].as_str().unwrap();
    let mut file = FileDto {
        id: "el1-previous".into(),
        file_name: "movie.bin".into(),
        size: payload.len() as u64,
        file_type: "application/octet-stream".into(),
        sha256: Some(
            Sha256::digest(&payload)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        ),
        metadata: None,
        preview: None,
    };
    if streaming {
        file.id = "el2-previous".into();
        file.sha256 = None;
    }
    let load = |sender: &str, pin: &str, f: &FileDto| Plan::load(root.path(), sender, pin, f);
    let p = load(sender, &inbox.pin, &file)?;
    let (chunks, body) = mpsc::channel(1);
    chunks
        .send(bytes::Bytes::copy_from_slice(&payload[..2 * block]))
        .await?;
    drop(chunks);
    assert!(p
        .receive(destination.path(), &file, body, |_| {})
        .await
        .is_err());
    assert_eq!(destination.path().read_dir()?.count(), 0);
    assert_eq!(load(sender, &inbox.pin, &file)?.bits, "110");
    assert_eq!(load("other", &inbox.pin, &file)?.bits, "000");
    assert_eq!(load(sender, "other", &file)?.bits, "000");
    let old_id = std::mem::replace(&mut file.id, "el1-test".into());
    let original = file.sha256.replace("0".repeat(64));
    assert_eq!(load(sender, &inbox.pin, &file)?.bits, "000");
    file.sha256 = original;
    file.id = old_id;
    let mut handle = std::fs::OpenOptions::new().write(true).open(&p.data)?;
    handle.seek(std::io::SeekFrom::Start(BLOCK + 6))?;
    handle.write_all(&[7])?;
    drop(handle);
    assert_eq!(load(sender, &inbox.pin, &file)?.bits, "100");
    inbox.commands.send(json!({"action":"accept","id":offer["id"],"directory":destination.path(),"resumeRoot":root.path(),"receiverPin":inbox.pin}))?;
    timeout(WAIT, send).await???;
    let mut reused = None;
    while let Ok(e) = rx.try_recv() {
        if e["type"] == "resumable" {
            reused = e["bytes"].as_u64()
        }
    }
    assert_eq!(reused, Some(BLOCK));
    assert_eq!(
        std::fs::read(destination.path().join("movie.bin"))?,
        payload
    );
    assert_eq!(root.path().read_dir()?.count(), 0);
    inbox.stop().await
}

#[tokio::test]
async fn streamed_without_checkpoints_skips_prehash() -> Result<()> {
    let src = tempfile::tempdir()?;
    let dst = tempfile::tempdir()?;
    let file = src.path().join("large.bin");
    let body = vec![19; crate::resume::BLOCK as usize + 5];
    std::fs::write(&file, &body)?;
    let mut inbox = Inbox::start().await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let send = inbox.send_mode(vec![file], tx, CancellationToken::new(), true);
    let offer = inbox.next().await?;
    while let Ok(e) = rx.try_recv() {
        assert_ne!(e["phase"], "hash");
    }
    inbox
        .commands
        .send(json!({"action":"accept","id":offer["id"],"directory":dst.path()}))?;
    timeout(WAIT, send).await???;
    assert_eq!(std::fs::read(dst.path().join("large.bin"))?, body);
    inbox.stop().await
}
