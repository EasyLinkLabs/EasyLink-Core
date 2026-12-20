//! A finite passive discovery window. No registration, upload or automatic trust.
use crate::peer_from_message;
use localsend::model::discovery::{ProtocolType, PROTOCOL_VERSION_V2};
use localsend::multicast::{
    start, MulticastConfig, MulticastDevice, MulticastEvent, DEFAULT_MULTICAST_GROUP,
    DEFAULT_MULTICAST_GROUP_V6, DEFAULT_PORT,
};
use serde_json::{json, Value};
use std::{collections::HashSet, net::SocketAddr, time::Duration};
use tokio::sync::{mpsc, oneshot};

pub async fn scan(events: &mpsc::UnboundedSender<Value>) -> anyhow::Result<()> {
    let (event_tx, mut updates) = mpsc::channel(16);
    let (stop_tx, stop_rx) = oneshot::channel();
    let handle = start(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port: DEFAULT_PORT,
            interface_filter: Default::default(),
            device: MulticastDevice {
                alias: "EasyLink".into(),
                version: PROTOCOL_VERSION_V2.into(),
                device_model: None,
                device_type: None,
                fingerprint: String::new(),
                port: 0,
                protocol: ProtocolType::Https,
                download: false,
            },
            event_tx,
        },
        stop_rx,
    )
    .await?;

    let mut seen = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while let Ok(event) = tokio::time::timeout_at(deadline, updates.recv()).await {
        let Some(MulticastEvent::Discovered {
            ip,
            scope_id,
            message,
        }) = event
        else {
            anyhow::bail!("局域网监听中断");
        };
        let mut source = SocketAddr::new(ip, 0);
        if let (SocketAddr::V6(addr), Some(scope)) = (&mut source, scope_id) {
            addr.set_scope_id(scope);
        }
        let Ok(peer) = peer_from_message(message, source) else {
            continue;
        };
        let fingerprint = peer.fingerprint.to_ascii_uppercase();
        if peer.alias.len() > 256
            || fingerprint.len() != 64
            || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || !seen.insert(fingerprint.clone())
        {
            continue;
        }
        events.send(
            json!({"type":"peer","alias":peer.alias,"endpoint":peer.endpoint,
            "fingerprint":fingerprint,"mobile":peer.mobile}),
        )?;
        if seen.len() >= 128 {
            break;
        }
    }
    let _ = stop_tx.send(());
    drop(updates);
    handle.wait_stopped().await;
    Ok(())
}
