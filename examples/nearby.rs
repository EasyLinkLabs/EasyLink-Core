//! Listen only. Never announce, register, or open an upload server.
use easylink_core::peer_from_message;
use localsend::model::discovery::{ProtocolType, PROTOCOL_VERSION_V2};
use localsend::multicast::{
    start, MulticastConfig, MulticastDevice, MulticastEvent, DEFAULT_MULTICAST_GROUP,
    DEFAULT_MULTICAST_GROUP_V6, DEFAULT_PORT,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (event_tx, mut events) = mpsc::channel(16);
    let (stop_tx, stop_rx) = oneshot::channel();
    let handle = start(
        MulticastConfig {
            group: DEFAULT_MULTICAST_GROUP,
            group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
            port: DEFAULT_PORT,
            interface_filter: Default::default(),
            // The upstream listener needs a local identity for loopback filtering.
            // No server is advertised, so no device information leaves the process.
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

    println!("正在监听 15 秒。请在同一网络上的 LocalSend 设备中刷新附近设备。");
    let mut seen = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while let Ok(event) = tokio::time::timeout_at(deadline, events.recv()).await {
        let Some(MulticastEvent::Discovered {
            ip,
            scope_id,
            message,
        }) = event
        else {
            return Err("设备发现已中断，请检查网络连接。".into());
        };
        let mut source = SocketAddr::new(ip, 0);
        if let (SocketAddr::V6(addr), Some(scope)) = (&mut source, scope_id) {
            addr.set_scope_id(scope);
        }
        if let Ok(peer) = peer_from_message(message, source) {
            if seen.insert(peer.fingerprint) {
                println!("发现设备 {}（身份未确认）", peer.alias);
            }
        }
    }
    let _ = stop_tx.send(());
    handle.wait_stopped().await;
    println!("共发现 {} 台使用 HTTPS 的设备。", seen.len());
    Ok(())
}
