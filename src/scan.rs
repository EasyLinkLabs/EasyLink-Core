//! Finite discovery window. A scan never starts an upload server. If the user
//! already enabled receiving, reuse its mTLS registration replies as well.
use crate::{device::Icon, peer_from_message};
use localsend::http::{dto_v2::RegisterDtoV2, server::PeerIp};
use localsend::model::discovery::{MulticastMessageV2, ProtocolType, PROTOCOL_VERSION_V2};
use localsend::multicast::{
    start, MulticastConfig, MulticastDevice, MulticastEvent, DEFAULT_MULTICAST_GROUP,
    DEFAULT_MULTICAST_GROUP_V6, DEFAULT_PORT,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{LazyLock, Mutex},
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, oneshot};

// Listen and scan run on separate Flutter worker threads. A bounded broadcast
// never blocks the receiver and a new scan does not replay old registrations.
static OBSERVATIONS: LazyLock<broadcast::Sender<MulticastEvent>> =
    LazyLock::new(|| broadcast::channel(64).0);
// During a settings change the replacement listener may start before the old
// one shuts down. Keep suppressing the shared identity until both stop.
static LOCAL: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);

pub(crate) struct LocalIdentity(String);

pub(crate) fn local_identity(fingerprint: &str) -> LocalIdentity {
    let key = fingerprint.to_ascii_uppercase();
    *LOCAL.lock().unwrap().entry(key.clone()).or_default() += 1;
    LocalIdentity(key)
}

impl Drop for LocalIdentity {
    fn drop(&mut self) {
        let mut listeners = LOCAL.lock().unwrap();
        if let Some(count) = listeners.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                listeners.remove(&self.0);
            }
        }
    }
}

pub(crate) fn observed(event: MulticastEvent) {
    if matches!(event, MulticastEvent::Discovered { .. }) {
        let _ = OBSERVATIONS.send(event);
    }
}

/// Called only for the upstream TLS server's Register event. The upstream
/// server matches the claimed fingerprint to the certificate before dispatch.
pub(crate) fn registered(from: PeerIp, info: RegisterDtoV2) {
    observed(MulticastEvent::Discovered {
        ip: from.ip,
        scope_id: from.scope_id,
        message: MulticastMessageV2 {
            alias: info.alias,
            version: info.version,
            device_model: info.device_model,
            device_type: info.device_type,
            fingerprint: info.fingerprint,
            port: info.port,
            protocol: info.protocol,
            download: info.download,
        },
    });
}

fn peer_event(event: MulticastEvent, seen: &mut HashSet<String>) -> Option<Value> {
    let MulticastEvent::Discovered {
        ip,
        scope_id,
        message,
    } = event
    else {
        return None;
    };
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let mut source = SocketAddr::new(ip, 0);
    if let (SocketAddr::V6(addr), Some(scope)) = (&mut source, scope_id) {
        addr.set_scope_id(scope);
    }
    let icon = Icon::from_peer(
        message.device_type.as_ref(),
        message.device_model.as_deref(),
    );
    let streaming = message
        .device_model
        .as_deref()
        .is_some_and(|m| m.ends_with(" EL2"));
    let peer = peer_from_message(message, source).ok()?;
    let fingerprint = peer.fingerprint.to_ascii_uppercase();
    if peer.alias.len() > 256
        || fingerprint.len() != 64
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        || LOCAL.lock().unwrap().contains_key(&fingerprint)
        || !seen.insert(fingerprint.clone())
    {
        return None;
    }
    Some(
        json!({"type":"peer","alias":peer.alias,"endpoint":peer.endpoint,
        "fingerprint":fingerprint,"mobile":peer.mobile,"icon":icon,"streaming":streaming}),
    )
}

pub async fn scan(events: &mpsc::UnboundedSender<Value>) -> anyhow::Result<()> {
    let mut observations = OBSERVATIONS.subscribe();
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
    .await;

    // On platforms where a second socket cannot bind the multicast port,
    // announcements observed by the existing receiver are sufficient.
    let mut direct = handle.is_ok();
    let mut seen = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let result = loop {
        if !direct && LOCAL.lock().unwrap().is_empty() {
            break Err(anyhow::anyhow!("无法监听附近设备，请检查本地网络权限"));
        }
        let event = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(deadline) => break Ok(()),
            _ = events.closed() => break Ok(()),
            observed = observations.recv() => match observed {
                Ok(event) => event,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break Ok(()),
            },
            event = updates.recv(), if direct => match event {
                Some(event @ MulticastEvent::Discovered { .. }) => event,
                _ => {
                    direct = false;
                    continue;
                }
            },
        };
        if let Some(value) = peer_event(event, &mut seen) {
            if events.send(value).is_err() || seen.len() >= 128 {
                break Ok(());
            }
        }
    };
    let _ = stop_tx.send(());
    drop(updates);
    if let Ok(handle) = handle {
        handle.wait_stopped().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use localsend::model::discovery::DeviceType;

    fn device(fingerprint: String) -> MulticastEvent {
        MulticastEvent::Discovered {
            ip: "192.168.1.6".parse().unwrap(),
            scope_id: None,
            message: MulticastMessageV2 {
                alias: "手机".into(),
                version: "2.2".into(),
                device_type: Some(DeviceType::Mobile),
                device_model: None,
                fingerprint,
                port: 53317,
                protocol: ProtocolType::Https,
                download: false,
            },
        }
    }

    #[test]
    fn loopback_is_excluded_only_while_receiving() {
        let mut seen = HashSet::new();
        let device = device("ab".repeat(32));
        let identity = local_identity(&"AB".repeat(32));
        assert!(peer_event(device.clone(), &mut seen).is_none());
        assert!(seen.is_empty());
        let replacement = local_identity(&"ab".repeat(32));
        drop(identity);
        assert!(peer_event(device.clone(), &mut seen).is_none());
        drop(replacement);
        assert_eq!(peer_event(device, &mut seen).unwrap()["icon"], "phone");
    }

    #[test]
    fn registration_reaches_live_scans_and_deduplicates_against_udp() {
        let mut seen = HashSet::new();
        let mut observations = OBSERVATIONS.subscribe();
        let from = PeerIp {
            ip: "fe80::1".parse().unwrap(),
            scope_id: Some(3),
        };
        registered(
            from,
            RegisterDtoV2 {
                alias: "手机".into(),
                version: "2.2".into(),
                device_type: Some(DeviceType::Mobile),
                device_model: Some("EasyLink Tablet".into()),
                fingerprint: "CD".repeat(32),
                port: 55111,
                protocol: ProtocolType::Https,
                download: false,
            },
        );
        let value = loop {
            let Some(event) = peer_event(observations.try_recv().unwrap(), &mut seen) else {
                continue;
            };
            if event["fingerprint"] == "CD".repeat(32) {
                break event;
            }
        };
        assert_eq!(value["alias"], "手机");
        assert_eq!(value["endpoint"], "[fe80::1%3]:55111");
        assert_eq!(value["mobile"], true);
        assert_eq!(value["icon"], "tablet");
        assert!(peer_event(device("cd".repeat(32)), &mut seen).is_none());
    }

    #[tokio::test]
    async fn tls_register_reply_is_visible_without_a_second_server() -> anyhow::Result<()> {
        use localsend::{crypto::cert::generate_self_signed, http::client::LsHttpClientV2};
        let (events, mut replies) = mpsc::unbounded_channel();
        let (commands, controls) = mpsc::unbounded_channel();
        let listener = tokio::spawn(crate::receiver::listen("电脑".into(), events, controls));
        let sender = tokio::task::spawn_blocking(generate_self_signed).await??;
        let ready = tokio::time::timeout(Duration::from_secs(60), replies.recv())
            .await?
            .unwrap();
        let client = LsHttpClientV2::try_new(
            &sender.private_key_pem,
            &sender.certificate_pem,
            Some(ready["fingerprint"].as_str().unwrap().into()),
            Some(Duration::from_secs(5)),
        )?;
        let mut observations = OBSERVATIONS.subscribe();
        client
            .register(
                ProtocolType::Https,
                "127.0.0.1",
                ready["port"].as_u64().unwrap() as u16,
                RegisterDtoV2 {
                    alias: "本机测试".into(),
                    version: PROTOCOL_VERSION_V2.into(),
                    device_type: Some(DeviceType::Desktop),
                    device_model: None,
                    fingerprint: sender.fingerprint.clone(),
                    port: 50123,
                    protocol: ProtocolType::Https,
                    download: false,
                },
            )
            .await?;
        let value = tokio::time::timeout(Duration::from_secs(5), async {
            let mut seen = HashSet::new();
            loop {
                if let Some(event) = peer_event(observations.recv().await.unwrap(), &mut seen) {
                    if event["fingerprint"] == sender.fingerprint {
                        break event;
                    }
                }
            }
        })
        .await?;
        assert_eq!(value["endpoint"], "127.0.0.1:50123");
        assert_eq!(value["alias"], "本机测试");
        drop(commands);
        tokio::time::timeout(Duration::from_secs(5), listener).await???;
        Ok(())
    }

    #[test]
    fn invalid_announcements_do_not_poison_deduplication() {
        let mut seen = HashSet::new();
        let mut invalid = device("12".repeat(32));
        if let MulticastEvent::Discovered { message, .. } = &mut invalid {
            message.protocol = ProtocolType::Http;
        }
        assert!(peer_event(invalid, &mut seen).is_none());
        assert!(peer_event(device("zz".repeat(32)), &mut seen).is_none());
        assert!(peer_event(device("12".repeat(32)), &mut seen).is_some());
    }
}
