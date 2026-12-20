//! LocalSend v2 HTTPS receiver. Only an explicit per-session approval opens a file.
use anyhow::{anyhow, bail, ensure, Context, Result};
use bytes::Bytes;
use localsend::{
    crypto::cert::generate_self_signed,
    http::{
        server::{
            common::save::FileUploadTarget,
            start_with_port,
            v2::{PrepareUploadDecisionV2 as Decision, ServerEventV2 as Event, SessionEndReasonV2},
            ServerConfigV2, ServerHandle, TlsConfig,
        },
        state::ClientInfo,
    },
    model::{
        discovery::{DeviceType, ProtocolType, PROTOCOL_VERSION_V2},
        transfer::FileDto,
    },
    multicast::{self, MulticastConfig, MulticastDevice},
    util::filename::{self, Rules},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::TempPath;
use tokio::{
    io::{AsyncWriteExt, BufWriter},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{self, Instant},
};

type Events = mpsc::UnboundedSender<Value>;
type Commands = mpsc::UnboundedReceiver<Value>;
type Reply = oneshot::Sender<Result<(), String>>;

const IDLE: Duration = Duration::from_secs(120);

/// Runs until the controller drops its command sender or stops polling events.
/// A new ephemeral device identity is generated for each listening session.
pub async fn listen(alias: String, events: Events, commands: Commands) -> Result<()> {
    ensure!(
        !alias.trim().is_empty() && alias.len() <= 256 && !alias.chars().any(char::is_control),
        "设备名称无效"
    );
    let identity = tokio::task::spawn_blocking(generate_self_signed)
        .await
        .context("设备证书生成任务失败")?
        .context("无法创建设备证书")?;
    if commands.is_closed() || events.is_closed() {
        return Ok(());
    }
    let (event_tx, event_rx) = mpsc::channel(32);
    let (stop_tx, stop_rx) = oneshot::channel();
    let kind = if cfg!(any(target_os = "android", target_os = "ios")) {
        DeviceType::Mobile
    } else {
        DeviceType::Desktop
    };
    let info = ClientInfo {
        alias: alias.clone(),
        device_type: Some(kind.clone()),
        device_model: None,
        version: PROTOCOL_VERSION_V2.into(),
        token: identity.fingerprint.clone(),
    };
    let server = start_with_port(
        0,
        Some(TlsConfig {
            cert: identity.certificate_pem,
            private_key: identity.private_key_pem,
        }),
        info,
        None,
        Some(ServerConfigV2 {
            pin: None,
            verify_checksums: true,
            event_tx,
        }),
        Default::default(),
        stop_rx,
    )
    .await
    .context("无法启动 HTTPS 接收服务")?;
    let _ = events.send(json!({
        "type":"listening", "port":server.port(), "fingerprint":identity.fingerprint
    }));
    let device = MulticastDevice {
        alias,
        device_model: None,
        device_type: Some(kind),
        port: server.port(),
        version: PROTOCOL_VERSION_V2.into(),
        fingerprint: identity.fingerprint,
        protocol: ProtocolType::Https,
        download: false,
    };
    let (quiet_tx, quiet_rx) = oneshot::channel();
    let advertising = tokio::spawn(announce(device, quiet_rx));
    let result = serve(&server, event_rx, events, commands).await;
    let _ = quiet_tx.send(());
    let _ = stop_tx.send(());
    server.wait_stopped().await;
    let _ = advertising.await;
    result
}

// Discovery is best-effort. A blocked multicast port must not prevent HTTPS transfers.
async fn announce(device: MulticastDevice, mut shutdown: oneshot::Receiver<()>) {
    if cfg!(test) {
        return; // Unit tests exercise HTTPS over loopback without announcing on the LAN.
    }
    let (event_tx, mut incoming) = mpsc::channel(16);
    let (stop, stopped) = oneshot::channel();
    let config = MulticastConfig {
        group: multicast::DEFAULT_MULTICAST_GROUP,
        group_v6: Some(multicast::DEFAULT_MULTICAST_GROUP_V6),
        port: multicast::DEFAULT_PORT,
        interface_filter: Default::default(),
        device,
        event_tx,
    };
    let Ok(listener) = multicast::start(config, stopped).await else {
        return;
    };
    let repeat = async {
        loop {
            listener.announce().await;
            time::sleep(Duration::from_secs(7)).await;
        }
    };
    tokio::select! {
        _ = &mut shutdown => (),
        _ = repeat => (),
        _ = async { while incoming.recv().await.is_some() {} } => (),
    }
    let _ = stop.send(());
    listener.wait_stopped().await;
}

struct Pending {
    id: String,
    files: HashSet<String>,
    decision: oneshot::Sender<Decision>,
}

struct Active {
    id: String,
    directory: PathBuf,
    remaining: usize,
}

fn error(events: &Events, id: &str, message: &str) {
    let _ = events.send(json!({"type":"error","id":id,"message":message}));
}

async fn serve(
    server: &ServerHandle,
    mut incoming: mpsc::Receiver<Event>,
    events: Events,
    mut commands: Commands,
) -> Result<()> {
    // LocalSend v2 itself permits one prepare/upload session at a time.
    let mut pending: Option<Pending> = None;
    let mut active: Option<Active> = None;
    let mut writes = JoinSet::<Completion>::new();
    let mut deadline = Instant::now() + IDLE;
    let result = loop {
        tokio::select! {
            // Process cancellation before publishing any ready file.
            biased;
            _ = events.closed() => break Ok(()),
            command = commands.recv() => {
                let Some(command) = command else {break Ok(())};
                if command["action"] == "cancel" && active.as_ref().is_some_and(|a| command["id"] == a.id) {
                    if let Some(a) = active.take() {
                        writes.shutdown().await;
                        server.cancel_v2_session(&a.id).await;
                        error(&events,&a.id,"已取消接收");
                    }
                    continue;
                }
                if !pending.as_ref().is_some_and(|p| command["id"] == p.id)
                    || !matches!(command["action"].as_str(), Some("accept" | "reject" | "cancel")) {
                    continue;
                }
                let Some(p) = pending.take() else {continue};
                if command["action"] != "accept" {
                    let _ = p.decision.send(Decision::Decline);
                    error(&events, &p.id, "已拒绝接收");
                    continue;
                }
                let Some(directory) = command["directory"].as_str().map(PathBuf::from)
                    .filter(|path| path.is_absolute() && path.is_dir()) else {
                    let _ = p.decision.send(Decision::Decline);
                    error(&events, &p.id, "请选择已有的接收文件夹");
                    continue;
                };
                let remaining = p.files.len();
                if p.decision.send(Decision::Accept(p.files)).is_ok() {
                    active = Some(Active { id: p.id, directory, remaining });
                    deadline = Instant::now() + IDLE;
                } else {
                    error(&events, &p.id, "发送方已断开连接");
                }
            }
            _ = time::sleep_until(deadline),
                if pending.is_some() || (active.is_some() && writes.is_empty()) => {
                if let Some(p) = pending.take() {
                    let _ = p.decision.send(Decision::Decline);
                    error(&events,&p.id,"接收请求已过期");
                }
                if let Some(a) = active.take() {
                    server.cancel_v2_session(&a.id).await;
                    error(&events,&a.id,"等待文件超时");
                }
            }
            event = incoming.recv() => match event {
                None | Some(Event::ListenerFailed{..}) => break Err(anyhow!("接收服务已中断，请重新启动")),
                Some(Event::PrepareUpload { session_id, sender_fingerprint, info, files, decision_tx, .. }) => {
                    let alias = info.alias.trim();
                    if pending.is_some() || active.is_some() || alias.is_empty() || alias.len() > 256
                        || alias.chars().any(char::is_control) || sender_fingerprint.is_none()
                        || !valid_offer(&files) {
                        let _ = decision_tx.send(Decision::Decline);
                        continue;
                    }
                    let mut list: Vec<_> = files.values().map(|f| json!({
                        "name":f.file_name, "size":f.size
                    })).collect();
                    list.sort_by(|a,b| a["name"].as_str().cmp(&b["name"].as_str()));
                    let _ = events.send(json!({
                        "type":"offer","id":session_id,"alias":alias,
                        "files":list,"fingerprint":sender_fingerprint
                    }));
                    pending = Some(Pending {id:session_id,files:files.into_keys().collect(),decision:decision_tx});
                    deadline = Instant::now() + IDLE;
                }
                Some(Event::PrepareUploadAborted {session_id}) => {
                    if pending.as_ref().is_some_and(|p| p.id == session_id) {
                        pending = None;
                        error(&events,&session_id,"发送方已撤回请求");
                    }
                }
                Some(Event::FileUpload {session_id, file, target_tx, ..}) => {
                    let Some(a) = active.as_ref().filter(|a| a.id == session_id) else {continue};
                    let (binary_tx, binary_rx) = mpsc::channel(16);
                    let (reply, result_rx) = oneshot::channel();
                    if target_tx.send(FileUploadTarget::Stream { binary_tx, result_rx }).is_ok() {
                        let directory = a.directory.clone();
                        writes.spawn(async move {
                            let stage = stage_file(&directory, &file, binary_rx).await;
                            Completion {stage, name:file.file_name, reply}
                        });
                    }
                }
                Some(Event::SessionEnd {session_id,reason}) => {
                    if let Some(a) = active.as_ref().filter(|a| a.id == session_id) {
                        // Finished also covers failed uploads in LocalSend. Count only files
                        // that were actually verified and committed to disk.
                        if reason == SessionEndReasonV2::Cancelled {
                            error(&events,&session_id,"发送方已取消");
                        } else if a.remaining != 0 {
                            error(&events,&session_id,"部分文件未收到");
                        } else {
                            let _ = events.send(json!({"type":"done","id":session_id}));
                        }
                        writes.shutdown().await;
                        active = None;
                    }
                }
                Some(Event::Register{..} | Event::CancelReceived{..}) => {}
            },
            Some(completed) = writes.join_next(), if !writes.is_empty() => {
                let Some(a) = active.as_mut() else { continue };
                let result = match completed {
                    Ok(file) => file.commit(&a.directory),
                    Err(_) => Err(anyhow!("文件写入任务中断")),
                };
                match result {
                    Ok(path) => {
                        a.remaining -= 1;
                        deadline = Instant::now() + IDLE;
                        let _ = events.send(json!({"type":"received","id":a.id,"path":path}));
                    }
                    Err(e) => {
                        server.cancel_v2_session(&a.id).await;
                        writes.shutdown().await;
                        error(&events,&a.id,&e.to_string());
                        active = None;
                    }
                }
            }
        }
    };
    writes.shutdown().await;
    result
}

fn valid_offer(files: &std::collections::HashMap<String, FileDto>) -> bool {
    if files.len() > 512 {
        return false;
    }
    let mut total = 0u64;
    for (id, file) in files {
        if id != &file.id
            || id.trim().is_empty()
            || id.len() > 256
            || file.file_name.starts_with(".easylink-part-")
            || !filename::is_valid(&file.file_name, Rules::Universal)
            || file
                .sha256
                .as_ref()
                .is_some_and(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return false;
        }
        let Some(next) = total.checked_add(file.size) else {
            return false;
        };
        total = next;
    }
    !files.is_empty()
}

// Stream is required because the upstream Path target truncates existing files.
// Compute the optional checksum here before publication and HTTP acknowledgement.
async fn stage_file(
    dir: &Path,
    file: &FileDto,
    mut chunks: mpsc::Receiver<Bytes>,
) -> Result<TempPath> {
    let (handle, temp) = tempfile::Builder::new()
        .prefix(".easylink-part-")
        .tempfile_in(dir)
        .context("无法在接收文件夹中创建临时文件")?
        .into_parts();
    let mut writer = BufWriter::with_capacity(512 * 1024, tokio::fs::File::from_std(handle));
    let mut remaining = file.size;
    let mut digest = Sha256::new();
    while let Some(chunk) = time::timeout(IDLE, chunks.recv())
        .await
        .context("接收文件超时")?
    {
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .context("收到的数据超过声明大小")?;
        if file.sha256.is_some() {
            digest.update(&chunk);
        }
        writer
            .write_all(&chunk)
            .await
            .context("无法写入文件，请确认剩余空间")?;
    }
    ensure!(remaining == 0, "文件接收不完整");
    if let Some(expected) = &file.sha256 {
        let actual = digest
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ensure!(
            expected.eq_ignore_ascii_case(&actual),
            "文件校验失败，请重新发送"
        );
    }
    writer
        .flush()
        .await
        .context("无法保存文件，请确认剩余空间")?;
    writer
        .into_inner()
        .sync_all()
        .await
        .context("无法保存文件")?;
    Ok(temp)
}

struct Completion {
    stage: Result<TempPath>,
    name: String,
    reply: Reply,
}

impl Completion {
    fn commit(self, dir: &Path) -> Result<PathBuf> {
        ensure!(!self.reply.is_closed(), "发送方已断开连接");
        let result = self.stage.and_then(|temp| publish(temp, dir, &self.name));
        let _ = self
            .reply
            .send(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
        result
    }
}

fn publish(mut temp: TempPath, dir: &Path, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .context("无效文件名")?;
    let ext = &name[stem.len()..];
    for i in 0..1000 {
        let candidate = if i == 0 {
            name.to_owned()
        } else {
            format!("{stem} ({i}){ext}")
        };
        ensure!(
            filename::is_valid(&candidate, Rules::Universal),
            "文件名过长或包含无效字符"
        );
        let dest = dir.join(candidate);
        match temp.persist_noclobber(&dest) {
            Ok(()) => return Ok(dest),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => {
                temp = e.path;
            }
            Err(_) => bail!("无法保存到所选文件夹，请检查权限和剩余空间"),
        }
    }
    bail!("同名文件过多，请选择其他文件夹")
}

#[cfg(test)]
mod tests {
    use super::*;
    use localsend::crypto::hash::sha256_hex;
    use std::fs;

    fn offer(name: &str, expected: &[u8]) -> FileDto {
        FileDto {
            id: "a".into(),
            file_name: name.into(),
            size: expected.len() as u64,
            file_type: "application/octet-stream".into(),
            sha256: Some(sha256_hex(expected)),
            metadata: None,
            preview: None,
        }
    }

    fn chunks(data: &'static [u8]) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(Bytes::from_static(data)).unwrap();
        rx
    }

    #[tokio::test]
    async fn same_name_does_not_overwrite() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = offer("测试.txt", b"new");
        let staged = stage_file(dir.path(), &file, chunks(b"new")).await?;
        // A competing writer created the name *after* staging began.
        fs::write(dir.path().join("测试.txt"), b"old")?;
        let destination = publish(staged, dir.path(), &file.file_name)?;
        assert_eq!(destination, dir.path().join("测试 (1).txt"));
        assert_eq!(fs::read(destination)?, b"new");
        assert_eq!(fs::read(dir.path().join("测试.txt"))?, b"old");
        Ok(())
    }

    #[tokio::test]
    async fn wrong_length_or_checksum_never_publishes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = offer("a.txt", b"abc");
        for bad in [b"ab".as_slice(), b"abcx", b"def"] {
            assert!(stage_file(dir.path(), &file, chunks(bad)).await.is_err());
            assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn dropped_request_does_not_publish_even_after_full_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = offer("a.txt", b"abc");
        let stage = stage_file(dir.path(), &file, chunks(b"abc")).await;
        let (reply, answer) = oneshot::channel();
        drop(answer);
        let completed = Completion {
            stage,
            name: file.file_name,
            reply,
        };
        assert!(completed.commit(dir.path()).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn invalid_or_oversized_offer_is_declined_before_approval() {
        use std::collections::HashMap;
        for name in [
            "..",
            "../a",
            r"..\a",
            "CON.txt",
            "/tmp/a",
            ".easylink-part-fake",
        ] {
            assert!(!valid_offer(&HashMap::from([(
                "a".into(),
                offer(name, b"")
            )])));
        }
        let files = (0..513)
            .map(|i| {
                let mut file = offer("a", b"");
                file.id = i.to_string();
                (file.id.clone(), file)
            })
            .collect();
        assert!(!valid_offer(&files));
    }

    #[tokio::test]
    async fn https_rejects_corrupted_bytes_before_acknowledging() -> Result<()> {
        use localsend::http::{
            client::LsHttpClientV2,
            dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2},
        };
        use tokio_util::sync::CancellationToken;
        let dir = tempfile::tempdir()?;
        let (events, mut rx) = mpsc::unbounded_channel();
        let (tx, commands) = mpsc::unbounded_channel();
        let listener = tokio::spawn(listen("测试电脑".into(), events, commands));
        let sender = tokio::task::spawn_blocking(generate_self_signed).await??;
        let ready = time::timeout(IDLE, rx.recv()).await?.unwrap();
        let port = ready["port"].as_u64().unwrap() as u16;
        let client = LsHttpClientV2::try_new(
            &sender.private_key_pem,
            &sender.certificate_pem,
            Some(ready["fingerprint"].as_str().unwrap().to_owned()),
            Some(Duration::from_secs(10)),
        )?;
        let request = PrepareUploadRequestDtoV2 {
            info: RegisterDtoV2 {
                alias: "测试手机".into(),
                version: PROTOCOL_VERSION_V2.into(),
                device_model: None,
                device_type: Some(DeviceType::Mobile),
                fingerprint: sender.fingerprint.clone(),
                port: 53317,
                protocol: ProtocolType::Https,
                download: false,
            },
            files: [("a".into(), offer("a.txt", b"abc"))].into(),
        };
        let address = "127.0.0.1";
        let protocol = ProtocolType::Https;
        let prepare = client.prepare_upload(
            protocol,
            address,
            port,
            None,
            request,
            None,
            CancellationToken::new(),
        );
        let approve = async {
            let offer = time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(offer["type"], "offer");
            assert_eq!(offer["fingerprint"], sender.fingerprint);
            tx.send(json!({"action":"accept","id":offer["id"],"directory":dir.path()}))
                .unwrap();
        };
        let (prepared, _) = tokio::join!(prepare, approve);
        let session = prepared?.response.unwrap();
        let result = client
            .upload(
                protocol,
                address,
                port,
                None,
                &session.session_id,
                "a",
                &session.files["a"],
                "abd".into(),
                CancellationToken::new(),
            )
            .await;
        assert!(result.is_err());
        let error = time::timeout(Duration::from_secs(10), rx.recv())
            .await?
            .unwrap();
        assert_eq!(error["type"], "error");
        assert_eq!(error["id"], session.session_id);
        assert!(error["message"].as_str().unwrap().contains("校验"));
        drop(tx);
        time::timeout(Duration::from_secs(10), listener).await???;
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }
}
