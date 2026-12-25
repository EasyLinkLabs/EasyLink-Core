//! LocalSend v2 HTTPS receiver. Only an explicit per-session approval opens a file.
use crate::{
    device::{DeviceOptions, FileIdentity, Icon},
    progress::Progress,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use bytes::Bytes;
use localsend::{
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
        discovery::{ProtocolType, PROTOCOL_VERSION_V2},
        transfer::FileDto,
    },
    multicast::{self, MulticastConfig, MulticastDevice},
    util::filename::{self, Rules},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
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
    listen_with_options(alias, DeviceOptions::default(), events, commands).await
}

pub(crate) async fn listen_with_options(
    alias: String,
    device: DeviceOptions,
    events: Events,
    commands: Commands,
) -> Result<()> {
    ensure!(
        !alias.trim().is_empty() && alias.len() <= 256 && !alias.chars().any(char::is_control),
        "设备名称无效"
    );
    let icon = device.icon;
    let mut identity = FileIdentity::resolve(device.identity).await?;
    if commands.is_closed() || events.is_closed() {
        return Ok(());
    }
    let _identity = crate::scan::local_identity(&identity.fingerprint);
    let (event_tx, event_rx) = mpsc::channel(32);
    let (stop_tx, stop_rx) = oneshot::channel();
    let info = ClientInfo {
        alias: alias.clone(),
        device_type: Some(icon.kind()),
        device_model: Some(icon.https_model(device.motion_target.as_deref())),
        version: PROTOCOL_VERSION_V2.into(),
        token: identity.fingerprint.clone(),
    };
    let server = start_with_port(
        0,
        Some(TlsConfig {
            cert: identity.certificate,
            private_key: std::mem::take(&mut *identity.key),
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
        "type":"listening", "port":server.port(), "fingerprint":identity.fingerprint,
        "icon":icon, "mobile":icon.mobile()
    }));
    let device = MulticastDevice {
        alias,
        device_model: Some(format!("{} EL3", icon.model())),
        device_type: Some(icon.kind()),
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
    // The HTTPS listener and already approved files live independently of
    // discovery. Rebind only the multicast sockets after a network outage.
    let mut delay = 1u64;
    loop {
        let started = Instant::now();
        if advertise_until_failure(device.clone(), &mut shutdown).await {
            return;
        }
        if started.elapsed() >= Duration::from_secs(30) {
            delay = 1;
        }
        tokio::select! {
            biased;
            _ = &mut shutdown => return,
            _ = time::sleep(Duration::from_secs(delay)) => (),
        }
        delay = (delay * 2).min(30);
    }
}

async fn advertise_until_failure(
    device: MulticastDevice,
    shutdown: &mut oneshot::Receiver<()>,
) -> bool {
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
        return false;
    };
    let repeat = async {
        loop {
            // Upstream sends three announcements over 2.6s. Shorten the
            // previous 4s silent gap without overlapping bursts.
            listener.announce().await;
            time::sleep(Duration::from_secs(2)).await;
        }
    };
    let stopped_by_user = tokio::select! {
        biased;
        _ = shutdown => true,
        _ = repeat => false,
        _ = async {
            while let Some(event) = incoming.recv().await {
                if matches!(event, multicast::MulticastEvent::SocketsFailed) {break;}
                crate::scan::observed(event);
            }
        } => false,
    };
    let _ = stop.send(());
    drop(incoming);
    listener.wait_stopped().await;
    stopped_by_user
}

struct Pending {
    streaming: std::collections::HashSet<String>,
    id: String,
    indices: HashMap<String, usize>,
    total: u64,
    decision: oneshot::Sender<Decision>,
}

impl Pending {
    fn show(
        id: String,
        files: HashMap<String, FileDto>,
        alias: &str,
        icon: Icon,
        fingerprint: String,
        decision: oneshot::Sender<Decision>,
        events: &Events,
    ) -> Self {
        let mut sorted: Vec<_> = files.into_values().collect();
        // The UI indexes the exact order in this message, even when the
        // sender uses duplicate names or starts multiple uploads at once.
        sorted.sort_by(|a, b| (&a.file_name, &a.id).cmp(&(&b.file_name, &b.id)));
        let list: Vec<_> = sorted
            .iter()
            .map(|f| json!({"name":f.file_name, "size":f.size}))
            .collect();
        let total = sorted.iter().map(|f| f.size).sum(); // checked by valid_offer
        let streaming = sorted
            .iter()
            .filter(|f| crate::streaming::streamed(f))
            .map(|f| f.id.clone())
            .collect();
        let indices = sorted
            .into_iter()
            .enumerate()
            .map(|(i, f)| (f.id, i))
            .collect();
        let _ = events.send(json!({
            "type":"offer","id":id,"alias":alias,"files":list,"fingerprint":fingerprint,
            "icon":icon,"mobile":icon.mobile()
        }));
        Self {
            id,
            streaming,
            indices,
            total,
            decision,
        }
    }

    async fn approve(
        self,
        command: &Value,
        events: &Events,
        commands: &Commands,
    ) -> Option<Active> {
        let Some(directory) = command["directory"]
            .as_str()
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        else {
            let _ = self.decision.send(Decision::Decline);
            error(events, &self.id, "请选择已有的接收文件夹");
            return None;
        };
        // Probe only the chosen volume after permission. Concurrent disk
        // usage and late quota errors still have to be handled during writes.
        let probe = tokio::task::spawn_blocking(move || {
            if !directory.is_dir() {
                return None;
            }
            let available = fs4::available_space(&directory).ok()?;
            Some((directory, available))
        });
        let Ok(Ok(Some((directory, available)))) =
            time::timeout(Duration::from_secs(5), probe).await
        else {
            let _ = self.decision.send(Decision::Decline);
            error(events, &self.id, "无法检查所选文件夹的剩余空间，请重新选择");
            return None;
        };
        if self.total > available {
            let _ = self.decision.send(Decision::Decline);
            let _ = events.send(json!({"type":"error","id":self.id,
                "code":"insufficient_space","message":"接收文件夹的剩余空间不足",
                "required":self.total,"available":available}));
            return None;
        }
        if events.is_closed() || commands.is_closed() {
            let _ = self.decision.send(Decision::Decline);
            return None;
        }
        let remaining = self.indices.len();
        let accepted = self.indices.keys().cloned().collect();
        // Only the local accept command can supply app-owned pending downloads.
        let mut downloads = HashMap::new();
        if let Some(list) = command["downloads"].as_array() {
            for (index, item) in list.iter().enumerate().take(remaining) {
                if let Some(file) = pending_download(item) {
                    downloads.insert(index, file);
                }
            }
        }
        let hints = self.streaming;
        let decision = if hints.is_empty() {
            Decision::Accept(accepted)
        } else {
            Decision::AcceptStreams(accepted, hints)
        };
        if self.decision.send(decision).is_err() {
            error(events, &self.id, "发送方已断开连接");
            return None;
        }
        let progress = Progress::new(events, "receive", Some(&self.id), remaining, self.total);
        let prefix = command["stagingKey"]
            .as_str()
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|key| format!(".easylink-part-{key}-"))
            .unwrap_or_else(|| ".easylink-part-".into());
        Some(Active {
            prefix,
            downloads,
            slots: (command["onDemand"] == true)
                .then(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4))),
            preparing: HashMap::new(),
            publishing: HashMap::new(),
            id: self.id,
            directory,
            remaining,
            indices: self.indices,
            progress,
        })
    }
}

struct Active {
    prefix: String,
    downloads: HashMap<usize, std::fs::File>,
    slots: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    preparing: HashMap<usize, oneshot::Sender<Option<std::fs::File>>>,
    publishing: HashMap<usize, oneshot::Sender<bool>>,
    id: String,
    directory: PathBuf,
    remaining: usize,
    indices: HashMap<String, usize>,
    progress: Progress,
}

// Reopen while Kotlin owns the descriptor. Never assume ownership of
// a foreign raw fd. Check its identity before writing, without truncation.
#[cfg(any(target_os = "android", target_os = "linux"))]
fn pending_download(item: &Value) -> Option<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    let fd = item["fd"].as_u64()?;
    // SAF grants access through the descriptor, not necessarily its backing path.
    #[cfg(target_os = "android")]
    let file = {
        use std::os::fd::FromRawFd;
        let raw = i32::try_from(fd).ok()?;
        // SAF owns the original. F_DUPFD_CLOEXEC returns a new owned fd or -1.
        let duplicate = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return None;
        }
        unsafe { std::fs::File::from_raw_fd(duplicate) }
    };
    #[cfg(not(target_os = "android"))]
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/self/fd/{fd}"))
        .ok()?;
    let stat = file.metadata().ok()?;
    (stat.is_file()
        && stat.len() == 0
        && stat.dev() == item["dev"].as_u64()?
        && stat.ino() == item["ino"].as_u64()?)
    .then_some(file)
}
#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn pending_download(_: &Value) -> Option<std::fs::File> {
    None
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
                        if !server.cancel_v2_session(&a.id).await {
                            // accept and cancel may arrive in one poll. Give the
                            // upstream prepare handler a turn to activate its slot.
                            tokio::task::yield_now().await;
                            server.cancel_v2_session(&a.id).await;
                        }
                        error(&events,&a.id,"已取消接收");
                    }
                    continue;
                }
                if command["action"]=="prepared" {
                    if let Some(a)=active.as_mut().filter(|a| command["id"]==a.id) {
                        if let Some(index)=command["index"].as_u64() {
                            if let Some(reply)=a.preparing.remove(&(index as usize)) {
                                let _=reply.send(pending_download(&command["handle"]));
                            }
                        }
                    }
                    continue;
                }
                if command["action"]=="published" {
                    if let Some(a)=active.as_mut().filter(|a|command["id"]==a.id){
                        if let Some(index)=command["index"].as_u64(){
                            if let Some(reply)=a.publishing.remove(&(index as usize)){
                                let _=reply.send(command["ok"]==true);
                            }
                        }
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
                active = p.approve(&command, &events, &commands).await;
                deadline = Instant::now() + IDLE;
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
                    let Some(fingerprint) = sender_fingerprint else {
                        let _ = decision_tx.send(Decision::Decline);
                        continue;
                    };
                    let alias = info.alias.trim();
                    if pending.is_some() || active.is_some() || alias.is_empty() || alias.len() > 256
                        || alias.chars().any(char::is_control)
                        || !valid_offer(&files) {
                        let _ = decision_tx.send(Decision::Decline);
                        continue;
                    }
                    let icon = Icon::from_peer(info.device_type.as_ref(), info.device_model.as_deref());
                    pending = Some(Pending::show(session_id, files, alias, icon, fingerprint, decision_tx, &events));
                    deadline = Instant::now() + IDLE;
                }
                Some(Event::PrepareUploadAborted {session_id}) => {
                    if pending.as_ref().is_some_and(|p| p.id == session_id) {
                        pending = None;
                        error(&events,&session_id,"发送方已撤回请求");
                    }
                }
                Some(Event::FileUpload {session_id, file, target_tx, ..}) => {
                    let Some(a) = active.as_mut().filter(|a| a.id == session_id) else {continue};
                    let Some(&index) = a.indices.get(&file.id) else {continue};
                    let (binary_tx, binary_rx) = mpsc::channel(16);
                    let (mut reply, result_rx) = oneshot::channel();
                    if target_tx.send(FileUploadTarget::Stream { binary_tx, result_rx }).is_ok() {
                        let directory = a.directory.clone();
                        let prefix=a.prefix.clone();
                        let report = a.progress.file(index,&file.file_name,file.size);
                        let mut handle=a.downloads.remove(&index);
                        let prepare=a.slots.clone().map(|slots|{
                            let (tx,rx)=oneshot::channel();
                            a.preparing.insert(index,tx);
                            (slots,rx)
                        });
                        let (tx,published)=oneshot::channel();
                        if prepare.is_some() || handle.is_some() { a.publishing.insert(index,tx); }
                        let events=events.clone();
                        writes.spawn(async move {
                            let stage = tokio::select! {
                                biased;
                                _ = reply.closed() => Err(anyhow!("发送方已断开连接")),
                                result = async {
                                    let _permit;
                                    if let Some((slots,prepared))=prepare {
                                        _permit=slots.acquire_owned().await?;
                                        let _=events.send(json!({"type":"prepare","id":session_id,"index":index}));
                                        handle=time::timeout(IDLE,prepared).await??;
                                    }
                                    if let Some(handle)=handle{
                                        write_verified(handle,&file,binary_rx,report).await?;
                                        let _=events.send(json!({"type":"publish","id":session_id,"index":index}));
                                        ensure!(time::timeout(IDLE,published).await??,"无法保存文件");
                                        Ok(None)
                                    }else{
                                        stage_file(&directory,&prefix,&file,binary_rx,report).await.map(Some)
                                    }
                                } => result,
                            };
                            Completion {stage, name:file.file_name, index, reply}
                        });
                    }
                }
                Some(Event::SessionEnd {session_id,reason}) => {
                    if let Some(a) = active.as_ref().filter(|a| a.id == session_id) {
                        // Finished also covers failed uploads in LocalSend. Count only files
                        // that were actually verified and committed to disk.
                        writes.shutdown().await;
                        if reason == SessionEndReasonV2::Cancelled {
                            error(&events,&session_id,"发送方已取消");
                        } else if a.remaining != 0 {
                            error(&events,&session_id,"部分文件未收到");
                        } else {
                            let _ = events.send(json!({"type":"done","id":session_id}));
                        }
                        active = None;
                    }
                }
                Some(Event::Register{ip, info}) => crate::scan::registered(ip, info),
                Some(Event::CancelReceived{..}) => {}
            },
            Some(completed) = writes.join_next(), if !writes.is_empty() => {
                let Some(a) = active.as_mut() else { continue };
                let result = match completed {
                    Ok(file) => {let index=file.index; file.commit(&a.directory).map(|path| (path,index))},
                    Err(_) => Err(anyhow!("文件写入任务中断")),
                };
                match result {
                    Ok((path,index)) => {
                        a.publishing.remove(&index);
                        a.remaining -= 1;
                        deadline = Instant::now() + IDLE;
                        let _ = events.send(json!({"type":"received","id":a.id,"path":path,"index":index,"direct":path.is_none()}));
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

fn valid_offer(files: &HashMap<String, FileDto>) -> bool {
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
        if next > i64::MAX as u64 {
            return false;
        } // C ABI sizes are Dart int
        total = next;
    }
    !files.is_empty()
}

// Stream is required because the upstream Path target truncates existing files.
// Compute the optional checksum here before publication and HTTP acknowledgement.
async fn stage_file(
    dir: &Path,
    prefix: &str,
    file: &FileDto,
    chunks: mpsc::Receiver<Bytes>,
    report: impl FnMut(usize),
) -> Result<TempPath> {
    let (handle, temp) = tempfile::Builder::new()
        .prefix(prefix)
        .tempfile_in(dir)
        .context("无法在接收文件夹中创建临时文件")?
        .into_parts();
    write_verified(handle, file, chunks, report).await?;
    Ok(temp)
}

async fn write_verified(
    handle: std::fs::File,
    file: &FileDto,
    mut chunks: mpsc::Receiver<Bytes>,
    mut report: impl FnMut(usize),
) -> Result<()> {
    let mut writer = BufWriter::with_capacity(512 * 1024, tokio::fs::File::from_std(handle));
    let mut remaining = file.size;
    let mut digest = Sha256::new();
    let streamed = crate::streaming::streamed(file);
    let mut tail = Bytes::new();
    while let Some(mut chunk) = time::timeout(IDLE, chunks.recv())
        .await
        .context("接收文件超时")?
    {
        if streamed && chunk.len() as u64 > remaining {
            tail = chunk.split_off(remaining as usize);
        }
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .context("收到的数据超过声明大小")?;
        if streamed || file.sha256.is_some() {
            digest.update(&chunk);
        }
        writer
            .write_all(&chunk)
            .await
            .context("无法写入文件，请确认剩余空间")?;
        report(chunk.len());
        if streamed && remaining == 0 {
            break;
        }
    }
    ensure!(remaining == 0, "文件接收不完整");
    let expected = if streamed {
        Some(crate::streaming::trailer(tail, &mut chunks).await?)
    } else {
        file.sha256.clone()
    };
    if let Some(expected) = expected {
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
    Ok(())
}

struct Completion {
    stage: Result<Option<TempPath>>,
    name: String,
    index: usize,
    reply: Reply,
}

impl Completion {
    fn commit(self, dir: &Path) -> Result<Option<PathBuf>> {
        ensure!(!self.reply.is_closed(), "发送方已断开连接");
        let result = self
            .stage
            .and_then(|temp| temp.map(|t| publish(t, dir, &self.name)).transpose());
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
        let staged =
            stage_file(dir.path(), ".easylink-part-", &file, chunks(b"new"), |_| {}).await?;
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
            assert!(
                stage_file(dir.path(), ".easylink-part-", &file, chunks(bad), |_| {})
                    .await
                    .is_err()
            );
            assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn dropped_request_does_not_publish_even_after_full_write() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = offer("a.txt", b"abc");
        let stage = stage_file(dir.path(), ".easylink-part-", &file, chunks(b"abc"), |_| {}).await;
        let (reply, answer) = oneshot::channel();
        drop(answer);
        let completed = Completion {
            stage: stage.map(Some),
            name: file.file_name,
            index: 0,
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
        let sender =
            tokio::task::spawn_blocking(localsend::crypto::cert::generate_self_signed).await??;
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
                device_type: Some(localsend::model::discovery::DeviceType::Mobile),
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
        let error = time::timeout(Duration::from_secs(10), async {
            loop {
                let event = rx.recv().await.unwrap();
                if event["type"] != "progress" {
                    break event;
                }
            }
        })
        .await?;
        assert_eq!(error["type"], "error");
        assert_eq!(error["id"], session.session_id);
        assert!(error["message"].as_str().unwrap().contains("校验"));
        drop(tx);
        time::timeout(Duration::from_secs(10), listener).await???;
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }
}
