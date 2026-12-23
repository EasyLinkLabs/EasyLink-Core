//! Outgoing LocalSend v2 transfers. The fingerprint must belong to the peer
//! the user selected. Discovery alone does not authenticate its owner.
use crate::{
    device::{DeviceOptions, FileIdentity},
    progress::Progress,
    Peer,
};
use anyhow::{anyhow, ensure, Context, Result};
use bytes::Bytes;
use futures_util::{stream, Stream, StreamExt, TryStreamExt};
use localsend::http::client::{ClientError, LsHttpClientV2};
use localsend::http::dto_v2::{PrepareUploadRequestDtoV2, RegisterDtoV2};
use localsend::model::discovery::{ProtocolType::Https, PROTOCOL_VERSION_V2};
use localsend::model::transfer::FileDto;
use localsend::reqwest::Body;
use localsend::util::filename::{self, Rules};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{io, net::SocketAddr, path::PathBuf, time::Duration};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt};
use tokio::sync::{mpsc::UnboundedSender, watch};
use tokio::time::{timeout, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

// Use a bounded stream for both passes. An early EOF must fail the upload,
// and data appended after the offer must not be included.
fn chunks<R: AsyncRead + Unpin>(reader: R, size: u64) -> impl Stream<Item = io::Result<Bytes>> {
    stream::try_unfold((reader, size), |(mut reader, left)| async move {
        if left == 0 {
            return Ok(None);
        }
        let n = left.min(256 * 1024);
        let mut data = vec![0; n as usize];
        reader.read_exact(&mut data).await?;
        Ok(Some((Bytes::from(data), (reader, left - n))))
    })
}

// Retain the open handle across the receiver's decision rather than reopening
// a potentially replaced file by path. Only the basename enters the DTO.
async fn open_selection(path: PathBuf) -> Result<(FileDto, File)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("文件名无效")?;
    ensure!(
        !name.starts_with(".easylink-part-") && filename::is_valid(name, Rules::Universal),
        "文件名不适用于其他系统，请重命名后再试"
    );
    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    if path.starts_with("/proc/self/fd") {
        use std::os::unix::fs::MetadataExt;
        let parts: Vec<_> = path.iter().collect();
        ensure!(parts.len() == 9, "文件引用无效");
        let number = |i: usize| {
            parts[i]
                .to_str()
                .and_then(|s| s.parse::<u64>().ok())
                .context("文件引用无效")
        };
        let fd = number(4)?;
        ensure!(fd > 2 && fd <= i32::MAX as u64, "文件引用无效");
        let file = File::open(format!("/proc/self/fd/{fd}"))
            .await
            .context("无法重新读取所选文件")?;
        let meta = file.metadata().await?;
        ensure!(
            meta.is_file()
                && meta.dev() == number(5)?
                && meta.ino() == number(6)?
                && meta.len() == number(7)?,
            "文件读取失败或已更改，请重新选择"
        );
        return Ok((selection_dto(name, meta.len()), file));
    }
    ensure!(
        tokio::fs::symlink_metadata(&path)
            .await
            .map_err(|_| anyhow!("无法访问所选文件"))?
            .is_file(),
        "只支持普通文件，请勿选择文件夹或链接"
    );
    let file = File::open(&path)
        .await
        .map_err(|_| anyhow!("无法打开所选文件，请检查读取权限"))?;
    let meta = file
        .metadata()
        .await
        .map_err(|_| anyhow!("无法读取文件信息"))?;
    ensure!(meta.is_file(), "只支持普通文件");
    let size = meta.len();
    Ok((selection_dto(name, size), file))
}

fn selection_dto(name: &str, size: u64) -> FileDto {
    FileDto {
        id: if crate::resume::eligible(size) {
            format!("el1-{}", Uuid::new_v4())
        } else {
            Uuid::new_v4().to_string()
        },
        file_name: filename::normalize(name),
        size,
        file_type: "application/octet-stream".to_owned(),
        sha256: None,
        metadata: None,
        preview: None,
    }
}

async fn hash_selection(
    dto: &mut FileDto,
    file: &mut File,
    mut report: impl FnMut(usize),
) -> Result<()> {
    let digest = chunks(&mut *file, dto.size)
        .inspect_ok(move |data| report(data.len()))
        .try_fold(Sha256::new(), |mut h, data| async move {
            h.update(data);
            Ok(h)
        })
        .await
        .map_err(|_| anyhow!("文件读取失败或已更改，请重新选择"))?;
    file.rewind()
        .await
        .map_err(|_| anyhow!("无法重新读取所选文件"))?;
    dto.sha256 = Some(
        digest
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    Ok(())
}

// Do not propagate a reqwest URL (which includes a file token), a local
// filesystem error or untrusted text supplied by the receiver.
fn public_error(err: ClientError) -> anyhow::Error {
    if matches!(err, ClientError::Cancelled) {
        return anyhow!("已取消发送");
    }
    if let ClientError::StatusCode(status) = err {
        match status.status {
            401 => anyhow!("对方要求输入 PIN，当前版本暂不支持"),
            403 => anyhow!("对方已拒绝或终止本次传输"),
            409 => anyhow!("对方正在接收其他文件，请稍后重试"),
            422 => anyhow!("文件校验失败，请重新选择并发送"),
            429 => anyhow!("请求过于频繁，请稍后重试"),
            code => anyhow!("对方未能接收文件（HTTP {code}）"),
        }
    } else {
        anyhow!("传输失败，请检查文件是否变化、网络连接及对方的设备指纹")
    }
}

pub async fn send(
    alias: String,
    peer: Peer,
    files: Vec<PathBuf>,
    events: UnboundedSender<Value>,
) -> Result<()> {
    send_cancellable(
        alias,
        DeviceOptions::default(),
        peer,
        files,
        events,
        CancellationToken::new(),
        false,
    )
    .await
}

pub(crate) async fn send_cancellable(
    alias: String,
    device: DeviceOptions,
    peer: Peer,
    files: Vec<PathBuf>,
    events: UnboundedSender<Value>,
    cancel: CancellationToken,
    streaming: bool,
) -> Result<()> {
    ensure!(!files.is_empty(), "请先选择文件");
    ensure!(files.len() <= 512, "每次最多发送 512 个文件，请分批选择");
    ensure!(
        !alias.trim().is_empty() && alias.len() <= 256 && !alias.chars().any(char::is_control),
        "设备名称无效"
    );
    ensure!(
        peer.fingerprint.len() == 64 && peer.fingerprint.bytes().all(|c| c.is_ascii_hexdigit()),
        "对方设备指纹无效，请重新搜索"
    );
    let host = match peer.endpoint {
        SocketAddr::V6(addr) if addr.scope_id() != 0 => {
            format!("{}%{}", addr.ip(), addr.scope_id())
        }
        _ => peer.endpoint.ip().to_string(),
    };
    let port = peer.endpoint.port();
    let icon = device.icon;
    let prepare = async {
        let identity = FileIdentity::resolve(device.identity).await?;
        let mut selections = Vec::with_capacity(files.len());
        let mut bytes = 0u64;
        for path in files {
            let mut selection = open_selection(path).await?;
            if streaming && crate::resume::eligible(selection.0.size) {
                selection.0.id = format!("el2-{}", Uuid::new_v4());
            }
            bytes = bytes
                .checked_add(selection.0.size)
                .context("所选文件过大")?;
            ensure!(bytes <= i64::MAX as u64, "所选文件过大");
            selections.push(selection);
        }
        let hash = Progress::new(&events, "hash", None, selections.len(), bytes);
        for (index, (dto, file)) in selections.iter_mut().enumerate() {
            if dto.id.starts_with("el2-") {
                continue;
            }
            let report = hash.file(index, &dto.file_name, dto.size);
            hash_selection(dto, file, report).await?;
        }
        Ok::<_, anyhow::Error>((selections, identity))
    };
    let (selections, identity) = tokio::select! {
        biased;
        _ = cancel.cancelled() => anyhow::bail!("已取消发送"),
        result = prepare => result?,
    };
    let client = LsHttpClientV2::try_new(
        &identity.key,
        &identity.certificate,
        Some(peer.fingerprint),
        None,
    )
    .map_err(|_| anyhow!("无法初始化安全连接"))?;
    drop(identity.key);
    let request = PrepareUploadRequestDtoV2 {
        info: RegisterDtoV2 {
            alias,
            version: PROTOCOL_VERSION_V2.to_owned(),
            device_model: Some(icon.model()),
            device_type: Some(icon.kind()),
            fingerprint: identity.fingerprint,
            port: 53317,
            protocol: Https,
            download: false,
        },
        files: selections
            .iter()
            .map(|(dto, _)| (dto.id.clone(), dto.clone()))
            .collect(),
    };
    let _ = events.send(json!({"type":"waiting"}));
    let prepared = timeout(
        Duration::from_secs(180),
        client.prepare_upload(Https, &host, port, None, request, None, cancel.clone()),
    )
    .await
    .context("等待对方确认超时，请重新发送")?
    .map_err(public_error)?;
    ensure!(prepared.status_code == 200, "对方没有确认接收");
    let session = prepared.response.context("未收到接收确认")?;
    ensure!(!session.session_id.is_empty(), "对方返回的会话无效");
    let total = selections.len();
    let accepted_bytes = selections
        .iter()
        .filter(|(dto, _)| session.files.get(&dto.id).is_some_and(|v| !v.is_empty()))
        .map(|(dto, _)| dto.size)
        .sum();
    let progress = Progress::new(&events, "send", None, total, accepted_bytes);
    // Keep at most two bodies in flight on a single certificate-pinned client.
    // Drain responses even after a file error: a concurrent peer may already
    // have committed another file and its acknowledgement must not be lost.
    let queue = selections.into_iter().enumerate().filter_map(|(index, (dto,file))|{
        let token=session.files.get(&dto.id).filter(|s|!s.is_empty())?;
        let client=&client;
        let host=&host;
        let sid=&session.session_id;
        let events=&events;
        let cancel=cancel.clone();
        let mut report=progress.file(index,&dto.file_name,dto.size);
        Some(async move {
            let mut file=file;
            let streamed=dto.id.starts_with("el2-");
            let bits=if streamed {
              let rest=token.strip_prefix("el1.s").context("对方不支持流式校验")?;
              if let Some(nonce)=rest.strip_prefix('.') {Uuid::parse_str(nonce)?;vec![]}
              else {crate::resume::parse(&format!("el1.{rest}"),dto.size)?}
            } else {crate::resume::parse(token,dto.size)?};
 let reused=crate::resume::reused(&bits,dto.size);
 if !bits.is_empty(){let _=events.send(json!({"type":"resumable","bytes":reused,"index":index}));}
 if reused>0{report(reused as usize);}
 let mut high=reused;
            for attempt in 0..=3 {
                ensure!(!cancel.is_cancelled(),"已取消发送");
                let _=events.send(json!({"type":"sending","name":dto.file_name,"index":index,"attempt":attempt}));
                // The pinned file stays open across retries. A cloned handle shares
                // its offset, so rewind only after the previous request is done.
                file.rewind().await.context("无法重新读取所选文件")?;
                let input=file.try_clone().await.context("无法重新读取所选文件")?;
                let (heartbeat,mut activity)=watch::channel(Instant::now());
                let counter=std::sync::Arc::new(std::sync::atomic::AtomicU64::new(high));
                let latest=counter.clone();
                let mut pos=reused;
                let stream=if streamed {crate::resume::stream_body(input,dto.size,bits.clone()).boxed()} else {crate::resume::body(input,dto.size,bits.clone()).boxed()};
                let body=Body::wrap_stream(stream.inspect_ok(move |data|{
                    pos=(pos+data.len() as u64).min(dto.size);
                    latest.fetch_max(pos,std::sync::atomic::Ordering::Relaxed);
                    heartbeat.send_replace(Instant::now());
                }));
                let upload=client.upload(Https,host,port,None,sid,&dto.id,token,body,cancel.clone());
                tokio::pin!(upload);
                let mut open=true;
                let result=loop {
                    let now=counter.load(std::sync::atomic::Ordering::Relaxed);
                    if now>high { report((now-high) as usize);high=now; }
                    let until=*activity.borrow_and_update()+Duration::from_secs(120);
                    tokio::select!{
                        res=&mut upload=>break res,
                        changed=activity.changed(),if open=>open=changed.is_ok(),
                        _=tokio::time::sleep_until(until)=>anyhow::bail!("发送超时，请检查网络连接"),
                    }
                };
                match result {
                    Ok(())=>{
                        if high<dto.size {report((dto.size-high) as usize);}
                        let _=events.send(json!({"type":"sent","name":dto.file_name,"index":index}));
                        return Ok(());
                    }
                    Err(err)=>{
                        // Never retry an ambiguous POST after a lost acknowledgement.
                        let retry=match &err {
                            ClientError::StatusCode(s)=>s.status==422 && attempt<2,
                            ClientError::Reqwest(e)=>e.is_connect() && attempt<3,
                            _=>false,
                        };
                        if !retry {return Err(public_error(err));}
                        tokio::select!{
                            _=cancel.cancelled()=>anyhow::bail!("已取消发送"),
                            _=tokio::time::sleep(Duration::from_secs([1,3,10][attempt]))=>{}
                        }
                    }
                }
            }
            unreachable!()
        })
    });
    let results = stream::iter(queue).buffer_unordered(2);
    tokio::pin!(results);
    let mut sent = 0;
    let mut failure = None;
    while let Some(result) = results.next().await {
        match result {
            Ok(()) => sent += 1,
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
    }
    if let Some(error) = failure {
        let _ = timeout(
            Duration::from_secs(3),
            client.cancel(Https, &host, port, &session.session_id),
        )
        .await;
        return Err(error);
    }
    ensure!(sent == total, "对方只接收了 {sent}/{total} 个文件");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_descriptor_is_pinned_and_not_copied() -> Result<()> {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let file = tempfile::tempfile()?;
        file.set_len(5u64 << 30)?;
        let m = file.metadata()?;
        let key = format!(
            "/proc/self/fd/{}/{}/{}/{}/movie.mp4",
            file.as_raw_fd(),
            m.dev(),
            m.ino(),
            m.len()
        );
        assert_eq!(open_selection(key.clone().into()).await?.0.size, 5u64 << 30);
        file.set_len(4)?;
        assert!(open_selection(key.into()).await.is_err());
        Ok(())
    }

    #[test]
    fn receiver_text_is_never_forwarded_to_the_ui() {
        let err = ClientError::StatusCode(localsend::http::StatusCodeError {
            status: 500,
            message: Some("secret".into()),
        });
        let message = public_error(err).to_string();
        assert!(message.contains("500"));
        assert!(!message.contains("secret"));
    }

    #[tokio::test]
    async fn reads_only_the_announced_size_and_fails_on_truncation() {
        let contents = b"abcdef".as_slice();
        let data = chunks(contents, 3).try_collect::<Vec<_>>().await.unwrap();
        assert_eq!(data.concat(), b"abc");
        assert!(chunks(contents, 0)
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .is_empty());
        let err = chunks(contents, 7)
            .try_collect::<Vec<_>>()
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn metadata_has_basename_and_checksum_and_handle_is_rewound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("易连.txt");
        let contents = vec![42; 300_000];
        tokio::fs::write(&path, &contents).await.unwrap();
        let (mut dto, mut file) = open_selection(path).await.unwrap();
        let mut hashed = 0usize;
        hash_selection(&mut dto, &mut file, |n| hashed += n)
            .await
            .unwrap();
        assert_eq!(hashed, contents.len());
        assert_eq!(dto.file_name, "易连.txt");
        assert_eq!(
            dto.sha256,
            Some(localsend::crypto::hash::sha256_hex(&contents))
        );
        let data = chunks(file, dto.size)
            .try_collect::<Vec<_>>()
            .await
            .unwrap();
        assert_eq!(data.concat(), contents);
        assert!(open_selection(dir.path().to_owned()).await.is_err());
    }
}
