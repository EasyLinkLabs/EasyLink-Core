//! Negotiated sparse bodies. A peer can request a subset only after approval.
//! Checkpoints live in the application's private directory, never the inbox.
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use localsend::model::transfer::FileDto;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::mpsc,
};

pub const BLOCK: u64 = 8 << 20;
const BUFFER: usize = 256 << 10;
pub fn eligible(size: u64) -> bool {
    (BLOCK..=4096 * BLOCK).contains(&size)
}
pub fn parse(token: &str, size: u64) -> Result<Vec<u8>> {
    let Some(rest) = token.strip_prefix("el1.") else {
        return Ok(vec![]);
    };
    let (bits, nonce) = rest.split_once('.').context("无效的续传请求")?;
    ensure!(
        eligible(size)
            && uuid::Uuid::parse_str(nonce).is_ok()
            && bits.len() as u64 == size.div_ceil(BLOCK)
            && bits.bytes().all(|b| matches!(b, b'0' | b'1')),
        "无效的续传请求"
    );
    Ok(bits.as_bytes().to_vec())
}
fn len(size: u64, i: usize) -> u64 {
    BLOCK.min(size - i as u64 * BLOCK)
}
pub fn reused(bits: &[u8], size: u64) -> u64 {
    bits.iter()
        .enumerate()
        .filter(|(_, b)| **b == b'1')
        .map(|(i, _)| len(size, i))
        .sum()
}
pub fn body(
    file: tokio::fs::File,
    size: u64,
    bits: Vec<u8>,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::try_unfold(
        (file, 0u64, bits),
        move |(mut file, mut pos, bits)| async move {
            let start = pos;
            while pos < size && bits.get((pos / BLOCK) as usize) == Some(&b'1') {
                pos += BLOCK;
            }
            if pos >= size {
                return Ok(None);
            }
            if start != pos {
                file.seek(SeekFrom::Start(pos)).await?;
            }
            let mut buf = vec![0; (size - pos).min(BUFFER as u64) as usize];
            file.read_exact(&mut buf).await?;
            pos += buf.len() as u64;
            Ok(Some((Bytes::from(buf), (file, pos, bits))))
        },
    )
}
#[derive(Clone)]
pub struct Plan {
    pub data: PathBuf,
    map: PathBuf,
    pub bits: String,
}
pub fn expire(root: &Path) -> Result<()> {
    fs::create_dir_all(root)?;
    for entry in fs::read_dir(root)?.flatten() {
        let path = entry.path();
        if path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            && matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("part" | "map")
            )
            && entry.file_type()?.is_file()
            && entry.metadata()?.modified()?.elapsed().unwrap_or_default()
                > Duration::from_secs(86400)
        {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}
impl Plan {
    pub fn load(root: &Path, sender: &str, receiver: &str, file: &FileDto) -> Result<Self> {
        ensure!(
            eligible(file.size)
                && file.id.starts_with("el1-")
                && !sender.is_empty()
                && !receiver.is_empty(),
            "unsupported"
        );
        let hash = file.sha256.as_ref().context("no digest")?;
        ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid digest"
        );
        let key = hex_digest(Sha256::digest(serde_json::to_vec(&(
            sender,
            receiver,
            &file.file_name,
            file.size,
            hash,
        ))?));
        let data = root.join(format!("{key}.part"));
        let map = root.join(format!("{key}.map"));
        for path in [&data, &map] {
            if let Ok(m) = path.symlink_metadata() {
                ensure!(m.is_file(), "invalid cache")
            }
        }
        let count = file.size.div_ceil(BLOCK) as usize;
        let mut bits = vec![b'0'; count];
        if let (Ok(mut source), Ok(mut meta)) = (fs::File::open(&data), fs::File::open(&map)) {
            let mut buf = vec![0; BUFFER];
            for (i, b) in bits.iter_mut().enumerate() {
                let mut expected = [0; 32];
                if meta.read_exact(&mut expected).is_err() {
                    break;
                }
                if expected == [0; 32] {
                    continue;
                }
                source.seek(SeekFrom::Start(i as u64 * BLOCK))?;
                let mut left = len(file.size, i);
                let mut digest = Sha256::new();
                while left > 0 {
                    let n = source.read(&mut buf[..left.min(BUFFER as u64) as usize])?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&buf[..n]);
                    left -= n as u64;
                }
                if left == 0 && digest.finalize()[..] == expected {
                    *b = b'1';
                }
            }
        }
        Ok(Self {
            data,
            map,
            bits: String::from_utf8(bits)?,
        })
    }
    pub fn remove(&self) {
        for p in [&self.data, &self.map] {
            let _ = fs::remove_file(p);
        }
    }
    pub async fn receive(
        &self,
        dir: &Path,
        file: &FileDto,
        mut rx: mpsc::Receiver<Bytes>,
        mut report: impl FnMut(usize),
    ) -> Result<tempfile::TempPath> {
        let mut options = tokio::fs::OpenOptions::new();
        options.create(true).write(true).truncate(false);
        let mut data = options.open(&self.data).await?;
        let mut map = options.open(&self.map).await?;
        let mut chunk = Bytes::new();
        for (i, b) in self.bits.bytes().enumerate() {
            let mut left = len(file.size, i);
            if b == b'1' {
                report(left as usize);
                continue;
            }
            data.seek(SeekFrom::Start(i as u64 * BLOCK)).await?;
            let mut digest = Sha256::new();
            while left > 0 {
                if chunk.is_empty() {
                    chunk = tokio::time::timeout(Duration::from_secs(120), rx.recv())
                        .await?
                        .context("文件接收不完整")?;
                }
                let bytes = chunk.split_to(chunk.len().min(left as usize));
                data.write_all(&bytes).await?;
                digest.update(&bytes);
                report(bytes.len());
                left -= bytes.len() as u64;
            }
            data.flush().await?;
            data.sync_data().await?;
            map.seek(SeekFrom::Start(i as u64 * 32)).await?;
            map.write_all(&digest.finalize()).await?;
            map.flush().await?;
            map.sync_data().await?;
        }
        ensure!(
            chunk.is_empty()
                && tokio::time::timeout(Duration::from_secs(120), rx.recv())
                    .await?
                    .is_none(),
            "收到的数据超过声明大小"
        );
        drop(data);
        drop(map);
        let mut input = tokio::fs::File::open(&self.data).await?;
        let (handle, temp) = tempfile::Builder::new()
            .prefix(".easylink-part-")
            .tempfile_in(dir)?
            .into_parts();
        let mut output = tokio::fs::File::from_std(handle);
        let mut digest = Sha256::new();
        let mut buf = vec![0; BUFFER];
        let mut size = 0;
        loop {
            let n = input.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            size += n as u64;
            digest.update(&buf[..n]);
            output.write_all(&buf[..n]).await?;
        }
        drop(input);
        if size != file.size
            || !file
                .sha256
                .as_ref()
                .is_some_and(|h| h.eq_ignore_ascii_case(&hex_digest(digest.finalize())))
        {
            self.remove();
            anyhow::bail!("文件校验失败，请重新发送")
        }
        output.flush().await?;
        output.sync_all().await?;
        self.remove();
        Ok(temp)
    }
}
fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
