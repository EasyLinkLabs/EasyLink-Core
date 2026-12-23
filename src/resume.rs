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

#[cfg(unix)]
pub fn same_volume(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!((a.metadata(),b.metadata()),(Ok(x),Ok(y)) if x.dev()==y.dev())
}
#[cfg(not(unix))]
pub fn same_volume(_a: &Path, _b: &Path) -> bool {
    false
}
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
// The receiver explicitly opts in via the upload token. Hash even skipped
// blocks so stale checkpoints can never produce a mixed committed file.
pub fn stream_body(
    file: tokio::fs::File,
    size: u64,
    bits: Vec<u8>,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::try_unfold(
        (file, 0u64, Sha256::new(), bits),
        move |(mut file, mut pos, mut hash, bits)| async move {
            loop {
                let skip = bits.get((pos / BLOCK) as usize) == Some(&b'1');
                if pos > size {
                    return Ok(None);
                }
                if pos == size {
                    return Ok(Some((
                        Bytes::copy_from_slice(&hash.finalize_reset()),
                        (file, size + 1, hash, bits),
                    )));
                }
                let n = (size - pos).min(BUFFER as u64) as usize;
                let mut buf = vec![0; n];
                file.read_exact(&mut buf).await?;
                hash.update(&buf);
                if skip {
                    pos += n as u64;
                    continue;
                }
                return Ok(Some((Bytes::from(buf), (file, pos + n as u64, hash, bits))));
            }
        },
    )
}
pub fn streamed(file: &FileDto) -> bool {
    file.id.starts_with("el2-") && file.sha256.is_none() && eligible(file.size)
}
pub async fn trailer(chunk: Bytes, rx: &mut mpsc::Receiver<Bytes>) -> Result<String> {
    ensure!(chunk.len() <= 32, "invalid trailer");
    let mut bytes = chunk.to_vec();
    while let Some(next) = tokio::time::timeout(Duration::from_secs(120), rx.recv()).await? {
        ensure!(next.len() <= 32 - bytes.len(), "invalid trailer");
        bytes.extend_from_slice(&next);
    }
    ensure!(bytes.len() == 32, "missing checksum");
    Ok(hex_digest(bytes))
}
#[derive(Clone)]
pub struct Plan {
    pub data: PathBuf,
    map: PathBuf,
    pub bits: String,
}
pub fn expire(root: &Path, hours: u64) -> Result<()> {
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
                > Duration::from_secs(hours * 3600)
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
                && (file.id.starts_with("el1-") || streamed(file))
                && !sender.is_empty()
                && !receiver.is_empty(),
            "unsupported"
        );
        let hash = if streamed(file) {
            "stream-v2"
        } else {
            file.sha256.as_deref().context("no digest")?
        };
        ensure!(
            streamed(file) || hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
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
        let expected = if streamed(file) {
            trailer(chunk, &mut rx).await?
        } else {
            ensure!(
                chunk.is_empty()
                    && tokio::time::timeout(Duration::from_secs(120), rx.recv())
                        .await?
                        .is_none(),
                "收到的数据超过声明大小"
            );
            file.sha256.clone().context("no digest")?
        };
        drop(data);
        drop(map);
        let mut input = tokio::fs::File::open(&self.data).await?;
        let (handle, temp) = tempfile::Builder::new()
            .prefix(".easylink-part-")
            .tempfile_in(dir)?
            .into_parts();
        let local = cfg!(windows) || same_volume(&self.data, dir);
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
            if !local {
                output.write_all(&buf[..n]).await?;
            }
        }
        drop(input);
        if size != file.size || !expected.eq_ignore_ascii_case(&hex_digest(digest.finalize())) {
            self.remove();
            anyhow::bail!("文件校验失败，请重新发送")
        }
        // Prefer moving the verified private file over our own empty staging
        // file. The final name is still committed with persist_noclobber.
        // Do not await between moving and returning ownership of the TempPath.
        if local {
            drop(output);
            if let Err(err) = std::fs::rename(&self.data, &temp) {
                if err.kind() != std::io::ErrorKind::CrossesDevices {
                    return Err(err.into());
                }
                tokio::fs::copy(&self.data, &temp).await?;
                tokio::fs::OpenOptions::new()
                    .write(true)
                    .open(&temp)
                    .await?
                    .sync_all()
                    .await?;
            }
        } else {
            output.flush().await?;
            output.sync_all().await?;
        }
        self.remove();
        Ok(temp)
    }
}
fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::TryStreamExt;
    #[test]
    fn legacy_and_invalid_tokens() {
        assert!(parse("legacy", BLOCK).unwrap().is_empty());
        for bits in ["", "0", "10X", "0000"] {
            assert!(parse(&format!("el1.{bits}.{}", uuid::Uuid::new_v4()), BLOCK * 3).is_err());
        }
        assert!(parse("el1.101.bad", BLOCK * 3).is_err());
    }
    #[tokio::test]
    async fn sparse_body_skips_tail_and_keeps_middle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("data");
        let mut f = tokio::fs::File::create(&path).await?;
        f.set_len(2 * BLOCK + 5).await?;
        f.seek(SeekFrom::Start(BLOCK)).await?;
        f.write_all(b"middle").await?;
        f.flush().await?;
        drop(f);
        let bits = parse(&format!("el1.101.{}", uuid::Uuid::new_v4()), BLOCK * 2 + 5)?;
        assert_eq!(reused(&bits, 2 * BLOCK + 5), BLOCK + 5);
        let frames = body(tokio::fs::File::open(path).await?, 2 * BLOCK + 5, bits)
            .try_collect::<Vec<_>>()
            .await?;
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), BLOCK as usize);
        assert_eq!(&frames[0][..6], b"middle");
        Ok(())
    }
    #[tokio::test]
    async fn mismatch_never_publishes_or_keeps_poisoned_blocks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = tempfile::tempdir()?;
        let file = FileDto {
            id: "el1-test".into(),
            file_name: "x".into(),
            size: BLOCK,
            file_type: "application/octet-stream".into(),
            sha256: Some("0".repeat(64)),
            metadata: None,
            preview: None,
        };
        let p = Plan::load(root.path(), "a", "b", &file)?;
        let (tx, rx) = mpsc::channel(1);
        tx.send(Bytes::from(vec![1; BLOCK as usize])).await?;
        drop(tx);
        assert!(p
            .receive(target.path(), &file, rx, |_| {})
            .await
            .unwrap_err()
            .to_string()
            .contains("校验"));
        assert_eq!(root.path().read_dir()?.count(), 0);
        assert_eq!(target.path().read_dir()?.count(), 0);
        Ok(())
    }
}
