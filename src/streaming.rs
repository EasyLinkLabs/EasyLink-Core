//! EL3 peers send the entire file followed by its SHA-256 digest.
use anyhow::{ensure, Result};
use bytes::Bytes;
use localsend::model::transfer::FileDto;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{io::AsyncReadExt, sync::mpsc};

pub const MIN_SIZE: u64 = 8 << 20;
pub fn eligible(size: u64) -> bool {
    size >= MIN_SIZE && size <= i64::MAX as u64
}
pub fn stream_body(
    file: tokio::fs::File,
    size: u64,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> {
    futures_util::stream::try_unfold(
        (file, size, Some(Sha256::new())),
        |(mut file, left, hash)| async move {
            let Some(mut hash) = hash else {
                return Ok(None);
            };
            if left == 0 {
                return Ok(Some((
                    Bytes::copy_from_slice(&hash.finalize()),
                    (file, 0, None),
                )));
            }
            let n = left.min(256 * 1024);
            let mut buf = vec![0; n as usize];
            file.read_exact(&mut buf).await?;
            hash.update(&buf);
            Ok(Some((Bytes::from(buf), (file, left - n, Some(hash)))))
        },
    )
}
pub fn streamed(file: &FileDto) -> bool {
    file.id.starts_with("el3-") && file.sha256.is_none() && eligible(file.size)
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
fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
