//! A local-only job. No transfer command, peer data or network message
//! can trigger a conversion. Only metadata crosses the Flutter ABI.
use crate::sender;
use anyhow::{anyhow, ensure, Context, Result};
use easylink_motionphoto::{self as mp, apple};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tokio::io::AsyncReadExt;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Inspect,
    Preview,
    Export,
}

#[derive(Deserialize)]
pub(crate) struct Request {
    operation: Operation,
    path: PathBuf,
    video: Option<PathBuf>,
    target: Option<String>,
    directory: Option<PathBuf>,
}

// A memory limit on optional analysis, never on the transfer itself. Allow
// space for both the input and the resulting lossless copies on mobile.
const MAX_INPUT: u64 = if cfg!(any(target_os = "android", target_os = "ios")) {
    64 * 1024 * 1024
} else {
    192 * 1024 * 1024
};

async fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(path.is_absolute(), "Invalid source");
    let (_, mut file) = sender::open_selection(path.to_owned()).await?;
    let size = file.metadata().await?.len();
    ensure!(size > 0 && size <= limit, "Motion Photo input size limit");
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size as usize)?;
    bytes.resize(size as usize, 0);
    file.read_exact(&mut bytes).await?;
    ensure!(file.metadata().await?.len() == size, "Source changed");
    Ok(bytes)
}

fn write_new(directory: &Path, stem: &str, outputs: &[(&str, &[u8])]) -> Result<Vec<PathBuf>> {
    ensure!(
        directory.is_absolute() && directory.is_dir(),
        "Invalid destination"
    );
    // Stage and flush the complete set before publication. If either paired
    // name is occupied, retry both with the same suffix. Never clobber files.
    let mut pending = Vec::new();
    for (ext, data) in outputs {
        let mut f = tempfile::NamedTempFile::new_in(directory)?;
        f.write_all(data)?;
        f.as_file().sync_all()?;
        pending.push((ext, f));
    }
    // Some Android galleries look at the MP suffix before reading XMP.
    // Keep the suffix even when disambiguating a collision.
    let motion = matches!(outputs, [("jpg" | "heic" | "avif", _)]);
    let base = if motion {
        stem.strip_suffix("_MP").unwrap_or(stem)
    } else {
        stem
    };
    let base: String = base.chars().take(56).collect();
    for i in 0..1000 {
        let name = if i == 0 {
            base.clone()
        } else {
            format!("{base} ({i})")
        };
        let name = if motion { format!("{name}_MP") } else { name };
        let paths: Vec<_> = pending
            .iter()
            .map(|(ext, _)| directory.join(format!("{name}.{ext}")))
            .collect();
        if paths.iter().any(|path| path.symlink_metadata().is_ok()) {
            continue;
        }
        let mut published = Vec::new();
        for ((_, file), path) in pending.into_iter().zip(&paths) {
            match file.persist_noclobber(path) {
                Ok(_) => published.push(path),
                Err(err) => {
                    for created in published {
                        let _ = std::fs::remove_file(created);
                    }
                    return Err(err.error.into());
                }
            }
        }
        return Ok(paths);
    }
    Err(anyhow!("No available output name"))
}

impl Request {
    pub(crate) async fn run(self) -> Result<Value> {
        let data = read(&self.path, MAX_INPUT).await?;
        let motion = mp::inspect(&data);
        if matches!(self.operation, Operation::Inspect) {
            let identifier = if motion.is_none() {
                apple::identifier(&data)
            } else {
                None
            };
            return Ok(json!({
                "type":"motion", "embedded":motion.is_some(), "identifier":identifier,
                "format":motion.as_ref().map(|m| m.format.as_str()).or(identifier.as_ref().map(|_| "apple")),
                "hdr":mp::has_gain_map(&data),
                "timestampUs":motion.as_ref().and_then(|m|m.timestamp_us),
            }));
        }
        let directory = self.directory.as_deref().context("Missing destination")?;
        let stem = self
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("Missing file name")?;
        let separate;
        let extracted;
        let (still, video, time) = match (motion, &self.video) {
            (Some(m), None) => {
                let video = data.get(m.video.clone()).context("Invalid movie range")?;
                // Preview never rewrites a still, including HDR metadata.
                if matches!(self.operation, Operation::Preview) {
                    (
                        data.get(..m.still_end).context("Invalid still range")?,
                        video,
                        m.timestamp_us,
                    )
                } else {
                    extracted = mp::extract_still(&data, &m).map_err(anyhow::Error::msg)?;
                    (extracted.as_slice(), video, m.timestamp_us)
                }
            }
            (None, Some(path)) => {
                separate = read(path, MAX_INPUT - data.len() as u64).await?;
                if let (Some(a), Some(b)) = (apple::identifier(&data), apple::identifier(&separate))
                {
                    ensure!(a == b, "Mismatched Live Photo identifiers");
                }
                (
                    data.as_slice(),
                    separate.as_slice(),
                    apple::timestamp_us(&separate),
                )
            }
            _ => return Err(anyhow!("Expected a Motion Photo or a still and movie")),
        };
        let ext = mp::still_extension(still).context("Unsupported still image")?;
        let movie_ext = match mp::video_mime(video).context("Unsupported video")? {
            "video/quicktime" => "mov",
            _ => "mp4",
        };
        let paths = if matches!(self.operation, Operation::Preview) {
            write_new(directory, "preview", &[(movie_ext, video)])?
        } else {
            let target = self.target.as_deref().context("Missing target")?;
            if target == "apple" {
                let (photo, clip) = apple::pair(still, video, time).map_err(anyhow::Error::msg)?;
                write_new(directory, stem, &[(ext, &photo), ("mov", &clip)])?
            } else {
                let output = mp::pack(still, video, time, target).map_err(anyhow::Error::msg)?;
                write_new(directory, stem, &[(ext, &output)])?
            }
        };
        Ok(json!({"type":"motion","paths":paths}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collision_on_movie_renames_both_resources() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("photo.mov"), b"keep").unwrap();
        let paths = write_new(tmp.path(), "photo", &[("jpg", b"one"), ("mov", b"two")]).unwrap();
        assert_eq!(
            paths,
            ["photo (1).jpg", "photo (1).mov"].map(|s| tmp.path().join(s))
        );
        assert_eq!(
            std::fs::read(tmp.path().join("photo.mov")).unwrap(),
            b"keep"
        );
        assert_eq!(std::fs::read(&paths[0]).unwrap(), b"one");
        assert_eq!(std::fs::read(&paths[1]).unwrap(), b"two");
    }

    #[test]
    fn android_gallery_suffix_survives_name_collision() {
        let tmp = tempfile::tempdir().unwrap();
        let outputs: &[(&str, &[u8])] = &[("heic", b"payload")];
        let a = write_new(tmp.path(), "photo", outputs).unwrap();
        let b = write_new(tmp.path(), "photo_MP", outputs).unwrap();
        assert_eq!(a[0], tmp.path().join("photo_MP.heic"));
        assert_eq!(b[0], tmp.path().join("photo (1)_MP.heic"));
    }

    #[tokio::test]
    async fn motion_input_is_bounded_and_local() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("plain.jpg");
        std::fs::write(&file, b"abc").unwrap();
        assert!(read(&file, 2).await.is_err());
        assert!(read(Path::new("relative.jpg"), 100).await.is_err());
        let op: Request =
            serde_json::from_value(json!({"operation":"inspect","path":file})).unwrap();
        let info = op.run().await.unwrap();
        assert_eq!(info["embedded"], false);
        assert_eq!(info["identifier"], Value::Null);
    }
}
