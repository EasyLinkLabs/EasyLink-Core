//! A local-only job. No transfer command, peer data or network message
//! can trigger a conversion. Only metadata crosses the Flutter ABI.
use crate::sender;
use anyhow::{anyhow, ensure, Context, Result};
use easylink_motionphoto::stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{Read, Seek},
    path::{Path, PathBuf},
    time::SystemTime,
};
use tempfile::NamedTempFile;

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

// Take the very same validated descriptor as a normal outgoing transfer.
// Keep it open through all seeks and reject an input edited during the job.
struct Input {
    file: File,
    len: u64,
    modified: Option<SystemTime>,
}

impl Input {
    async fn open(path: &Path) -> Result<Self> {
        ensure!(path.is_absolute(), "Invalid source");
        let (_, file) = sender::open_selection(path.to_owned()).await?;
        let meta = file.metadata().await?;
        Ok(Self {
            file: file.into_std().await,
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    // Use the validated handle, even for an Android content descriptor.
    // Bound the copy to the inspected length and keep no-clobber publication.
    fn copy_to(&mut self, output: &mut NamedTempFile) -> Result<()> {
        self.file.rewind()?;
        let bytes = std::io::copy(&mut self.file.by_ref().take(self.len), output)?;
        ensure!(bytes == self.len, "Incomplete media copy");
        Ok(())
    }

    fn unchanged(&self) -> Result<()> {
        let meta = self.file.metadata()?;
        ensure!(
            self.len == meta.len() && self.modified == meta.modified().ok(),
            "Source changed"
        );
        Ok(())
    }
}

fn write_new(
    directory: &Path,
    stem: &str,
    extensions: &[&str],
    produce: impl FnOnce(&mut [NamedTempFile]) -> Result<()>,
) -> Result<Vec<PathBuf>> {
    ensure!(
        directory.is_absolute() && directory.is_dir(),
        "Invalid destination"
    );
    // Temporary files in the destination filesystem allow streaming and
    // no-clobber publication without an additional whole-file copy.
    let mut pending = extensions
        .iter()
        .map(|_| NamedTempFile::new_in(directory))
        .collect::<std::io::Result<Vec<_>>>()?;
    produce(&mut pending)?;
    for f in &pending {
        ensure!(f.as_file().metadata()?.len() != 0, "Missing media");
        f.as_file().sync_all()?;
    }
    // Some Android galleries look at the MP suffix before reading XMP.
    // Keep the suffix even when disambiguating a collision.
    let motion = matches!(extensions, ["jpg" | "heic" | "avif"]);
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
        let paths: Vec<_> = extensions
            .iter()
            .map(|ext| directory.join(format!("{name}.{ext}")))
            .collect();
        if paths.iter().any(|path| path.symlink_metadata().is_ok()) {
            continue;
        }
        let mut published = Vec::new();
        for (file, path) in pending.into_iter().zip(&paths) {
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
        let mut source = Input::open(&self.path).await?;
        let mut separate = match &self.video {
            Some(path) => Some(Input::open(path).await?),
            None => None,
        };
        let info = stream::inspect(&mut source.file).map_err(anyhow::Error::msg)?;
        if matches!(self.operation, Operation::Inspect) {
            source.unchanged()?;
            let id = info.identifier.filter(|_| info.motion.is_none());
            return Ok(json!({
                "type":"motion", "embedded":info.motion.is_some(), "identifier":id,
                "format":info.motion.as_ref().map(|m| m.format.as_str()).or(id.as_ref().map(|_| "apple")),
                "hdr":info.gain_map, "timestampUs":info.timestamp_us,
                "still":info.still_extension, "movie":info.video_mime,
                "directTargets":info.motion.as_ref().map(|m| m.direct_targets).unwrap_or_default(),
                "audio":info.audio.status, "audioCodec":info.audio.codec, "audioRate":info.audio.sample_rate,
            }));
        }
        let directory = self.directory.as_deref().context("Missing destination")?;
        let stem = self
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("Missing file name")?;
        let ext = info.still_extension.context("Unsupported still image")?;
        let mut intact_pair = false;
        let mime = match (&info.motion, separate.as_mut()) {
            (Some(_), None) => info.video_mime,
            (None, Some(input)) => {
                let movie = stream::inspect(&mut input.file).map_err(anyhow::Error::msg)?;
                ensure!(movie.still_extension.is_none(), "Expected a separate movie");
                if let (Some(a), Some(b)) = (info.identifier, movie.identifier) {
                    ensure!(a == b, "Mismatched Live Photo identifiers");
                    intact_pair = movie.timestamp_us.is_some()
                        && movie.video_mime == Some("video/quicktime")
                        && ext != "avif";
                }
                movie.video_mime
            }
            _ => return Err(anyhow!("Expected a Motion Photo or a still and movie")),
        }
        .context("Unsupported video")?;
        let movie_ext = if mime == "video/quicktime" {
            "mov"
        } else {
            "mp4"
        };
        let target = self.target.as_deref().unwrap_or_default();
        let preview = matches!(self.operation, Operation::Preview);
        let (name, extensions): (&str, &[&str]) = if preview {
            ("preview", &[movie_ext])
        } else if target == "apple" {
            (stem, &[ext, "mov"])
        } else {
            (stem, &[ext])
        };
        let paths = write_new(directory, name, extensions, |pending| {
            let direct = info
                .motion
                .as_ref()
                .is_some_and(|m| m.direct_targets.contains(&target));
            let video = separate.as_mut().map(|v| &mut v.file);
            match pending {
                [out] if preview => stream::preview(&mut source.file, video, out),
                [out] if direct => source.copy_to(out).map_err(|e| e.to_string()),
                [photo, clip] if intact_pair => {
                    source.copy_to(photo)?;
                    separate.as_mut().context("Missing video")?.copy_to(clip)?;
                    Ok(())
                }
                [photo, clip] => stream::pair(&mut source.file, video, None, photo, clip),
                [out] => stream::pack(&mut source.file, video, None, target, out),
                _ => unreachable!(),
            }
            .map_err(anyhow::Error::msg)?;
            source.unchanged()?;
            if let Some(file) = &separate {
                file.unchanged()?;
            }
            Ok(())
        })?;
        Ok(json!({"type":"motion","paths":paths}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn collision_on_movie_renames_both_resources() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("photo.mov"), b"keep").unwrap();
        let paths = write_new(tmp.path(), "photo", &["jpg", "mov"], |out| {
            out[0].write_all(b"one")?;
            out[1].write_all(b"two")?;
            Ok(())
        })
        .unwrap();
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
        let payload = |out: &mut [NamedTempFile]| Ok(out[0].write_all(b"payload")?);
        let a = write_new(tmp.path(), "photo", &["heic"], payload).unwrap();
        let b = write_new(tmp.path(), "photo_MP", &["heic"], payload).unwrap();
        assert_eq!(a[0], tmp.path().join("photo_MP.heic"));
        assert_eq!(b[0], tmp.path().join("photo (1)_MP.heic"));
    }

    #[test]
    fn abort_does_not_publish_a_partial_pair() {
        let tmp = tempfile::tempdir().unwrap();
        let result = write_new(tmp.path(), "photo", &["jpg", "mov"], |out| {
            out[0].write_all(b"partial")?;
            Err(anyhow!("simulated I/O failure"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn direct_export_rewinds_and_preserves_opaque_data() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("opaque.jpg");
        let bytes = b"camera-specific bytes";
        std::fs::write(&path, bytes).unwrap();
        let mut source = Input::open(&path).await.unwrap();
        source.file.seek(std::io::SeekFrom::End(0)).unwrap();
        let mut out = NamedTempFile::new_in(tmp.path()).unwrap();
        source.copy_to(&mut out).unwrap();
        assert_eq!(std::fs::read(out.path()).unwrap(), bytes);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1)
            .unwrap();
        assert!(source.copy_to(&mut out).is_err());
    }

    #[tokio::test]
    async fn motion_input_is_local_and_has_no_size_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("plain.jpg");
        std::fs::write(&file, b"abc").unwrap();
        let handle = Input::open(&file).await.unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(193 * 1024 * 1024)
            .unwrap();
        assert!(handle.unchanged().is_err());
        assert!(Input::open(Path::new("relative.jpg")).await.is_err());
        let op: Request =
            serde_json::from_value(json!({"operation":"inspect","path":file})).unwrap();
        let info = op.run().await.unwrap();
        assert_eq!(info["embedded"], false);
        assert_eq!(info["identifier"], Value::Null);
    }
}
