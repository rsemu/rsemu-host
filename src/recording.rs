//! Save delivered input in the native replay format.

use rsemu_core::record::Recorder;
use std::io::Write;
use std::path::Path;

/// Save the entire recording and return its size in bytes.
///
/// The encoder borrows the history under the recorder lock and releases
/// the lock before any I/O. Posts still waiting for a scheduling round
/// are absent. For a replay this includes events after the current cursor.
///
/// Regular files use the same temporary file and rename as
/// [machine snapshots](crate::snapshot::save). On Unix a named pipe or
/// character device receives the bytes directly.
///
/// # Errors
///
/// Reports encoding and file errors. A failed regular-file write leaves
/// the previous recording in place. A stream can receive a prefix.
pub fn save(recorder: &Recorder, path: impl AsRef<Path>) -> Result<usize, String> {
    let path = path.as_ref();
    let bytes = recorder
        .encode_log()
        .map_err(|e| format!("cannot encode input log: {e}"))?;
    let failed = |e| format!("cannot write {}: {e}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(metadata) = path.metadata() {
            let kind = metadata.file_type();
            if kind.is_fifo() || kind.is_char_device() {
                std::fs::write(path, &bytes).map_err(failed)?;
                return Ok(bytes.len());
            }
        }
    }
    crate::snapshot::replace(path, |mut file| file.write_all(&bytes)).map_err(failed)?;
    Ok(bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsemu_core::clock::GlobalTime;
    use rsemu_core::record::{Channel, InputLog, NullSink};
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn save_keeps_pending_input_out_and_never_overwrites_a_busy_temporary_file() {
        let dir = std::env::temp_dir().join(format!("rsemu-record-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("session");
        let busy = dir.join("session.tmp.0");
        fs::write(&path, b"previous").unwrap();
        fs::write(&busy, b"busy").unwrap();
        let recorder = Recorder::recording();
        let channel = Channel::from_parts("test", "console");
        recorder
            .register(channel.clone(), Arc::new(NullSink))
            .unwrap();
        recorder.post(&channel, b"done").unwrap();
        recorder.deliver(GlobalTime::ZERO).unwrap();
        recorder.post(&channel, b"pending").unwrap();

        let size = save(&recorder, &path).unwrap();
        let file = fs::read(&path).unwrap();
        assert_eq!(file.len(), size);
        assert_eq!(InputLog::decode(&file).unwrap(), recorder.log());
        assert_eq!(fs::read(&busy).unwrap(), b"busy");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);

        for i in 1..64 {
            fs::write(dir.join(format!("session.tmp.{i}")), b"busy").unwrap();
        }
        assert_eq!(recorder.deliver(GlobalTime::from_nanos(10)).unwrap(), 1);
        assert!(save(&recorder, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), file);
        assert!(save(&recorder, &dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_character_device_can_still_receive_a_log() {
        let recorder = Recorder::recording();
        assert_eq!(
            save(&recorder, "/dev/null").unwrap(),
            recorder.encode_log().unwrap().len()
        );
    }
}
