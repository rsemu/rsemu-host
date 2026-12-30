//! File-backed machine snapshots.
//!
//! Capture before opening any output. Write one complete snapshot to a
//! temporary file in the destination directory and replace the old file
//! only after the new one has been flushed and closed.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use rsemu_core::machine::Machine;
use rsemu_core::state::Sink;

/// Write the native snapshot format and return the number of bytes written.
/// Device chunks stay buffered while the file is written. No second copy of
/// guest RAM is needed to assemble the container.
///
/// The destination must be a regular file or a new path. Existing symlinks
/// to regular files are followed. Replacement changes the file's identity,
/// so other hard links retain the previous state.
///
/// # Errors
///
/// Reports a device save error or a filesystem failure. The destination
/// directory must allow creation and renaming of files.
pub fn save(machine: &Machine, path: impl AsRef<Path>) -> Result<usize, String> {
    let path = path.as_ref();
    let snapshot = machine
        .save_buffered()
        .map_err(|e| format!("cannot take a snapshot: {e}"))?;
    let len = snapshot
        .encoded_len()
        .map_err(|e| format!("cannot size a snapshot: {e}"))?;
    replace(path, |file| {
        let mut sink = FileSink(BufWriter::new(file));
        snapshot.write_to(&mut sink).map_err(io::Error::other)?;
        sink.0.flush()
    })
    .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(len)
}

struct FileSink<'a>(BufWriter<&'a File>);

impl Sink for FileSink<'_> {
    fn write_all(&mut self, bytes: &[u8]) -> rsemu_core::Result<()> {
        self.0
            .write_all(bytes)
            .map_err(|e| rsemu_core::Error::State(e.to_string()))
    }
}

/// Shared with battery saves. Reserve the name exclusively so two sessions
/// saving into one directory cannot truncate each other's work. A stale
/// temporary file after a crash belongs to someone else too.
pub(crate) fn replace(path: &Path, write: impl FnOnce(&File) -> io::Result<()>) -> io::Result<()> {
    let resolved;
    let path = if path.is_symlink() {
        resolved = path.canonicalize()?;
        resolved.as_path()
    } else {
        path
    };
    let permissions = match fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(io::Error::other("expected a regular file")),
        Ok(meta) => {
            // Check write access even on systems where renaming over a
            // read-only file would be allowed.
            File::options().write(true).open(path)?;
            Some(meta.permissions())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    for attempt in 0..64 {
        let mut temp_name = name.to_os_string();
        temp_name.push(format!(".tmp.{attempt}"));
        let tmp = path.with_file_name(temp_name);
        let file = match File::create_new(&tmp) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            result => result?,
        };
        let result = (|| {
            // WASI preview 1 has no operation for setting a file mode.
            if !cfg!(target_os = "wasi")
                && let Some(mode) = permissions
            {
                file.set_permissions(mode)?;
            }
            write(&file)?;
            drop(file);
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        return result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary save path",
    ))
}
