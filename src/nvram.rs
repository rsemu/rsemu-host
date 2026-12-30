//! Battery saves on the host's disk: [`core::nvram`](rsemu_core::nvram), kept
//! in files between runs.
//!
//! The core publishes every battery-backed RAM a machine has through
//! [`Machine::battery_rams`]; this is the front-end half that turns them into
//! files. [`Keeper::open`] reads each one's file, if there is one, into the
//! machine **after it is built and before it runs** — the only moment the core
//! calls sound — and [`Keeper::flush`] writes back whatever has changed since.
//! `rsemu run` flushes when the run ends, however it ends (a Ctrl-C included),
//! and every few seconds of wall time while it runs, so a crash loses at most
//! that much of the game's progress.
//!
//! # Where the file is
//!
//! [`Place`] says. By default it is beside the cartridge image, with the
//! image's name and a `.sav` extension — or `.srm`, if a file by that name is
//! already there and a `.sav` is not, since that is the other spelling the
//! same raw image goes by. A machine with more than one battery (none of the
//! shipped ones) gets the device's path in the name as well.
//!
//! # What is written
//!
//! [`BatteryRam::read`]'s bytes, verbatim: the raw RAM image, then a device's
//! trailer if it has one (an MBC3's clock). A file is only created once the
//! contents differ from what the run started with, so a game that never saves
//! leaves nothing behind, and a write goes to a temporary file that is then
//! renamed over the old one, so an interrupted write cannot leave half a save.
//!
//! # Not part of a recording
//!
//! A save file is media, like a disk image: its bytes are an initial condition
//! of the run, not an input at an instant, and an input log does not carry
//! them (`core::record`, "Host file I/O content"). A front end that records or
//! replays has to decide what to do about that; `rsemu run` turns battery
//! files off for both unless one is named, and never writes one back from a
//! replay.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rsemu_core::machine::Machine;
use rsemu_core::nvram::BatteryRam;

/// How often [`Keeper::tick`] compares the RAM against the file.
///
/// Cartridge RAM is a few hundred KiB at most, so the comparison costs nothing
/// measurable; the interval is how much play a crash can lose.
pub const TICK: Duration = Duration::from_secs(5);

/// Where battery saves live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// Beside `image`, named after it — or in `dir`, if given.
    Beside {
        /// The cartridge image the save belongs to.
        image: PathBuf,
        /// A directory to keep the save in instead of the image's own.
        dir: Option<PathBuf>,
    },
    /// Exactly this file (with the device's path added to the name when the
    /// machine has more than one battery).
    File(PathBuf),
}

impl Place {
    /// The file for battery `device`, one of `count` the machine has.
    #[must_use]
    pub fn path_for(&self, device: &str, count: usize) -> PathBuf {
        match self {
            Place::File(path) => qualify(path, device, count),
            Place::Beside { image, dir } => {
                let stem = image.file_stem().map_or_else(
                    || String::from("save"),
                    |s| s.to_string_lossy().into_owned(),
                );
                let dir = dir
                    .clone()
                    .or_else(|| image.parent().map(Path::to_path_buf))
                    .unwrap_or_default();
                let sav = dir.join(format!("{stem}.sav"));
                let srm = dir.join(format!("{stem}.srm"));
                let base = if !sav.exists() && srm.exists() {
                    srm
                } else {
                    sav
                };
                qualify(&base, device, count)
            }
        }
    }
}

/// `path`, with `.device` before its extension when there is more than one
/// battery to tell apart.
fn qualify(path: &Path, device: &str, count: usize) -> PathBuf {
    if count <= 1 {
        return path.to_path_buf();
    }
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let device = device.replace(['/', '\\'], "_");
    let name = match path.extension() {
        Some(ext) => format!("{stem}.{device}.{}", ext.to_string_lossy()),
        None => format!("{stem}.{device}"),
    };
    path.with_file_name(name)
}

/// One battery and the file that keeps it.
#[derive(Debug)]
struct Entry {
    ram: Arc<BatteryRam>,
    path: PathBuf,
    /// What the file holds — or, before the first write, what the run started
    /// with — so an unchanged battery is never rewritten.
    on_disk: Vec<u8>,
}

/// What [`Keeper::open`] did for one battery, for a front end to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The device's instance path.
    pub device: String,
    /// The file it is kept in.
    pub path: PathBuf,
    /// How many bytes were read from that file, or `None` if there was no file
    /// yet.
    pub loaded: Option<usize>,
}

/// A machine's battery saves, kept in files.
#[derive(Debug)]
pub struct Keeper {
    entries: Vec<Entry>,
    /// Whether [`flush`](Keeper::flush) writes anything. Off for a replay,
    /// which must not change the files it was started from.
    write_back: bool,
    last: Instant,
}

impl Keeper {
    /// Load each battery's file, if it exists, into `machine`.
    ///
    /// Call after the build and before the first instruction.
    ///
    /// # Errors
    ///
    /// A message naming the file, if one exists and cannot be read or does not
    /// fit the battery — a save for another cartridge. Nothing is loaded into
    /// any battery past the one that failed, and the caller should not run:
    /// running and writing back at the end would overwrite the user's file.
    pub fn open(
        machine: &Machine,
        place: &Place,
        write_back: bool,
    ) -> Result<(Keeper, Vec<Opened>), String> {
        let rams = machine.battery_rams();
        let count = rams.len();
        let mut entries = Vec::with_capacity(count);
        let mut opened = Vec::with_capacity(count);
        for (device, ram) in rams {
            let path = place.path_for(device, count);
            let loaded = match std::fs::read(&path) {
                Ok(bytes) => {
                    ram.write(&bytes).map_err(|e| {
                        format!(
                            "battery save {}: {e}; move it aside, or name another file with \
                             --nvram",
                            path.display()
                        )
                    })?;
                    Some(bytes.len())
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("battery save {}: {e}", path.display())),
            };
            // What the battery now holds, not what the file did: a RAM-only
            // file on a cartridge with a trailer is now RAM plus trailer, and
            // the next write should say so.
            let on_disk = ram
                .read()
                .map_err(|e| format!("battery save {}: {e}", path.display()))?;
            opened.push(Opened {
                device: String::from(device),
                path: path.clone(),
                loaded,
            });
            entries.push(Entry { ram, path, on_disk });
        }
        Ok((
            Keeper {
                entries,
                write_back,
                last: Instant::now(),
            },
            opened,
        ))
    }

    /// Whether the machine has any battery to keep.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Write every battery whose contents differ from its file. Returns how
    /// many files were written.
    ///
    /// # Errors
    ///
    /// A message naming the first file that could not be written. Every other
    /// battery is still attempted.
    pub fn flush(&mut self) -> Result<usize, String> {
        self.last = Instant::now();
        if !self.write_back {
            return Ok(0);
        }
        let mut written = 0;
        let mut first_error = None;
        for entry in &mut self.entries {
            let result = entry
                .ram
                .read()
                .map_err(|e| format!("battery save {}: {e}", entry.path.display()))
                .and_then(|now| {
                    if now == entry.on_disk {
                        return Ok(false);
                    }
                    replace(&entry.path, &now)
                        .map_err(|e| format!("battery save {}: {e}", entry.path.display()))?;
                    entry.on_disk = now;
                    Ok(true)
                });
            match result {
                Ok(true) => written += 1,
                Ok(false) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        first_error.map_or(Ok(written), Err)
    }

    /// [`flush`](Keeper::flush), if [`TICK`] has passed since the last one.
    ///
    /// For a run loop to call at every pause point it already has; reading the
    /// RAM between rounds is harmless (`core::nvram`).
    ///
    /// # Errors
    ///
    /// As [`flush`](Keeper::flush).
    pub fn tick(&mut self) -> Result<usize, String> {
        if self.last.elapsed() < TICK {
            return Ok(0);
        }
        self.flush()
    }
}

/// Write `bytes` to `path` by way of a temporary file beside it, so that a
/// write cut short leaves the old save rather than half of a new one.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    crate::snapshot::replace(path, |mut file| file.write_all(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        // `std::env::temp_dir` panics on WASI ("not supported by WASI yet");
        // the threaded wasm suite's runner maps the host's `/` in, so `TMPDIR`
        // or `/tmp` is a real directory there.
        let base = if cfg!(target_os = "wasi") {
            std::env::var_os("TMPDIR").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        } else {
            std::env::temp_dir()
        };
        // And `std::process::id` panics there too ("no pids on this
        // platform"): the clock tells two runs apart instead.
        let run = if cfg!(target_os = "wasi") {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        } else {
            u128::from(std::process::id())
        };
        let dir = base.join(format!("rsemu-nvram-{run}-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_save_sits_beside_its_image_unless_told_otherwise() {
        let dir = scratch("place");
        let image = dir.join("game.gb");
        let beside = Place::Beside {
            image: image.clone(),
            dir: None,
        };
        assert_eq!(beside.path_for("cart", 1), dir.join("game.sav"));

        // An existing `.srm` is used when there is no `.sav`.
        std::fs::write(dir.join("game.srm"), b"x").unwrap();
        assert_eq!(beside.path_for("cart", 1), dir.join("game.srm"));
        std::fs::write(dir.join("game.sav"), b"x").unwrap();
        assert_eq!(beside.path_for("cart", 1), dir.join("game.sav"));

        let elsewhere = Place::Beside {
            image,
            dir: Some(dir.join("saves")),
        };
        assert_eq!(
            elsewhere.path_for("cart", 1),
            dir.join("saves").join("game.sav")
        );

        let named = Place::File(dir.join("mine.sav"));
        assert_eq!(named.path_for("cart", 1), dir.join("mine.sav"));
        assert_eq!(named.path_for("cart", 2), dir.join("mine.cart.sav"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_replacement_leaves_no_temporary_file() {
        let dir = scratch("replace");
        let path = dir.join("a.sav");
        replace(&path, b"one").unwrap();
        replace(&path, b"two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_replacement_preserves_the_old_save_and_other_temporary_files() {
        use std::io::Write;
        let dir = scratch("partial");
        let path = dir.join("a.sav");
        let other = dir.join("a.sav.tmp.0");
        std::fs::write(&path, b"old").unwrap();
        std::fs::write(&other, b"busy").unwrap();
        let error = crate::snapshot::replace(&path, |mut file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("short write"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "short write");
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read(other).unwrap(), b"busy");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
