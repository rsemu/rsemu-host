//! Amiga ADF disk images, from a file or straight out of an Amiga Forever disc.
//!
//! An ADF is AmigaDOS's sectors back to back — 80 cylinders × 2 sides × 11
//! sectors × 512 bytes, 901 120 bytes — and nothing else: no header, no
//! magic, no checksum of its own. So there is little to *decode* here. What
//! this source adds over a bare path is the one thing a user of Amiga Forever
//! actually needs, which is not having to extract anything:
//!
//! ```text
//!   adf:<file>                     an .adf, checked for its length
//!   adf:<dvd.iso>,disk=<name>      out of an Amiga Forever disc image
//!   adf:<dvd.iso>                  fails, and lists the disks the disc holds
//! ```
//!
//! The bytes then go into a media slot like any other, and `amiga.floppy`
//! encodes them into the MFM tracks a drive head presents
//! (`dev::amiga::adf`). A disk read this way is a **copy**:
//! the guest's writes live in the session and never reach the file, which for
//! an image inside an ISO is the only thing possible and for a user's single
//! copy of a Workbench disk is the only safe default. `--drive df0=disk.adf`
//! is the spelling that writes through; `docs/platforms/amiga.md` has the
//! whole argument.
//!
//! # What the note says
//!
//! Whether the disk will boot, because that is the question a user who picked
//! one out of a list of 28 has. From the *Amiga ROM Kernel Reference Manual:
//! Devices* (Commodore-Amiga, 3rd edition), Appendix C, "Floppy Boot Process":
//! the first two sectors are the boot block, "the first three longwords come
//! from the include file `devices/bootblock.h`. The type must be `BBID_DOS`;
//! the checksum must be correct (an additive carry wraparound sum of
//! `0xffffffff`)". The fourth byte of the type is printed as it is rather than
//! interpreted.
//!
//! # Where the disc keeps them
//!
//! ```text
//!   /Amiga Files/Shared/adf/<name>.adf
//! ```
//!
//! beside the ROMs [`kickstart`](super::kickstart) reads from, on the disc and
//! in an installed copy alike. `disk=` resolves there, with `.adf` optional; a
//! name with a `/` in it is a whole path into the volume.
//!
//! # Provenance
//!
//! The Commodore manual above for the boot block, ECMA-119 for where `CD001`
//! sits, and `fstool`'s ISO 9660 reader for the rest. No emulator source was
//! consulted.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::path::PathBuf;

use crate::core::error::{Error, Result};

/// A double-density ADF: 1760 sectors of 512 bytes.
pub const ADF_BYTES: usize = 80 * 2 * 11 * 512;

/// A high-density one, 22 sectors a track. Named so it can be refused by name.
pub const ADF_HD_BYTES: usize = 2 * ADF_BYTES;

/// The directory an Amiga Forever disc keeps its disk images in.
pub const ISO_ADF_DIR: &str = "/Amiga Files/Shared/adf";

/// A disk image, read and checked.
#[derive(Debug, Clone)]
pub struct Disk {
    /// Where it came from, for messages.
    pub origin: String,
    /// The sectors, which is what goes in the media slot.
    pub bytes: Vec<u8>,
    /// The boot block: the fourth byte of its `DOS` type and whether its
    /// checksum holds, or `None` if it has no `DOS` type at all.
    pub boot: Option<(u8, bool)>,
}

impl Disk {
    /// One line about the disk, for the run's own log.
    #[must_use]
    pub fn describe(&self) -> String {
        let boot = match self.boot {
            Some((flags, true)) => {
                format!("a bootable `DOS\\{flags}` boot block, checksum verified")
            }
            Some((flags, false)) => format!(
                "a `DOS\\{flags}` boot block whose checksum does not hold, so Kickstart will not \
                 boot it"
            ),
            None => "no DOS boot block, so it is a data disk".to_owned(),
        };
        format!("ADF, {} KiB, {boot}", self.bytes.len() / 1024)
    }
}

/// Check an ADF's length and read its boot block.
///
/// # Errors
///
/// [`Error::Config`] if the length is not a double-density ADF's.
pub fn parse(origin: &str, bytes: Vec<u8>) -> Result<Disk> {
    if bytes.len() != ADF_BYTES {
        let why = if bytes.len() == ADF_HD_BYTES {
            "a high-density ADF, and an A500's drive is double density".to_owned()
        } else {
            format!("not an ADF, which is {ADF_BYTES} bytes: 80 cylinders, 2 sides, 11 sectors")
        };
        return Err(config(origin, format!("is {} bytes, {why}", bytes.len())));
    }
    let boot = boot_block(&bytes);
    Ok(Disk {
        origin: origin.to_owned(),
        bytes,
        boot,
    })
}

/// The boot block's `DOS` type byte and whether its checksum holds.
///
/// The sum is over the two boot sectors as big-endian longwords, the carry out
/// of bit 31 added back in, and a good block sums to `$FFFF_FFFF` — the manual's
/// "additive carry wraparound sum".
#[must_use]
pub fn boot_block(image: &[u8]) -> Option<(u8, bool)> {
    if image.len() < 1024 || &image[..3] != b"DOS" {
        return None;
    }
    let mut sum = 0u32;
    for chunk in image[..1024].as_chunks::<4>().0 {
        let long = u32::from_be_bytes(*chunk);
        let (next, carried) = sum.overflowing_add(long);
        sum = next.wrapping_add(u32::from(carried));
    }
    Some((image[3], sum == u32::MAX))
}

/// Everything after `adf:` on a media specification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Spec {
    source: PathBuf,
    disk: Option<String>,
}

impl Spec {
    fn parse(spec: &str) -> Result<Spec> {
        // Source first, options after, as `kickstart:` and `--drive` have it.
        let mut parts = spec.split(',');
        let source = parts.next().unwrap_or("");
        if source.is_empty() {
            return Err(config(
                "adf",
                "needs a file: `adf:<disk.adf>`, or `adf:<dvd.iso>,disk=<name>`".to_owned(),
            ));
        }
        let mut out = Spec {
            source: PathBuf::from(source),
            disk: None,
        };
        for opt in parts {
            match opt.split_once('=') {
                Some(("disk", name)) => out.disk = Some(name.to_owned()),
                _ => {
                    return Err(config(
                        source,
                        format!("`{opt}` is not an adf option; the one there is is `disk=`"),
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// Read a disk the way the user's own media holds it.
///
/// `spec` is everything after `adf:`. Nothing is copied or written: the file,
/// or the disc, is read where it is.
///
/// # Errors
///
/// [`Error::Config`] for a malformed specification, a file that cannot be read,
/// a disc that is not an Amiga Forever one or does not hold the disk named, or
/// bytes that are not a double-density ADF.
pub fn open(spec: &str) -> Result<Disk> {
    let spec = Spec::parse(spec)?;
    if super::is_iso(&spec.source)? {
        return from_iso(&spec);
    }
    let origin = spec.source.display().to_string();
    if spec.disk.is_some() {
        return Err(config(
            &origin,
            "is not an ISO 9660 disc image, so `disk=` has nothing to look inside. Drop it and \
             name the ADF directly."
                .to_owned(),
        ));
    }
    let bytes =
        std::fs::read(&spec.source).map_err(|e| config(&origin, format!("cannot be read: {e}")))?;
    parse(&origin, bytes)
}

fn from_iso(spec: &Spec) -> Result<Disk> {
    use std::io::Read;

    let at = spec.source.display().to_string();
    let mut dev = fstool::block::open_image_read_only(&spec.source)
        .map_err(|e| config(&at, format!("cannot be opened as a disc image: {e}")))?;
    let iso = fstool::fs::iso9660::Iso9660::open(&mut *dev)
        .map_err(|e| config(&at, format!("is not a readable ISO 9660 volume: {e}")))?;
    let volume = iso.volume_id().trim().to_string();
    let entries = iso.list_path(&mut *dev, ISO_ADF_DIR).map_err(|_| {
        config(
            &at,
            format!(
                "is an ISO 9660 volume named `{volume}`, but it has no `{ISO_ADF_DIR}` \
                 directory, so it is not an Amiga Forever disc. That is where Amiga Forever \
                 keeps its ADF images."
            ),
        )
    })?;

    let Some(name) = spec.disk.as_deref() else {
        return Err(config(
            &at,
            format!(
                "is an Amiga Forever disc (`{volume}`); say which disk to take from it with \
                 `,disk=<name>`. It holds {}.",
                disk_list(&entries)
            ),
        ));
    };
    let path = iso_path(name, &entries).ok_or_else(|| {
        config(
            &at,
            format!(
                "holds no disk called `{name}`; it holds {}.",
                disk_list(&entries)
            ),
        )
    })?;
    let origin = format!("{at}:{path}");
    let mut bytes = Vec::new();
    iso.open_file_reader(&mut *dev, &path)
        .and_then(|mut r| r.read_to_end(&mut bytes).map_err(fstool::Error::from))
        .map_err(|e| config(&origin, format!("cannot be read out of the disc: {e}")))?;
    parse(&origin, bytes)
}

/// Resolve `disk=<name>` against the disc's ADF directory.
fn iso_path(name: &str, entries: &[fstool::fs::DirEntry]) -> Option<String> {
    if name.contains('/') {
        return Some(name.to_owned());
    }
    let found = entries
        .iter()
        .find(|e| e.name == name)
        .or_else(|| entries.iter().find(|e| e.name == format!("{name}.adf")))?;
    Some(format!("{ISO_ADF_DIR}/{}", found.name))
}

/// The disk names on the disc, for an error that says what to ask for.
fn disk_list(entries: &[fstool::fs::DirEntry]) -> String {
    let mut names: Vec<&str> = entries
        .iter()
        .map(|e| e.name.as_str())
        .filter(|n| n.ends_with(".adf"))
        .collect();
    names.sort_unstable();
    if names.is_empty() {
        return "no `.adf` files at all".to_owned();
    }
    names.join(", ")
}

fn config(at: &str, message: String) -> Error {
    Error::Config {
        at: at.to_owned(),
        message,
    }
}

#[cfg(test)]
mod tests;
