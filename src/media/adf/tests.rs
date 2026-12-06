//! Built images only. The two tests that want the user's files read them in
//! place behind `RSEMU_AMIGA_ADF_DIR` and `RSEMU_AMIGA_FOREVER_ISO`, and
//! skip saying so when unset. An ADF from Amiga Forever is Cloanto's to
//! distribute and is never copied here.

use super::*;
use alloc::vec;

/// A blank ADF with a DOS boot block whose checksum is solved for.
fn bootable(flags: u8) -> Vec<u8> {
    let mut image = vec![0u8; ADF_BYTES];
    image[..4].copy_from_slice(&[b'D', b'O', b'S', flags]);
    image[8..12].copy_from_slice(&880u32.to_be_bytes());
    image[12..16].copy_from_slice(&0x4e75_0000u32.to_be_bytes());
    let sum = {
        let mut sum = 0u32;
        for chunk in image[..1024].as_chunks::<4>().0 {
            let (n, c) = sum.overflowing_add(u32::from_be_bytes(*chunk));
            sum = n.wrapping_add(u32::from(c));
        }
        sum
    };
    image[4..8].copy_from_slice(&(!sum).to_be_bytes());
    image
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("rsemu-adf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Scratch(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).expect("writes");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_solved_boot_block_verifies_and_one_flipped_bit_does_not() {
    let mut image = bootable(1);
    let disk = parse("t", image.clone()).expect("an ADF");
    assert_eq!(disk.boot, Some((1, true)));
    assert!(
        disk.describe().contains("bootable `DOS\\1`"),
        "{}",
        disk.describe()
    );
    image[600] ^= 0x10;
    assert_eq!(parse("t", image).unwrap().boot, Some((1, false)));
    let blank = parse("t", vec![0; ADF_BYTES]).unwrap();
    assert_eq!(blank.boot, None);
    assert!(blank.describe().contains("data disk"));
}

#[test]
fn a_length_that_is_not_an_adf_says_what_one_is() {
    let Error::Config { message, .. } = parse("t", vec![0; 1000]).unwrap_err() else {
        panic!("a config error");
    };
    assert!(message.contains("901120"), "{message}");
    let Error::Config { message, .. } = parse("t", vec![0; ADF_HD_BYTES]).unwrap_err() else {
        panic!("a config error");
    };
    assert!(message.contains("high-density"), "{message}");
}

#[test]
fn a_file_is_read_in_place_and_disk_equals_needs_a_disc() {
    let scratch = Scratch::new("file");
    let path = scratch.write("wb.adf", &bootable(0));
    let disk = open(&path.display().to_string()).expect("reads");
    assert_eq!(disk.bytes.len(), ADF_BYTES);
    let spec = format!("{},disk=workbench", path.display());
    let Error::Config { message, .. } = open(&spec).unwrap_err() else {
        panic!("a config error");
    };
    assert!(message.contains("ISO 9660"), "{message}");
}

#[test]
fn a_specification_is_a_source_then_options() {
    assert_eq!(
        Spec::parse("/d.iso,disk=wb").unwrap(),
        Spec {
            source: PathBuf::from("/d.iso"),
            disk: Some("wb".to_owned())
        }
    );
    assert!(Spec::parse("").is_err());
    let Error::Config { message, .. } = Spec::parse("/d.iso,rom=x").unwrap_err() else {
        panic!("a config error");
    };
    assert!(message.contains("disk="), "{message}");
}

#[test]
fn the_users_adf_directory_reads() {
    let Ok(dir) = std::env::var("RSEMU_AMIGA_ADF_DIR") else {
        println!(
            "adf: set RSEMU_AMIGA_ADF_DIR to an Amiga Forever `Shared/adf` directory to read \
                 real disks in place. Nothing is copied."
        );
        return;
    };
    let mut read = 0;
    for entry in std::fs::read_dir(&dir).expect("a directory").flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "adf") {
            let disk = open(&path.display().to_string())
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            println!("adf: {}: {}", path.display(), disk.describe());
            read += 1;
        }
    }
    assert!(read > 0, "no .adf in {dir}");
}

#[test]
fn a_disk_comes_straight_out_of_the_users_disc_image() {
    let Ok(iso) = std::env::var("RSEMU_AMIGA_FOREVER_ISO") else {
        println!(
            "adf: set RSEMU_AMIGA_FOREVER_ISO to an Amiga Forever DVD image to check the ISO \
                 9660 path. The disc is read in place."
        );
        return;
    };
    let Error::Config { message, .. } = open(&iso).unwrap_err() else {
        panic!("a disc with no `disk=` should say which disks it holds");
    };
    assert!(message.contains("disk="), "{message}");
    assert!(message.contains(".adf"), "{message}");

    let spec = format!("{iso},disk=amiga-os-310-workbench");
    let disk = open(&spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
    assert_eq!(disk.bytes.len(), ADF_BYTES);
    assert!(
        disk.boot.is_some_and(|(_, ok)| ok),
        "a Workbench disk boots: {}",
        disk.describe()
    );

    let missing = format!("{iso},disk=not-a-real-disk");
    let Error::Config { message, .. } = open(&missing).unwrap_err() else {
        panic!("a config error");
    };
    assert!(message.contains("not-a-real-disk"), "{message}");
}
