//! Host frontends for the rsemu emulator: gdb stub, monitor, VNC, native window, trace, PNG capture, media loaders.
//!
//! Part of [rsemu](https://github.com/rsemu/rsemu); see its README for the
//! crate map.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

/// Package version of this crate, for recording the build alongside a snapshot.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "gdb")]
#[cfg_attr(docsrs, doc(cfg(feature = "gdb")))]
pub mod gdb;

#[cfg(feature = "monitor")]
#[cfg_attr(docsrs, doc(cfg(feature = "monitor")))]
pub mod monitor;

#[cfg(feature = "vnc")]
#[cfg_attr(docsrs, doc(cfg(feature = "vnc")))]
pub mod vnc;

#[cfg(feature = "window")]
#[cfg_attr(docsrs, doc(cfg(feature = "window")))]
pub mod window;

// Not feature-gated, unlike everything else optional in this tree. The module
// is what *answers* "can this build trace?", and a facility that disappears
// when it is off cannot say no — the command line would have to answer "unknown
// option" to `--trace`, which is the wrong sentence. The `trace` feature gates
// what the counters cost, not whether the question can be asked.
pub mod trace;

pub mod diagnostics;
pub mod time;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod listen;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod terminal;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod media;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod nvram;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod snapshot;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod recording;

pub mod display {
    //! Display output: the seam (`rsemu_core::host::display`), re-exported, plus
    //! the PNG writer.
    pub use rsemu_core::host::display::*;

    #[cfg(feature = "display-png")]
    #[cfg_attr(docsrs, doc(cfg(feature = "display-png")))]
    pub mod png;
}
