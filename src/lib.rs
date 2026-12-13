//! Host frontends for the rsemu emulator: gdb stub, monitor, VNC, native window, trace, PNG capture, media loaders.
//!
//! Part of [rsemu](https://github.com/rsemu/rsemu); see its README for the
//! crate map.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

/// Package version of this crate, for recording the build alongside a snapshot.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Path-preserving imports (rsemu docs/split/design.md §1.1). The code here
// moved out of the rsemu monolith and still names `crate::core::…`,
// `crate::dev::…` and so on; these resolve those paths to the crates that
// hold them now. Transitional: the paths can be rewritten to the direct form
// at leisure.
#[allow(unused_imports)]
use rsemu_core as core;
#[allow(unused_imports)]
use rsemu_core::machine;
#[allow(unused_imports)]
pub(crate) mod dev {
    pub(crate) use rsemu_core::dev::*;
    pub(crate) use rsemu_core::dt::fdt;
    #[cfg(test)]
    pub(crate) use rsemu_dev_apple as apple;
    #[cfg(test)]
    pub(crate) use rsemu_dev_apple::*;
    #[cfg(test)]
    pub(crate) use rsemu_dev_pc as pc;
    #[cfg(test)]
    pub(crate) use rsemu_dev_pc::*;
}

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

pub mod display {
    //! Display output: the seam (`rsemu_core::host::display`), re-exported, plus
    //! the PNG writer.
    pub use rsemu_core::host::display::*;

    #[cfg(feature = "display-png")]
    #[cfg_attr(docsrs, doc(cfg(feature = "display-png")))]
    pub mod png;
}

/// The host seams from `rsemu-core`, beside the frontends that implement them,
/// under the paths the frontends' code names.
#[allow(unused_imports)]
pub(crate) mod host {
    pub(crate) use crate::display;
    #[cfg(feature = "gdb")]
    pub(crate) use crate::gdb;
    #[cfg(feature = "std")]
    pub(crate) use crate::listen;
    #[cfg(feature = "std")]
    pub(crate) use crate::media;
    #[cfg(feature = "monitor")]
    pub(crate) use crate::monitor;
    #[cfg(feature = "std")]
    pub(crate) use crate::nvram;
    #[cfg(feature = "std")]
    pub(crate) use crate::terminal;
    pub(crate) use crate::trace;
    #[cfg(feature = "vnc")]
    pub(crate) use crate::vnc;
    #[cfg(feature = "window")]
    pub(crate) use crate::window;
    pub(crate) use rsemu_core::host::*;
}
