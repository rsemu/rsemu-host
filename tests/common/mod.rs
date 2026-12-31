//! What the integration tests share: the catalog they build their boards
//! from and the host frontends, under the names the rsemu umbrella crate
//! gives them.
//!
//! These files came from rsemu's `tests/`, where `rsemu::machine::catalog`
//! composed every family in the build and `rsemu::host` added the families'
//! adapters to this crate's frontends. Here the catalog is the families the
//! tests' boards name (dev-dependencies at the versions the crate itself asks
//! for), and `host` is rsemu-core's seams with this crate's `gdb` and `vnc`,
//! the register maps of those families' cores, and the two adapters the
//! tests reach for. A moved file changes its `rsemu::` prefix and nothing
//! else.

// Every test binary includes this module and each uses a different part.
#![allow(dead_code, unused_imports, unreachable_pub)]

/// rsemu-core's `machine` module, plus [`catalog`](machine::catalog).
pub mod machine {
    pub use rsemu_core::machine::*;

    /// The composed catalog: the free functions rsemu's
    /// `machine::catalog` has, over the families these tests need.
    pub mod catalog {
        use rsemu_core::Registry;
        use rsemu_core::Result;
        use rsemu_core::machine::{
            Bindings, BuildOptions, Catalog, CatalogEntry, ClassTable, Machine,
        };

        /// Every family these tests' boards name.
        ///
        /// # Errors
        ///
        /// If two families claim the same class.
        pub fn compose() -> Result<Catalog> {
            let mut c = Catalog::new();
            rsemu_cpu_mos6502::register(&mut c)?;
            rsemu_cpu_riscv::register(&mut c)?;
            rsemu_cpu_arm::register(&mut c)?;
            rsemu_cpu_x86::register(&mut c)?;
            rsemu_bus::register(&mut c)?;
            rsemu_dev_apple::register(&mut c)?;
            rsemu_dev_pc::register(&mut c)?;
            rsemu_dev_platform::register(&mut c)?;
            rsemu_dev_stm32::register(&mut c)?;
            rsemu_dev_usb::register(&mut c)?;
            Ok(c)
        }

        fn composed() -> Catalog {
            compose().expect("this build's families compose")
        }

        /// The device classes the families register.
        pub fn registry() -> Result<Registry> {
            Ok(compose()?.registry().clone())
        }

        /// The families' bindings.
        pub fn bindings() -> Result<Bindings> {
            Ok(compose()?.bindings().clone())
        }

        /// The validator's class table.
        pub fn classes() -> ClassTable {
            composed().classes().clone()
        }

        /// Build options wired to the families' classes, bindings, shipped
        /// descriptions and snapshot migrations.
        pub fn build_options() -> Result<BuildOptions> {
            Ok(compose()?.build_options())
        }

        /// One shipped board by name, with or without its `.machine` suffix.
        pub fn machine(name: &str) -> Option<&'static CatalogEntry> {
            compose().ok()?.machine(name)
        }

        /// Build a shipped board by name, with `media` bound to its slots.
        ///
        /// # Errors
        ///
        /// If the name is not in the catalog, or the build refuses.
        pub fn build_catalog(name: &str, media: &[(&str, &[u8])]) -> Result<Machine> {
            let catalog = compose()?;
            let entry = catalog
                .machine(name)
                .ok_or_else(|| rsemu_core::Error::Config {
                    at: String::from("catalog"),
                    message: format!("no machine named `{name}`"),
                })?;
            let mut options = catalog.build_options();
            for (slot, bytes) in media {
                options.realize.media.insert(*slot, *bytes);
            }
            rsemu_core::machine::build(entry.name, entry.source, catalog.registry(), &options)
        }
    }
}

/// rsemu-core's `host` seams, this crate's frontends, and what rsemu's
/// `host` added to them.
pub mod host {
    pub use rsemu_core::host::*;
    #[cfg(feature = "vnc")]
    pub use rsemu_host::vnc;

    /// The gdb stub, plus [`arch`](gdb::arch).
    #[cfg(feature = "gdb")]
    pub mod gdb {
        pub use rsemu_host::gdb::*;

        /// The register maps of the cores the catalog has.
        pub mod arch {
            use rsemu_core::debug::Arch;

            /// Every map: the same set the catalog's cores register.
            pub fn all() -> &'static [&'static Arch] {
                ALL
            }

            static ALL: &[&Arch] = &[
                &rsemu_cpu_mos6502::gdb::MOS6502,
                &rsemu_cpu_riscv::gdb::RISCV,
                &rsemu_cpu_arm::gdb::V7M,
                &rsemu_cpu_arm::gdb::ARM,
                &rsemu_cpu_arm::gdb::A64,
                &rsemu_cpu_x86::gdb::I386,
                &rsemu_cpu_x86::gdb::AMD64,
                &rsemu_cpu_x86::gdb::I8086,
            ];
        }
    }

    /// rsemu-core's display seam, plus the PC's adapter under its old name.
    pub mod display {
        pub use rsemu_core::host::display::*;
        pub use rsemu_dev_pc::display as pc;
    }

    /// rsemu-core's input seam, plus the USB mouse's sink under its old name.
    pub mod input {
        pub use rsemu_core::host::input::*;
        pub use rsemu_dev_usb::hid::pointer::MouseSink;
    }
}
