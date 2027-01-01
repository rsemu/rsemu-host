# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

`rsemu-host` was split out of [`rsemu`](https://github.com/rsemu/rsemu) after
rsemu 0.0.29. For the history of this code before 0.1.0, see
[rsemu's changelog](https://github.com/rsemu/rsemu/blob/master/CHANGELOG.md).

## [Unreleased]
## [0.2.17](https://github.com/rsemu/rsemu-host/compare/v0.2.16...v0.2.17) - 2027-01-01

### Added

- expose read-only diagnostic queries and reusable field comparisons to hosts
## [0.2.16](https://github.com/rsemu/rsemu-host/compare/v0.2.15...v0.2.16) - 2027-01-01

### Added

- wait for device diagnostics on the virtual clock and query individual fields
## [0.2.15](https://github.com/rsemu/rsemu-host/compare/v0.2.14...v0.2.15) - 2027-01-01

### Added

- show deferred scheduling time and debugger register availability in monitors
- stream existing buffered captures to checkpoint files
## [0.2.14](https://github.com/rsemu/rsemu-host/compare/v0.2.13...v0.2.14) - 2027-01-01

### Added

- inspect device diagnostics from the console and GDB
## [0.2.13](https://github.com/rsemu/rsemu-host/compare/v0.2.12...v0.2.13) - 2026-12-31

### Added

- *(time)* accept exact guest ticks and preserve picoseconds at monitor deadlines
- *(recording)* save delivered input through a temporary file from live sessions

### Fixed

- *(monitor)* report live input ignored during replay and reject extra arguments
## [0.2.12](https://github.com/rsemu/rsemu-host/compare/v0.2.11...v0.2.12) - 2026-12-30

### Other

- *(monitor)* explain which input state a regression hash compares
## [0.2.11](https://github.com/rsemu/rsemu-host/compare/v0.2.10...v0.2.11) - 2026-12-30

### Added

- *(host)* stream snapshot replacements and resume to absolute monitor times
## [0.2.10](https://github.com/rsemu/rsemu-host/compare/v0.2.9...v0.2.10) - 2026-12-30

### Added

- stop window and VNC sessions at a virtual deadline and drain final audio

### Fixed

- *(monitor)* preserve spaces in snapshot file names
- *(monitor)* start a fresh rewind history after loading a snapshot
## [0.2.9](https://github.com/rsemu/rsemu-host/compare/v0.2.8...v0.2.9) - 2026-12-26

### Fixed

- *(gdb)* ask the core for its bit-band windows, and report a second watchpoint an instruction hits
## [0.2.8](https://github.com/rsemu/rsemu-host/compare/v0.2.7...v0.2.8) - 2026-12-24

### Added

- *(gdb)* stop before the access on a core that can refuse one

### Fixed

- *(gdb)* walk a watched machine by ticks under the parallel scheduler
- *(gdb)* let through a processor that was stopped before its access
- *(gdb)* settle the machine when a run is stopped, instead of ending slices on the quantum grid

### Other

- *(gdb)* settling, the stop before an access, and who knows about bit-banding
- *(gdb)* the memory map is offered to an AArch32 A-profile core with its MMU off
## [0.2.7](https://github.com/rsemu/rsemu-host/compare/v0.2.6...v0.2.7) - 2026-12-23

### Added

- *(gdb)* hit a watchpoint through its bit-band alias on an M-profile core

### Fixed

- *(gdb)* end a free-running slice on the scheduler's quantum grid

### Other

- *(gdb)* say which cores are observed, polled and refused
- *(gdb)* watchpoints on the M-profile and AArch32 A-profile cores
## [0.2.6](https://github.com/rsemu/rsemu-host/compare/v0.2.5...v0.2.6) - 2026-12-23

### Fixed

- *(gdb)* offer no memory map while the CPU is translating, and test against a real gdb
- *(gdb)* remove a watchpoint whichever thread of its address space is selected
- *(gdb)* queue simultaneous stops and report each at the next resume
## [0.2.5](https://github.com/rsemu/rsemu-host/compare/v0.2.4...v0.2.5) - 2026-12-23

### Added

- serve read, write and access watchpoints through the access observer
## [0.2.4](https://github.com/rsemu/rsemu-host/compare/v0.2.3...v0.2.4) - 2026-12-13

### Other

- publish releases using crates.io trusted publishing
- import host interfaces from the core crate
- align contributor guidance with the split repositories
- demonstrate in-memory PNG capture
## [0.2.3](https://github.com/rsemu/rsemu-host/compare/v0.2.2...v0.2.3) - 2026-12-13

### Added

- expose the crate version for snapshot metadata

### Other

- use rsemu-dev-stm32 0.3 for the host test catalog
## [0.2.2](https://github.com/rsemu/rsemu-host/compare/v0.2.1...v0.2.2) - 2026-12-12

### Other

- move to rsemu-cpu-arm 0.3 and rsemu-cpu-x86 0.3
## [0.2.1](https://github.com/rsemu/rsemu-host/compare/v0.2.0...v0.2.1) - 2026-12-12

### Other

- take tracing from rsemu
- move the gdb stub and VNC tests from rsemu
- point the usage snippet at the 0.2 series
## [0.2.0](https://github.com/rsemu/rsemu-host/compare/v0.1.0...v0.2.0) - 2026-12-11

### Other

- start the 0.2 series with rsemu-core 0.2
- ask for every rsemu crate at 0.2
- *(cli)* build nvram scratch paths that WASI can make
- place host/nvram in the host crate of the split map
## [0.1.0](https://github.com/rsemu/rsemu-host/releases/tag/v0.1.0) - 2026-12-09

### Added

- First release as a crate of its own, split out of [rsemu](https://github.com/rsemu/rsemu) (`docs/split/design.md`, Phase B). The code's history is rsemu's: see its changelog.
