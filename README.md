# rsemu-host

[![CI](https://github.com/rsemu/rsemu-host/actions/workflows/ci.yml/badge.svg)](https://github.com/rsemu/rsemu-host/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/rsemu-host.svg)](https://crates.io/crates/rsemu-host)
[![docs.rs](https://img.shields.io/docsrs/rsemu-host)](https://docs.rs/rsemu-host)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Host frontends for the rsemu emulator: gdb stub, monitor, VNC, native window, trace, PNG capture, media loaders.

Part of [rsemu](https://github.com/rsemu/rsemu), a multiplatform emulator in
pure Rust built bottom-up on a generic framework. rsemu is split into one
crate per family (CPU cores, device families, buses, host frontends), each in
its own repository under [github.com/rsemu](https://github.com/rsemu), so a
program can depend on exactly the parts it runs. `rsemu` itself is the CLI and
browser frontend over all of them.

## Using it

```toml
[dependencies]
rsemu-host = { version = "0.2", features = ["display-png"] }
```

Capture a display surface without opening a window. This example fills
an RGB frame with a single colour and encodes it in memory.

```rust
use rsemu_host::display::{PixelFormat, Surface, png};

fn main() {
    let mut frame = Surface::new(PixelFormat::RGB888, 64, 48);
    frame.fill([0x20, 0x60, 0xa0]);
    let bytes = png::encode(&frame).expect("encode the frame");
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
}
```

The default feature is `std`. Enable the frontends you use, such as
`gdb`, `monitor`, `vnc` or `window`. The `trace` feature also works
with default features disabled.

## Device diagnostics

Run `diagnostics` in the console or `monitor diagnostics` in GDB to
sample all participating devices together. Use `devices` to find an
instance path, then narrow the sample. For example, on the Apple 1
`diagnostics wram` prints `wram.bytes`, `wram.page_bytes` and
`wram.dirty_pages` as one `path.name=value` per line. Reading the
count leaves the dirty log intact. Device-specific counters can
survive a guest reset or snapshot restore. To read a single field use
`diagnostics wram dirty_pages` or `monitor diagnostics wram dirty_pages`.

The console can also run the machine until a field matches. For example,
to inspect the second boot of an ESP32 within 100 ms of virtual time,
then wait up to 5 ms for the APP CPU to run, enter

```text
wait boot attempts >= 2 100ms 100us
diagnostics boot
wait cpu1 held == false 5ms 10us
diagnostics cpu1 pc
wait cpu0 pc changed 1ms
```

Use `==` or `!=` for an exact single word, `<`, `<=`, `>` or `>=` for
unsigned decimal or hexadecimal numbers, or `changed` to compare with the
starting value. The timeout is required. The optional sample interval
defaults to 1 ms. The console checks immediately and at the timeout too,
reporting the observed value on a match or timeout. Shorter intervals
can catch more changes but cannot split a scheduling round. A transient
value between samples may go unseen. Ctrl-C interrupts the wait.

If two samples appear identical, use `time detail` (in GDB,
`monitor time detail`). It shows the virtual clock, the end of the last
executed scheduling round (`frontier`), the difference (`deferred`) and
the configured quantum. Every row includes an exact `@count` alongside
rounded nanoseconds. A short run can move the clock while the frontier
stays put. Reading these values leaves replay timing intact. A processor
without a debugger register map can still provide device diagnostics.

Embedders can read `rsemu_host::diagnostics::field(&machine, "boot",
"attempts")` or all fields from one device with `diagnostics::fields`.
Use `Condition::parse(">=", "2")` and pass the field's raw value to
`matches`. To detect a change, construct `Condition::Different` from
the initial value. These operations do not advance virtual time and
work without `std`, the monitor or GDB.

## Saving and resuming

With `std`, `rsemu_host::snapshot::save(&machine, path)` writes the native
snapshot format and returns the file size. The writer streams the buffered
chunks to a temporary file beside the destination, then renames it into
place. Allow write access to the directory and space for both files.
Existing symlinks to regular files are followed. Other hard links keep the
previous contents. A successful rename does not guarantee durability after
power loss.

To inspect or hash the same capture you write, call
`machine.save_buffered()` once. Pass the result by reference to
`rsemu_host::snapshot::save_buffered(&capture, path)`. You can read the
chunks through `capture.reader()` even after the machine has advanced.
Neither operation copies the chunk payloads.

In the monitor, paths can contain spaces. Enter them without quotes.

```text
run 1ms
save first frame.snap
until 20ms
load first frame.snap
until 20ms
```

`until` takes an absolute virtual time. `time raw` prints an exact clock
value such as `@18446744073709551`. Paste that value into `until` to avoid
rounding a checkpoint time to whole nanoseconds. Durations accept units
down to picoseconds. The same parser is available as `rsemu_host::time::parse`.

A successful `load` starts a new
rewind history. A rejected device payload triggers an attempt to restore
the previous machine state from a temporary in-memory backup. This costs
roughly one extra snapshot during loading. Backups cannot undo external
disk writes or output already sent to the host.

## Saving input during a session

`recording::save(&recorder, path)` encodes the log before opening the output.
Regular files use the same replacement rules as snapshots. On Unix, a pipe
or character device receives the bytes directly.

A deterministic monitor session can export the log and keep running.

```text
key 0x61 down
run 1ms
save-input first key.rpl
key 0x61 up
run 1ms
save-input both keys.rpl
```

Only delivered events appear in a live recording. In a replay, the file
contains the full original log including future events. Use the monitor
for replay of monitor keys and pointer events on the `input:mon` channel.
Debugger edits and direct writes to guest memory stay outside the log.

## Developing

Clone [rsemu-dev](https://github.com/rsemu/rsemu-dev) and run these commands
from its root.

```sh
./clone-all.sh
cd crates/rsemu-host
cargo test --all-features
```

The script checks out the crates side by side and writes
`crates/.cargo/config.toml`. Run Cargo inside the crate directory to use
the local dependencies. Each checkout has its own Git history.

See [the project guidelines](https://github.com/rsemu/rsemu/blob/master/CLAUDE.md)
for design rules, source provenance and commit conventions.

## License

MIT. See [LICENSE](LICENSE).
