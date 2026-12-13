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
