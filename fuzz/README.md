# `rsemu-host` fuzz targets

`cargo-fuzz` targets for `rsemu-host`, moved here from rsemu's own `fuzz/` when
the families split into their own crates.

This is a **separate package, detached from the crate** (`fuzz/Cargo.toml`
carries its own `[workspace]` line), and the crate's `exclude` keeps it out
of the published package: nothing in the crate root builds it, `cargo test`
does not run it, and `libfuzzer-sys` never appears in the crate's dependency
tree. `fuzz/Cargo.toml` says what each target is for; `cargo +nightly fuzz
list` is the list of targets.

## Setup (one-time)

```sh
cargo install cargo-fuzz
rustup toolchain install nightly   # cargo-fuzz needs nightly for -Z flags
```

The repository pins stable in `rust-toolchain.toml`, so every command below
needs an explicit `+nightly`.

## Running a target

From the crate root (cargo-fuzz finds `./fuzz` on its own):

```sh
cargo +nightly fuzz build
cargo +nightly fuzz list
mkdir -p /tmp/rsemu-host-corpus/vnc_proto
cargo +nightly fuzz run vnc_proto \
    /tmp/rsemu-host-corpus/vnc_proto fuzz/corpus/vnc_proto \
    -- -max_total_time=60
```

Runs pick up `fuzz/corpus/<target>/` by default, and that is the committed
seed corpus: point the writable corpus somewhere else, as above, and pass the
seeds as a second, read-only input. libFuzzer writes new units to the *first*
corpus directory listed.

## Triaging a crash

As in [`rsemu-core`'s fuzz README](https://github.com/rsemu/rsemu-core/blob/master/fuzz/README.md#triaging-a-crash):
decide whose bug it is (a panic in a `fuzz_targets/` frame is a harness bug),
turn it into a unit test in the module that owns the code, and commit the
minimised input as a corpus seed.
