# rsemu-host

This crate is part of rsemu. The design rules — provenance (never read GPL
emulator source), crate shape, dependency policy, `no_std`, `unsafe`, type
conventions, concurrency, determinism, devices, testing and commit messages —
are rsemu's, and the canonical copy is
https://github.com/rsemu/rsemu/blob/master/CLAUDE.md. Read it before writing
code here; where this file and that one disagree, that one wins.

What differs in a split crate:

- There is no Cargo workspace. Sibling rsemu crates are crates.io
  dependencies (`version = "0.1"`). To work against local checkouts, use
  rsemu-dev's `gen-patch.py`, which writes a `[patch.crates-io]` into a
  `.cargo/config.toml` above the checkouts; never commit a `[patch]` or a
  `path =` dependency here.
- The dependency policy reads: the baseline build
  (`--no-default-features --features std`) reaches only `rsemu-*` crates, and
  every direct dependency is an `rsemu-*` crate or on CLAUDE.md's permitted
  list.
- The crate root (`src/lib.rs`) starts with path-preserving imports, so the
  code still says `crate::core::…`, `crate::dev::…`. They are transitional.
- Feature names are rsemu's. A feature of another rsemu crate that the code
  here names is declared here too and forwarded to that crate.
- A change that spans crates lands bottom-up: the dependency first, released,
  then its dependents.
