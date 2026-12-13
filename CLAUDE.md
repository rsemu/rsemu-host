# rsemu-host

This crate is part of rsemu. The design rules — provenance (never read GPL
emulator source), crate shape, dependency policy, `no_std`, `unsafe`, type
conventions, concurrency, determinism, devices, testing and commit messages —
are rsemu's, and the canonical copy is
https://github.com/rsemu/rsemu/blob/master/CLAUDE.md. Read it before writing
code here; where this file and that one disagree, that one wins.

What differs in a split crate:

- Each repository has its own Cargo manifest and release history. Use the
  version requirements in `Cargo.toml` when depending on sibling crates.
  For local development run `./clone-all.sh` in
  [rsemu-dev](https://github.com/rsemu/rsemu-dev), then run Cargo from
  `crates/rsemu-host/`. Keep local overrides in `crates/.cargo/config.toml`.
  Keep `[patch]` and local path dependencies out of crate commits.
  CI resolves the published packages from crates.io.
- The dependency policy reads: the baseline build
  (`--no-default-features --features std`) reaches only `rsemu-*` crates, and
  every direct dependency is an `rsemu-*` crate or on CLAUDE.md's permitted
  list.
- Import sibling APIs directly. Existing internal paths such as
  `crate::core` can refer to private aliases in `src/lib.rs`. Library
  code must stay independent of the `rsemu` frontend.
- Feature names are rsemu's. A feature of another rsemu crate that the code
  here names is declared here too and forwarded to that crate.
- A change that spans crates lands bottom-up: the dependency first, released,
  then its dependents.
