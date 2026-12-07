# hv-throttle

hv-throttle is Throttle classic carried forward by Hypervibe: a local proxy with
isolated native Claude and Codex subscription pools (package `throttle`,
`crates/throttle`).

Development of the successor happens in hv-inference. This repository will
merge into the Hypervibe monorepo.

## Contents

This is a private staging copy, extracted with history from the Hypervibe
monorepo at `92cd7041908dc0074d77290b33291a4f7a3a6887` (7 December 2026). It
holds `crates/throttle` and the in-repository crates it depends on by path:

| Crate | Role |
|---|---|
| `crates/throttle` | The Throttle classic proxy, CLI and daemon |
| `crates/throttle-base` | Shared Throttle primitives |
| `crates/throttle-providers` | Provider definitions |
| `crates/hv-sys` | Hypervibe system helpers (path dependency) |
| `crates/hv-contracts` | Hypervibe wire contracts (path dependency) |
| `crates/hv-inference` | The successor runtime, carried here only because `throttle` depends on it by path; it is developed in the Hypervibe monorepo |

The monorepo is the source of record. Changes are made there, not here.

## Build

```sh
cargo test --workspace --locked
```

The toolchain is pinned in `rust-toolchain.toml`.

## Licence

LICENSE-PENDING: MIT once public; until then all rights reserved.
