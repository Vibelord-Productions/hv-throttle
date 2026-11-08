# Account-identity fixture namespace (0.3.2-B)

Negative-control `/usages` body shapes for the identity join detector
(`tests/account_identity_join.rs`), following the provider corpus envelope
schema (`tests/fixtures/provider/README.md`). This namespace is disjoint from
the 0.3.2-A provider corpus and is NOT scanned by the compiled corpus gate;
the identity detector is its consumer.

The positive-identity arm reuses the corpus real-bytes capture
`tests/fixtures/provider/kimi/usages-2026-07-29.body.json` read-only. Every
body here is derived from an in-repo real capture, self-declared via
`derivation`; none is invented. Synthetic credential SHAPES (not provider
responses) used by the detector are built inline in the test and labeled
there.

| Fixture | Fidelity | Derivation |
|---|---|---|
| `kimi-usages-user-omitted.body.json` | reconstructed | subtractive: the corpus real-bytes 2026-07-29 `/usages` body with the whole `user` object removed; every remaining byte unchanged |
| `kimi-usages-user-id-empty.body.json` | reconstructed | the corpus real-bytes 2026-07-29 `/usages` body with the `userId` value replaced by `""` (the serde-default an omitted `userId` produces); every other byte unchanged |
| `kimi-200-error-envelope.body.json` | reconstructed | verbatim reuse of the REAL error body captured live from auth.kimi.com on 2026-07-29 (in-repo literal `INVALID_GRANT_BODY`, `crates/throttle-providers/src/oauth/kimi.rs`), standing in for a `/usages` HTTP-200 error envelope |

All three need an operator capture of the real `/usages` counterpart
(`needs_operator_capture: true`); they are never silently promoted.
