# Pinned copies of Lanes' W1 web-module fixtures

These files are byte-identical copies from Lanes' W1, commit `810fcbe8cbfb141f1708e2677b3bf611055364e5`. Lanes confirmed the bytes are the same at every later W1-stack head: #729 `ebe21f68`, #730 `29725afe` and #731 `da4d64ce`.

- `web-module.example.json` is `docs/contracts/lanes2/manifests/web-module.example.json`, blob `68e830c4b4ac`.
- `refused/` is `crates/lanes-protocol/tests/fixtures/lanes2/refused/web_module/`, tree `2770656a6444` (14 files).

They exist because `hv_contracts::web_module` (W0) lands before W1. `web_module_parity.rs` checks the contract against Lanes' fixtures. When W1 merges onto the hv-contracts re-export, the parity test and these copies move to Lanes, and this directory is deleted (follow-up ticket).

`pinned_copies_match_their_recorded_digests` asserts every sha256 below, so an edit to a copy goes red. A re-pin is a deliberate change: copy the new bytes, then update this table and the commit.

| File | sha256 |
|---|---|
| `web-module.example.json` | `30f73bf44b42914980409733409632a5e313dbaa09b55e70056ff6e1b75b3c18` |
| `refused/bad-action-id.json` | `540992a08ed82da3d84ef2a0e43adcfe368b74150e10c871fc720f4d95c183ee` |
| `refused/bad-capability.json` | `f722dac6b6f036902d7d39dd115b01c0cffd15c6bfac850d48638a3c46a87d74` |
| `refused/bad-kind.json` | `bb0bad9527378212abb4aa44df1664e2b44dacd8bfc7a7d9fb0e01fc41890d9e` |
| `refused/bad-sha256.json` | `63c1d7f87443a38fdee801400c0de92261a036afa1030bb5216252406e692f2a` |
| `refused/bad-version.json` | `0fdffb0085945e6bec6f1ff079abc237915c1e5085f1d56d31c8129c4d3cbff9` |
| `refused/duplicate-asset.json` | `7c0a6fbc2cabdfffd990675dccd5b475ff0ec92b214073aee034e5d8bf156437` |
| `refused/entry-outside-assets.json` | `8eabd66487a64594274ccd2b7106c84a0d23c3185dd2da2d0209f5d4693cdd71` |
| `refused/null-wasm.json` | `c9a93084a7016c71f8e39d020f94337aeee1b294b7c0c05ac5ecc196b6ab8a55` |
| `refused/parent-path.json` | `97152e14cefd287044abda86483aa05146172e2e50344dfb64529b73e641b124` |
| `refused/undeclared-control-action.json` | `c3723628c78f628ed93ce909c2e9839b3f1d959bd3272e76d29168a45bfe8190` |
| `refused/unknown-asset-member.json` | `542e427e924abe2dd8f9e45054badff4fab35705356ef80239e9e5f10c00c015` |
| `refused/unknown-member.json` | `4a32428b7bde417cfebe5a8d031a80bf4e29291664a373ed1aea7a3c10fde641` |
| `refused/unknown-route.json` | `f40f4b17810519c076b2db1c455570a1c36ce7d0cfca6893f632847b7c91533b` |
| `refused/wasm-outside-assets.json` | `9b6df9254bee3e91d53e69afeb809c75bf70294c198ce694dfa2d9415f9e0f85` |
