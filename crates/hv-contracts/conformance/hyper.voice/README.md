# hyper.voice: Hyper's voice rules as one table of cases

`cases.json` holds Hyper's voice rules, V1 to V7 in the head of
`apps/hyper-web/src/voice.mjs`, as cases that every voice host runs against its
own contract.
- The web runs it in `apps/hyper-web/test/voice-conformance.test.mjs`.
- The phone's voice host runs the same file.

The rules are therefore written once and read twice, not built twice (the
iPhone specification's round-1 fold, row A118).

## Format: `hypervibe.voice-conformance/1`
Each case:
1. Opens one voice session with `start`.
2. Feeds `steps` in order, one `event` each.

After the start and after each step, the host must meet two conditions:
- **Effects.** Its contract asks exactly `effects`, in order, each compared
  whole. Every effect is one of the contract's documented effects.
- **View.** Among the names in `fields`, the host's view carries exactly the
  fields that `view` carries, with the same values. A name in `fields` that is
  absent from `view` must be absent from the host's view.

The words in `view` (the dock's facts, the blocked line, "Input path not
qualified yet") are the design's and rocket-ux-mockup's words, which the
contract gives.

## Changing it
- A change to a rule changes `voice.mjs` and this table in the same member, and
  the web test reads it.
- The table is written by running the web contract over the case scripts, then
  read against V1 to V7 by hand before it is committed.
- hypervibe.integration reviews it, as the owner of hv-contracts.
