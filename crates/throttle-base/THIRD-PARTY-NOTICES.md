# Third-Party Notices

This file collects the license notices that apply to third-party code
distributed with the throttle codebase.

## Vendored third-party code

The `vendors/codex`, `vendors/opencode`, and `vendors/deepseek-harness` git
submodules retain their own licenses, which govern the code they contain:

- `vendors/codex` — https://github.com/openai/codex (Apache-2.0; pinned at
  tag `rust-v0.167.0`, commit `086ccc833bc9`)
- `vendors/opencode` — https://github.com/anomalyco/opencode (MIT; pinned at
  tag `v2.2.6`, commit `dc2ffcf8bf26`)
- `vendors/deepseek-harness` — https://github.com/deepseek-ai/deepseek-harness (MIT)

See the license files shipped inside each submodule. Code copied out of a
submodule into this repository must keep that submodule's license header and,
for Apache-2.0 code, its `NOTICE` text and a statement of modification.

## Anthropic reference wire formatting

The request-formatting behavior in `src/anthropic_wire_profile/request.rs`
derives from `@ex-machina/opencode-anthropic-auth@2.0.0-next.6`, source commit
`27e883afe139c1989bc1deb378fdba82f94dddf1`:
https://github.com/ex-machina-co/opencode-anthropic-auth

MIT License

Copyright (c) 2026 Ex Machina

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
