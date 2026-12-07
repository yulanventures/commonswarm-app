# Third-Party Notices

CommonSwarm is an independent multi-user company harness built selectively on MIT-licensed UI and CLI source foundations from `pingdotgg/t3code` (pinned at commit `1cf91f7c89ce7e3f444b3119dfeec6afc9f529b1`, 2026-12-07, `LICENSE` blob `55ee675bb1de9e580b69f3dd68684df2a4dffba7`).

**Non-Affiliation Notice:** CommonSwarm is an independent product and is not affiliated with, endorsed by, or maintained by T3 Tools, Inc. No T3 Tools, Inc. trademarks, logos, wordmarks, icons, domains, or visual trade dress are used in CommonSwarm.

---

## Upstream MIT License (`pingdotgg/t3code`)

MIT License

Copyright (c) 2026 T3 Tools Inc.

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

---

## Mirrored upstream files

Files under `apps/web/upstream/` are byte-for-byte copies of files from `pingdotgg/t3code` at the
pinned commit. `UPSTREAM_MIRROR.json` lists each one with its upstream blob id, and
`node scripts/upstream-mirror.mjs verify` checks them. They are distributed under the upstream MIT
License above.

The desktop update state machine (`apps/desktop/src/desktop-update-machine.ts`) and desktop update
action resolver (`apps/web/src/shell/app-version-updates.ts`) are adapted from the MIT-licensed
`apps/desktop/src/updates/updateMachine.ts` and `apps/web/src/components/desktopUpdate.logic.ts`
modules in `pingdotgg/t3code` at the pinned commit above. The macOS `hiddenInset` window chrome
traffic-light centering and zoom-sync logic (`apps/desktop/src/window-chrome.ts`) is adapted from
`apps/desktop/src/window/DesktopWindow.ts` in `pingdotgg/t3code` at the same pinned commit.

## Component sources and patterns

- **shadcn/ui** (MIT, Copyright (c) 2023 shadcn). The card parts in `apps/web/src/kit/card.tsx`
  follow the structure of the shadcn/ui card.
- **beUI** (MIT, Copyright (c) 2026 Saurabh Chauhan). The reserved error row in
  `apps/web/src/kit/input.tsx`, the interactive and selected card states in
  `apps/web/src/kit/card.tsx`, and the gliding selection marker in `apps/web/src/kit/nav.tsx`
  follow beUI patterns, rewritten here without its motion dependency.

Rare UI was reviewed and none of its code is used: its licence adds a restriction on
redistributing the components, which an MIT-licensed public repository cannot meet.

## Runtime dependencies added with the UI kit

| Package | Licence |
|---|---|
| `@base-ui/react` | MIT |
| `class-variance-authority` | Apache-2.0 |
| `tailwind-merge` | MIT |
| `tailwindcss`, `@tailwindcss/vite` | MIT |
| `lucide-react` | ISC |
| `effect` | MIT |
| `unified`, `remark-parse`, `remark-gfm`, `remark-rehype` | MIT |
| `hast-util-sanitize`, `hast-util-to-jsx-runtime` | MIT |
| `@fontsource-variable/outfit` (Outfit) | SIL Open Font License 1.1 |
| `@fontsource-variable/jetbrains-mono` (JetBrains Mono) | SIL Open Font License 1.1 |

## Post-Quantum Cryptography Dependencies

Shared post-quantum primitives (ML-KEM-768, ML-DSA-65, and X-Wing draft-11) pin exact MIT-licensed releases by Paul Miller (`https://paulmillr.com/noble/`) with lockfile SHA-512 integrity verification:

| Package | Version | License | Integrity (SHA-512) |
|---|---|---|---|
| `@noble/post-quantum` | `0.7.0` | MIT | `sha512-IH2tpuGV4vBMdpCCua2BN7EuUICtmGp6DlBMNBYAYcL6QQ7eHt85GjLyD7ZT6Qx/xgIPIMqsSLDGvYqOm8Vqag==` |
| `@noble/curves` | `2.3.0` | MIT | `sha512-v7cY+4oWYPQszRj6ZFGzTVL7uP2TaLo1xMhWHzYC5wj0ZhOXQ5x+sBre8rF3hi8cAoi0bh1qXoovoOkdFtvqEg==` |
| `@noble/hashes` | `2.3.0` | MIT | `sha512-oN+QwyX7VSHotibwubG3kpzbwKrfnyR6OOO+3Nk/53ADL7FmgHHz4TgrbaYKvvOw09u6QTx0oiH1cNCIOuN0CQ==` |
| `@noble/ciphers` | `2.3.0` | MIT | `sha512-Clu/xdfgVTf9o7ngLOURaxePwR0j8sjclKEtVij10/jGulwFsPWCvvRgG/XjUVf8Nei+jLG6uwyXzUTGY1DQrw==` |
