# Third-Party Notices

CommonSwarm is an independent multi-user company harness built selectively on MIT-licensed UI and CLI source foundations from `pingdotgg/t3code` (pinned at commit `31d0c2fb51335ffd52a1d36fb2c1c6f3e4d404ea`, 2026-12-04).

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
