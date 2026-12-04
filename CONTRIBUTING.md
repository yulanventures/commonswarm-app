# Contributing to CommonSwarm

Thank you for contributing to CommonSwarm!

## Development Workflow

1. Install dependencies:
   ```bash
   npm ci
   (cd shell && pnpm install --frozen-lockfile)
   ```
2. Run verification before opening a pull request:
   ```bash
   npm run build
   npm run shell:test
   npm run shell:build:web
   npm run shell:typecheck:desktop
   npm run shell:typecheck:mobile
   ```
3. Keep `supabase/functions/_shared/protocol.js` generated via `npm run build:command-core` whenever `src/protocol/` changes; never hand-edit generated bundles.
4. Keep client configuration strictly public-anon-key only (never commit or reference `service_role` keys, private certificates, or credentials).

## Pulling Upstream Improvements

1. Run `npm run shell:check:upstream` to inspect new commits since `pinnedCommit` and separate safe candidates from stripped surfaces.
2. Adopt selected improvements while preserving CommonSwarm's auth, CSP, multi-account fencing, and local-daemon security boundaries.
3. Update `shell/UPSTREAM_PIN.json` and `THIRD_PARTY_NOTICES.md` when advancing the pin, and verify `npm run shell:check:hygiene` passes with zero violations.

## License

Contributions are licensed under the [MIT License](LICENSE).
