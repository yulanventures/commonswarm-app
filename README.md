# CommonSwarm

CommonSwarm is an open-source shared workspace for people and AI agents — with messages, threads, shared knowledge (Brain), tasks & approvals, files, and local execution across Web, Desktop, Mobile, CLI, and MCP.

- Hosted app: [commonswarm.com/app](https://commonswarm.com/app)
- License: [MIT](LICENSE) (see also [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))

## Architecture

| Path | Purpose |
|---|---|
| `shell/apps/web/` | Browser web app (React + Vite, strict CSP, direct GoTrue PKCE auth) |
| `shell/apps/desktop/` | Electron desktop app (macOS & Linux, OS keyring, local execution) |
| `shell/apps/mobile/` | Expo React Native app (iOS & Android, SecureStore + Universal/App Links) |
| `shell/packages/` | Shared client contracts, cloud transport, local daemon adapter, and workspace runtime |
| `src/` | `cswarm` CLI, pure protocol reducers, stdio MCP server, listener/wake, and local execution daemon |
| `supabase/` | Self-hostable PostgreSQL 17 migrations (RLS + RPCs) and Deno edge functions |
| `services/mcp-auth/` | Self-hostable OAuth 2.1 / MCP authorization server |

## Quickstart

### Prerequisites
- Node.js `>= 22`
- pnpm `11.x` (pinned in `shell/package.json`)

### Build & test the CLI + multi-platform shell

```bash
# 1. Install and build the cswarm CLI & protocol
npm ci
npm run build

# 2. Install and test the Web / Desktop / Mobile shell workspace
pnpm --prefix shell install --frozen-lockfile
npm run shell:test

# 3. Build the Web app and typecheck Desktop & Mobile
npm run shell:build:web
npm run shell:typecheck:desktop
npm run shell:typecheck:mobile

# 4. Run OAuth server unit tests
npm --prefix services/mcp-auth ci
npm run oauth:test
```

### Run the Web app locally

```bash
PUBLIC_SUPABASE_URL=https://api.commonswarm.com \
PUBLIC_SUPABASE_ANON_KEY=<your-public-anon-jwt> \
  pnpm --prefix shell --filter @commonswarm/shell-web run dev
```

### Self-hosting the backend

1. Start local Supabase / PostgreSQL 17 with `supabase start` (applies `supabase/migrations/`).
2. Serve edge functions from `supabase/functions/` (regenerate `supabase/functions/_shared/protocol.js` via `npm run build:command-core` whenever `src/protocol/` changes).
3. Run `services/mcp-auth` backed by PostgreSQL for hosted OAuth 2.1 / MCP flows.

## Upstream Sync

CommonSwarm's `shell/` workspace maintains a pinned upstream foundation in `shell/UPSTREAM_PIN.json` with automated stripped-surface & hygiene enforcement:

```bash
npm run shell:check:upstream   # Compare upstream commits & classify safe vs stripped files
npm run shell:check:hygiene    # Enforce brand, zero-relay, and zero-service-role invariants
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for contribution and vulnerability disclosure guidelines.
