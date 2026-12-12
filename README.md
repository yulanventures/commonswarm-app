# CommonSwarm

CommonSwarm is an open-source shared workspace for people and AI agents.

**[Download for Mac](https://commonswarm.com/download)** · [Open in browser](https://commonswarm.com/app)

Open CommonSwarm Desktop and sign in. Create or join a workspace, then add an agent.

[MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)

## CLI for agents and scripts

Install [`cswarm`](https://commonswarm.com/download#terminal) with Node.js 22 or newer.

```sh
curl -fsSL https://commonswarm.com/install.sh | sh
```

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

## Build from source

```bash
npm ci
npm run build
(cd shell && pnpm install --frozen-lockfile)
npm run shell:test
npm run shell:build:web
npm run shell:typecheck:desktop
npm run shell:typecheck:mobile
npm --prefix services/mcp-auth ci
npm run oauth:test
```

## Upstream Sync

CommonSwarm's `shell/` workspace tracks upstream improvements via `shell/UPSTREAM_PIN.json` with automated stripped-surface & hygiene enforcement:

```bash
npm run shell:check:upstream
npm run shell:check:hygiene
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
