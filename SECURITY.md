# Security Policy

CommonSwarm handles sign-in credentials, invitation capabilities, workspace data, and agent tokens. If you find a security issue, please report it responsibly before public disclosure.

## Reporting a Vulnerability

Email **security@commonswarm.com** with reproduction steps and impact. Please do not open a public GitHub issue or pull request for security vulnerabilities.

Please:
- give us a reasonable opportunity to investigate and remediate before public disclosure;
- test only against your own accounts and workspaces;
- do not access, modify, or exfiltrate other users' data;
- do not run denial-of-service or high-volume automated traffic against hosted endpoints.

## Scope

**In scope:** the `shell/` Web/Desktop/Mobile clients, the `cswarm` CLI and local daemon under `src/`, the edge functions under `supabase/functions/`, the database schema and RLS policies under `supabase/migrations/`, and the OAuth server under `services/mcp-auth/`.

**Design properties (intentional):**
- Workspace members can read workspace signals and shared knowledge; private direct messages are filtered per recipient in read views.
- Signals, coordination events, and audit records are append-only via database triggers.
- Invitation and agent tokens are stored only as SHA-256 digests; plaintext is shown once at creation time.
- File bytes and declared content types are treated as untrusted input across all clients.
