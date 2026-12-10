#!/usr/bin/env node
/**
 * Autonomous real-Electron + real-embedded-engine Desktop QA loop for CommonSwarm Desktop.
 *
 * Security & isolation invariants:
 * - Zero production backdoors: never weakens auth, CSP, IPC sender checks, or safeStorage in
 *   `shell/apps/desktop/src/`.
 * - Never modifies `/Applications/CommonSwarm.app` or `~/Library/Application Support/CommonSwarm`.
 * - Stages an isolated scratch `.app` bundle (default `/tmp/commonswarm-desktop-qa/CommonSwarm-QA.app`)
 *   by cloning the Electron runtime + pinned `Contents/Resources/engine/` from `--base-app`,
 *   swapping ONLY the freshly built `Contents/Resources/app.asar`, and inside-out ad-hoc signing
 *   so macOS launches it cleanly in < 2s without notarization or mutating engine manifest digests.
 * - `--mode local` (default): packs a scratch-only QA bootstrap entry into the scratch `app.asar`
 *   that invokes the unmodified production `launchElectronDesktop({ configOptions: { allowLoopbackHttp: true } })`
 *   and intercepts ONLY the three interactive macOS OS popups (`shell.openExternal`,
 *   `dialog.showMessageBox`, `dialog.showOpenDialog`) so the real Electron main process, real
 *   renderer, real IPC guards, real `safeStorage` (`--use-mock-keychain`), real embedded T3 engine,
 *   and real broker run end-to-end against a loopback CommonSwarm server with zero human clicks.
 * - `--mode live --profile-dir <dir>`: swaps in the 100% unmodified, `afterPack`-audited production
 *   `app.asar`, connects to real CommonSwarm (`--api-url`) with `--user-data-dir <dir> --use-mock-keychain`
 *   so a dedicated QA account signs in once and persists across every local rebuild.
 */
import { execFileSync, spawn } from "node:child_process";
import { createHash, createPrivateKey, generateKeyPairSync, randomUUID, sign as cryptoSign } from "node:crypto";
import { existsSync } from "node:fs";
import { cp, lstat, mkdir, mkdtemp, readFile, realpath, rm, stat, writeFile } from "node:fs/promises";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { WebSocketServer } from "ws";
import { adhocSignAndVerifyMacAppBundle } from "./adhoc-sign.mjs";
import { packDirectoryToAsar, parseAsarBuffer } from "./asar-util.mjs";
import { assembleUnsignedDesktopPackage } from "./package-unsigned.mjs";
import { stageBundledEngineArtifact } from "./stage-engine.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DESKTOP_ROOT = resolve(SCRIPT_DIR, "..");
const SHELL_ROOT = resolve(DESKTOP_ROOT, "../..");
const DEFAULT_BASE_APP = "/Applications/CommonSwarm.app";
const DEFAULT_APP_CACHE_DIR = "/tmp/commonswarm-desktop-qa";
const DEFAULT_LIVE_API_URL = "https://api.commonswarm.com";
const DEFAULT_LIVE_MCP_ORIGIN = "https://mcp.commonswarm.com";
const RELAY_TICKET_ISSUER = "commonswarm-edge";
const RELAY_TICKET_AUDIENCE = "commonswarm-host-relay";

const QA_LOCAL_BOOTSTRAP_SOURCE = `import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Strictly scratch-only local QA launcher: delegates to unmodified production launchElectronDesktop()
// with allowLoopbackHttp and intercepts only OS-level macOS popups (browser/messageBox/openDialog).
process.env.CS_DESKTOP_NO_AUTO_LAUNCH = "1";
process.env.CS_DESKTOP_LOADED_VIA_WRAPPER = "1";

const req = createRequire(import.meta.url);
const realElectron = req("electron");
if (realElectron?.protocol?.registerSchemesAsPrivileged) {
  realElectron.protocol.registerSchemesAsPrivileged([
    {
      scheme: "app",
      privileges: {
        standard: true,
        secure: true,
        supportFetchAPI: true,
        corsEnabled: true,
      },
    },
  ]);
}

const loopbackOrigin = (() => {
  try {
    return new URL(process.env.PUBLIC_SUPABASE_URL || "").origin;
  } catch {
    return "";
  }
})();

const wrappedElectron = {
  ...realElectron,
  app: realElectron.app,
  BrowserWindow: realElectron.BrowserWindow,
  WebContentsView: realElectron.WebContentsView,
  ipcMain: realElectron.ipcMain,
  safeStorage: realElectron.safeStorage,
  session: realElectron.session,
  clipboard: realElectron.clipboard,
  autoUpdater: realElectron.autoUpdater,
  Menu: realElectron.Menu,
  protocol: realElectron.protocol,
  shell: {
    ...realElectron.shell,
    async openExternal(rawUrl) {
      let parsed;
      try {
        parsed = new URL(rawUrl);
      } catch {
        throw new Error("Invalid external URL");
      }
      if (parsed.origin === loopbackOrigin && parsed.pathname === "/auth/v1/authorize") {
        process.stdout.write("[QA_HOOK] openExternal loopback OAuth authorize\\n");
        const res = await fetch(parsed.toString(), { redirect: "follow" });
        if (!res.ok) {
          throw new Error("Loopback OAuth authorize callback returned HTTP " + res.status);
        }
        return;
      }
      process.stdout.write("[QA_HOOK] openExternal blocked non-loopback origin: " + parsed.origin + "\\n");
    },
  },
  dialog: {
    ...realElectron.dialog,
    async showMessageBox(opts) {
      const title = typeof opts?.title === "string" ? opts.title : "";
      const message = typeof opts?.message === "string" ? opts.message : "";
      const buttons = Array.isArray(opts?.buttons) ? opts.buttons : [];
      process.stdout.write("[QA_HOOK] showMessageBox title=" + JSON.stringify(title) + " buttons=" + JSON.stringify(buttons) + "\\n");
      // Local host confirmation dialogs use buttons: ["Cancel", confirmButtonLabel] (response 1 confirms).
      if (buttons.length >= 2 && buttons[0] === "Cancel") {
        return { response: 1, checkboxChecked: false };
      }
      return { response: typeof opts?.defaultId === "number" ? opts.defaultId : 0, checkboxChecked: false };
    },
    async showOpenDialog() {
      const qaProjectDir = process.env.CS_QA_PROJECT_DIR || "";
      const fallbackWorkspace = resolve(realElectron.app.getPath("userData"), "host/Workspace");
      const chosen = qaProjectDir === "__HOST_WORKSPACE__" ? fallbackWorkspace : (qaProjectDir || fallbackWorkspace);
      process.stdout.write("[QA_HOOK] showOpenDialog -> " + chosen + "\\n");
      return { canceled: false, filePaths: [chosen] };
    },
  },
};

const { launchElectronDesktop } = await import("./dist/electron-entry.js");
launchElectronDesktop({
  configOptions: { allowLoopbackHttp: true },
  loadElectron: async () => wrappedElectron,
}).catch((err) => {
  const msg = err instanceof Error ? err.stack || err.message : String(err);
  process.stderr.write("CommonSwarm Desktop QA local launch failed: " + msg + "\\n");
  realElectron?.app?.exit?.(1);
  process.exitCode = 1;
});
`;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b/g;
const BEARER_RE = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi;
const SECRET_KV_RE = /("(?:access_token|refresh_token|accessToken|refreshToken|privateKeyJwk|ownerAuthToken|bridgeAuthToken|launch_auth_token|apikey|authorization)"\s*:\s*)"[^"]*"/gi;

export function scrubSecrets(value) {
  const text = typeof value === "string" ? value : String(value ?? "");
  return text
    .replace(JWT_RE, "[REDACTED_JWT]")
    .replace(BEARER_RE, "$1[REDACTED_TOKEN]")
    .replace(SECRET_KV_RE, '$1"[REDACTED]"');
}

export function createDummyAnonJwt(ref = "commonswarm-qa") {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ role: "anon", ref })).toString("base64url");
  return `${header}.${payload}.qa_dummy_signature`;
}

export function parseCliArgs(argv = process.argv.slice(2)) {
  const opts = {
    mode: "local",
    skipBuild: false,
    typecheck: false,
    cleanCache: false,
    outDir: null,
    appCacheDir: DEFAULT_APP_CACHE_DIR,
    baseApp: DEFAULT_BASE_APP,
    engineDir: null,
    profileDir: null,
    apiUrl: null,
    mcpOrigin: null,
    anonKey: null,
    keepOpenMs: 0,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--mode") {
      opts.mode = next();
    } else if (arg.startsWith("--mode=")) {
      opts.mode = arg.slice("--mode=".length);
    } else if (arg === "--skip-build") {
      opts.skipBuild = true;
    } else if (arg === "--typecheck") {
      opts.typecheck = true;
    } else if (arg === "--clean-cache") {
      opts.cleanCache = true;
    } else if (arg === "--out") {
      opts.outDir = next();
    } else if (arg.startsWith("--out=")) {
      opts.outDir = arg.slice("--out=".length);
    } else if (arg === "--app-cache-dir") {
      opts.appCacheDir = next();
    } else if (arg.startsWith("--app-cache-dir=")) {
      opts.appCacheDir = arg.slice("--app-cache-dir=".length);
    } else if (arg === "--base-app") {
      opts.baseApp = next();
    } else if (arg.startsWith("--base-app=")) {
      opts.baseApp = arg.slice("--base-app=".length);
    } else if (arg === "--engine-dir") {
      opts.engineDir = next();
    } else if (arg.startsWith("--engine-dir=")) {
      opts.engineDir = arg.slice("--engine-dir=".length);
    } else if (arg === "--profile-dir") {
      opts.profileDir = next();
    } else if (arg.startsWith("--profile-dir=")) {
      opts.profileDir = arg.slice("--profile-dir=".length);
    } else if (arg === "--api-url") {
      opts.apiUrl = next();
    } else if (arg.startsWith("--api-url=")) {
      opts.apiUrl = arg.slice("--api-url=".length);
    } else if (arg === "--mcp-origin") {
      opts.mcpOrigin = next();
    } else if (arg.startsWith("--mcp-origin=")) {
      opts.mcpOrigin = arg.slice("--mcp-origin=".length);
    } else if (arg === "--anon-key") {
      opts.anonKey = next();
    } else if (arg.startsWith("--anon-key=")) {
      opts.anonKey = arg.slice("--anon-key=".length);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (opts.mode !== "local" && opts.mode !== "live") {
    throw new Error(`Invalid --mode "${opts.mode}". Expected "local" or "live".`);
  }
  if (opts.mode === "live" && !opts.profileDir) {
    throw new Error("--mode live requires --profile-dir <dir> so QA credentials stay isolated from ~/Library/Application Support/CommonSwarm.");
  }
  return opts;
}

function printUsage() {
  console.log(`Usage: node shell/apps/desktop/scripts/qa-desktop-loop.mjs [options]

Options:
  --mode <local|live>      QA mode (default: local)
  --skip-build             Reuse existing built desktop dist/ + web-dist/ (skip vite + tsc + esbuild)
  --typecheck              Run full stock-web TypeScript check during web build (slower, ~60s)
  --clean-cache            Force fresh clone of base Electron .app bundle
  --out <dir>              Directory for screenshots and report.json
  --app-cache-dir <dir>    Scratch directory for CommonSwarm-QA.app (default: ${DEFAULT_APP_CACHE_DIR})
  --base-app <path>        Base .app bundle to clone Electron runtime + engine from (default: ${DEFAULT_BASE_APP})
  --engine-dir <path>      Optional pinned engine directory to stage into Contents/Resources/engine
  --profile-dir <dir>      Isolated Electron --user-data-dir (required for --mode live, optional for --mode local)
  --api-url <url>          Cloud API origin for --mode live (default: ${DEFAULT_LIVE_API_URL})
  --mcp-origin <url>       MCP origin for --mode live (default: ${DEFAULT_LIVE_MCP_ORIGIN})
  --anon-key <jwt>         Public role=anon JWT for --mode live (falls back to env or --base-app public-config.json)
  -h, --help               Show this help`);
}

function assertNotSystemProfilePath(dirPath) {
  const resolved = resolve(dirPath);
  const forbiddenRoot = resolve(homedir(), "Library/Application Support/CommonSwarm");
  if (resolved === forbiddenRoot || resolved.startsWith(`${forbiddenRoot}/`)) {
    throw new Error(`Refusing to touch user's live CommonSwarm profile directory: ${resolved}`);
  }
  const forbiddenApp = resolve("/Applications/CommonSwarm.app");
  if (resolved === forbiddenApp || resolved.startsWith(`${forbiddenApp}/`)) {
    throw new Error(`Refusing to modify installed /Applications/CommonSwarm.app: ${resolved}`);
  }
}

async function getFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createNetServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolvePort(port));
    });
  });
}

function generateRelayTicketSigningKey(kid = `qa-relay-${randomUUID().slice(0, 8)}`) {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = pair.publicKey.export({ format: "jwk" });
  return {
    kid,
    privateKeyJwk: pair.privateKey.export({ format: "jwk" }),
    publicJwk: {
      kid,
      kty: "EC",
      crv: "P-256",
      alg: "ES256",
      use: "sig",
      x: pub.x,
      y: pub.y,
    },
  };
}

function signRelayTicketJwt(claims, signingKey) {
  const headerB64 = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT", kid: signingKey.kid }), "utf8").toString("base64url");
  const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const signingInput = `${headerB64}.${payloadB64}`;
  const privKey = createPrivateKey({ key: signingKey.privateKeyJwk, format: "jwk" });
  const sig = cryptoSign("sha256", Buffer.from(signingInput, "utf8"), { key: privKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
  return `${signingInput}.${sig}`;
}

function computeEngineThreadIdSha256(engineEnvId, engineThreadId) {
  return createHash("sha256").update(`${engineEnvId}:${engineThreadId}`).digest("hex");
}

function createSignedUserJwt(userId, sessionId) {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const p = Buffer.from(
    JSON.stringify({
      aud: "authenticated",
      role: "authenticated",
      sub: userId,
      session_id: sessionId,
      iat: now,
      exp: now + 3600,
    }),
  ).toString("base64url");
  return `${h}.${p}.qa_user_sig`;
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

/**
 * Realistic loopback CommonSwarm cloud server implementing GoTrue OAuth PKCE, PostgREST `swarm_read`
 * views/RPCs, `/functions/v1/read`, `/functions/v1/command`, `/functions/v1/relay-auth` + JWKS,
 * and Phoenix V1 Realtime WebSocket.
 */
export async function startLocalCloudServer() {
  const userId = "10000000-0000-4000-8000-000000000001";
  const peerUserId = "10000000-0000-4000-8000-000000000002";
  const orgId = "20000000-0000-4000-8000-000000000001";
  const workspaceId = "30000000-0000-4000-8000-000000000001";
  const generalChannelId = "40000000-0000-4000-8000-000000000001";
  const designChannelId = "40000000-0000-4000-8000-000000000002";
  const dmConversationId = "50000000-0000-4000-8000-000000000001";
  const seedAgentId = "60000000-0000-4000-8000-000000000001";
  const fileId1 = "70000000-0000-4000-8000-000000000001";
  const memoryId1 = "80000000-0000-4000-8000-000000000001";
  const todoId1 = "90000000-0000-4000-8000-000000000001";

  const relaySigningKey = generateRelayTicketSigningKey();
  const anonKey = createDummyAnonJwt("commonswarm-qa-loopback");
  const nowIso = () => new Date().toISOString();

  const state = {
    userId,
    workspaceId,
    generalChannelId,
    dmConversationId,
    anonKey,
    workspaceName: "QA Workspace",
    oauthCodes: new Map(),
    refreshSeq: 0,
    requests: [],
    devices: [],
    controlKeys: [],
    bindings: [],
    agents: [
      {
        principal_id: seedAgentId,
        workspace_id: workspaceId,
        name: "Atlas",
        owner_user_id: userId,
        transport: "hosted_mcp",
        turn_only: false,
        model: "claude-sonnet",
        revoked_at: null,
        created_at: "2026-12-01T10:00:00Z",
      },
    ],
    members: [
      {
        user_id: userId,
        workspace_id: workspaceId,
        display_name: "QA Owner",
        email: "qa-owner@commonswarm.local",
        role: "owner",
        revoked_at: null,
      },
      {
        user_id: peerUserId,
        workspace_id: workspaceId,
        display_name: "Alex Reviewer",
        email: "alex@commonswarm.local",
        role: "member",
        revoked_at: null,
      },
    ],
    channels: [
      {
        channel_id: generalChannelId,
        conversation_id: generalChannelId,
        workspace_id: workspaceId,
        slug: "general",
        name: "general",
        kind: "general",
        is_private: false,
        archived_at: null,
        joined: true,
        unread_count: 0,
        mention_count: 0,
        last_message_at: "2026-12-08T18:00:00Z",
      },
      {
        channel_id: designChannelId,
        conversation_id: designChannelId,
        workspace_id: workspaceId,
        slug: "desktop-qa",
        name: "desktop-qa",
        kind: "channel",
        is_private: false,
        archived_at: null,
        joined: true,
        unread_count: 0,
        mention_count: 0,
        last_message_at: "2026-12-08T17:30:00Z",
      },
    ],
    conversations: [
      {
        conversation_id: dmConversationId,
        kind: "dm",
        channel_id: null,
        slug: null,
        archived_at: null,
        joined: true,
        members: [
          { kind: "user", id: userId, name: "QA Owner", left_at: null },
          { kind: "user", id: peerUserId, name: "Alex Reviewer", left_at: null },
        ],
        unread_count: 0,
        mention_count: 0,
        last_message_at: "2026-12-08T18:05:00Z",
      },
    ],
    messagesByConversation: new Map([
      [
        generalChannelId,
        [
          {
            id: "a0000000-0000-4000-8000-000000000001",
            workspace_id: workspaceId,
            from: peerUserId,
            from_kind: "user",
            kind: "note",
            body: "Welcome to the local QA workspace. Check release-checklist before shipping.",
            created_at: "2026-12-08T18:00:00Z",
            thread_root_id: null,
            attachments: [],
            recipients: [],
            mentions: [],
          },
        ],
      ],
      [
        designChannelId,
        [
          {
            id: "a0000000-0000-4000-8000-000000000002",
            workspace_id: workspaceId,
            from: seedAgentId,
            from_kind: "agent",
            kind: "note",
            body: "Desktop QA loop active and ready.",
            created_at: "2026-12-08T17:30:00Z",
            thread_root_id: null,
            attachments: [],
            recipients: [],
            mentions: [],
          },
        ],
      ],
      [
        dmConversationId,
        [
          {
            id: "a0000000-0000-4000-8000-000000000003",
            workspace_id: workspaceId,
            from: peerUserId,
            from_kind: "user",
            kind: "note",
            body: "Direct message thread rendered cleanly in Desktop QA.",
            created_at: "2026-12-08T18:05:00Z",
            thread_root_id: null,
            attachments: [],
            recipients: [],
            mentions: [],
          },
        ],
      ],
    ]),
    files: [
      {
        file_id: fileId1,
        workspace_id: workspaceId,
        channel_id: null,
        name: "qa-architecture.md",
        content_type: "text/markdown",
        size_bytes: 1024,
        sha256: "a".repeat(64),
        current_version: 1,
        created_at: "2026-12-08T12:00:00Z",
        committed_at: "2026-12-08T12:00:00Z",
        tombstoned_at: null,
      },
      {
        file_id: "70000000-0000-4000-8000-000000000002",
        workspace_id: workspaceId,
        channel_id: null,
        name: "brain/release-checklist.md",
        content_type: "text/markdown",
        size_bytes: 256,
        sha256: "b".repeat(64),
        current_version: 1,
        created_at: "2026-12-08T12:05:00Z",
        committed_at: "2026-12-08T12:05:00Z",
        tombstoned_at: null,
      },
    ],
    memories: [
      {
        memory_id: memoryId1,
        workspace_id: workspaceId,
        channel_id: null,
        topic: "release-checklist",
        title: "Release Checklist",
        summary: "Verify Desktop layout, local host onboarding, and sidebar thread navigation.",
        body: "# Release Checklist\n\nVerify Desktop layout, local host onboarding, and sidebar thread navigation.",
        updated_at: "2026-12-08T12:00:00Z",
        created_at: "2026-12-08T12:00:00Z",
      },
    ],
    todos: [
      {
        todo_id: todoId1,
        version: 1,
        kind: "task",
        title: "Verify Desktop QA harness",
        state: "open",
        origin_placement: "channel",
        origin_channel_id: generalChannelId,
        gate: { kind: "none", clear: true },
      },
    ],
  };

  function makeSessionPayload() {
    state.refreshSeq += 1;
    const sessionId = `qa-sess-${state.refreshSeq}`;
    const expiresIn = 3600;
    const expiresAt = Math.floor(Date.now() / 1000) + expiresIn;
    return {
      access_token: createSignedUserJwt(userId, sessionId),
      refresh_token: `qa-refresh-${state.refreshSeq}`,
      token_type: "bearer",
      expires_in: expiresIn,
      expires_at: expiresAt,
      user: {
        id: userId,
        email: "qa-owner@commonswarm.local",
        user_metadata: { full_name: "QA Owner" },
      },
    };
  }

  const sendJson = (res, status, data) => {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    });
    res.end(body);
  };

  const server = createHttpServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const method = (req.method ?? "GET").toUpperCase();
    const pathname = reqUrl.pathname;
    state.requests.push({ method, pathname, at: Date.now() });

    try {
      // 1. GoTrue OAuth PKCE & session endpoints
      if (method === "GET" && pathname === "/auth/v1/authorize") {
        const rawRedirectTo = reqUrl.searchParams.get("redirect_to");
        if (!rawRedirectTo) return sendJson(res, 400, { error: "missing_redirect_to" });
        const redirectTarget = new URL(rawRedirectTo);
        const code = `qa-pkce-${randomUUID()}`;
        state.oauthCodes.set(code, {
          codeChallenge: reqUrl.searchParams.get("code_challenge") ?? "",
          createdAt: Date.now(),
        });
        redirectTarget.searchParams.set("code", code);
        res.writeHead(302, { location: redirectTarget.toString() });
        res.end();
        return;
      }

      if (method === "POST" && pathname === "/auth/v1/token") {
        const grantType = reqUrl.searchParams.get("grant_type");
        const body = await readJsonBody(req);
        if (grantType === "pkce") {
          const code = typeof body.auth_code === "string" ? body.auth_code : "";
          const entry = state.oauthCodes.get(code);
          if (!entry) {
            return sendJson(res, 400, { error: "invalid_grant", error_description: "Unknown PKCE auth_code." });
          }
          state.oauthCodes.delete(code);
          return sendJson(res, 200, makeSessionPayload());
        }
        if (grantType === "refresh_token") {
          return sendJson(res, 200, makeSessionPayload());
        }
        return sendJson(res, 400, { error: "unsupported_grant_type" });
      }

      if (method === "GET" && pathname === "/auth/v1/user") {
        return sendJson(res, 200, {
          id: userId,
          email: "qa-owner@commonswarm.local",
          user_metadata: { full_name: "QA Owner" },
        });
      }

      if (method === "POST" && pathname === "/auth/v1/logout") {
        res.writeHead(204);
        res.end();
        return;
      }

      // 2. Relay-Auth JWKS & Producer/Owner Tickets
      if (method === "GET" && (pathname === "/functions/v1/relay-auth/.well-known/jwks.json" || pathname.endsWith("/jwks.json"))) {
        return sendJson(res, 200, { keys: [relaySigningKey.publicJwk] });
      }

      if (method === "POST" && pathname === "/functions/v1/relay-auth/host") {
        const device = state.devices[0];
        if (!device) return sendJson(res, 404, { error: "device_not_found" });
        const now = Math.floor(Date.now() / 1000);
        const ticket = signRelayTicketJwt(
          {
            iss: RELAY_TICKET_ISSUER,
            aud: RELAY_TICKET_AUDIENCE,
            role: "producer",
            lane: "owner",
            iat: now,
            exp: now + 60,
            jti: randomUUID(),
            owner_user_id: userId,
            device_id: device.device_id,
            device_generation: device.device_generation,
            control_key_epoch: 1,
            active_control_key_ids: state.controlKeys.map((k) => k.key_id),
            bindings: state.bindings
              .filter((b) => typeof b.engine_thread_id === "string" && b.engine_thread_id.length > 0 && !b.revoked_at)
              .map((b) => ({
                binding_id: b.binding_id,
                binding_epoch: b.binding_epoch,
                workspace_id: b.primary_workspace_id,
                principal_id: b.principal_id,
                engine_thread_id_sha256: computeEngineThreadIdSha256(b.engine_env_id || "local", b.engine_thread_id),
              })),
          },
          relaySigningKey,
        );
        return sendJson(res, 200, { ticket, lane: "owner" });
      }

      if (method === "POST" && pathname === "/functions/v1/relay-auth") {
        const body = await readJsonBody(req);
        const device = state.devices[0];
        const now = Math.floor(Date.now() / 1000);
        const lane = body.lane === "workspace_status" ? "workspace_status" : "owner";
        const ticket = signRelayTicketJwt(
          {
            iss: RELAY_TICKET_ISSUER,
            aud: RELAY_TICKET_AUDIENCE,
            role: "viewer",
            lane,
            iat: now,
            exp: now + 60,
            jti: randomUUID(),
            owner_user_id: userId,
            workspace_id: body.workspace_id ?? workspaceId,
            device_id: body.device_id ?? device?.device_id ?? randomUUID(),
            device_generation: device?.device_generation ?? 1,
            ...(body.binding_id ? { binding_id: body.binding_id } : {}),
          },
          relaySigningKey,
        );
        return sendJson(res, 200, {
          ticket,
          lane,
          workspace_id: body.workspace_id ?? workspaceId,
          ...(body.binding_id ? { binding_id: body.binding_id } : {}),
          ...(body.device_id ? { device_id: body.device_id } : {}),
        });
      }

      // 3. PostgREST `swarm_read` Views
      if (method === "GET" && pathname.startsWith("/rest/v1/")) {
        const table = pathname.slice("/rest/v1/".length);
        if (table === "workspaces") {
          return sendJson(res, 200, [
            {
              workspace_id: workspaceId,
              name: state.workspaceName,
              role: "owner",
              archived_at: null,
              org_id: orgId,
              org_display_name: state.workspaceName,
            },
          ]);
        }
        if (table === "channels") {
          return sendJson(res, 200, state.channels);
        }
        if (table === "channel_members") {
          return sendJson(res, 200, []);
        }
        if (table === "member_profiles") {
          return sendJson(res, 200, state.members);
        }
        if (table === "agent_principals" || table === "account_agents") {
          const principalEq = reqUrl.searchParams.get("principal_id");
          const ownerEq = reqUrl.searchParams.get("owner_user_id");
          let rows = state.agents;
          if (principalEq?.startsWith("eq.")) {
            const pid = principalEq.slice(3).toLowerCase();
            rows = rows.filter((a) => a.principal_id.toLowerCase() === pid);
          }
          if (ownerEq?.startsWith("eq.")) {
            const oid = ownerEq.slice(3).toLowerCase();
            rows = rows.filter((a) => a.owner_user_id.toLowerCase() === oid);
          }
          return sendJson(res, 200, rows);
        }
        if (table === "files") {
          return sendJson(res, 200, state.files);
        }
        if (table === "signal_reactions") {
          return sendJson(res, 200, []);
        }
        return sendJson(res, 200, []);
      }

      // 4. PostgREST `swarm_read` RPCs
      if (method === "POST" && pathname.startsWith("/rest/v1/rpc/")) {
        const rpc = pathname.slice("/rest/v1/rpc/".length);
        const body = await readJsonBody(req);
        if (rpc === "my_owner_control_keys") {
          return sendJson(res, 200, { keys: state.controlKeys });
        }
        if (rpc === "my_host_devices") {
          return sendJson(res, 200, { devices: state.devices });
        }
        if (rpc === "my_agent_thread_bindings") {
          return sendJson(res, 200, { bindings: state.bindings });
        }
        if (rpc === "home_overview") {
          return sendJson(res, 200, {
            viewer_user_id: userId,
            generated_at: nowIso(),
            workspaces: [
              {
                workspace_id: workspaceId,
                name: state.workspaceName,
                role: "owner",
                last_seen_at: null,
                new_messages: 0,
                content: null,
                people: [
                  {
                    user_id: userId,
                    display_name: "QA Owner",
                    role: "owner",
                    is_viewer: true,
                    agents: state.agents
                      .filter((a) => !a.revoked_at)
                      .map((a) => ({
                        principal_id: a.principal_id,
                        name: a.name,
                        queue: null,
                        status: {
                          work: "idle",
                          facts: {
                            transport: a.transport,
                            turn_only: false,
                            connection: "live",
                            last_activity_at: nowIso(),
                            messages_waiting_since: null,
                            messages_waiting_count: 0,
                            doing: null,
                            working_on: null,
                          },
                        },
                      })),
                  },
                ],
                needs_you: { asks: [], assigned: [], waiting: [] },
              },
            ],
          });
        }
        if (rpc === "decision_queue" || rpc === "decision_queue_page") {
          return sendJson(res, 200, {
            workspace_id: workspaceId,
            generated_at: nowIso(),
            total: 0,
            truncated: false,
            asks: [],
          });
        }
        if (rpc === "waiting_todos_page") {
          return sendJson(res, 200, {
            workspace_id: workspaceId,
            generated_at: nowIso(),
            total: 0,
            truncated: false,
            todos: [],
          });
        }
        if (rpc === "ask_choices") {
          return sendJson(res, 200, []);
        }
        if (rpc === "memory_search") {
          return sendJson(res, 200, {
            workspace_id: workspaceId,
            untrusted_content: true,
            memories: state.memories,
          });
        }
        if (rpc === "memory_get") {
          const id = String(body.p_memory_id ?? "").toLowerCase();
          const mem = state.memories.find((m) => m.memory_id.toLowerCase() === id) ?? state.memories[0] ?? null;
          return sendJson(res, 200, mem);
        }
        if (rpc === "agent_removal_scope") {
          return sendJson(res, 200, "workspace");
        }
        return sendJson(res, 200, {});
      }

      // 5. Edge `/functions/v1/read`
      if (method === "POST" && pathname === "/functions/v1/read") {
        const body = await readJsonBody(req);
        const resource = body.resource;
        if (resource === "conversations") {
          return sendJson(res, 200, {
            conversations: [
              ...state.channels.map((ch) => ({
                conversation_id: ch.conversation_id,
                kind: ch.kind,
                channel_id: ch.kind === "general" ? null : ch.channel_id,
                slug: ch.slug,
                archived_at: ch.archived_at,
                joined: ch.joined,
                members: [],
                unread_count: ch.unread_count,
                mention_count: ch.mention_count,
                last_message_at: ch.last_message_at,
              })),
              ...state.conversations,
            ],
          });
        }
        if (resource === "conversation_history") {
          const convId = String(body.conversation_id ?? generalChannelId);
          const messages = state.messagesByConversation.get(convId) ?? [];
          const first = messages[0] ?? null;
          const last = messages.at(-1) ?? null;
          return sendJson(res, 200, {
            conversation: { conversation_id: convId },
            messages,
            has_more: false,
            next_before: first ? { created_at: first.created_at, id: first.id } : null,
            next_after: last ? { created_at: last.created_at, id: last.id } : null,
          });
        }
        if (resource === "household") {
          return sendJson(res, 200, { todos: state.todos });
        }
        if (resource === "human_invitations") {
          return sendJson(res, 200, { invitations: [] });
        }
        if (resource === "memory_search") {
          return sendJson(res, 200, { workspace_id: workspaceId, untrusted_content: true, memories: state.memories });
        }
        return sendJson(res, 200, {});
      }

      // 6. Edge `/functions/v1/command`
      if (method === "POST" && pathname === "/functions/v1/command") {
        const body = await readJsonBody(req);
        const cmd = body.command && typeof body.command === "object" ? body.command : {};
        const kind = cmd.kind;

        if (kind === "enroll_host_device") {
          const device = {
            ...cmd,
            owner_user_id: userId,
            enrolled_at: nowIso(),
            revoked_at: null,
          };
          const idx = state.devices.findIndex((d) => d.device_id === device.device_id);
          if (idx >= 0) state.devices[idx] = device;
          else state.devices.push(device);
          return sendJson(res, 200, { status: "accepted", device });
        }
        if (kind === "register_owner_control_key") {
          const key = {
            ...cmd,
            user_id: userId,
            created_at: nowIso(),
            revoked_at: null,
          };
          const idx = state.controlKeys.findIndex((k) => k.key_id === key.key_id);
          if (idx >= 0) state.controlKeys[idx] = key;
          else state.controlKeys.push(key);
          return sendJson(res, 200, { status: "accepted", key });
        }
        if (kind === "create_agent_principal") {
          const principalId = randomUUID();
          const agent = {
            principal_id: principalId,
            workspace_id: body.workspace_id ?? workspaceId,
            name: typeof cmd.name === "string" && cmd.name.trim() ? cmd.name.trim() : "QA Local Agent",
            owner_user_id: userId,
            transport: "local",
            turn_only: false,
            model: null,
            revoked_at: null,
            created_at: nowIso(),
          };
          state.agents.push(agent);
          return sendJson(res, 200, { status: "accepted", principal: agent });
        }
        if (kind === "bind_agent_thread") {
          const binding = {
            ...cmd,
            owner_user_id: userId,
            primary_workspace_id: cmd.primary_workspace_id ?? body.workspace_id ?? workspaceId,
            binding_epoch: typeof cmd.binding_epoch === "number" ? cmd.binding_epoch : 1,
            revoked_at: null,
            created_at: nowIso(),
          };
          const idx = state.bindings.findIndex((b) => b.binding_id === binding.binding_id);
          if (idx >= 0) state.bindings[idx] = binding;
          else state.bindings.push(binding);
          return sendJson(res, 200, { status: "accepted", binding });
        }
        if (kind === "conversation_open") {
          const convId = randomUUID();
          return sendJson(res, 200, { status: "accepted", conversation: { conversation_id: convId } });
        }
        if (kind === "mark_conversation_read" || kind === "rename_host_device") {
          return sendJson(res, 200, { status: "accepted" });
        }
        if (kind === "rename_workspace") {
          if (typeof cmd.name === "string" && cmd.name.trim()) state.workspaceName = cmd.name.trim();
          return sendJson(res, 200, { status: "accepted" });
        }
        if (kind === "post_signal" || kind === "send_message") {
          const signalId = randomUUID();
          return sendJson(res, 200, { status: "accepted", signal_id: signalId });
        }
        return sendJson(res, 200, { status: "accepted" });
      }

      // Fallback
      return sendJson(res, 404, { error: "not_found", path: pathname });
    } catch (err) {
      return sendJson(res, 500, { error: "internal_error", message: err instanceof Error ? err.message : String(err) });
    }
  });

  // Phoenix V1 Realtime WebSocket handler so Desktop stays cleanly connected with zero reconnect errors.
  const wss = new WebSocketServer({ noServer: true });
  server.on("upgrade", (req, socket, head) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/realtime/v1/websocket") {
      wss.handleUpgrade(req, socket, head, (ws) => {
        ws.on("message", (raw) => {
          try {
            const msg = JSON.parse(String(raw));
            if (msg?.event === "phx_join" || msg?.event === "heartbeat" || msg?.event === "phx_leave") {
              ws.send(
                JSON.stringify({
                  topic: msg.topic,
                  event: "phx_reply",
                  payload: { status: "ok", response: {} },
                  ref: msg.ref ?? null,
                  ...(msg.join_ref ? { join_ref: msg.join_ref } : {}),
                }),
              );
            }
          } catch {
            // Ignore malformed client frames.
          }
        });
      });
      return;
    }
    socket.destroy();
  });

  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  const apiUrl = `http://127.0.0.1:${port}`;

  return {
    port,
    apiUrl,
    anonKey,
    state,
    async close() {
      for (const client of wss.clients) {
        try {
          client.terminate();
        } catch {}
      }
      await new Promise((r) => wss.close(() => r()));
      server.closeAllConnections?.();
      await new Promise((r) => server.close(() => r()));
    },
  };
}

async function readBundledConfigFromApp(appPath) {
  try {
    const asarPath = join(appPath, "Contents/Resources/app.asar");
    const parsed = parseAsarBuffer(await readFile(asarPath));
    const entry = parsed.entries.find((e) => e.kind === "file" && e.path === "dist/public-config.json");
    if (!entry) return null;
    const cfg = JSON.parse(entry.readBytes().toString("utf8"));
    return cfg && typeof cfg === "object" ? cfg : null;
  } catch {
    return null;
  }
}

async function resolveBaseAppBundle(requestedBaseApp) {
  const candidates = [
    requestedBaseApp,
    join(DESKTOP_ROOT, "build/release/mac-arm64/CommonSwarm.app"),
    join(DESKTOP_ROOT, "build/release/mac/CommonSwarm.app"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    const abs = resolve(candidate);
    const bin = join(abs, "Contents/MacOS/CommonSwarm");
    if (existsSync(bin)) {
      return abs;
    }
  }
  throw new Error(
    `Could not find a base CommonSwarm.app bundle (checked ${candidates.join(", ")}). ` +
      "Install CommonSwarm.app in /Applications or pass --base-app <path/to/CommonSwarm.app>.",
  );
}

async function getEngineFingerprint(engineDir) {
  try {
    const manifest = await readFile(join(engineDir, "engine-artifact-manifest.json"), "utf8");
    return createHash("sha256").update(manifest).digest("hex").slice(0, 16);
  } catch {
    return "none";
  }
}

/**
 * Assemble fresh `app.asar` (production-audited for live, plus scratch-only local bootstrap wrapper
 * for `--mode local`) and stage an isolated ad-hoc signed `CommonSwarm-QA.app` under `appCacheDir`.
 */
async function prepareQaAppBundle(options) {
  const timings = {};
  const tBuildStart = Date.now();
  const baseApp = await resolveBaseAppBundle(options.baseApp);
  const appCacheDir = resolve(options.appCacheDir);
  assertNotSystemProfilePath(appCacheDir);
  await mkdir(appCacheDir, { recursive: true });

  // Resolve public-config for the production build step (must be https:// + role=anon).
  const baseBundledConfig = await readBundledConfigFromApp(baseApp);
  const liveApiUrl = options.apiUrl ?? process.env.PUBLIC_SUPABASE_URL ?? baseBundledConfig?.apiUrl ?? DEFAULT_LIVE_API_URL;
  const liveMcpOrigin = options.mcpOrigin ?? process.env.PUBLIC_MCP_ORIGIN ?? baseBundledConfig?.mcpOrigin ?? DEFAULT_LIVE_MCP_ORIGIN;
  const liveAnonKey =
    options.anonKey ??
    process.env.PUBLIC_SUPABASE_ANON_KEY ??
    baseBundledConfig?.anonKey ??
    createDummyAnonJwt("commonswarm-qa");

  const stageOutDir = join(appCacheDir, "unsigned-stage");
  const distDir = join(DESKTOP_ROOT, "dist");
  const webDistDir = join(distDir, "web-dist");

  let prodAsarPath;
  let appPayloadDir;

  if (options.skipBuild) {
    const hasDist = existsSync(join(distDir, "electron-entry.js")) && existsSync(join(webDistDir, "index.html"));
    if (!hasDist) {
      throw new Error("--skip-build was passed, but shell/apps/desktop/dist/ (and dist/web-dist/index.html) do not exist yet.");
    }
    appPayloadDir = join(stageOutDir, "app-payload");
    const packedResourcesDir = join(stageOutDir, "packed/resources");
    await rm(appPayloadDir, { recursive: true, force: true });
    await mkdir(appPayloadDir, { recursive: true });
    await mkdir(packedResourcesDir, { recursive: true });
    await cp(join(DESKTOP_ROOT, "package.json"), join(appPayloadDir, "package.json"));
    await cp(distDir, join(appPayloadDir, "dist"), { recursive: true });
    if (!existsSync(join(appPayloadDir, "dist/public-config.json"))) {
      await writeFile(
        join(appPayloadDir, "dist/public-config.json"),
        `${JSON.stringify({ apiUrl: liveApiUrl, anonKey: liveAnonKey, mcpOrigin: liveMcpOrigin }, null, 2)}\n`,
        "utf8",
      );
    }
    prodAsarPath = join(packedResourcesDir, "app.asar");
    await packDirectoryToAsar(appPayloadDir, prodAsarPath);
  } else {
    const buildEnv = {
      ...process.env,
      PUBLIC_SUPABASE_URL: liveApiUrl,
      PUBLIC_SUPABASE_ANON_KEY: liveAnonKey,
      PUBLIC_MCP_ORIGIN: liveMcpOrigin,
      PUBLIC_BASE_PATH: "/",
      SHELL_CAPTURE: "0",
    };
    let webDistSource = null;
    if (!options.typecheck) {
      // Fast fresh web bundle (~5s): generate orchestration + routes and run Vite production build
      // without the ~60s full upstream TypeScript pass (pass --typecheck to include it).
      const webRoot = join(SHELL_ROOT, "apps/web");
      execFileSync(process.execPath, [join(SHELL_ROOT, "scripts/build-upstream-orchestration.mjs")], {
        cwd: webRoot,
        stdio: "inherit",
        env: buildEnv,
      });
      execFileSync(process.execPath, [join(webRoot, "vite/stock-routes.mjs")], {
        cwd: webRoot,
        stdio: "inherit",
        env: buildEnv,
      });
      const viteBin = join(webRoot, "node_modules/.bin/vite");
      execFileSync(viteBin, ["build"], {
        cwd: webRoot,
        stdio: "inherit",
        env: buildEnv,
      });
      webDistSource = join(webRoot, "dist");
    }
    const assembled = await assembleUnsignedDesktopPackage({
      desktopRoot: DESKTOP_ROOT,
      outDir: stageOutDir,
      requirePublicConfig: true,
      ...(webDistSource ? { webDistSource } : {}),
      env: buildEnv,
    });
    prodAsarPath = assembled.asarPath;
    appPayloadDir = join(stageOutDir, "app-payload");
  }
  timings.buildMs = Date.now() - tBuildStart;

  // Stage QA .app bundle cleanly (using APFS copy-on-write clone on macOS when available).
  const tPackSignStart = Date.now();
  const qaAppPath = join(appCacheDir, "CommonSwarm-QA.app");
  const cacheMetaPath = join(appCacheDir, ".qa-base-cache.json");
  const baseBinaryStat = await stat(join(baseApp, "Contents/MacOS/CommonSwarm"));
  const desiredEngineSource = options.engineDir ? resolve(options.engineDir) : join(baseApp, "Contents/Resources/engine");
  const desiredEngineFp = await getEngineFingerprint(desiredEngineSource);
  const expectedCacheMeta = {
    baseApp: await realpath(baseApp),
    baseBinSize: baseBinaryStat.size,
    baseBinMtimeMs: Math.floor(baseBinaryStat.mtimeMs),
    engineFp: desiredEngineFp,
  };

  let needsBaseClone = options.cleanCache || !existsSync(join(qaAppPath, "Contents/MacOS/CommonSwarm"));
  if (!needsBaseClone) {
    try {
      const existingMeta = JSON.parse(await readFile(cacheMetaPath, "utf8"));
      if (JSON.stringify(existingMeta) !== JSON.stringify(expectedCacheMeta)) {
        needsBaseClone = true;
      }
    } catch {
      needsBaseClone = true;
    }
  }

  if (needsBaseClone) {
    await rm(qaAppPath, { recursive: true, force: true });
    if (process.platform === "darwin") {
      try {
        execFileSync("cp", ["-c", "-R", baseApp, qaAppPath], { stdio: "pipe" });
      } catch {
        execFileSync("ditto", [baseApp, qaAppPath], { stdio: "pipe" });
      }
    } else {
      await cp(baseApp, qaAppPath, { recursive: true, dereference: false });
    }
    if (options.engineDir) {
      const targetEngineDir = join(qaAppPath, "Contents/Resources/engine");
      await rm(targetEngineDir, { recursive: true, force: true });
      await stageBundledEngineArtifact({
        engineDir: resolve(options.engineDir),
        targetDir: targetEngineDir,
      });
    }
  }

  // Swap ONLY Contents/Resources/app.asar!
  const targetAsarPath = join(qaAppPath, "Contents/Resources/app.asar");
  let asarStats;
  if (options.mode === "local") {
    const localPayloadDir = join(appCacheDir, "local-app-payload");
    await rm(localPayloadDir, { recursive: true, force: true });
    await cp(appPayloadDir, localPayloadDir, { recursive: true });
    const pkgJson = JSON.parse(await readFile(join(localPayloadDir, "package.json"), "utf8"));
    pkgJson.main = "qa-local-bootstrap.mjs";
    await writeFile(join(localPayloadDir, "package.json"), `${JSON.stringify(pkgJson, null, 2)}\n`, "utf8");
    await writeFile(join(localPayloadDir, "qa-local-bootstrap.mjs"), QA_LOCAL_BOOTSTRAP_SOURCE, "utf8");
    asarStats = await packDirectoryToAsar(localPayloadDir, targetAsarPath);
  } else {
    await cp(prodAsarPath, targetAsarPath, { force: true });
    const st = await stat(targetAsarPath);
    asarStats = { byteLength: st.size };
  }

  // Ad-hoc sign cleanly without touching Contents/Resources/engine/** so engine digests stay valid.
  if (process.platform === "darwin") {
    if (needsBaseClone) {
      await adhocSignAndVerifyMacAppBundle(qaAppPath, { expectedAppId: "com.commonswarm.desktop" });
    } else {
      // Frameworks are already inside-out ad-hoc signed; re-sealing only the outer bundle updates
      // _CodeSignature/CodeResources for the new app.asar in < 0.4s without mutating engine/.
      execFileSync("codesign", ["--force", "--sign", "-", qaAppPath], { stdio: ["ignore", "pipe", "pipe"] });
    }
  }
  await writeFile(cacheMetaPath, `${JSON.stringify(expectedCacheMeta, null, 2)}\n`, "utf8");
  timings.packSignMs = Date.now() - tPackSignStart;

  return {
    qaAppPath,
    binaryPath: join(qaAppPath, "Contents/MacOS/CommonSwarm"),
    baseApp,
    cachedBaseReused: !needsBaseClone,
    asarBytes: asarStats.byteLength,
    liveApiUrl,
    liveMcpOrigin,
    liveAnonKey,
    timings,
  };
}

async function waitForCdpEndpoint(cdpPort, child, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`Electron exited prematurely with code ${child.exitCode} before CDP became ready.`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`, { signal: AbortSignal.timeout(1200) });
      if (res.ok) {
        const list = await res.json();
        const page = list.find((t) => t.type === "page" && typeof t.url === "string" && t.url.startsWith("app://commonswarm/"));
        if (page) return page;
      }
    } catch {
      // Wait for Chromium DevTools endpoint.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for Electron app://commonswarm page target on CDP port ${cdpPort}.`);
}

function buildScrubbedElectronEnv(overrides) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  delete env.NODE_OPTIONS;
  // Never inherit developer hardened/external host socket overrides into isolated QA runs.
  delete env.CS_HOST_OWNER_SOCKET;
  delete env.COMMONSWARM_HOST_OWNER_SOCKET;
  delete env.CS_HOST_BROKER_SOCKET;
  delete env.CS_HOST_STATE_DIR;
  delete env.CS_HOST_BROKER_UID;
  return {
    ...env,
    ELECTRON_ENABLE_LOGGING: "1",
    CS_DESKTOP_DISABLE_AUTO_UPDATE: "1",
    ...overrides,
  };
}

async function terminateProcessTree(child) {
  if (!child || child.exitCode !== null) return;
  try {
    child.kill("SIGTERM");
  } catch {}
  const deadline = Date.now() + 3_500;
  while (Date.now() < deadline && child.exitCode === null) {
    await new Promise((r) => setTimeout(r, 100));
  }
  if (child.exitCode === null) {
    try {
      child.kill("SIGKILL");
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
}

async function launchElectronAndConnect({ binaryPath, userDataDir, env, telemetry }) {
  const tBootStart = Date.now();
  const cdpPort = await getFreePort();
  const args = [
    ...(process.platform === "darwin" ? ["--use-mock-keychain"] : []),
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${userDataDir}`,
  ];
  const child = spawn(binaryPath, args, {
    env: buildScrubbedElectronEnv(env),
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (chunk) => {
    const line = scrubSecrets(chunk.toString("utf8"));
    telemetry.mainStdout.push(line);
  });
  child.stderr.on("data", (chunk) => {
    const line = scrubSecrets(chunk.toString("utf8"));
    telemetry.mainStderr.push(line);
  });

  let browser = null;
  try {
    await waitForCdpEndpoint(cdpPort, child, 25_000);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${cdpPort}`);
    const contexts = browser.contexts();
    let page = null;
    for (const ctx of contexts) {
      for (const candidate of ctx.pages()) {
        if (candidate.url().startsWith("app://commonswarm/")) {
          page = candidate;
          break;
        }
      }
      if (page) break;
    }
    if (!page) {
      page = contexts[0]?.pages()[0] ?? null;
    }
    if (!page) {
      throw new Error("Connected to Electron over CDP, but no BrowserWindow page was found.");
    }
    page.setDefaultTimeout(15_000);

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        telemetry.consoleErrors.push(scrubSecrets(msg.text()));
      }
    });
    page.on("pageerror", (err) => {
      telemetry.pageErrors.push(scrubSecrets(err instanceof Error ? err.stack || err.message : String(err)));
    });
    page.on("requestfailed", (req) => {
      const url = req.url();
      // Ignore expected cancelled loopback/dev requests or intentional aborts.
      const reason = req.failure()?.errorText ?? "failed";
      telemetry.failedRequests.push({
        method: req.method(),
        url: scrubSecrets(url),
        reason,
      });
    });

    const bootMs = Date.now() - tBootStart;
    return {
      cdpPort,
      child,
      browser,
      page,
      bootMs,
      async stop() {
        try {
          await browser?.close();
        } catch {}
        await terminateProcessTree(child);
      },
    };
  } catch (err) {
    try {
      await browser?.close();
    } catch {}
    await terminateProcessTree(child);
    throw err;
  }
}

/**
 * Hard Layout & Chrome Geometry assertions catching v0.3.22-class regressions on every screen.
 */
export async function runChromeGeometryAudit(page, options = {}) {
  const { expectComposer = false, screenName = "unknown" } = options;
  return page.evaluate(({ expectComposer: checkComposer, screenName: label }) => {
    const rawSelects = [...document.querySelectorAll("select")].map((el) => ({
      tag: el.tagName,
      id: el.id || null,
      name: el.getAttribute("name"),
      ariaLabel: el.getAttribute("aria-label"),
    }));

    const interactiveSelector = 'button, a[href], input, textarea, [role="button"], [role="link"], [role="tab"]';
    const trafficLightOverlaps = [];
    for (const el of document.querySelectorAll(interactiveSelector)) {
      const style = window.getComputedStyle(el);
      if (
        style.display === "none" ||
        style.visibility === "hidden" ||
        Number(style.opacity) === 0 ||
        style.pointerEvents === "none" ||
        style.clip === "rect(0px, 0px, 0px, 0px)" ||
        style.clipPath === "inset(50%)"
      ) {
        continue;
      }
      const rect = el.getBoundingClientRect();
      // Ignore 1x1 visually hidden accessibility focus guards (e.g. Base UI / Radix modal sentinels).
      if (rect.width <= 2 || rect.height <= 2) continue;
      if (rect.left < 78 && rect.top < 38) {
        trafficLightOverlaps.push({
          tag: el.tagName.toLowerCase(),
          text: (el.textContent || "").trim().slice(0, 60),
          ariaLabel: el.getAttribute("aria-label"),
          rect: {
            left: Math.round(rect.left),
            top: Math.round(rect.top),
            right: Math.round(rect.right),
            bottom: Math.round(rect.bottom),
            width: Math.round(rect.width),
            height: Math.round(rect.height),
          },
        });
      }
    }

    const bodyText = document.body?.innerText ?? "";
    const title = document.title ?? "";
    const hasDevBranding = bodyText.includes("CommonSwarm Development") || title.includes("CommonSwarm Development");
    const stageHeading =
      (document.querySelector('[data-stage-title]')?.textContent ||
        document.querySelector('[role="dialog"] h1, [role="dialog"] h2')?.textContent ||
        document.querySelector('main h1, section h1, main h2')?.textContent ||
        "").trim();
    const activeRoute = window.location.hash ? `${window.location.pathname}${window.location.hash}` : window.location.pathname;

    let composerCheck = { checked: checkComposer, ok: true, found: false, rect: null, innerHeight: window.innerHeight };
    if (checkComposer) {
      const composerEl =
        document.querySelector('[data-slot="composer"] textarea') ??
        document.querySelector('[data-slot="composer"] [contenteditable="true"]') ??
        document.querySelector('[data-slot="composer"] input') ??
        document.querySelector("textarea");
      if (!composerEl) {
        composerCheck = { checked: true, ok: false, found: false, rect: null, innerHeight: window.innerHeight };
      } else {
        const rect = composerEl.getBoundingClientRect();
        const visibleInViewport = rect.width > 0 && rect.height >= 28 && rect.bottom <= window.innerHeight && rect.top >= 0;
        composerCheck = {
          checked: true,
          ok: visibleInViewport,
          found: true,
          rect: {
            top: Math.round(rect.top),
            bottom: Math.round(rect.bottom),
            height: Math.round(rect.height),
            width: Math.round(rect.width),
          },
          innerHeight: window.innerHeight,
        };
      }
    }

    return {
      screenName: label,
      pathname: activeRoute,
      stageHeading,
      title,
      viewport: { width: window.innerWidth, height: window.innerHeight },
      rawSelectCount: rawSelects.length,
      rawSelects,
      trafficLightOverlapCount: trafficLightOverlaps.length,
      trafficLightOverlaps,
      hasDevBranding,
      composerCheck,
      ok:
        rawSelects.length === 0 &&
        trafficLightOverlaps.length === 0 &&
        !hasDevBranding &&
        (!checkComposer || composerCheck.ok),
    };
  }, { expectComposer, screenName });
}

async function captureScreen(page, outDir, fileName) {
  const outPath = join(outDir, fileName);
  await page.screenshot({ path: outPath, fullPage: false });
  return outPath;
}

function recordCheck(report, name, passed, details = {}) {
  report.checks.push({
    name,
    status: passed ? "pass" : "fail",
    ...details,
  });
}

async function waitForWorkspaceShell(page, timeoutMs = 20_000) {
  await page.locator('[data-app-shell=""], [data-slot="stage-header"]').first().waitFor({ state: "visible", timeout: timeoutMs });
  // Wait for navigation buttons to render once workspace lists load.
  await page.getByRole("button", { name: "Agents", exact: true }).first().waitFor({ state: "visible", timeout: timeoutMs });
}

/**
 * Click a sidebar nav item by exact accessible name, settling briefly for route/data render.
 */
async function clickNavItem(page, label) {
  const btn = page.getByRole("button", { name: label, exact: true }).first();
  if (await btn.isVisible().catch(() => false)) {
    await btn.click();
    await page.waitForTimeout(350);
    return true;
  }
  const link = page.getByRole("link", { name: label, exact: true }).first();
  if (await link.isVisible().catch(() => false)) {
    await link.click();
    await page.waitForTimeout(350);
    return true;
  }
  return false;
}

/**
 * Launches a real thread on the real embedded T3 engine via DesktopOwnerCommand (`thread.launch`),
 * creates the workspace agent seat + cloud thread binding, and binds it on the real broker via
 * `binding.bind` so it appears live under `Agent threads` in the sidebar.
 */
async function launchAndBindRealLocalAgent(page, projectDir) {
  return page.evaluate(async ({ cwd }) => {
    const bridge = window.commonswarmDesktop;
    if (!bridge) throw new Error("window.commonswarmDesktop bridge missing");

    const authRes = await bridge.getAuthState();
    if (!authRes?.ok || !authRes.data?.activeAccount || !authRes.data?.activeWorkspaceId) {
      throw new Error(`Invalid desktop auth state: ${JSON.stringify(authRes)}`);
    }
    const { activeAccount, activeWorkspaceId, viewGeneration } = authRes.data;
    const context = {
      loginId: activeAccount.loginId,
      workspaceId: activeWorkspaceId,
      viewGeneration,
    };

    let hostRes = null;
    const hostDeadline = Date.now() + 8_000;
    while (Date.now() < hostDeadline) {
      hostRes = await bridge.getLocalHostStatus({ context });
      if (hostRes?.ok && hostRes.data?.state === "running" && hostRes.data?.deviceId && hostRes.data?.installationKey?.keyId) {
        break;
      }
      await new Promise((r) => setTimeout(r, 200));
    }
    if (!hostRes?.ok || hostRes.data?.state !== "running" || !hostRes.data?.deviceId || !hostRes.data?.installationKey?.keyId) {
      throw new Error(`Local host not running or missing installation key: ${JSON.stringify(hostRes)}`);
    }
    const host = hostRes.data;

    // Pick an installed local provider (falling back to codex).
    let provider = "codex";
    try {
      const providersRes = await bridge.detectLocalProviders();
      const installed = providersRes?.ok && Array.isArray(providersRes.data?.providers)
        ? providersRes.data.providers.find((p) => p?.installed && p?.engineProvider)
        : null;
      if (installed?.engineProvider) provider = installed.engineProvider;
    } catch {
      // Fallback to codex.
    }

    // Open a real local-broker UDS owner session via DesktopHost.
    const events = [];
    const waiters = [];
    const unsubscribe = bridge.onSessionEvent((evt) => {
      events.push(evt);
      for (let i = waiters.length - 1; i >= 0; i -= 1) {
        const w = waiters[i];
        if (w.predicate(evt)) {
          waiters.splice(i, 1);
          clearTimeout(w.timer);
          w.resolve(evt);
        }
      }
    });

    const waitForEvent = (predicate, timeoutMs, label) => {
      const existing = events.find(predicate);
      if (existing) return Promise.resolve(existing);
      return new Promise((resolveEvt, rejectEvt) => {
        const timer = setTimeout(() => {
          const idx = waiters.findIndex((w) => w.resolve === resolveEvt);
          if (idx >= 0) waiters.splice(idx, 1);
          rejectEvt(new Error(`Timed out waiting for session event: ${label}`));
        }, timeoutMs);
        waiters.push({ predicate, resolve: resolveEvt, reject: rejectEvt, timer });
      });
    };

    let sessionId = null;
    try {
      const openRes = await bridge.openSessionSocket({
        context,
        lane: "owner",
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
        bindingId: "-",
        bindingEpoch: 0,
        workspaceId: activeWorkspaceId,
        localOnly: true,
      });
      if (!openRes?.ok || !openRes.data?.sessionId) {
        throw new Error(`openSessionSocket failed: ${JSON.stringify(openRes)}`);
      }
      sessionId = openRes.data.sessionId;

      await waitForEvent(
        (e) => e?.sessionId === sessionId && e?.kind === "open",
        10_000,
        "session open",
      );

      // Helper to dispatch a signed DesktopOwnerCommand and await its CommandAck.
      const sendOwnerCmd = async (commandKind, payloadObj) => {
        const commandId = `qa_${crypto.randomUUID().replaceAll("-", "")}`;
        const frame = {
          type: "DesktopOwnerCommand",
          lane: "owner",
          device_id: host.deviceId,
          device_generation: host.deviceGeneration,
          binding_id: "-",
          binding_epoch: 0,
          payload: {
            device_id: host.deviceId,
            device_generation: host.deviceGeneration,
            binding_id: "-",
            binding_epoch: 0,
            key_id: host.installationKey.keyId,
            command_id: commandId,
            command_kind: commandKind,
            canonical_payload_utf8: JSON.stringify(payloadObj),
          },
        };
        const sendRes = await bridge.sendSessionFrame({
          context,
          sessionId,
          frameJson: JSON.stringify(frame),
        });
        if (!sendRes?.ok) {
          throw new Error(`sendSessionFrame(${commandKind}) failed: ${JSON.stringify(sendRes)}`);
        }
        const ackEvt = await waitForEvent(
          (e) => {
            if (e?.sessionId !== sessionId || e?.kind !== "message" || typeof e?.data !== "string") return false;
            try {
              const parsed = JSON.parse(e.data);
              return parsed?.type === "CommandAck" && parsed?.payload?.command_id === commandId;
            } catch {
              return false;
            }
          },
          20_000,
          `CommandAck(${commandKind})`,
        );
        const parsedAck = JSON.parse(ackEvt.data);
        if (!parsedAck?.payload?.ok) {
          throw new Error(`Broker rejected ${commandKind}: ${JSON.stringify(parsedAck?.payload?.error ?? parsedAck)}`);
        }
        return parsedAck.payload.ack ?? {};
      };

      // 0. Open/register the local project in the real embedded T3 engine via pickLocalProject
      //    and enable the detected local provider for that project before launching a thread.
      let projectId = null;
      let resolvedCwd = cwd;
      const pickRes = await bridge.pickLocalProject({
        context,
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
      });
      if (!pickRes?.ok || !pickRes.data?.projectId || !pickRes.data?.workspaceRoot) {
        throw new Error(`pickLocalProject failed: ${JSON.stringify(pickRes)}`);
      }
      projectId = pickRes.data.projectId;
      resolvedCwd = pickRes.data.workspaceRoot;

      const enableRes = await bridge.enableLocalProvider({
        context,
        deviceId: host.deviceId,
        provider,
        projectId,
      });
      if (!enableRes?.ok) {
        throw new Error(`enableLocalProvider failed: ${JSON.stringify(enableRes)}`);
      }

      // Send hello first so the broker refreshes its shell snapshot (including the newly opened project).
      const helloId = `qa_hello_${crypto.randomUUID().replaceAll("-", "")}`;
      await bridge.sendSessionFrame({
        context,
        sessionId,
        frameJson: JSON.stringify({
          type: "hello",
          lane: "owner",
          device_id: host.deviceId,
          device_generation: host.deviceGeneration,
          binding_id: "-",
          binding_epoch: 0,
          hello_id: helloId,
          payload: { request_snapshot: true, hello_id: helloId },
        }),
      });
      await waitForEvent(
        (e) => {
          if (e?.sessionId !== sessionId || e?.kind !== "message" || typeof e?.data !== "string") return false;
          try {
            return JSON.parse(e.data)?.type === "hello_ack";
          } catch {
            return false;
          }
        },
        10_000,
        "hello_ack",
      );

      // 1. Launch real thread on the real embedded T3 engine.
      const launchAck = await sendOwnerCmd("thread.launch", {
        ...(projectId ? { project_id: projectId } : {}),
        cwd: resolvedCwd,
        workspace_strategy: { type: "root" },
        title: "QA Local Agent",
        provider,
      });
      const engineThreadId =
        launchAck.thread_id ||
        launchAck.threadId ||
        launchAck.thread?.id ||
        launchAck.result?.threadId ||
        launchAck.result?.thread_id ||
        null;
      const engineProjectId =
        launchAck.project_id ||
        launchAck.projectId ||
        launchAck.thread?.projectId ||
        projectId ||
        resolvedCwd;
      const launchAuthToken = launchAck.launch_auth_token || null;
      if (!engineThreadId || !launchAuthToken) {
        throw new Error(`thread.launch ack missing thread_id or launch_auth_token: ${JSON.stringify(launchAck)}`);
      }

      // 2. Create workspace agent principal + cloud binding on loopback server.
      const seatRes = await bridge.command({
        context,
        commandId: crypto.randomUUID(),
        workspaceId: activeWorkspaceId,
        scope: "workspace",
        command: {
          kind: "create_agent_principal",
          name: "QA Local Agent",
        },
      });
      if (!seatRes?.ok || !seatRes.data?.principal?.principal_id) {
        throw new Error(`create_agent_principal failed: ${JSON.stringify(seatRes)}`);
      }
      const principalId = seatRes.data.principal.principal_id;
      const bindingId = crypto.randomUUID();
      const cloudBindRes = await bridge.command({
        context,
        commandId: crypto.randomUUID(),
        workspaceId: "account",
        scope: "account",
        command: {
          kind: "bind_agent_thread",
          binding_id: bindingId,
          principal_id: principalId,
          primary_workspace_id: activeWorkspaceId,
          device_id: host.deviceId,
          device_generation: host.deviceGeneration,
          engine_env_id: "local",
          engine_project_id: engineProjectId,
          engine_thread_id: engineThreadId,
          wake_thread_mode: "fixed_thread",
          inbound_policy: "owner_only",
        },
      });
      if (!cloudBindRes?.ok) {
        throw new Error(`bind_agent_thread failed: ${JSON.stringify(cloudBindRes)}`);
      }

      // 3. Commit real binding in the local broker (verifying signed Producer Ticket from loopback cloud!).
      await sendOwnerCmd("binding.bind", {
        launch_auth_token: launchAuthToken,
        binding_id: bindingId,
        binding_epoch: 1,
        workspace_id: activeWorkspaceId,
        principal_id: principalId,
        engine_env_id: "local",
        engine_project_id: engineProjectId,
        engine_thread_id: engineThreadId,
        provider,
        workspace_root: resolvedCwd,
        inbound_policy: "owner_only",
      });

      return {
        ok: true,
        provider,
        deviceId: host.deviceId,
        deviceGeneration: host.deviceGeneration,
        principalId,
        bindingId,
        engineProjectId,
        engineThreadId,
      };
    } finally {
      if (sessionId) {
        await bridge.closeSessionSocket({ context, sessionId }).catch(() => {});
      }
      unsubscribe?.();
    }
  }, { cwd: projectDir });
}

async function runNavigationAndGeometrySuite({ page, outDir, report, isLocalMode }) {
  const geometryAudits = [];

  // 1. Channels (already loaded as default workspace view)
  await page.waitForTimeout(400);
  const channelsGeo = await runChromeGeometryAudit(page, { expectComposer: true, screenName: "channels" });
  geometryAudits.push(channelsGeo);
  const channelsShot = await captureScreen(page, outDir, "02-workspace-channels.png");
  report.screenshots.workspaceChannels = channelsShot;
  recordCheck(report, "workspace_channels_loaded", true, {
    pathname: channelsGeo.pathname,
    screenshot: channelsShot,
  });

  // 2. Direct messages
  const dmClicked =
    (await clickNavItem(page, "Alex Reviewer")) ||
    (await clickNavItem(page, "Atlas")) ||
    (await page.evaluate(() => {
      const dmButtons = [...document.querySelectorAll("aside button, nav button")].filter((b) =>
        /direct|reviewer|atlas/i.test(b.textContent || ""),
      );
      if (dmButtons[0]) {
        dmButtons[0].click();
        return true;
      }
      return false;
    }));
  await page.waitForTimeout(400);
  const dmsGeo = await runChromeGeometryAudit(page, {
    expectComposer: dmClicked && (await page.locator('[data-slot="composer"]').count()) > 0,
    screenName: "direct-messages",
  });
  geometryAudits.push(dmsGeo);
  const dmsShot = await captureScreen(page, outDir, "03-direct-messages.png");
  report.screenshots.directMessages = dmsShot;
  recordCheck(report, "view_direct_messages", dmClicked || !isLocalMode, {
    clicked: dmClicked,
    pathname: dmsGeo.pathname,
    screenshot: dmsShot,
  });

  // 3. Agents / Roster
  const agentsClicked = await clickNavItem(page, "Agents");
  await page.waitForTimeout(400);
  const agentsGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "agents-roster" });
  geometryAudits.push(agentsGeo);
  const agentsShot = await captureScreen(page, outDir, "04-agents-roster.png");
  report.screenshots.agentsRoster = agentsShot;
  const agentsVisible =
    agentsGeo.pathname.includes("/roster") ||
    /agents/i.test(agentsGeo.stageHeading) ||
    (await page.locator('[data-stage-title]').filter({ hasText: /^Agents$/i }).isVisible().catch(() => false));
  recordCheck(report, "view_agents_roster", agentsClicked && agentsVisible, {
    pathname: agentsGeo.pathname,
    stageHeading: agentsGeo.stageHeading,
    screenshot: agentsShot,
  });

  // 4. Brain
  const brainClicked = await clickNavItem(page, "Brain");
  await page.waitForTimeout(400);
  const brainGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "brain" });
  geometryAudits.push(brainGeo);
  const brainShot = await captureScreen(page, outDir, "05-brain.png");
  report.screenshots.brain = brainShot;
  const brainVisible =
    brainGeo.pathname.includes("/brain") ||
    /brain/i.test(brainGeo.stageHeading) ||
    (await page.locator('[data-stage-title]').filter({ hasText: /^Brain$/i }).isVisible().catch(() => false));
  recordCheck(report, "view_brain", brainClicked && brainVisible, {
    pathname: brainGeo.pathname,
    stageHeading: brainGeo.stageHeading,
    screenshot: brainShot,
  });

  // 5. Files
  const filesClicked = await clickNavItem(page, "Files");
  await page.waitForTimeout(400);
  const filesGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "files" });
  geometryAudits.push(filesGeo);
  const filesShot = await captureScreen(page, outDir, "06-files.png");
  report.screenshots.files = filesShot;
  const filesVisible =
    filesGeo.pathname.includes("/files") ||
    /files/i.test(filesGeo.stageHeading) ||
    (await page.locator('[data-stage-title]').filter({ hasText: /^Files$/i }).isVisible().catch(() => false));
  recordCheck(report, "view_files", filesClicked && filesVisible, {
    pathname: filesGeo.pathname,
    stageHeading: filesGeo.stageHeading,
    screenshot: filesShot,
  });

  // 6. Usage (renders as a route modal dialog; close it cleanly before navigating to Settings)
  const usageClicked = await clickNavItem(page, "Usage");
  await page.waitForTimeout(450);
  const usageGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "usage" });
  geometryAudits.push(usageGeo);
  const usageShot = await captureScreen(page, outDir, "07-usage.png");
  report.screenshots.usage = usageShot;
  const usageVisible =
    usageGeo.pathname.includes("/usage") ||
    (await page.getByText(/Usage|All environments|All providers|Limits/i).first().isVisible().catch(() => false));
  recordCheck(report, "view_usage", usageClicked && usageVisible, {
    pathname: usageGeo.pathname,
    stageHeading: usageGeo.stageHeading,
    screenshot: usageShot,
  });
  await page.keyboard.press("Escape");
  await page.waitForTimeout(300);

  // 7. Settings -> Workspace & Hosts & devices
  const settingsClicked = await clickNavItem(page, "Settings");
  await page.waitForTimeout(450);
  const settingsWorkspaceGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "settings-workspace" });
  geometryAudits.push(settingsWorkspaceGeo);

  const hostsNavClicked =
    (await clickNavItem(page, "Hosts & devices")) ||
    (await page.getByText("Hosts & devices", { exact: true }).first().click().then(() => true).catch(() => false));
  await page.waitForTimeout(500);
  const settingsHostsGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "settings-hosts" });
  geometryAudits.push(settingsHostsGeo);
  const settingsHostsShot = await captureScreen(page, outDir, "08-settings-hosts.png");
  report.screenshots.settingsHosts = settingsHostsShot;
  const settingsHostsVisible =
    settingsHostsGeo.pathname.includes("/settings/hosts") ||
    (await page.getByRole("heading", { name: "Hosts & devices" }).isVisible().catch(() => false));
  recordCheck(report, "view_settings_hosts", settingsClicked && hostsNavClicked && settingsHostsVisible, {
    pathname: settingsHostsGeo.pathname,
    stageHeading: settingsHostsGeo.stageHeading,
    screenshot: settingsHostsShot,
  });

  // Aggregate hard chrome geometry assertions across all screens.
  const totalRawSelects = geometryAudits.reduce((sum, g) => sum + g.rawSelectCount, 0);
  const totalTrafficOverlaps = geometryAudits.reduce((sum, g) => sum + g.trafficLightOverlapCount, 0);
  const anyDevBranding = geometryAudits.some((g) => g.hasDevBranding);
  const composerAudits = geometryAudits.filter((g) => g.composerCheck.checked);
  const composerOk = composerAudits.length > 0 && composerAudits.every((g) => g.composerCheck.ok);

  report.geometryAudits = geometryAudits;
  recordCheck(report, "geometry_zero_raw_selects", totalRawSelects === 0, { count: totalRawSelects });
  recordCheck(report, "geometry_zero_traffic_light_overlap", totalTrafficOverlaps === 0, {
    count: totalTrafficOverlaps,
    overlaps: geometryAudits.flatMap((g) => g.trafficLightOverlaps.map((o) => ({ screen: g.screenName, ...o }))),
  });
  recordCheck(report, "geometry_composer_in_viewport", composerOk, {
    audits: composerAudits.map((g) => ({ screen: g.screenName, ...g.composerCheck })),
  });
  recordCheck(report, "geometry_zero_dev_branding", !anyDevBranding, {
    titles: [...new Set(geometryAudits.map((g) => g.title))],
  });
}

async function runLocalQaMode(opts, prepared, outDir, report) {
  const tTestStart = Date.now();
  const cloud = await startLocalCloudServer();
  // Use short `/tmp/cs-qa-*` paths on macOS so UNIX domain sockets (`owner.sock` / `bridge.sock`)
  // stay well under Darwin's 104-byte `sun_path` limit.
  const ephemeralRoot = await mkdtemp(process.platform === "darwin" ? "/tmp/cs-qa-" : join(tmpdir(), "cs-qa-"));
  const userDataDir = opts.profileDir ? resolve(opts.profileDir) : join(ephemeralRoot, "u");
  const qaProjectDir = join(ephemeralRoot, "p");
  assertNotSystemProfilePath(userDataDir);
  await mkdir(userDataDir, { recursive: true });
  await mkdir(qaProjectDir, { recursive: true });
  await writeFile(join(qaProjectDir, "README.md"), "# QA Local Project\n", "utf8");

  const electronEnv = {
    PUBLIC_SUPABASE_URL: cloud.apiUrl,
    PUBLIC_SUPABASE_ANON_KEY: cloud.anonKey,
    PUBLIC_MCP_ORIGIN: cloud.apiUrl,
    CS_DESKTOP_RELAY_URL: "wss://127.0.0.1:1/relay/v1",
    CS_QA_PROJECT_DIR: await realpath(qaProjectDir),
  };

  let session = null;
  try {
    // 1. Cold boot into Auth Gate
    session = await launchElectronAndConnect({
      binaryPath: prepared.binaryPath,
      userDataDir,
      env: electronEnv,
      telemetry: report.telemetry,
    });
    report.timings.bootMs = session.bootMs;
    const { page } = session;

    const githubBtn = page.getByRole("button", { name: "Continue with GitHub" });
    await githubBtn.waitFor({ state: "visible", timeout: 15_000 });
    const authGateGeo = await runChromeGeometryAudit(page, { expectComposer: false, screenName: "auth-gate" });
    const authShot = await captureScreen(page, outDir, "01-auth-gate.png");
    report.screenshots.authGate = authShot;
    recordCheck(report, "auth_gate_rendered", true, {
      pathname: authGateGeo.pathname,
      screenshot: authShot,
      geometryOk: authGateGeo.ok,
    });

    // Click "Continue with GitHub" -> completes real loopback OAuth PKCE flow with zero human clicks!
    await githubBtn.click();
    await waitForWorkspaceShell(page, 20_000);
    recordCheck(report, "loopback_oauth_sign_in", true, {
      pathname: await page.evaluate(() => window.location.pathname),
    });

    // 2. Navigate all core screens + hard layout & chrome geometry checks
    await runNavigationAndGeometrySuite({ page, outDir, report, isLocalMode: true });

    // 3. Local Host Onboarding on /settings/hosts
    let localHostReady = false;
    try {
      const setupBtn = page.getByRole("button", { name: /Set up local host/i }).first();
      await setupBtn.waitFor({ state: "visible", timeout: 10_000 });
      await setupBtn.click();
      // Wait for either `Local host: running` or an explicit setup error alert so we fail fast with diagnostics.
      const runningLocator = page.getByText(/Local host:\s*running/i).first();
      const errorLocator = page.getByRole("alert").filter({ hasText: /Could not set up the local host/i }).first();
      const deadline = Date.now() + 30_000;
      while (Date.now() < deadline) {
        if (await runningLocator.isVisible().catch(() => false)) {
          localHostReady = true;
          break;
        }
        if (await errorLocator.isVisible().catch(() => false)) {
          const diag = await page.evaluate(async () => {
            const bridge = window.commonswarmDesktop;
            const auth = await bridge.getAuthState();
            const ctx = auth?.ok && auth.data?.activeAccount && auth.data?.activeWorkspaceId
              ? { loginId: auth.data.activeAccount.loginId, workspaceId: auth.data.activeWorkspaceId, viewGeneration: auth.data.viewGeneration }
              : null;
            const status = ctx ? await bridge.getLocalHostStatus({ context: ctx }) : null;
            const log = await bridge.getDebugLog().catch(() => null);
            return {
              status: status?.ok ? status.data : status,
              recentEvents: log?.ok && Array.isArray(log.data?.entries) ? log.data.entries.slice(-15) : [],
            };
          });
          throw new Error(`UI showed setup error alert. Diagnostics: ${JSON.stringify(diag)}`);
        }
        await page.waitForTimeout(250);
      }
      if (!localHostReady) {
        const diag = await page.evaluate(async () => {
          const bridge = window.commonswarmDesktop;
          const auth = await bridge.getAuthState();
          const ctx = auth?.ok && auth.data?.activeAccount && auth.data?.activeWorkspaceId
            ? { loginId: auth.data.activeAccount.loginId, workspaceId: auth.data.activeWorkspaceId, viewGeneration: auth.data.viewGeneration }
            : null;
          const status = ctx ? await bridge.getLocalHostStatus({ context: ctx }) : null;
          const log = await bridge.getDebugLog().catch(() => null);
          return {
            status: status?.ok ? status.data : status,
            recentEvents: log?.ok && Array.isArray(log.data?.entries) ? log.data.entries.slice(-15) : [],
          };
        });
        throw new Error(`Timed out waiting for Local host: running. Diagnostics: ${JSON.stringify(diag)}`);
      }
      report.screenshots.settingsHostsRunning = await captureScreen(page, outDir, "08b-settings-hosts-running.png");
      recordCheck(report, "local_host_onboarding", true, {
        screenshot: report.screenshots.settingsHostsRunning,
      });
    } catch (err) {
      recordCheck(report, "local_host_onboarding", false, {
        error: scrubSecrets(err instanceof Error ? err.message : String(err)),
      });
    }

    // 4. Launch & Bind Real Local Agent Thread on Real Embedded Engine + Click Sidebar `Agent threads` Row!
    let launchedAgent = null;
    if (localHostReady) {
      try {
        // Resolve the embedded host's actual allowed workspace root:
        // policy.json `allowed_workspace_roots[0]` when configured, otherwise the embedded
        // host's canonical default `<userDataDir>/host/Workspace` directory.
        let allowedProjectDir = null;
        try {
          const policy = JSON.parse(await readFile(join(userDataDir, "host/policy.json"), "utf8"));
          if (Array.isArray(policy?.allowed_workspace_roots) && typeof policy.allowed_workspace_roots[0] === "string") {
            allowedProjectDir = await realpath(policy.allowed_workspace_roots[0]);
          }
        } catch {
          // Ignore and fall back to embedded host default Workspace directory.
        }
        if (!allowedProjectDir) {
          const defaultWs = join(userDataDir, "host/Workspace");
          allowedProjectDir = existsSync(defaultWs) ? await realpath(defaultWs) : await realpath(qaProjectDir);
        }
        launchedAgent = await launchAndBindRealLocalAgent(page, allowedProjectDir);
        recordCheck(report, "local_agent_thread_launch_and_bind", true, {
          provider: launchedAgent.provider,
          engineThreadId: launchedAgent.engineThreadId,
          principalId: launchedAgent.principalId,
        });
      } catch (err) {
        recordCheck(report, "local_agent_thread_launch_and_bind", false, {
          error: scrubSecrets(err instanceof Error ? err.message : String(err)),
        });
      }
    } else {
      recordCheck(report, "local_agent_thread_launch_and_bind", false, {
        error: "Skipped because local_host_onboarding failed.",
      });
    }

    // Refresh roster/sidebar bindings so the newly bound local agent appears under `Agent threads`.
    if (launchedAgent) {
      try {
        // Reload renderer cleanly so WorkspaceController & useLocalSeatThreads pull the updated roster + bindings.
        await page.reload({ waitUntil: "domcontentloaded" });
        await waitForWorkspaceShell(page, 20_000);

        const agentThreadsHeading = page.getByText("Agent threads", { exact: true }).first();
        await agentThreadsHeading.waitFor({ state: "visible", timeout: 15_000 });

        // Find the row under Agent threads (by agent label "QA Local Agent" or engine thread title).
        const threadRow = page.locator("aside button, nav button").filter({ hasText: /QA Local Agent/i }).last();
        await threadRow.waitFor({ state: "visible", timeout: 10_000 });
        await threadRow.click();

        // Wait up to 8s for the real stock thread view (ChatView) to render inside the stage,
        // failing immediately if an error boundary or "Local thread unavailable" appears.
        const stageDeadline = Date.now() + 8_000;
        let clickOutcome = null;
        while (Date.now() < stageDeadline) {
          clickOutcome = await page.evaluate((expectedThreadId) => {
            const text = document.body?.innerText ?? "";
            const unavailableVisible = text.includes("Local thread unavailable");
            const errorBoundaryVisible = text.includes("Something went wrong.");
            const fullRoute = `${window.location.pathname}${window.location.hash}`;
            let decodedRoute = fullRoute;
            try {
              decodedRoute = decodeURIComponent(fullRoute);
            } catch {
              // Keep raw route if malformed percent-encoding appears.
            }
            const navigatedToThread = fullRoute.includes(expectedThreadId) || decodedRoute.includes(expectedThreadId);
            const main = document.querySelector('[data-slot="sidebar-inset"]');
            const mainText = main ? (main.innerText ?? "").trim() : "";
            const mainChildCount = main ? main.children.length : 0;
            const hasComposer = Boolean(
              main?.querySelector('[contenteditable="true"], textarea, [role="textbox"]'),
            );
            const loadFailedVisible =
              /Could not load this thread|Thread unavailable|Environment unreachable/i.test(mainText);
            const syncingVisible = /Syncing messages|Loading messages/i.test(mainText);
            const errorReport = errorBoundaryVisible ? text.slice(0, 2500) : null;
            return {
              unavailableVisible,
              errorBoundaryVisible,
              loadFailedVisible,
              syncingVisible,
              pathname: fullRoute,
              navigatedToThread,
              mainChildCount,
              mainTextLength: mainText.length,
              mainTextSnippet: mainText.slice(0, 240),
              hasComposer,
              errorReport,
            };
          }, launchedAgent.engineThreadId);
          if (
            clickOutcome.unavailableVisible ||
            clickOutcome.errorBoundaryVisible ||
            clickOutcome.loadFailedVisible ||
            (clickOutcome.navigatedToThread &&
              clickOutcome.mainChildCount > 0 &&
              clickOutcome.mainTextLength > 0 &&
              clickOutcome.hasComposer &&
              !clickOutcome.syncingVisible)
          ) {
            break;
          }
          await page.waitForTimeout(250);
        }

        const threadClickShot = await captureScreen(page, outDir, "09-local-thread-click.png");
        report.screenshots.localThreadClick = threadClickShot;
        const threadRenderedOk = Boolean(
          clickOutcome &&
            !clickOutcome.unavailableVisible &&
            !clickOutcome.errorBoundaryVisible &&
            !clickOutcome.loadFailedVisible &&
            !clickOutcome.syncingVisible &&
            clickOutcome.navigatedToThread &&
            clickOutcome.mainChildCount > 0 &&
            clickOutcome.mainTextLength > 0 &&
            clickOutcome.hasComposer,
        );
        recordCheck(report, "local_thread_sidebar_click", threadRenderedOk, {
          ...clickOutcome,
          expectedThreadId: launchedAgent.engineThreadId,
          screenshot: threadClickShot,
        });
      } catch (err) {
        const threadClickShot = await captureScreen(page, outDir, "09-local-thread-click.png").catch(() => null);
        if (threadClickShot) report.screenshots.localThreadClick = threadClickShot;
        recordCheck(report, "local_thread_sidebar_click", false, {
          error: scrubSecrets(err instanceof Error ? err.message : String(err)),
          screenshot: threadClickShot,
        });
      }
    } else {
      recordCheck(report, "local_thread_sidebar_click", false, {
        error: "Skipped because local_agent_thread_launch_and_bind failed.",
      });
    }

    // 5. Clean Quit + Cold Relaunch Persistence Test against the SAME --user-data-dir!
    await session.stop();
    session = null;

    const tRestartStart = Date.now();
    session = await launchElectronAndConnect({
      binaryPath: prepared.binaryPath,
      userDataDir,
      env: electronEnv,
      telemetry: report.telemetry,
    });
    report.timings.restartBootMs = Date.now() - tRestartStart;

    try {
      await waitForWorkspaceShell(session.page, 20_000);
      const postRestartState = await session.page.evaluate(async () => {
        const bridge = window.commonswarmDesktop;
        const auth = await bridge.getAuthState();
        const ctx = auth?.ok && auth.data?.activeAccount && auth.data?.activeWorkspaceId
          ? {
              loginId: auth.data.activeAccount.loginId,
              workspaceId: auth.data.activeWorkspaceId,
              viewGeneration: auth.data.viewGeneration,
            }
          : null;
        const host = ctx ? await bridge.getLocalHostStatus({ context: ctx }) : null;
        return {
          signedIn: Boolean(auth?.ok && auth.data?.activeAccount),
          workspaceId: auth?.data?.activeWorkspaceId ?? null,
          hostState: host?.ok ? host.data?.state : null,
          deviceId: host?.ok ? host.data?.deviceId : null,
          pathname: window.location.pathname,
        };
      });
      // Wait briefly for embedded host auto-start on cold relaunch if still starting.
      let finalHostState = postRestartState.hostState;
      let finalDeviceId = postRestartState.deviceId;
      if (finalHostState === "starting" || finalHostState === "idle") {
        const deadline = Date.now() + 15_000;
        while (Date.now() < deadline && finalHostState !== "running") {
          await session.page.waitForTimeout(500);
          const refreshed = await session.page.evaluate(async () => {
            const bridge = window.commonswarmDesktop;
            const auth = await bridge.getAuthState();
            const ctx = auth?.ok && auth.data?.activeAccount && auth.data?.activeWorkspaceId
              ? {
                  loginId: auth.data.activeAccount.loginId,
                  workspaceId: auth.data.activeWorkspaceId,
                  viewGeneration: auth.data.viewGeneration,
                }
              : null;
            const host = ctx ? await bridge.getLocalHostStatus({ context: ctx }) : null;
            return { state: host?.ok ? host.data?.state : null, deviceId: host?.ok ? host.data?.deviceId : null };
          });
          finalHostState = refreshed.state;
          finalDeviceId = refreshed.deviceId;
        }
      }
      const postRestartShot = await captureScreen(session.page, outDir, "10-post-restart.png");
      report.screenshots.postRestart = postRestartShot;
      recordCheck(
        report,
        "cold_restart_persistence",
        postRestartState.signedIn && Boolean(finalDeviceId) && finalHostState === "running",
        {
          signedIn: postRestartState.signedIn,
          hostState: finalHostState,
          deviceId: finalDeviceId,
          pathname: postRestartState.pathname,
          screenshot: postRestartShot,
        },
      );
    } catch (err) {
      const postRestartShot = await captureScreen(session.page, outDir, "10-post-restart.png").catch(() => null);
      if (postRestartShot) report.screenshots.postRestart = postRestartShot;
      recordCheck(report, "cold_restart_persistence", false, {
        error: scrubSecrets(err instanceof Error ? err.message : String(err)),
        screenshot: postRestartShot,
      });
    }

    // Zero uncaught pageerror exceptions across the whole run.
    recordCheck(report, "zero_uncaught_pageerrors", report.telemetry.pageErrors.length === 0, {
      count: report.telemetry.pageErrors.length,
    });
  } finally {
    if (session) {
      await session.stop();
    }
    await cloud.close();
    await rm(ephemeralRoot, { recursive: true, force: true });
    report.timings.testMs = Date.now() - tTestStart;
  }
}

async function runLiveQaMode(opts, prepared, outDir, report) {
  const tTestStart = Date.now();
  const profileDir = resolve(opts.profileDir);
  assertNotSystemProfilePath(profileDir);
  await mkdir(profileDir, { recursive: true });

  const electronEnv = {
    PUBLIC_SUPABASE_URL: prepared.liveApiUrl,
    PUBLIC_SUPABASE_ANON_KEY: prepared.liveAnonKey,
    PUBLIC_MCP_ORIGIN: prepared.liveMcpOrigin,
  };

  let session = null;
  try {
    session = await launchElectronAndConnect({
      binaryPath: prepared.binaryPath,
      userDataDir: profileDir,
      env: electronEnv,
      telemetry: report.telemetry,
    });
    report.timings.bootMs = session.bootMs;
    const { page } = session;

    // Wait for either Auth Gate or Workspace Shell.
    await page
      .locator('[data-slot="auth-screen"], [data-app-shell=""]')
      .first()
      .waitFor({ state: "visible", timeout: 20_000 });

    const isSignedOut = await page.getByRole("button", { name: "Continue with GitHub" }).isVisible().catch(() => false);
    if (isSignedOut) {
      const authShot = await captureScreen(page, outDir, "01-auth-gate.png");
      report.screenshots.authGate = authShot;
      report.liveSignInRequired = true;
      recordCheck(report, "live_profile_signed_in", false, {
        message: "Live QA profile is not signed in yet.",
        screenshot: authShot,
      });
      console.log(`\nLive QA profile is not signed in yet (${profileDir}).`);
      console.log("To initialize this QA profile ONCE (credentials persist across all future local app.asar rebuilds):");
      console.log(`  "${prepared.binaryPath}" --user-data-dir="${profileDir}" --use-mock-keychain`);
      console.log("Sign in with your dedicated QA account, quit the app, then re-run --mode live with the same --profile-dir.\n");
      return;
    }

    await waitForWorkspaceShell(page, 25_000);
    recordCheck(report, "live_profile_signed_in", true, { profileDir });

    await runNavigationAndGeometrySuite({ page, outDir, report, isLocalMode: false });

    // Non-destructively click any existing real sidebar row under `Agent threads`.
    const hasAgentThreads = await page.getByText("Agent threads", { exact: true }).first().isVisible().catch(() => false);
    if (hasAgentThreads) {
      const firstThreadRow = page.locator("aside nav section, aside [data-slot='nav-section']")
        .filter({ hasText: "Agent threads" })
        .locator("button")
        .first();
      if (await firstThreadRow.isVisible().catch(() => false)) {
        await firstThreadRow.click();
        await page.waitForTimeout(2500);
        const unavailableVisible = await page.evaluate(() => (document.body?.innerText ?? "").includes("Local thread unavailable"));
        const threadShot = await captureScreen(page, outDir, "09-local-thread-click.png");
        report.screenshots.localThreadClick = threadShot;
        recordCheck(report, "live_sidebar_agent_thread_click", !unavailableVisible, {
          unavailableVisible,
          pathname: await page.evaluate(() => window.location.pathname),
          screenshot: threadShot,
        });
      }
    }

    recordCheck(report, "zero_uncaught_pageerrors", report.telemetry.pageErrors.length === 0, {
      count: report.telemetry.pageErrors.length,
    });
  } finally {
    if (session) {
      await session.stop();
    }
    report.timings.testMs = Date.now() - tTestStart;
  }
}

function formatMs(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms)) return "n/a";
  return `${(ms / 1000).toFixed(2)}s`;
}

function printSummary(report, reportPath) {
  console.log("\n=== CommonSwarm Desktop QA Loop Summary ===");
  console.log(`Mode:      ${report.mode}`);
  console.log(`QA App:    ${report.qaAppPath} (base reused: ${report.cachedBaseReused})`);
  console.log(`Report:    ${reportPath}`);
  console.log(
    `Timings:   build=${formatMs(report.timings.buildMs)} | pack+sign=${formatMs(report.timings.packSignMs)} | boot=${formatMs(report.timings.bootMs)} | test=${formatMs(report.timings.testMs)} | total=${formatMs(report.timings.totalMs)}`,
  );
  console.log("");
  for (const check of report.checks) {
    const icon = check.status === "pass" ? "PASS" : "FAIL";
    const extra = check.error
      ? ` (${check.error})`
      : check.unavailableVisible === true
        ? " (Local thread unavailable rendered!)"
        : check.pathname
          ? ` (${check.pathname})`
          : "";
    console.log(`  [${icon}] ${check.name}${extra}`);
  }
  console.log("");
  console.log(
    `Telemetry: consoleErrors=${report.telemetry.consoleErrors.length}, pageErrors=${report.telemetry.pageErrors.length}, failedRequests=${report.telemetry.failedRequests.length}`,
  );
  console.log(`Overall:   ${report.ok ? "PASS" : "FAIL"}\n`);
}

export async function runDesktopQaLoop(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);
  if (opts.help) {
    printUsage();
    return { ok: true, help: true };
  }

  const tTotalStart = Date.now();
  const outDir = resolve(opts.outDir ?? join(tmpdir(), `commonswarm-desktop-qa-report-${Date.now()}`));
  assertNotSystemProfilePath(outDir);
  await mkdir(outDir, { recursive: true });

  const prepared = await prepareQaAppBundle(opts);

  const report = {
    schemaVersion: 1,
    mode: opts.mode,
    startedAt: new Date(tTotalStart).toISOString(),
    finishedAt: null,
    ok: false,
    qaAppPath: prepared.qaAppPath,
    baseApp: prepared.baseApp,
    cachedBaseReused: prepared.cachedBaseReused,
    asarBytes: prepared.asarBytes,
    outDir,
    timings: {
      buildMs: prepared.timings.buildMs,
      packSignMs: prepared.timings.packSignMs,
      bootMs: null,
      restartBootMs: null,
      testMs: null,
      totalMs: null,
    },
    screenshots: {},
    checks: [],
    geometryAudits: [],
    telemetry: {
      consoleErrors: [],
      pageErrors: [],
      failedRequests: [],
      mainStdout: [],
      mainStderr: [],
    },
  };

  try {
    if (opts.mode === "local") {
      await runLocalQaMode(opts, prepared, outDir, report);
    } else {
      await runLiveQaMode(opts, prepared, outDir, report);
    }
  } finally {
    report.timings.totalMs = Date.now() - tTotalStart;
    report.finishedAt = new Date().toISOString();
    report.ok = report.checks.length > 0 && report.checks.every((c) => c.status === "pass");
    const reportPath = join(outDir, "report.json");
    await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    printSummary(report, reportPath);
  }

  return report;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const report = await runDesktopQaLoop(process.argv.slice(2));
  if (!report.ok) {
    process.exitCode = 1;
  }
}
