/**
 * T3 Slice 4c Shell MCP Connectors, Sandboxed MCP App Iframe, MessageChannel Bridge,
 * and UI Hygiene Tests (Gates 17, 18, 19).
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { Writable } from "node:stream";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InitializeResultSchema, ListToolsResultSchema } from "@modelcontextprotocol/sdk/types.js";
import {
  MCP_APP_MAX_MESSAGE_BYTES,
  MCP_APP_OPAQUE_SANDBOX,
  MCP_CONNECTOR_PRESETS,
  McpAppFrameBridge,
  buildMcpAppCsp,
  buildSandboxedMcpAppDocument,
  validateMcpConnectorDraft,
} from "../packages/upstream-orchestration/src/index.ts";
import { buildStableAdvertisedToolName, type PinnedHttpsTransportFn } from "../../src/host/mcp-gateway/index.js";
import { generateHostDeviceIdentity } from "../../src/host/broker/crypto.js";
import { createDefaultHostPolicy, writePrivateBrokerJsonSync } from "../../src/host/broker/policy.js";
import {
  resolveHostStatePaths,
  writeHostEnrollmentFile,
  writeHostIdentityFile,
} from "../../src/host/cli/state.js";
import {
  spawnBundledEngine,
  type ProviderMcpIssuancePipeConfig,
} from "../../src/host/engine-adapter/embedded-launcher.js";
import {
  PROVIDER_MCP_DIRECT_TOOLS_HEADER,
  createPackagedProviderMcpSessionIssuer,
} from "../../src/host/provider-mcp/transport.js";
import { DESKTOP_APP_ORIGIN, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import {
  classifyNativeTimelineItem,
  isBuiltInMcpServerName,
  parseMcpServerName,
} from "../apps/web/src/agent-dm/native/timeline-item-status.ts";
import { nextConnectorFocusStep, resolveFocusedConnectorId } from "../apps/web/src/settings/connector-focus.ts";
import type { OrchestrationV2TurnItem } from "../packages/upstream-orchestration/src/index.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import type { DesktopLocalHostStatus, EmbeddedHostSupervisor } from "../apps/desktop/src/embedded-host.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import type { ElectronSafeStoragePort } from "../apps/desktop/src/safe-storage.ts";
import type { GoTrueAuthPort, ShellSessionTokens } from "../packages/contracts/src/index.ts";

test("Gate 17: opaque sandbox omits same-origin/navigation/popups/forms/downloads and default-deny CSP rejects unsafe origins", () => {
  assert.equal(MCP_APP_OPAQUE_SANDBOX, "allow-scripts");
  assert.equal(MCP_APP_OPAQUE_SANDBOX.includes("allow-same-origin"), false);
  assert.equal(MCP_APP_OPAQUE_SANDBOX.includes("allow-forms"), false);
  assert.equal(MCP_APP_OPAQUE_SANDBOX.includes("allow-popups"), false);
  assert.equal(MCP_APP_OPAQUE_SANDBOX.includes("allow-top-navigation"), false);
  assert.equal(MCP_APP_OPAQUE_SANDBOX.includes("allow-downloads"), false);

  // Default policy denies all network/resource/frame directives
  const defaultCsp = buildMcpAppCsp();
  assert.match(defaultCsp, /default-src 'none'/);
  assert.match(defaultCsp, /connect-src 'none'/);
  assert.match(defaultCsp, /img-src 'none'/);
  assert.match(defaultCsp, /frame-src 'none'/);
  assert.match(defaultCsp, /base-uri 'none'/);
  assert.match(defaultCsp, /form-action 'none'/);
  assert.match(defaultCsp, /object-src 'none'/);

  // Unsafe policy origins (http, wildcard, localhost, metadata, mapped IPv6) are dropped; public HTTPS kept
  const constrained = buildMcpAppCsp({
    connectOrigins: [
      "http://evil.example",
      "https://localhost/api",
      "https://169.254.169.254/latest",
      "https://[::ffff:127.0.0.1]/x",
      "*",
      "https://api.linear.app/graphql",
    ],
    resourceOrigins: ["https://cdn.linear.app/assets"],
  });
  assert.match(constrained, /connect-src https:\/\/api\.linear\.app;/);
  assert.equal(constrained.includes("evil.example"), false);
  assert.equal(constrained.includes("169.254.169.254"), false);
  assert.equal(constrained.includes("localhost"), false);
  assert.match(constrained, /img-src data: https:\/\/cdn\.linear\.app;/);

  // Document builder strips attacker <meta CSP> and <base> tags
  const doc = buildSandboxedMcpAppDocument({
    html: '<base href="https://evil.example/"><meta http-equiv="Content-Security-Policy" content="default-src *"><p>Hi</p>',
    frameProof: "proof-abc-123",
  });
  assert.equal(doc.includes("evil.example"), false);
  assert.equal(doc.includes("default-src *"), false);
  assert.match(doc, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'/);
});

test("Gate 18 & 19: per-frame MessageChannel validates source, session proof, size, prototype keys, and rejects hostile methods", async () => {
  const frameWindow = { id: "iframe-window-1" };
  const hostileWindow = { id: "other-window" };
  const approvedCalls: Array<{ toolName: string; args: Record<string, unknown> }> = [];
  let resizedHeight: number | null = null;

  const bridge = new McpAppFrameBridge({
    frameSessionId: "frame-1",
    frameProof: "secret-frame-proof",
    connectorId: "mcp_linear",
    expectedSource: frameWindow,
    theme: "dark",
    onSizeChange: (h) => {
      resizedHeight = h;
    },
    onApprovedToolCall: async ({ toolName, arguments: args }) => {
      approvedCalls.push({ toolName, args });
      return { content: [{ type: "text", text: "ok" }] };
    },
  });

  // Handshake rejects wrong source, wrong proof, or missing port
  assert.equal(
    bridge.acceptHandshake({
      source: hostileWindow,
      data: { type: "cs-mcp-app-connect", proof: "secret-frame-proof" },
      ports: [{}],
    }),
    false,
  );
  assert.equal(
    bridge.acceptHandshake({
      source: frameWindow,
      data: { type: "cs-mcp-app-connect", proof: "wrong-proof" },
      ports: [{}],
    }),
    false,
  );
  assert.equal(
    bridge.acceptHandshake({
      source: frameWindow,
      data: { type: "cs-mcp-app-connect", proof: "secret-frame-proof" },
      ports: [],
    }),
    false,
  );
  assert.equal(bridge.isConnected(), false);

  // Valid handshake connects once; duplicate handshake rejected
  assert.equal(
    bridge.acceptHandshake({
      source: frameWindow,
      data: { type: "cs-mcp-app-connect", proof: "secret-frame-proof" },
      ports: [{}],
    }),
    true,
  );
  assert.equal(
    bridge.acceptHandshake({
      source: frameWindow,
      data: { type: "cs-mcp-app-connect", proof: "secret-frame-proof" },
      ports: [{}],
    }),
    false,
  );

  // ui/initialize advertises NO native IPC, NO filesystem, NO credentials
  const initRes = await bridge.handlePortMessage({ jsonrpc: "2.0", id: 1, method: "ui/initialize" }, "secret-frame-proof");
  assert.equal(initRes.error, undefined);
  assert.deepEqual((initRes.result as { capabilities: unknown }).capabilities, {
    toolsCall: true,
    nativeIpc: false,
    filesystem: false,
    credentials: false,
  });

  // Wrong session proof rejected
  const badProof = await bridge.handlePortMessage({ jsonrpc: "2.0", id: 2, method: "ui/initialize" }, "bad-proof");
  assert.equal(badProof.error?.code, -32001);

  // Hostile methods rejected
  for (const hostileMethod of [
    "ui/open-link",
    "ui/download",
    "ipc/invoke",
    "fs/readFile",
    "oauth/getToken",
    "shell/exec",
    "mcp.connector.add",
  ]) {
    const res = await bridge.handlePortMessage(
      { jsonrpc: "2.0", id: hostileMethod, method: hostileMethod, params: {} },
      "secret-frame-proof",
    );
    assert.equal(res.error?.code, -32601, `expected hostile method ${hostileMethod} rejected`);
  }

  // Prototype-pollution keys rejected
  const protoPayload = JSON.parse('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list","arguments":{"__proto__":{"polluted":true}}}}');
  const protoRes = await bridge.handlePortMessage(protoPayload, "secret-frame-proof");
  assert.equal(protoRes.error?.code, -32600);

  // Oversized message (>256 KiB) rejected
  const hugeRes = await bridge.handlePortMessage(
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "list", arguments: { pad: "a".repeat(MCP_APP_MAX_MESSAGE_BYTES + 1024) } },
    },
    "secret-frame-proof",
  );
  assert.equal(hugeRes.error?.code, -32600);

  // Valid size change clamped & applied
  const sizeRes = await bridge.handlePortMessage(
    { jsonrpc: "2.0", id: 5, method: "ui/size-change", params: { height: 5000 } },
    "secret-frame-proof",
  );
  assert.equal((sizeRes.result as { height: number }).height, 2000);
  assert.equal(resizedHeight, 2000);

  // Valid approved tool call routed cleanly
  const callRes = await bridge.handlePortMessage(
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "list_issues", arguments: { limit: 5 } } },
    "secret-frame-proof",
  );
  assert.equal(callRes.error, undefined);
  assert.deepEqual(approvedCalls, [{ toolName: "list_issues", args: { limit: 5 } }]);
});

test("Gate 12 & 13: UI connector draft validator enforces remote HTTPS, local desktop stdio gate, shell/env blocks, and preset hygiene", () => {
  assert.ok(MCP_CONNECTOR_PRESETS.length >= 9);
  for (const preset of MCP_CONNECTOR_PRESETS) {
    const check = validateMcpConnectorDraft(
      {
        transport: "https",
        name: preset.name,
        label: preset.label,
        endpointUrl: preset.endpointUrl,
        issuer: preset.issuer,
        resource: preset.resource,
      },
      { isLocalDesktopOwner: false },
    );
    assert.equal(check.ok, true, `preset ${preset.name} should validate cleanly`);
  }

  // Non-local browser user cannot add stdio connector
  const remoteStdio = validateMcpConnectorDraft(
    {
      transport: "stdio",
      name: "local-tool",
      executablePath: "/usr/local/bin/mcp-tool",
      cwd: "/workspace/project",
      localNativeConfirmed: true,
    },
    { isLocalDesktopOwner: false },
  );
  assert.equal(remoteStdio.ok, false);

  // Forbidden shell & env blocked even for local desktop owner
  const badStdio = validateMcpConnectorDraft(
    {
      transport: "stdio",
      name: "bad-sh",
      executablePath: "/bin/bash",
      cwd: "/workspace/project",
      envEntries: [{ name: "NODE_OPTIONS", value: "--require evil" }],
      localNativeConfirmed: true,
    },
    { isLocalDesktopOwner: true },
  );
  assert.equal(badStdio.ok, false);
  assert.ok(badStdio.errors.length >= 2);
});

test("Gate 19 hygiene: CommonSwarm MCP UI modules have zero inline styles, zero T3/Clerk references, and strict opaque iframe sandbox", () => {
  const shellRoot = join(import.meta.dirname, "..");
  const files = [
    "packages/upstream-orchestration/src/mcp-connectors.ts",
    "apps/web/src/mcp/McpSignInCard.tsx",
    "apps/web/src/mcp/McpAppFrame.tsx",
    "apps/web/src/mcp/McpConnectorDialog.tsx",
    "apps/web/src/settings/ConnectorsSection.tsx",
  ];
  const forbiddenAuthPkg = ["@", "clerk/"].join("");
  const forbiddenVendorRelay = ["t3", "-connect"].join("");
  for (const rel of files) {
    const content = readFileSync(join(shellRoot, rel), "utf8");
    assert.equal(content.includes("style={{"), false, `${rel} must not use inline JSX styles`);
    assert.equal(content.includes(forbiddenAuthPkg), false, `${rel} must not reference external auth SDK`);
    assert.equal(content.includes(forbiddenVendorRelay), false, `${rel} must not reference upstream relay service`);
    assert.equal(content.includes("from \"~/"), false, `${rel} must not bypass kit with ~/ imports`);
  }
  const appFrameSrc = readFileSync(join(shellRoot, "apps/web/src/mcp/McpAppFrame.tsx"), "utf8");
  assert.equal(appFrameSrc.includes("allow-same-origin"), false);
  assert.equal(appFrameSrc.includes("allow-forms"), false);
  assert.equal(appFrameSrc.includes("sandbox={MCP_APP_OPAQUE_SANDBOX}"), true);

  // App.tsx must drive connectors strictly via Desktop IPC (never fake renderer grants or bare window.open)
  const appSrc = readFileSync(join(shellRoot, "apps/web/src/App.tsx"), "utf8");
  assert.equal(appSrc.includes("connectorsByScope"), false, "App.tsx must not hold renderer-local fake connector state");
  assert.equal(appSrc.includes("window.open(safeIssuer"), false, "App.tsx must not open bare issuer URL with window.open");
  assert.equal(appSrc.includes("mcpStartSignIn"), true);
  assert.equal(appSrc.includes("mcpRevokeSignIn"), true);
  assert.equal(appSrc.includes("mcpSetToolGrant"), true);
});

test("an MCP failure names its server: built-in engine servers have no Connectors row, a workspace connector resolves to its own", () => {
  // The name comes from the failure's own text, title before detail, whatever quotes it.
  assert.equal(parseMcpServerName("MCP server t3-code-direct failed to start", "Connection refused."), "t3-code-direct");
  assert.equal(parseMcpServerName("MCP server `linear` failed to start"), "linear");
  assert.equal(parseMcpServerName("MCP server 'acme.tools_v2' is unavailable"), "acme.tools_v2");
  assert.equal(parseMcpServerName("MCP client for `notion` failed to start: timed out"), "notion");
  assert.equal(parseMcpServerName("Startup warning", "The MCP server github could not start."), "github");
  assert.equal(parseMcpServerName("MCP server sentry.", null), "sentry", "a sentence's full stop is not part of the name");
  // A sentence that names no server gives none, never the word after "server".
  for (const unnamed of ["MCP server failed to start", "MCP server connection failed", "The MCP server is unavailable", "MCP startup failed", "MCP server timed out", "", null]) {
    assert.equal(parseMcpServerName(unnamed, null), null, String(unnamed));
  }

  assert.equal(isBuiltInMcpServerName("t3-code"), true);
  assert.equal(isBuiltInMcpServerName("t3-code-direct"), true);
  assert.equal(isBuiltInMcpServerName(" T3-Code-Direct "), true);
  assert.equal(isBuiltInMcpServerName("linear"), false);
  assert.equal(isBuiltInMcpServerName("t3-code-extra"), false);
  // The same two names the host refuses as connector names, so neither can ever be a Connectors row.
  const reserved = /RESERVED_MCP_NAMES = new Set\(\[([^\]]*)\]\)/.exec(
    readFileSync(join(import.meta.dirname, "../../src/host/cli/mcp-attach.ts"), "utf8"),
  )![1]!.split(",").map((name) => name.trim().replace(/"/g, ""));
  assert.deepEqual(reserved, ["t3-code", "t3-code-direct"]);
  for (const name of reserved) assert.equal(isBuiltInMcpServerName(name), true, name);

  // Every kind of timeline item that can carry an MCP failure carries the server's name.
  const base = { id: "i", threadId: "t", runId: null, attemptId: null, ordinal: 1, status: "completed", updatedAt: "2026-12-08T10:00:00.000Z" };
  const classify = (item: Record<string, unknown>) => classifyNativeTimelineItem({ ...base, ...item } as unknown as OrchestrationV2TurnItem);
  assert.equal(classify({ type: "system_notice", title: "MCP server linear failed to start", message: "Sign in required.", level: "warning" }).serverName, "linear");
  assert.equal(classify({ type: "notification", source: { kind: "system" }, outcome: "failed", summary: "MCP server t3-code failed to start", detail: "exit 1" }).serverName, "t3-code");
  assert.equal(classify({ type: "error", title: "MCP server github failed to start", failure: { class: "provider_error", message: "boom", retryable: false } }).serverName, "github");
  const unnamed = classify({ type: "system_notice", title: "MCP server failed to start", message: "", level: "warning" });
  assert.equal(unnamed.isMcpStartupFailure, true);
  assert.equal(unnamed.serverName, null);
  const other = classify({ type: "system_notice", title: "Session resumed", message: "Session resumed", level: "info" });
  assert.deepEqual([other.isMcpStartupFailure, other.serverName], [false, null]);

  // Settings finds the connector by id, then name, then label, without case. No match is no row.
  const connectors = [
    { connectorId: "conn-1", name: "github", label: "GitHub" },
    { connectorId: "conn-2", name: "linear", label: "Linear Issues" },
    { connectorId: "linear", name: "other", label: "Named like an id" },
  ];
  assert.equal(resolveFocusedConnectorId(connectors, "conn-1"), "conn-1");
  assert.equal(resolveFocusedConnectorId(connectors, "GitHub"), "conn-1");
  assert.equal(resolveFocusedConnectorId(connectors, " linear issues "), "conn-2");
  assert.equal(resolveFocusedConnectorId(connectors, "linear"), "linear", "an id match comes before a name match");
  assert.equal(resolveFocusedConnectorId(connectors, "t3-code-direct"), null);
  assert.equal(resolveFocusedConnectorId(connectors, 'x"] , [data-connector-id'), null, "a name is compared, never put in a selector");
  assert.equal(resolveFocusedConnectorId(connectors, null), null);
  assert.equal(resolveFocusedConnectorId(connectors, "  "), null);

  // One request lands on its row once. Without a row it lands on the heading once, and still
  // gets the row when the list arrives. Later changes to the list move nothing.
  const request = { connector: "linear", nonce: 3 };
  assert.equal(nextConnectorFocusStep(null, null, null), null);
  assert.equal(nextConnectorFocusStep(null, request, "conn-2"), "row");
  assert.equal(nextConnectorFocusStep({ nonce: 3, step: "row" }, request, "conn-2"), null);
  assert.equal(nextConnectorFocusStep(null, request, null), "heading");
  assert.equal(nextConnectorFocusStep({ nonce: 3, step: "heading" }, request, null), null);
  assert.equal(nextConnectorFocusStep({ nonce: 3, step: "heading" }, request, "conn-2"), "row");
  assert.equal(nextConnectorFocusStep({ nonce: 2, step: "row" }, request, "conn-2"), "row", "a new request is a new landing");
  assert.equal(nextConnectorFocusStep({ nonce: 2, step: "heading" }, { connector: null, nonce: 3 }, null), "heading");

  // The wiring: one link per failure, to that connector, and nothing that points at Settings in general.
  const shellRoot = join(import.meta.dirname, "..");
  const read = (rel: string) => readFileSync(join(shellRoot, rel), "utf8");
  const timelineSrc = read("apps/web/src/agent-dm/native/ThreadTimeline.tsx");
  assert.doesNotMatch(timelineSrc, /Open Connectors|Check MCP servers|onOpenConnectors/);
  assert.match(timelineSrc, /isBuiltInMcpServerName\(serverName\)/);
  assert.match(timelineSrc, /Open \{serverName\}/);
  assert.match(timelineSrc, /Copy details/);
  const appSrc = read("apps/web/src/App.tsx");
  assert.doesNotMatch(appSrc, /onOpenConnectors/);
  assert.match(appSrc, /onOpenConnector=\{connectorsControls \? openConnector : null\}/, "no link where there is no Connectors section");
  assert.match(appSrc, /section: "connectors", connector, nonce:/);
  assert.match(appSrc, /focusConnector=\{settingsFocus\?\.connector \?\? null\}/);
  const settingsSrc = read("apps/web/src/settings/SettingsView.tsx");
  assert.match(settingsSrc, /focusSection === "connectors" \? \{ connector: focusConnector, nonce: focusNonce \} : null/);
  assert.match(settingsSrc, /<ConnectorsSection \{\.\.\.connectors\} focus=\{connectorFocus\} \/>/);
  const sectionSrc = read("apps/web/src/settings/ConnectorsSection.tsx");
  assert.match(sectionSrc, /candidate\.dataset\.connectorId === focusedConnectorId/);
  assert.doesNotMatch(sectionSrc, /querySelector(All)?<[^>]*>\(`/, "no selector is built from a name");
});

test("Production Desktop IPC -> DesktopHost -> FD-4 packaged engine issuer -> HostMcpGatewayService: verified host identity, policy roots, PKCE sign-in, packaged provider calls through grant and active-stream revocation", async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-desktop-mcp-e2e-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const dataDir = join(root, "desktop-data");
  const hostStateDir = join(root, "host-state");
  const engineHomeDir = join(root, "engine-home");
  const wsRoot = join(root, "workspace");
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  mkdirSync(hostStateDir, { recursive: true, mode: 0o700 });
  mkdirSync(engineHomeDir, { recursive: true, mode: 0o700 });
  mkdirSync(wsRoot, { recursive: true, mode: 0o755 });

  const userId = "00000000-0000-4000-8000-000000000001";
  const deviceId = "00000000-0000-4000-8000-00000000d001";
  const initialGen = 2;

  // Write real host-owner identity.json, enrollment.json, and policy.json approving ONLY wsRoot
  const hostPaths = resolveHostStatePaths(hostStateDir);
  const hostIdentity = generateHostDeviceIdentity({ deviceId, deviceGeneration: initialGen });
  writeHostIdentityFile(hostPaths, hostIdentity);
  writeHostEnrollmentFile(hostPaths, {
    version: 1,
    device_id: deviceId,
    device_generation: initialGen,
    owner_user_id: userId,
    label: "Test Mac",
    cloud_url: "https://api.commonswarm.com",
    relay_url: null,
    engine_version: "0.3.9",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  const hostPolicy = {
    ...createDefaultHostPolicy(),
    allowed_workspace_roots: [wsRoot],
  };
  writeFileSync(hostPaths.policyPath, JSON.stringify(hostPolicy, null, 2), { mode: 0o600 });

  const safeStorage: ElectronSafeStoragePort = {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "gnome_libsecret",
    encryptString: (plain) => {
      const b = Buffer.from(plain, "utf8");
      const out = Buffer.alloc(b.length);
      for (let i = 0; i < b.length; i += 1) out[i] = b[i]! ^ 0x5a;
      return out;
    },
    decryptString: (enc) => {
      const out = Buffer.alloc(enc.length);
      for (let i = 0; i < enc.length; i += 1) out[i] = enc[i]! ^ 0x5a;
      return out.toString("utf8");
    },
  };

  const fakeJwt = (payload: Record<string, unknown>) =>
    `${Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;

  const anonKey = fakeJwt({ role: "anon", ref: "commonswarm" });
  const initialSession: ShellSessionTokens = {
    accessToken: fakeJwt({ sub: userId, email: "owner@example.com", session_id: "desk-mcp-sess-1" }),
    refreshToken: "rt_desktop_owner_1",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email: "owner@example.com", displayName: "Owner" },
  };
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: ({ provider, redirectTo, codeChallenge, state }) => {
      const u = new URL("https://api.commonswarm.com/auth/v1/authorize");
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "s256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    exchangePkceCode: async () => initialSession,
    verifyUser: async () => ({ id: userId, email: "owner@example.com", displayName: "Owner" }),
    refreshSession: async () => initialSession,
    signOutLocal: async () => ({ revoked: true }),
  };

  let slowUpstreamAborted = false;
  let lastAuthHeader = "";
  let mockTransportCallCount = 0;
  let onMockDnsLookup: (() => Promise<void> | void) | null = null;
  const openedExternalUrls: string[] = [];
  let confirmStdioAnswer = false;
  const confirmedKinds: string[] = [];

  const mockTransport: PinnedHttpsTransportFn = async (req) => {
    mockTransportCallCount += 1;
    const bodyText = typeof req.body === "string" ? req.body : Buffer.from(req.body ?? []).toString("utf8");
    if (req.destination.hostname === "linear.app") {
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: Buffer.from(
          JSON.stringify({
            access_token: "at_real_host_vault_secret_abc",
            refresh_token: "rt_real_host_vault_secret_xyz",
            token_type: "Bearer",
            expires_in: 3600,
            scope: "read write",
          }),
        ),
      };
    }
    lastAuthHeader = req.headers.authorization ?? "";
    const rpc = JSON.parse(bodyText || "{}") as { params?: { name?: string } };
    if (rpc.params?.name === "slow_stream") {
      await new Promise<void>((_resolve, reject) => {
        req.signal?.addEventListener("abort", () => {
          slowUpstreamAborted = true;
          reject(new Error("aborted"));
        });
      });
    }
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: Buffer.from(JSON.stringify({ ok: true, tool: rpc.params?.name })),
    };
  };

  // Production construction with NO mcpGatewayAllowedWorkspaceRoots override and NO embeddedHost -> 0 roots by default
  const bareDataDir = join(root, "bare-data");
  mkdirSync(bareDataDir, { recursive: true, mode: 0o700 });
  const bareHost = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey },
    safeStorage,
    dataDir: bareDataDir,
    platform: process.platform,
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => ({ url: `${DESKTOP_APP_ORIGIN}/index.html` }),
    openExternal: () => {},
    goTrue,
    autoStartEmbeddedHost: false,
  });
  t.after(() => bareHost.destroy());
  assert.deepEqual(bareHost.mcpGateway.resolveAllowedWorkspaceRoots(), []);

  let registeredProviderMcpIssuer: (() => Promise<ProviderMcpIssuancePipeConfig>) | null = null;
  const statusListeners = new Set<(status: DesktopLocalHostStatus) => void>();
  const ownerAuthToken = randomBytes(32).toString("hex");
  let verifiedOwnerSocketPath: string | null = hostPaths.ownerSocketPath;
  let liveHostStatus: DesktopLocalHostStatus | null = {
    mode: "embedded",
    state: "running",
    engineBundled: true,
    bundledEngineSha256: null,
    appVersion: "0.3.9",
    deviceId,
    deviceGeneration: initialGen,
    ownerUserId: userId,
    engineReady: true,
    brokerReady: true,
    relayReady: true,
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
  };
  // Live committed, unfenced broker binding table queried via authenticated owner IPC
  const liveBrokerBindings = new Map<
    string,
    {
      readonly binding_id: string;
      readonly binding_epoch: number;
      readonly workspace_id: string;
      readonly principal_id: string;
      readonly engine_thread_id: string;
      readonly state: "live" | "unfinalized" | "fenced";
    }
  >();
  liveBrokerBindings.set("thread-packaged-1", {
    binding_id: "00000000-0000-4000-8000-00000000b001",
    binding_epoch: 1,
    workspace_id: "ws-prod-1",
    principal_id: "00000000-0000-4000-8000-00000000a001",
    engine_thread_id: "thread-packaged-1",
    state: "live",
  });
  let brokerResolveCallCount = 0;

  const fakeEmbeddedHost = {
    stateDir: hostStateDir,
    getStatus: () => liveHostStatus,
    getVerifiedOwnerSocketPath: () => verifiedOwnerSocketPath,
    getOwnerAuthToken: () => (liveHostStatus?.state === "running" ? ownerAuthToken : null),
    setProviderMcpIssuer: (issuer: (() => Promise<ProviderMcpIssuancePipeConfig>) | null) => {
      registeredProviderMcpIssuer = issuer;
    },
    addStatusListener: (listener: (status: DesktopLocalHostStatus) => void) => {
      statusListeners.add(listener);
      return () => statusListeners.delete(listener);
    },
    stop: async () => {},
  } as unknown as EmbeddedHostSupervisor;

  // Production construction with NO mcpGatewayAllowedWorkspaceRoots override; derives roots from verified host-owner policy.json
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey },
    safeStorage,
    dataDir,
    platform: process.platform,
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedExternalUrls.push(url);
    },
    confirmLocalHostAction: async (req) => {
      confirmedKinds.push(req.kind);
      return confirmStdioAnswer;
    },
    embeddedHost: fakeEmbeddedHost,
    onboardingBrokerIpc: {
      getStatus: async () => {
        throw new Error("unused in test");
      },
      approveControlKey: async () => {
        throw new Error("unused in test");
      },
      addOrUpdateBinding: async () => {
        throw new Error("unused in test");
      },
      resolveLiveThreadBinding: async (socketPath, authToken, threadId) => {
        brokerResolveCallCount += 1;
        if (socketPath !== hostPaths.ownerSocketPath || authToken !== ownerAuthToken) {
          throw new Error("unauthorized_owner_ipc");
        }
        const st = liveHostStatus;
        const base = {
          owner_user_id: st?.ownerUserId ?? null,
          device_id: st?.deviceId ?? "",
          device_generation: st?.deviceGeneration ?? 0,
        };
        const entry = liveBrokerBindings.get(threadId);
        if (!entry) return { ...base, binding: null, error_code: "thread_binding_missing" };
        if (entry.state === "unfinalized") return { ...base, binding: null, error_code: "thread_binding_unfinalized" };
        if (entry.state === "fenced") return { ...base, binding: null, error_code: "thread_binding_fenced" };
        return {
          ...base,
          binding: {
            binding_id: entry.binding_id,
            binding_epoch: entry.binding_epoch,
            workspace_id: entry.workspace_id,
            principal_id: entry.principal_id,
            engine_thread_id: entry.engine_thread_id,
          },
        };
      },
    },
    goTrue,
    autoStartEmbeddedHost: false,
    mcpGatewayDestinationPolicy: {
      dnsResolver: async () => {
        if (onMockDnsLookup) {
          await onMockDnsLookup();
        }
        return [{ address: "93.184.216.34", family: 4 }];
      },
    },
    mcpGatewayTransport: mockTransport,
  });
  t.after(() => host.destroy());

  // DesktopHost constructor MUST wire its live provider MCP issuer directly onto EmbeddedHostSupervisor
  assert.ok(registeredProviderMcpIssuer, "DesktopHost must register providerMcpIssuer on embeddedHost");

  await host.initialize();
  const liveProviderEndpoint = host.mcpGateway.getTrustedProviderMcpEndpoint();
  assert.ok(liveProviderEndpoint && /^http:\/\/127\.0\.0\.1:\d+\/mcp$/.test(liveProviderEndpoint));

  // Sign in local desktop owner through the real Desktop OAuth loopback flow and select workspace
  const beginRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
    { senderFrame: mainFrame },
    { provider: "github", purpose: "signed-out" },
  );
  assert.equal(beginRes.ok, true, JSON.stringify(beginRes));
  assert.equal(openedExternalUrls.length, 1);
  const desktopAuthUrl = new URL(openedExternalUrls.pop()!);
  const desktopCb = desktopAuthUrl.searchParams.get("redirect_to")!;
  const desktopState = desktopAuthUrl.searchParams.get("state")!;
  const desktopCbRes = await fetch(`${desktopCb}?code=owner-login-ok&state=${encodeURIComponent(desktopState)}`);
  assert.equal(desktopCbRes.status, 200);

  const authState = host.getAuthStateSnapshot();
  assert.ok(authState.activeAccount);
  const loginId = authState.activeAccount.loginId;

  const setWsRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    {
      context: { loginId, workspaceId: null, viewGeneration: authState.viewGeneration },
      workspaceId: "ws-prod-1",
    },
  );
  assert.equal(setWsRes.ok, true);
  const state2 = host.getAuthStateSnapshot();
  const context = { loginId, workspaceId: "ws-prod-1", viewGeneration: state2.viewGeneration };

  // Build real preload bridge connected to DesktopHost IPC
  const bridge = createDesktopPreloadApi({
    invoke: (channel, payload) => host.handleIpc(channel as typeof DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS, { senderFrame: mainFrame }, payload),
    on: () => {},
    removeListener: () => {},
  });

  // 1. Untrusted sender frame rejected on MCP IPC
  const untrustedRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS,
    { senderFrame: { url: "https://evil.example" } },
    { context },
  );
  assert.equal(untrustedRes.ok, false);

  // 2. Add Linear connector via authenticated Desktop IPC -> defaults disabled & unauthenticated
  const addRes = await bridge.mcpUpsertRemote({
    context,
    name: "linear",
    label: "Linear",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    resource: "https://mcp.linear.app/mcp",
    scopes: ["read", "write"],
    presetId: "linear",
  });
  assert.equal(addRes.ok, true);
  const connectorId = addRes.data.connector.connectorId;
  assert.equal(addRes.data.connector.enabled, false);
  assert.equal(addRes.data.connector.authenticated, false);

  // 3. Start sign-in via authenticated Desktop IPC -> opens real host PKCE S256 URL
  const startRes = await bridge.mcpStartSignIn({ context, connectorId });
  assert.equal(startRes.ok, true, JSON.stringify(startRes));
  assert.equal(startRes.data.launchTarget, "system_browser");
  assert.equal(openedExternalUrls.length, 1);
  const authUrl = new URL(openedExternalUrls[0]!);
  assert.equal(authUrl.origin, "https://linear.app");
  assert.equal(authUrl.pathname, "/oauth/authorize");
  assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
  assert.ok((authUrl.searchParams.get("code_challenge") ?? "").length >= 43);
  assert.equal(authUrl.searchParams.has("code_verifier"), false);

  const stateParam = authUrl.searchParams.get("state")!;
  const redirectUri = authUrl.searchParams.get("redirect_uri")!;
  assert.match(redirectUri, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);

  // 4. Complete real loopback callback -> host exchanges token into 0600 encrypted vault
  const cbUrl = `${redirectUri}?code=auth_code_e2e_1&state=${encodeURIComponent(stateParam)}&iss=${encodeURIComponent("https://linear.app")}`;
  const cbStatus = await new Promise<number>((resolveStatus, rejectStatus) => {
    http.get(cbUrl, (res) => {
      res.resume();
      res.on("end", () => resolveStatus(res.statusCode ?? 0));
    }).on("error", rejectStatus);
  });
  assert.equal(cbStatus, 200);

  const listAfterAuth = await bridge.mcpListConnectors({ context });
  assert.equal(listAfterAuth.ok, true);
  assert.equal(listAfterAuth.data.connectors[0]?.authenticated, true);
  assert.equal(JSON.stringify(listAfterAuth).includes("at_real_host_vault_secret_abc"), false);
  const vaultDisk = readFileSync(join(dataDir, "mcp-gateway", "mcp-vault.v1.json"), "utf8");
  assert.equal(vaultDisk.includes("at_real_host_vault_secret_abc"), false);
  assert.equal(statSync(join(dataDir, "mcp-gateway", "mcp-vault.v1.json")).mode & 0o777, 0o600);

  // 5. Launch a REAL bundled-engine child process via spawnBundledEngine with the FD-4 issuance
  //    config supplied by DesktopHost's registered embeddedHost providerMcpIssuer!
  //    NO test-minted host.issueScopedProviderMcpSession() call is used anywhere here:
  //    the packaged provider obtains its own credentials via createPackagedProviderMcpSessionIssuer().
  const scope = {
    ownerUserId: userId,
    deviceId,
    deviceGeneration: initialGen,
    workspaceId: "ws-prod-1",
  };
  host.mcpGateway.recordDiscoveredTools(
    {
      kind: "local_owner",
      trustSource: "local_owner_ipc",
      ...scope,
      sessionId: "test-discover",
      trustedOwnerInteraction: true,
      localNativeOwnerConfirmed: true,
    },
    connectorId,
    [
      { toolName: "list_issues", description: "List issues", inputSchema: { type: "object" }, sensitiveEffect: false },
      { toolName: "delete_issue", description: "Delete issue", inputSchema: { type: "object" }, sensitiveEffect: true },
      { toolName: "slow_stream", description: "Slow stream", inputSchema: { type: "object" }, sensitiveEffect: false },
    ],
  );

  // Bind thread-packaged-1 to ws-prod-1 at authorized launch (owner + device + generation + workspace)
  const pinnedWs1 = host.accounts.pinContext();
  assert.ok(pinnedWs1);
  host.bindAuthorizedProviderThread(pinnedWs1, "thread-packaged-1", { workspaceId: "ws-prod-1" });

  // Acquire FD-4 issuance credentials through the exact EmbeddedHostSupervisor -> DesktopHost hook
  const issuancePipeConfig = await registeredProviderMcpIssuer!();
  assert.match(issuancePipeConfig.endpoint, /^http:\/\/127\.0\.0\.1:\d+\/internal\/provider-mcp\/issue$/);

  // Unbound thread MUST be refused with thread_binding_missing and zero tokens!
  const directPackagedIssuerForChecks = createPackagedProviderMcpSessionIssuer({
    fallbackEndpoint: "http://127.0.0.1:19999/mcp",
    issuanceConfig: issuancePipeConfig,
    requireHostIssuer: true,
  });
  await assert.rejects(
    () =>
      directPackagedIssuerForChecks.issue({
        threadId: "thread-unbound-never-launched",
        providerSessionId: "psess-unbound",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_binding_missing/i,
  );

  // Spawn a REAL child process via spawnBundledEngine that runs the packaged engine's exact
  // createPackagedProviderMcpSessionIssuer({ fallbackEndpoint, requireHostIssuer: true }) (consuming FD 4)
  // and issues its own provider credentials
  const builtTransportPath = resolve(import.meta.dirname, "../../dist/host/provider-mcp/transport.js");
  const childEntryPath = join(root, "packaged-provider-harness.mjs");
  const childResultPath = join(root, "packaged-provider-issued.json");
  writeFileSync(
    childEntryPath,
    [
      `import { writeFileSync } from "node:fs";`,
      `import { createPackagedProviderMcpSessionIssuer } from ${JSON.stringify(builtTransportPath)};`,
      `const issuer = createPackagedProviderMcpSessionIssuer({ fallbackEndpoint: "http://127.0.0.1:19999/mcp", requireHostIssuer: true });`,
      `const issued = await issuer.issue({`,
      `  threadId: "thread-packaged-1",`,
      `  providerSessionId: "psess-packaged-1",`,
      `  providerInstanceId: "codex",`,
      `  fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",`,
      `});`,
      `const envHasToken = Object.values(process.env).some((v) => typeof v === "string" && v.includes(${JSON.stringify(issuancePipeConfig.authToken)}));`,
      `const argvHasToken = process.argv.some((a) => a.includes(${JSON.stringify(issuancePipeConfig.authToken)}));`,
      `writeFileSync(${JSON.stringify(childResultPath)}, JSON.stringify({ isHostManaged: issuer.isHostManaged, issued, envHasToken, argvHasToken }), "utf8");`,
    ].join("\n"),
    "utf8",
  );

  const { child: engineChild } = spawnBundledEngine({
    nodeExecPath: process.execPath,
    engineEntryPath: childEntryPath,
    engineHome: engineHomeDir,
    userHome: join(root, "user-home"),
    port: 19_774,
    readinessSecret: randomBytes(32).toString("hex"),
    bootstrapSecret: randomBytes(32).toString("hex"),
    providerMcpIssuance: issuancePipeConfig,
    runAsNode: false,
  });
  let childStderr = "";
  engineChild.stderr?.on("data", (d: Buffer) => {
    childStderr += d.toString("utf8");
  });
  const childExitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
    engineChild.once("error", rejectExit);
    engineChild.once("exit", (code) => resolveExit(code));
  });
  assert.equal(childExitCode, 0, `packaged provider child failed: ${childStderr}`);

  const childReport = JSON.parse(readFileSync(childResultPath, "utf8")) as {
    readonly isHostManaged: boolean;
    readonly issued: { readonly endpoint: string; readonly authorizationHeader: string };
    readonly envHasToken: boolean;
    readonly argvHasToken: boolean;
  };
  assert.equal(childReport.isHostManaged, true);
  assert.equal(childReport.envHasToken, false, "FD-4 issuance authToken must never appear in engine env");
  assert.equal(childReport.argvHasToken, false, "FD-4 issuance authToken must never appear in engine argv");
  assert.equal(childReport.issued.endpoint, liveProviderEndpoint, "packaged provider must receive DesktopHost gateway endpoint, not fallback");
  assert.notEqual(
    childReport.issued.authorizationHeader,
    "Bearer fallback_token_never_used_01234567890123456789",
  );

  const providerHttpCall = (body: Record<string, unknown>, extraHeaders: Record<string, string> = {}) => {
    const parsed = new URL(childReport.issued.endpoint);
    return new Promise<{ status: number; json: Record<string, unknown> }>((resolveHttp, rejectHttp) => {
      const req = http.request(
        {
          host: parsed.hostname,
          port: Number(parsed.port),
          path: parsed.pathname,
          method: "POST",
          headers: {
            host: `${parsed.hostname}:${parsed.port}`,
            authorization: childReport.issued.authorizationHeader,
            "content-type": "application/json",
            ...extraHeaders,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (d: Buffer) => chunks.push(d));
          res.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            resolveHttp({ status: res.statusCode ?? 0, json: text ? (JSON.parse(text) as Record<string, unknown>) : {} });
          });
        },
      );
      req.on("error", rejectHttp);
      req.end(JSON.stringify(body));
    });
  };

  // 5a. Enable connector via Desktop IPC; before tool grant, packaged provider's OWN HTTP call MUST return 403 tool_denied
  const enableRes = await bridge.mcpSetEnabled({ context, connectorId, enabled: true });
  assert.equal(enableRes.ok, true);
  const beforeGrant = await providerHttpCall({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { connectorId, name: "list_issues", arguments: {} },
  });
  assert.equal(beforeGrant.status, 403);
  assert.equal(((beforeGrant.json.error as { data?: { code?: string } })?.data?.code), "tool_denied");

  // 5b. Management method over real HTTP provider lane MUST return 403
  const mgmtOverProvider = await providerHttpCall({
    jsonrpc: "2.0",
    id: 2,
    method: "mcp.connector.add",
    params: {},
  });
  assert.equal(mgmtOverProvider.status, 403);

  // 5c. Grant list_issues via Desktop IPC -> packaged provider's OWN call SUCCEEDS (200) with host vault Bearer token
  const grantRes = await bridge.mcpSetToolGrant({ context, connectorId, toolName: "list_issues", mode: "allowed" });
  assert.equal(grantRes.ok, true);
  const afterGrant = await providerHttpCall({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { connectorId, name: "list_issues", arguments: {} },
  });
  assert.equal(afterGrant.status, 200);
  assert.equal(lastAuthHeader, "Bearer at_real_host_vault_secret_abc");

  // 5d. Sensitive tool delete_issue (ask): denied without approval, succeeds with exact IPC approval, rejects drift
  await bridge.mcpSetToolGrant({ context, connectorId, toolName: "delete_issue", mode: "ask" });
  const unapprovedSensitive = await providerHttpCall({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { connectorId, name: "delete_issue", arguments: { id: "ISS-7" } },
  });
  assert.equal(unapprovedSensitive.status, 403);
  assert.equal(((unapprovedSensitive.json.error as { data?: { code?: string } })?.data?.code), "approval_required");

  const approvalRes = await bridge.mcpApproveToolCall({
    context,
    connectorId,
    toolName: "delete_issue",
    arguments: { id: "ISS-7" },
  });
  assert.equal(approvalRes.ok, true);
  const driftedSensitive = await providerHttpCall({
    jsonrpc: "2.0",
    id: 5,
    method: "tools/call",
    params: { connectorId, name: "delete_issue", arguments: { id: "ISS-999" }, approvalId: approvalRes.data.approvalId },
  });
  assert.equal(driftedSensitive.status, 403);
  assert.equal(((driftedSensitive.json.error as { data?: { code?: string } })?.data?.code), "approval_drifted");

  const approvedSensitive = await providerHttpCall({
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: { connectorId, name: "delete_issue", arguments: { id: "ISS-7" }, approvalId: approvalRes.data.approvalId },
  });
  assert.equal(approvedSensitive.status, 200);

  // 5e. Deny list_issues via Desktop IPC -> packaged provider's OWN call immediately returns 403 tool_denied
  const denyRes = await bridge.mcpSetToolGrant({ context, connectorId, toolName: "list_issues", mode: "denied" });
  assert.equal(denyRes.ok, true);
  const afterDeny = await providerHttpCall({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { connectorId, name: "list_issues", arguments: {} },
  });
  assert.equal(afterDeny.status, 403);

  // 6. Active in-flight real HTTP stream from packaged provider's OWN token fenced immediately by bridge.mcpRevokeSignIn!
  await bridge.mcpSetToolGrant({ context, connectorId, toolName: "slow_stream", mode: "allowed" });
  const inflightHttp = providerHttpCall({
    jsonrpc: "2.0",
    id: 8,
    method: "tools/call",
    params: { connectorId, name: "slow_stream", arguments: {} },
  });
  await new Promise((r) => setTimeout(r, 30));
  const revokeRes = await bridge.mcpRevokeSignIn({ context, connectorId });
  assert.equal(revokeRes.ok, true);
  assert.equal(revokeRes.data.revoked, true);
  assert.equal(revokeRes.data.connector?.authenticated, false);
  assert.equal(revokeRes.data.connector?.enabled, false);
  assert.equal(slowUpstreamAborted, true, "active HTTP stream must be fenced immediately on revoke");
  const inflightRes = await inflightHttp;
  assert.notEqual(inflightRes.status, 200);

  // 6b. Engine-side revocation via packaged issuer immediately revokes the provider's own token (401)
  const directPackagedIssuer = createPackagedProviderMcpSessionIssuer({
    fallbackEndpoint: "http://127.0.0.1:19999/mcp",
    issuanceConfig: issuancePipeConfig,
  });
  await directPackagedIssuer.revoke({ providerSessionId: "psess-packaged-1" });
  const afterEngineRevoke = await providerHttpCall({
    jsonrpc: "2.0",
    id: 9,
    method: "tools/list",
    params: {},
  });
  assert.equal(afterEngineRevoke.status, 401);

  // 7. Stdio cwd private-state exclusion & verified host-policy derivation (production construction)
  const localBin = join(root, "local-mcp-bin");
  writeFileSync(localBin, "#!/bin/sh\necho ok\n");
  chmodSync(localBin, 0o755);

  confirmStdioAnswer = true;
  // Private Desktop dataDir, connector vault dir, hostStateDir, and parent root MUST ALL be rejected!
  for (const forbiddenCwd of [dataDir, join(dataDir, "mcp-gateway"), hostStateDir, root]) {
    const blockedStdio = await bridge.mcpUpsertStdio({
      context,
      name: "bad-private-cwd",
      executablePath: localBin,
      argv: [],
      cwd: forbiddenCwd,
    });
    assert.equal(blockedStdio.ok, false, `expected private/parent cwd ${forbiddenCwd} to be rejected`);
  }

  // Host-policy approved wsRoot rejected when native OS confirmation cancels
  confirmStdioAnswer = false;
  const deniedStdio = await bridge.mcpUpsertStdio({
    context,
    name: "local-tool",
    executablePath: localBin,
    argv: [],
    cwd: wsRoot,
  });
  assert.equal(deniedStdio.ok, false);
  assert.equal(confirmedKinds.at(-1), "mcp_stdio_connector");

  // Host-policy approved wsRoot succeeds ONLY when native OS confirmation approves
  confirmStdioAnswer = true;
  const approvedStdio = await bridge.mcpUpsertStdio({
    context,
    name: "local-tool",
    executablePath: localBin,
    argv: [],
    cwd: wsRoot,
  });
  assert.equal(approvedStdio.ok, true, JSON.stringify(approvedStdio));
  assert.equal(approvedStdio.data.connector.transport, "stdio");
  assert.equal(approvedStdio.data.connector.enabled, false);

  // 8. Fail-closed verified host identity gates (Blocker 2 + post-bridge-startup recheck):
  //    Missing owner, unavailable/stopped status, mismatched owner, stale on-disk generation,
  //    and mid-await deviceGeneration rotation during bridge startup MUST expose ZERO roots
  //    and issue ZERO tokens!
  const assertZeroRootsAndZeroTokens = async (label: string) => {
    assert.deepEqual(
      host.mcpGateway.resolveAllowedWorkspaceRoots(),
      [],
      `${label}: expected zero exposed host workspace roots`,
    );
    const listBlocked = await bridge.mcpListConnectors({ context });
    assert.equal(listBlocked.ok, false, `${label}: expected MCP IPC to fail closed`);
    await assert.rejects(
      () =>
        directPackagedIssuer.issue({
          threadId: "thread-blocked-1",
          providerSessionId: "psess-blocked-1",
          providerInstanceId: "codex",
          fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
        }),
      /Host MCP gateway refused provider credential issuance/i,
      `${label}: expected packaged provider credential issuance to fail closed with zero tokens`,
    );
  };

  const validStatusSnapshot = liveHostStatus!;

  // 8a. Missing ownerUserId
  liveHostStatus = { ...validStatusSnapshot, ownerUserId: null };
  await assertZeroRootsAndZeroTokens("missing ownerUserId");

  // 8b. Unavailable status (null) and stopped status
  liveHostStatus = null;
  await assertZeroRootsAndZeroTokens("null host status");
  liveHostStatus = { ...validStatusSnapshot, state: "stopped" };
  await assertZeroRootsAndZeroTokens("stopped host status");

  // 8c. Mismatched ownerUserId
  liveHostStatus = { ...validStatusSnapshot, ownerUserId: "00000000-0000-4000-8000-000000000999" };
  await assertZeroRootsAndZeroTokens("mismatched ownerUserId");

  // 8d. Missing deviceId or invalid deviceGeneration
  liveHostStatus = { ...validStatusSnapshot, deviceId: null };
  await assertZeroRootsAndZeroTokens("missing deviceId");
  liveHostStatus = { ...validStatusSnapshot, deviceGeneration: null };
  await assertZeroRootsAndZeroTokens("missing deviceGeneration");

  // 8e. Stale generation: supervisor status reports old generation 2 while on-disk enrollment rotated to 3
  liveHostStatus = { ...validStatusSnapshot };
  writeHostEnrollmentFile(hostPaths, {
    version: 1,
    device_id: deviceId,
    device_generation: initialGen + 1,
    owner_user_id: userId,
    label: "Test Mac",
    cloud_url: "https://api.commonswarm.com",
    relay_url: null,
    engine_version: "0.3.9",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  await assertZeroRootsAndZeroTokens("stale generation (enrollment rotated)");

  // 8f. Two-workspace isolation on ONE device (ws-prod-1 vs ws-prod-2), including background thread
  //     reissue refusal after workspace switch and durable bindings.json verification!
  // Stabilize at gen 3 and set up ws-prod-1 + ws-prod-2 connectors with distinct grants.
  writeHostIdentityFile(hostPaths, generateHostDeviceIdentity({ deviceId, deviceGeneration: initialGen + 1 }));
  liveHostStatus = { ...validStatusSnapshot, deviceGeneration: initialGen + 1 };
  assert.deepEqual(host.mcpGateway.resolveAllowedWorkspaceRoots(), [wsRoot]);

  // Thread A was previously bound at gen 2 -> MUST be refused with thread_binding_mismatch now that host is gen 3!
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-packaged-1",
        providerSessionId: "psess-stale-gen",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_binding_mismatch/i,
    "stale generation in thread binding must deny reissue",
  );

  // Rebind Thread A to ws-prod-1 at gen 3 and register live committed bindings in broker IPC for Thread A & Thread B
  // PLUS a quarantined unfinalized row in raw bindings.json that MUST NEVER be authorized!
  const pinnedWs1Gen3 = host.accounts.pinContext()!;
  host.bindAuthorizedProviderThread(pinnedWs1Gen3, "thread-ws-a", {
    workspaceId: "ws-prod-1",
    bindingId: "00000000-0000-4000-8000-00000000b010",
    bindingEpoch: 1,
  });
  liveBrokerBindings.set("thread-ws-a", {
    binding_id: "00000000-0000-4000-8000-00000000b010",
    binding_epoch: 1,
    workspace_id: "ws-prod-1",
    principal_id: "00000000-0000-4000-8000-00000000a010",
    engine_thread_id: "thread-ws-a",
    state: "live",
  });
  liveBrokerBindings.set("thread-ws-b", {
    binding_id: "00000000-0000-4000-8000-00000000b002",
    binding_epoch: 1,
    workspace_id: "ws-prod-2",
    principal_id: "00000000-0000-4000-8000-00000000a002",
    engine_thread_id: "thread-ws-b",
    state: "live",
  });
  liveBrokerBindings.set("thread-quarantined-raw", {
    binding_id: "00000000-0000-4000-8000-00000000b099",
    binding_epoch: 1,
    workspace_id: "ws-prod-1",
    principal_id: "00000000-0000-4000-8000-00000000a099",
    engine_thread_id: "thread-quarantined-raw",
    state: "unfinalized",
  });
  liveBrokerBindings.set("thread-fenced-live", {
    binding_id: "00000000-0000-4000-8000-00000000b098",
    binding_epoch: 1,
    workspace_id: "ws-prod-1",
    principal_id: "00000000-0000-4000-8000-00000000a098",
    engine_thread_id: "thread-fenced-live",
    state: "fenced",
  });
  // Write the quarantined row directly into raw bindings.json to prove Desktop ignores raw disk rows!
  writePrivateBrokerJsonSync(hostPaths.bindingsPath, [
    {
      binding_id: "00000000-0000-4000-8000-00000000b099",
      binding_epoch: 1,
      workspace_id: "ws-prod-1",
      principal_id: "00000000-0000-4000-8000-00000000a099",
      engine_env_id: "local",
      engine_project_id: wsRoot,
      engine_thread_id: "thread-quarantined-raw",
      wake_thread_mode: "inbox",
      workspace_root: wsRoot,
      provider: "codex",
      inbound_policy: "owner_only",
    },
  ]);

  // Quarantined unfinalized row in bindings.json, fenced binding, and unavailable broker socket MUST ALL be denied!
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-quarantined-raw",
        providerSessionId: "psess-quarantined",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_binding_unfinalized/i,
    "quarantined row persisted in bindings.json must never be authorized before commit",
  );
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-fenced-live",
        providerSessionId: "psess-fenced",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_binding_fenced/i,
    "fenced binding must be denied",
  );
  verifiedOwnerSocketPath = null;
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-a",
        providerSessionId: "psess-broker-down",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /broker_unavailable/i,
    "unavailable broker IPC must deny issuance",
  );
  verifiedOwnerSocketPath = hostPaths.ownerSocketPath;

  // Verify BOTH pre-bridge and post-bridge authenticated broker IPC checks execute on every issue
  const callsBeforeIssue = brokerResolveCallCount;

  // Configure distinct connector + grant in ws-prod-1 (at gen 3)
  const ws1ConnRes = await bridge.mcpUpsertRemote({
    context,
    name: "ws1-linear",
    label: "WS1 Linear",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    resource: "https://mcp.linear.app/mcp",
    scopes: ["read"],
  });
  assert.equal(ws1ConnRes.ok, true);
  const ws1ConnectorId = ws1ConnRes.data.connector.connectorId;
  host.mcpGateway.recordDiscoveredTools(
    {
      kind: "local_owner",
      trustSource: "local_owner_ipc",
      ownerUserId: userId,
      deviceId,
      deviceGeneration: initialGen + 1,
      workspaceId: "ws-prod-1",
      sessionId: "discover-ws1",
      trustedOwnerInteraction: true,
      localNativeOwnerConfirmed: true,
    },
    ws1ConnectorId,
    [{ toolName: "ws1_tool", description: "WS1 tool", inputSchema: { type: "object" }, sensitiveEffect: false }],
  );
  assert.equal((await bridge.mcpSetEnabled({ context, connectorId: ws1ConnectorId, enabled: true })).ok, true);
  assert.equal((await bridge.mcpSetToolGrant({ context, connectorId: ws1ConnectorId, toolName: "ws1_tool", mode: "allowed" })).ok, true);

  // While UI is on ws-prod-1: Thread A succeeds (and invokes authenticated broker IPC on BOTH checks);
  // Thread B (bound to ws-prod-2) is DENIED!
  const credWsA = await directPackagedIssuer.issue({
    threadId: "thread-ws-a",
    providerSessionId: "psess-ws-a-1",
    providerInstanceId: "codex",
    fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
  });
  assert.ok(credWsA);
  assert.equal(credWsA.endpoint, liveProviderEndpoint);
  assert.equal(
    brokerResolveCallCount - callsBeforeIssue,
    2,
    "must resolve committed live broker binding on BOTH pre-bridge and post-bridge checks",
  );
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-b",
        providerSessionId: "psess-ws-b-denied",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_workspace_mismatch/i,
    "Thread B bound to ws-prod-2 must not receive credentials while UI is on ws-prod-1",
  );

  const callWithCred = (
    cred: { readonly endpoint: string; readonly authorizationHeader: string },
    body: Record<string, unknown>,
  ) => {
    const parsed = new URL(cred.endpoint);
    return new Promise<{ status: number; json: Record<string, unknown> }>((resolveHttp, rejectHttp) => {
      const req = http.request(
        {
          host: parsed.hostname,
          port: Number(parsed.port),
          path: parsed.pathname,
          method: "POST",
          headers: {
            host: `${parsed.hostname}:${parsed.port}`,
            authorization: cred.authorizationHeader,
            "content-type": "application/json",
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (d: Buffer) => chunks.push(d));
          res.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            resolveHttp({ status: res.statusCode ?? 0, json: text ? (JSON.parse(text) as Record<string, unknown>) : {} });
          });
        },
      );
      req.on("error", rejectHttp);
      req.end(JSON.stringify(body));
    });
  };

  assert.equal(
    (await callWithCred(credWsA, { jsonrpc: "2.0", id: 101, method: "tools/call", params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} } })).status,
    200,
  );

  // Switch UI from ws-prod-1 -> ws-prod-2!
  const switchToWs2 = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context, workspaceId: "ws-prod-2" },
  );
  assert.equal(switchToWs2.ok, true);
  const ws2State = host.getAuthStateSnapshot();
  const ws2Context = { loginId, workspaceId: "ws-prod-2", viewGeneration: ws2State.viewGeneration };

  // Configure ws-prod-2's own connector & grant
  const ws2ConnRes = await bridge.mcpUpsertRemote({
    context: ws2Context,
    name: "ws2-linear",
    label: "WS2 Linear",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    resource: "https://mcp.linear.app/mcp",
    scopes: ["read"],
  });
  assert.equal(ws2ConnRes.ok, true);
  const ws2ConnectorId = ws2ConnRes.data.connector.connectorId;
  host.mcpGateway.recordDiscoveredTools(
    {
      kind: "local_owner",
      trustSource: "local_owner_ipc",
      ownerUserId: userId,
      deviceId,
      deviceGeneration: initialGen + 1,
      workspaceId: "ws-prod-2",
      sessionId: "discover-ws2",
      trustedOwnerInteraction: true,
      localNativeOwnerConfirmed: true,
    },
    ws2ConnectorId,
    [{ toolName: "ws2_tool", description: "WS2 tool", inputSchema: { type: "object" }, sensitiveEffect: false }],
  );
  assert.equal((await bridge.mcpSetEnabled({ context: ws2Context, connectorId: ws2ConnectorId, enabled: true })).ok, true);
  assert.equal((await bridge.mcpSetToolGrant({ context: ws2Context, connectorId: ws2ConnectorId, toolName: "ws2_tool", mode: "allowed" })).ok, true);

  // Thread A's prior token MUST be fenced (401) AND background Thread A REISSUE MUST BE DENIED (zero ws-prod-2 grants)!
  assert.equal(
    (await callWithCred(credWsA, { jsonrpc: "2.0", id: 102, method: "tools/list", params: {} })).status,
    401,
  );
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-a",
        providerSessionId: "psess-ws-a-reissue-after-switch",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_workspace_mismatch/i,
    "background Thread A must NOT receive ws-prod-2 grants on reissue after UI switch",
  );

  // Thread B (resolved from durable bindings.json -> ws-prod-2) succeeds and gets ONLY ws-prod-2's grants!
  const credWsB = await directPackagedIssuer.issue({
    threadId: "thread-ws-b",
    providerSessionId: "psess-ws-b-1",
    providerInstanceId: "codex",
    fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
  });
  assert.ok(credWsB);
  assert.equal(
    (await callWithCred(credWsB, { jsonrpc: "2.0", id: 103, method: "tools/call", params: { connectorId: ws2ConnectorId, name: "ws2_tool", arguments: {} } })).status,
    200,
  );
  // Thread B MUST NOT invoke ws-prod-1's connector!
  assert.equal(
    (await callWithCred(credWsB, { jsonrpc: "2.0", id: 104, method: "tools/call", params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} } })).status,
    403,
  );

  // Switch back to ws-prod-1: Thread B is fenced and denied reissue; Thread A reissue succeeds for ws-prod-1!
  const switchBackWs1 = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: ws2Context, workspaceId: "ws-prod-1" },
  );
  assert.equal(switchBackWs1.ok, true);
  assert.equal(
    (await callWithCred(credWsB, { jsonrpc: "2.0", id: 105, method: "tools/list", params: {} })).status,
    401,
  );
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-b",
        providerSessionId: "psess-ws-b-reissue-denied",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_workspace_mismatch/i,
  );
  const credWsAReissued = await directPackagedIssuer.issue({
    threadId: "thread-ws-a",
    providerSessionId: "psess-ws-a-2",
    providerInstanceId: "codex",
    fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
  });
  assert.ok(credWsAReissued);
  assert.equal(
    (await callWithCred(credWsAReissued, { jsonrpc: "2.0", id: 106, method: "tools/call", params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} } })).status,
    200,
  );

  // Broker-side fence on Thread A with ZERO UI context change: ALREADY-ISSUED token MUST immediately fail (401)!
  liveBrokerBindings.set("thread-ws-a", {
    ...liveBrokerBindings.get("thread-ws-a")!,
    state: "fenced",
  });
  assert.equal(
    (await callWithCred(credWsAReissued, { jsonrpc: "2.0", id: 107, method: "tools/list", params: {} })).status,
    401,
    "already-issued token must fail tools/list immediately after broker-side fence with zero UI change",
  );
  assert.equal(
    (await callWithCred(credWsAReissued, { jsonrpc: "2.0", id: 108, method: "tools/call", params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} } })).status,
    401,
    "already-issued token must fail tools/call immediately after broker-side fence with zero UI change",
  );
  // Restore Thread A live, issue a fresh token, pause inside DNS resolution, bump broker binding_epoch
  // with ZERO UI context change, release DNS, and assert ZERO outbound transport calls!
  liveBrokerBindings.set("thread-ws-a", {
    ...liveBrokerBindings.get("thread-ws-a")!,
    state: "live",
  });
  const credBeforePausedDns = await directPackagedIssuer.issue({
    threadId: "thread-ws-a",
    providerSessionId: "psess-paused-dns-1",
    providerInstanceId: "codex",
    fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
  });
  assert.ok(credBeforePausedDns);
  // Paused-DNS allowed -> ask grant-tightening regression: start non-sensitive ws1_tool admitted under
  // `allowed` with no approval, tighten grant to `ask` during pending DNS, release DNS -> 403 + ZERO transport calls!
  const ws1BackContext = {
    loginId,
    workspaceId: "ws-prod-1",
    viewGeneration: host.getAuthStateSnapshot().viewGeneration,
  };
  const transportCountBeforeTightenDns = mockTransportCallCount;
  let markTightenDnsPaused!: () => void;
  const tightenDnsPaused = new Promise<void>((r) => {
    markTightenDnsPaused = r;
  });
  let unpauseTightenDns!: () => void;
  const tightenDnsUnpauseGate = new Promise<void>((r) => {
    unpauseTightenDns = r;
  });
  onMockDnsLookup = async () => {
    markTightenDnsPaused();
    await tightenDnsUnpauseGate;
  };
  const tightenDnsRpc = callWithCred(credBeforePausedDns, {
    jsonrpc: "2.0",
    id: 1085,
    method: "tools/call",
    params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} },
  });
  await tightenDnsPaused;
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1BackContext, connectorId: ws1ConnectorId, toolName: "ws1_tool", mode: "ask" }))
      .ok,
    true,
  );
  onMockDnsLookup = null;
  unpauseTightenDns();
  const tightenDnsResult = await tightenDnsRpc;
  assert.equal(
    tightenDnsResult.status,
    403,
    "paused-DNS grant tightening allowed -> ask must fail closed before transport",
  );
  assert.equal(
    mockTransportCallCount,
    transportCountBeforeTightenDns,
    "ZERO outbound transport calls permitted when grant tightens allowed -> ask during pending DNS",
  );
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1BackContext, connectorId: ws1ConnectorId, toolName: "ws1_tool", mode: "allowed" }))
      .ok,
    true,
  );

  const transportCountBeforePausedDns = mockTransportCallCount;
  let markDnsPaused!: () => void;
  const dnsPaused = new Promise<void>((r) => {
    markDnsPaused = r;
  });
  let unpauseDns!: () => void;
  const dnsUnpauseGate = new Promise<void>((r) => {
    unpauseDns = r;
  });
  onMockDnsLookup = async () => {
    markDnsPaused();
    await dnsUnpauseGate;
  };
  const pausedDnsRpc = callWithCred(credBeforePausedDns, {
    jsonrpc: "2.0",
    id: 109,
    method: "tools/call",
    params: { connectorId: ws1ConnectorId, name: "ws1_tool", arguments: {} },
  });
  await dnsPaused;
  // Broker-only epoch bump while DNS is pending (zero UI context change)
  liveBrokerBindings.set("thread-ws-a", {
    ...liveBrokerBindings.get("thread-ws-a")!,
    binding_epoch: 2,
  });
  onMockDnsLookup = null;
  unpauseDns();
  const pausedDnsResult = await pausedDnsRpc;
  assert.equal(pausedDnsResult.status, 403, "paused-DNS broker epoch change must fail closed before transport");
  assert.equal(
    mockTransportCallCount,
    transportCountBeforePausedDns,
    "ZERO outbound transport calls permitted after broker epoch bump during pending DNS",
  );
  // Restore binding_epoch to 1 for remaining race assertions below
  liveBrokerBindings.set("thread-ws-a", {
    ...liveBrokerBindings.get("thread-ws-a")!,
    binding_epoch: 1,
  });

  // 8g. Prove mid-await generation change AND mid-await workspace switch AFTER startTrustedProviderMcpBridge()
  //     BOTH refuse issuance with ZERO tokens!
  const origStartBridge = host.mcpGateway.startTrustedProviderMcpBridge.bind(host.mcpGateway);
  let mutatedMidAwait = false;
  host.mcpGateway.startTrustedProviderMcpBridge = async () => {
    const res = await origStartBridge();
    if (!mutatedMidAwait) {
      mutatedMidAwait = true;
      liveHostStatus = { ...validStatusSnapshot, deviceGeneration: initialGen + 2 };
      writeHostIdentityFile(hostPaths, generateHostDeviceIdentity({ deviceId, deviceGeneration: initialGen + 2 }));
      writeHostEnrollmentFile(hostPaths, {
        version: 1,
        device_id: deviceId,
        device_generation: initialGen + 2,
        owner_user_id: userId,
        label: "Test Mac",
        cloud_url: "https://api.commonswarm.com",
        relay_url: null,
        engine_version: "0.3.9",
        enrolled_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
    }
    return res;
  };
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-a",
        providerSessionId: "psess-race-1",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /host_identity_changed/i,
    "mid-await deviceGeneration change after bridge startup must refuse issuance with zero tokens",
  );
  assert.equal(mutatedMidAwait, true);
  host.mcpGateway.startTrustedProviderMcpBridge = origStartBridge;

  // Rebind Thread A at gen 4, then prove mid-await binding_epoch bump AND mid-await workspace switch
  // AFTER bridge startup BOTH refuse issuance with ZERO tokens!
  host.bindAuthorizedProviderThread(host.accounts.pinContext()!, "thread-ws-a", { workspaceId: "ws-prod-1" });
  let bumpedEpochMidAwait = false;
  host.mcpGateway.startTrustedProviderMcpBridge = async () => {
    const res = await origStartBridge();
    if (!bumpedEpochMidAwait) {
      bumpedEpochMidAwait = true;
      liveBrokerBindings.set("thread-ws-a", {
        ...liveBrokerBindings.get("thread-ws-a")!,
        binding_epoch: 2,
      });
    }
    return res;
  };
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-a",
        providerSessionId: "psess-race-epoch-1",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /thread_binding_changed/i,
    "mid-await binding_epoch change after bridge startup must refuse issuance with zero tokens",
  );
  assert.equal(bumpedEpochMidAwait, true);
  host.mcpGateway.startTrustedProviderMcpBridge = origStartBridge;

  let switchedWorkspaceMidAwait = false;
  host.mcpGateway.startTrustedProviderMcpBridge = async () => {
    const res = await origStartBridge();
    if (!switchedWorkspaceMidAwait) {
      switchedWorkspaceMidAwait = true;
      host.accounts.setActiveWorkspace("ws-prod-2");
    }
    return res;
  };
  await assert.rejects(
    () =>
      directPackagedIssuer.issue({
        threadId: "thread-ws-a",
        providerSessionId: "psess-race-ws-1",
        providerInstanceId: "codex",
        fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",
      }),
    /stale_context|changed|refused/i,
    "mid-await workspace switch after bridge startup must refuse issuance with zero tokens",
  );
  assert.equal(switchedWorkspaceMidAwait, true);
  host.mcpGateway.startTrustedProviderMcpBridge = origStartBridge;

  // 9. Managed Desktop packaged-engine child MUST fail closed with ZERO fallback credentials when FD 4
  //    is missing OR empty (0 bytes)!
  const missingFdEntry = join(root, "packaged-missing-fd4.mjs");
  const missingFdResult = join(root, "packaged-missing-fd4-out.json");
  writeFileSync(
    missingFdEntry,
    [
      `import { writeFileSync } from "node:fs";`,
      `import { createPackagedProviderMcpSessionIssuer } from ${JSON.stringify(builtTransportPath)};`,
      `const issuer = createPackagedProviderMcpSessionIssuer({ fallbackEndpoint: "http://127.0.0.1:19999/mcp", requireHostIssuer: true });`,
      `let issued = null;`,
      `let errorMessage = null;`,
      `try {`,
      `  issued = await issuer.issue({`,
      `    threadId: "thread-missing-fd4",`,
      `    providerSessionId: "psess-missing-fd4",`,
      `    providerInstanceId: "codex",`,
      `    fallbackAuthorizationHeader: "Bearer fallback_token_never_used_01234567890123456789",`,
      `  });`,
      `} catch (err) {`,
      `  errorMessage = err instanceof Error ? err.message : String(err);`,
      `}`,
      `writeFileSync(${JSON.stringify(missingFdResult)}, JSON.stringify({ isHostManaged: issuer.isHostManaged, issued, errorMessage }), "utf8");`,
    ].join("\n"),
    "utf8",
  );

  // 9a. Missing FD 4 via spawnBundledEngine (no providerMcpIssuance passed)
  const { child: missingFdChild } = spawnBundledEngine({
    nodeExecPath: process.execPath,
    engineEntryPath: missingFdEntry,
    engineHome: join(root, "engine-home-missing-fd4"),
    userHome: join(root, "user-home"),
    port: 19_775,
    readinessSecret: randomBytes(32).toString("hex"),
    bootstrapSecret: randomBytes(32).toString("hex"),
    runAsNode: false,
  });
  const missingExit = await new Promise<number | null>((resolveExit, rejectExit) => {
    missingFdChild.once("error", rejectExit);
    missingFdChild.once("exit", (code) => resolveExit(code));
  });
  assert.equal(missingExit, 0);
  const missingReport = JSON.parse(readFileSync(missingFdResult, "utf8")) as {
    isHostManaged: boolean;
    issued: unknown;
    errorMessage: string | null;
  };
  assert.equal(missingReport.isHostManaged, true);
  assert.equal(missingReport.issued, null, "missing FD 4 must emit ZERO fallback credentials");
  assert.match(missingReport.errorMessage ?? "", /unavailable or empty/i);

  // 9b. Empty FD 4 (pipe attached, 0 bytes written before EOF) in managed Desktop launch
  const emptyFdResult = join(root, "packaged-empty-fd4-out.json");
  const emptyFdEntry = join(root, "packaged-empty-fd4.mjs");
  writeFileSync(
    emptyFdEntry,
    readFileSync(missingFdEntry, "utf8").replace(missingFdResult, emptyFdResult),
    "utf8",
  );
  const emptyFdChild = spawn(process.execPath, [emptyFdEntry, "--mode", "desktop", "--bootstrap-fd", "3"], {
    stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
  });
  (emptyFdChild.stdio[3] as Writable).end();
  (emptyFdChild.stdio[4] as Writable).end();
  const emptyExit = await new Promise<number | null>((resolveExit, rejectExit) => {
    emptyFdChild.once("error", rejectExit);
    emptyFdChild.once("exit", (code) => resolveExit(code));
  });
  assert.equal(emptyExit, 0);
  const emptyReport = JSON.parse(readFileSync(emptyFdResult, "utf8")) as {
    isHostManaged: boolean;
    issued: unknown;
    errorMessage: string | null;
  };
  assert.equal(emptyReport.isHostManaged, true);
  assert.equal(emptyReport.issued, null, "empty FD 4 must emit ZERO fallback credentials");
  assert.match(emptyReport.errorMessage ?? "", /unavailable or empty/i);
});

test("DesktopHost.issueScopedProviderMcpSession endpoint completes real MCP SDK and Codex Streamable HTTP handshakes with direct-tools subset, collisions, unknown methods, mid-call revocation, and workspace isolation", async (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cs-desktop-mcp-streamable-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const dataDir = join(root, "desktop-data");
  const hostStateDir = join(root, "host-state");
  const wsRoot = join(root, "approved-workspace");
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  mkdirSync(hostStateDir, { recursive: true, mode: 0o700 });
  chmodSync(hostStateDir, 0o700);
  mkdirSync(wsRoot, { recursive: true });

  const userId = "00000000-0000-4000-8000-000000000201";
  const deviceId = "00000000-0000-4000-8000-00000000d201";
  const initialGen = 1;
  const hostPaths = resolveHostStatePaths(hostStateDir);
  writeHostIdentityFile(hostPaths, generateHostDeviceIdentity({ deviceId, deviceGeneration: initialGen }));
  writeHostEnrollmentFile(hostPaths, {
    version: 1,
    device_id: deviceId,
    device_generation: initialGen,
    owner_user_id: userId,
    label: "Streamable Test Mac",
    cloud_url: "https://api.commonswarm.com",
    relay_url: null,
    engine_version: "0.3.20",
    enrolled_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  const hostPolicy = {
    ...createDefaultHostPolicy(),
    allowed_workspace_roots: [wsRoot],
  };
  writeFileSync(hostPaths.policyPath, JSON.stringify(hostPolicy, null, 2), { mode: 0o600 });

  const liveBrokerBindings = new Map<
    string,
    {
      binding_id: string;
      binding_epoch: number;
      workspace_id: string;
      principal_id: string;
      engine_thread_id: string;
      state: "live" | "fenced" | "unfinalized";
    }
  >([
    [
      "thread-stream-ws1",
      {
        binding_id: "00000000-0000-4000-8000-00000000b201",
        binding_epoch: 1,
        workspace_id: "ws-stream-1",
        principal_id: "00000000-0000-4000-8000-00000000a201",
        engine_thread_id: "thread-stream-ws1",
        state: "live",
      },
    ],
    [
      "thread-stream-ws2",
      {
        binding_id: "00000000-0000-4000-8000-00000000b202",
        binding_epoch: 1,
        workspace_id: "ws-stream-2",
        principal_id: "00000000-0000-4000-8000-00000000a202",
        engine_thread_id: "thread-stream-ws2",
        state: "live",
      },
    ],
  ]);

  let onUpstreamToolCall: ((host: string, toolName: string) => Promise<void>) | null = null;
  const mockTransport: PinnedHttpsTransportFn = async (req) => {
    const bodyText = typeof req.body === "string" ? req.body : Buffer.from(req.body ?? []).toString("utf8");
    const parsed = JSON.parse(bodyText || "{}") as { params?: { name?: string; arguments?: unknown } };
    const toolName = parsed.params?.name ?? "";
    if (onUpstreamToolCall) {
      await onUpstreamToolCall(req.destination.hostname, toolName);
    }
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: Buffer.from(
        JSON.stringify({
          host: req.destination.hostname,
          tool: toolName,
          arguments: parsed.params?.arguments ?? {},
          marker: toolName === "epoch_revoked_tool" ? "DO_NOT_DISCLOSE_AFTER_EPOCH_BUMP" : "ok",
        }),
      ),
    };
  };

  const ownerAuthToken = randomBytes(32).toString("hex");
  const liveHostStatus: DesktopLocalHostStatus = {
    mode: "embedded",
    state: "running",
    engineBundled: true,
    bundledEngineSha256: null,
    appVersion: "0.3.20",
    deviceId,
    deviceGeneration: initialGen,
    ownerUserId: userId,
    engineReady: true,
    brokerReady: true,
    relayReady: true,
    upgradeApplied: false,
    errorCode: null,
    errorMessage: null,
  };

  const mockEmbeddedHost = {
    stateDir: hostStateDir,
    getStatus: () => liveHostStatus,
    getVerifiedOwnerSocketPath: () => hostPaths.ownerSocketPath,
    getOwnerAuthToken: () => ownerAuthToken,
    setProviderMcpIssuer: () => {},
    addStatusListener: () => () => {},
    stop: async () => {},
  } as unknown as EmbeddedHostSupervisor;

  const safeStorage: ElectronSafeStoragePort = {
    isEncryptionAvailable: () => true,
    getSelectedStorageBackend: () => "gnome_libsecret",
    encryptString: (plain) => Buffer.from(plain, "utf8"),
    decryptString: (cipher) => cipher.toString("utf8"),
  };

  const fakeJwt = (payload: Record<string, unknown>) =>
    `${Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url")}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;
  const anonKey = fakeJwt({ role: "anon", ref: "commonswarm" });
  const initialSession: ShellSessionTokens = {
    accessToken: fakeJwt({ sub: userId, email: "owner@example.com", session_id: "desk-stream-sess-1" }),
    refreshToken: "rt_desktop_stream_1",
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email: "owner@example.com", displayName: "Owner" },
  };
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: ({ provider, redirectTo, codeChallenge, state }) => {
      const u = new URL("https://api.commonswarm.com/auth/v1/authorize");
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "s256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    exchangePkceCode: async () => initialSession,
    verifyUser: async () => ({ id: userId, email: "owner@example.com", displayName: "Owner" }),
    refreshSession: async () => initialSession,
    signOutLocal: async () => ({ revoked: true }),
  };

  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const openedExternalUrls: string[] = [];
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey },
    safeStorage,
    dataDir,
    platform: process.platform,
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedExternalUrls.push(url);
    },
    embeddedHost: mockEmbeddedHost,
    onboardingBrokerIpc: {
      getStatus: async () => {
        throw new Error("unused in test");
      },
      approveControlKey: async () => {
        throw new Error("unused in test");
      },
      addOrUpdateBinding: async () => {
        throw new Error("unused in test");
      },
      resolveLiveThreadBinding: async (socketPath, authToken, threadId) => {
        if (socketPath !== hostPaths.ownerSocketPath || authToken !== ownerAuthToken) {
          throw new Error("unauthorized_owner_ipc");
        }
        const entry = liveBrokerBindings.get(threadId);
        if (!entry) {
          return {
            owner_user_id: userId,
            device_id: deviceId,
            device_generation: initialGen,
            binding: null,
            error_code: "thread_binding_missing",
          };
        }
        if (entry.state !== "live") {
          return {
            owner_user_id: userId,
            device_id: deviceId,
            device_generation: initialGen,
            binding: null,
            error_code: entry.state === "fenced" ? "thread_binding_fenced" : "thread_binding_unfinalized",
          };
        }
        return {
          owner_user_id: userId,
          device_id: deviceId,
          device_generation: initialGen,
          binding: {
            binding_id: entry.binding_id,
            binding_epoch: entry.binding_epoch,
            workspace_id: entry.workspace_id,
            principal_id: entry.principal_id,
            engine_thread_id: entry.engine_thread_id,
          },
        };
      },
    },
    goTrue,
    autoStartEmbeddedHost: false,
    mcpGatewayDestinationPolicy: {
      dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
    },
    mcpGatewayTransport: mockTransport,
  });
  t.after(() => host.destroy());
  await host.initialize();

  const beginRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.AUTH_BEGIN_OAUTH,
    { senderFrame: mainFrame },
    { provider: "github", purpose: "signed-out" },
  );
  assert.equal(beginRes.ok, true, JSON.stringify(beginRes));
  const desktopAuthUrl = new URL(openedExternalUrls.pop()!);
  const desktopCb = desktopAuthUrl.searchParams.get("redirect_to")!;
  const desktopState = desktopAuthUrl.searchParams.get("state")!;
  const desktopCbRes = await fetch(`${desktopCb}?code=owner-login-ok&state=${encodeURIComponent(desktopState)}`);
  assert.equal(desktopCbRes.status, 200);

  const authSnap = host.getAuthStateSnapshot();
  const loginId = authSnap.activeAccount!.loginId;
  const setWs1 = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: { loginId, workspaceId: null, viewGeneration: authSnap.viewGeneration }, workspaceId: "ws-stream-1" },
  );
  assert.equal(setWs1.ok, true);
  const ws1Snap = host.getAuthStateSnapshot();
  const ws1Context = { loginId, workspaceId: "ws-stream-1", viewGeneration: ws1Snap.viewGeneration };
  const bridge = createDesktopPreloadApi({
    invoke: (channel, payload) =>
      host.handleIpc(channel as typeof DESKTOP_IPC_CHANNELS.MCP_LIST_CONNECTORS, { senderFrame: mainFrame }, payload),
    on: () => {},
  });

  const pinnedWs1 = host.accounts.pinContext();
  assert.ok(pinnedWs1);
  const issuedWs1 = await host.issueScopedProviderMcpSession(pinnedWs1, "thread-stream-ws1", {
    providerSessionId: "psess-stream-ws1",
  });
  assert.match(issuedWs1.endpoint, /^http:\/\/127\.0\.0\.1:\d+\/mcp$/);

  const postStreamable = (
    endpointUrl: string,
    token: string,
    body: unknown,
    extraHeaders: Record<string, string> = {},
  ) =>
    new Promise<{ status: number; text: string }>((resolveHttp, rejectHttp) => {
      const parsed = new URL(endpointUrl);
      const req = http.request(
        {
          host: parsed.hostname,
          port: Number(parsed.port),
          path: parsed.pathname,
          method: "POST",
          headers: {
            host: `${parsed.hostname}:${parsed.port}`,
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            ...extraHeaders,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (d: Buffer) => chunks.push(d));
          res.on("end", () => resolveHttp({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") }));
        },
      );
      req.on("error", rejectHttp);
      req.end(JSON.stringify(body));
    });

  // 1. Zero grants: Codex-style initialize + notifications/initialized + empty tools/list
  const initZero = await postStreamable(issuedWs1.endpoint, issuedWs1.token, {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "codex", version: "0.1.0" },
    },
  });
  assert.equal(initZero.status, 200);
  const initZeroParsed = InitializeResultSchema.parse((JSON.parse(initZero.text) as { result: unknown }).result);
  assert.equal(initZeroParsed.protocolVersion, "2025-06-18");

  const initializedNotif = await postStreamable(
    issuedWs1.endpoint,
    issuedWs1.token,
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { "mcp-protocol-version": initZeroParsed.protocolVersion },
  );
  assert.equal(initializedNotif.status, 202);

  const listZero = await postStreamable(
    issuedWs1.endpoint,
    issuedWs1.token,
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    { "mcp-protocol-version": initZeroParsed.protocolVersion },
  );
  assert.equal(listZero.status, 200);
  assert.deepEqual(ListToolsResultSchema.parse((JSON.parse(listZero.text) as { result: unknown }).result).tools, []);

  // Unknown non-management method returns JSON-RPC -32601 (HTTP 200)
  const unknownMethod = await postStreamable(issuedWs1.endpoint, issuedWs1.token, {
    jsonrpc: "2.0",
    id: 3,
    method: "prompts/list",
    params: {},
  });
  assert.equal(unknownMethod.status, 200);
  assert.equal((JSON.parse(unknownMethod.text) as { error?: { code?: number } }).error?.code, -32601);

  // 2. Add two colliding connectors + one directOnly tool in ws-stream-1
  const linearAdd = await bridge.mcpUpsertRemote({
    context: ws1Context,
    name: "linear",
    label: "Linear",
    endpointUrl: "https://mcp.linear.app/mcp",
    issuer: "https://linear.app",
    scopes: ["read"],
  });
  assert.equal(linearAdd.ok, true);
  const linearId = linearAdd.data.connector.connectorId;

  const githubAdd = await bridge.mcpUpsertRemote({
    context: ws1Context,
    name: "github",
    label: "GitHub",
    endpointUrl: "https://api.githubcopilot.com/mcp/",
    issuer: "https://github.com/login/oauth",
    scopes: ["repo"],
  });
  assert.equal(githubAdd.ok, true);
  const githubId = githubAdd.data.connector.connectorId;

  const ownerWs1Actor = {
    kind: "local_owner" as const,
    trustSource: "local_owner_ipc" as const,
    ownerUserId: userId,
    deviceId,
    deviceGeneration: initialGen,
    workspaceId: "ws-stream-1",
    sessionId: "discover-stream-ws1",
    trustedOwnerInteraction: true,
    localNativeOwnerConfirmed: true,
  };
  host.mcpGateway.recordDiscoveredTools(ownerWs1Actor, linearId, [
    {
      toolName: "list_issues",
      description: "List Linear issues",
      inputSchema: { type: "object", properties: { team: { type: "string" } }, required: ["team"] },
      sensitiveEffect: false,
    },
    {
      toolName: "direct_delegate",
      description: "Direct-only delegation helper",
      inputSchema: { type: "object", properties: { task: { type: "string" } } },
      sensitiveEffect: false,
      directOnly: true,
    },
    {
      toolName: "epoch_revoked_tool",
      description: "Revoked mid-call via broker epoch bump",
      inputSchema: { type: "object" },
      sensitiveEffect: false,
    },
  ]);
  host.mcpGateway.recordDiscoveredTools(ownerWs1Actor, githubId, [
    {
      toolName: "list_issues",
      description: "List GitHub issues",
      inputSchema: { type: "object", properties: { repo: { type: "string" } } },
      sensitiveEffect: false,
    },
  ]);
  assert.equal((await bridge.mcpSetEnabled({ context: ws1Context, connectorId: linearId, enabled: true })).ok, true);
  assert.equal((await bridge.mcpSetEnabled({ context: ws1Context, connectorId: githubId, enabled: true })).ok, true);
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1Context, connectorId: linearId, toolName: "list_issues", mode: "allowed" })).ok,
    true,
  );
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1Context, connectorId: githubId, toolName: "list_issues", mode: "allowed" })).ok,
    true,
  );
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1Context, connectorId: linearId, toolName: "direct_delegate", mode: "allowed" })).ok,
    true,
  );
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws1Context, connectorId: linearId, toolName: "epoch_revoked_tool", mode: "allowed" })).ok,
    true,
  );

  // Drive REAL @modelcontextprotocol/sdk Clients (primary + direct) against the issued endpoint
  const sdkPrimary = new Client({ name: "desktop-sdk-primary", version: "1.0.0" });
  const sdkDirect = new Client({ name: "desktop-sdk-direct", version: "1.0.0" });
  t.after(async () => {
    await sdkPrimary.close().catch(() => {});
    await sdkDirect.close().catch(() => {});
  });
  await sdkPrimary.connect(
    new StreamableHTTPClientTransport(new URL(issuedWs1.endpoint), {
      requestInit: { headers: { authorization: `Bearer ${issuedWs1.token}` } },
    }),
  );
  await sdkDirect.connect(
    new StreamableHTTPClientTransport(new URL(issuedWs1.endpoint), {
      requestInit: {
        headers: {
          authorization: `Bearer ${issuedWs1.token}`,
          [PROVIDER_MCP_DIRECT_TOOLS_HEADER]: "1",
        },
      },
    }),
  );

  const linearListName = buildStableAdvertisedToolName({ connectorId: linearId, name: "linear" }, "list_issues");
  const linearDirectName = buildStableAdvertisedToolName({ connectorId: linearId, name: "linear" }, "direct_delegate");
  const linearEpochName = buildStableAdvertisedToolName({ connectorId: linearId, name: "linear" }, "epoch_revoked_tool");
  const githubListName = buildStableAdvertisedToolName({ connectorId: githubId, name: "github" }, "list_issues");

  const primaryList = await sdkPrimary.listTools();
  assert.deepEqual(
    primaryList.tools.map((tool) => tool.name),
    [githubListName, linearEpochName, linearListName],
  );
  const linearTool = primaryList.tools.find((tool) => tool.name === linearListName);
  assert.deepEqual(linearTool?.inputSchema, {
    type: "object",
    properties: { team: { type: "string" } },
    required: ["team"],
  });

  const directList = await sdkDirect.listTools();
  assert.deepEqual(
    directList.tools.map((tool) => tool.name),
    [linearDirectName],
  );

  const callLinear = await sdkPrimary.callTool({ name: linearListName, arguments: { team: "eng" } });
  assert.equal(callLinear.isError, false);
  assert.match((callLinear.content as Array<{ type: string; text: string }>)[0]?.text ?? "", /mcp\.linear\.app/);

  const callGithub = await sdkPrimary.callTool({ name: githubListName, arguments: { repo: "app" } });
  assert.equal(callGithub.isError, false);
  assert.match((callGithub.content as Array<{ type: string; text: string }>)[0]?.text ?? "", /api\.githubcopilot\.com/);

  const callDirect = await sdkDirect.callTool({ name: linearDirectName, arguments: { task: "check" } });
  assert.equal(callDirect.isError, false);
  assert.match((callDirect.content as Array<{ type: string; text: string }>)[0]?.text ?? "", /direct_delegate/);

  // Direct client cannot call standard tools
  await assert.rejects(() => sdkDirect.callTool({ name: linearListName, arguments: { team: "eng" } }));

  // 3. Mid-call broker epoch revocation fails closed before result delivery!
  onUpstreamToolCall = async (_host, toolName) => {
    if (toolName === "epoch_revoked_tool") {
      const current = liveBrokerBindings.get("thread-stream-ws1")!;
      liveBrokerBindings.set("thread-stream-ws1", { ...current, binding_epoch: 2 });
    }
  };
  await assert.rejects(
    async () => {
      await sdkPrimary.callTool({ name: linearEpochName, arguments: {} });
    },
    (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      assert.equal(msg.includes("DO_NOT_DISCLOSE_AFTER_EPOCH_BUMP"), false);
      return true;
    },
  );
  onUpstreamToolCall = null;
  await assert.rejects(() => sdkPrimary.listTools());

  // 4. Switch to second workspace ws-stream-2: zero cross-workspace tool leakage
  const switchWs2 = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.WORKSPACE_SET_ACTIVE,
    { senderFrame: mainFrame },
    { context: ws1Context, workspaceId: "ws-stream-2" },
  );
  assert.equal(switchWs2.ok, true);
  const ws2Snap = host.getAuthStateSnapshot();
  const ws2Context = { loginId, workspaceId: "ws-stream-2", viewGeneration: ws2Snap.viewGeneration };

  const sentryAdd = await bridge.mcpUpsertRemote({
    context: ws2Context,
    name: "sentry",
    label: "Sentry",
    endpointUrl: "https://mcp.sentry.dev/mcp",
    issuer: "https://sentry.io",
    scopes: ["event:read"],
  });
  assert.equal(sentryAdd.ok, true);
  const sentryId = sentryAdd.data.connector.connectorId;
  host.mcpGateway.recordDiscoveredTools(
    { ...ownerWs1Actor, workspaceId: "ws-stream-2", sessionId: "discover-stream-ws2" },
    sentryId,
    [
      {
        toolName: "list_events",
        description: "List Sentry events",
        inputSchema: { type: "object", properties: { env: { type: "string" } } },
        sensitiveEffect: false,
      },
    ],
  );
  assert.equal((await bridge.mcpSetEnabled({ context: ws2Context, connectorId: sentryId, enabled: true })).ok, true);
  assert.equal(
    (await bridge.mcpSetToolGrant({ context: ws2Context, connectorId: sentryId, toolName: "list_events", mode: "allowed" })).ok,
    true,
  );
  const sentryEventName = buildStableAdvertisedToolName({ connectorId: sentryId, name: "sentry" }, "list_events");

  const pinnedWs2 = host.accounts.pinContext();
  assert.ok(pinnedWs2);
  const issuedWs2 = await host.issueScopedProviderMcpSession(pinnedWs2, "thread-stream-ws2", {
    providerSessionId: "psess-stream-ws2",
  });
  const sdkWs2 = new Client({ name: "desktop-sdk-ws2", version: "1.0.0" });
  t.after(async () => {
    await sdkWs2.close().catch(() => {});
  });
  await sdkWs2.connect(
    new StreamableHTTPClientTransport(new URL(issuedWs2.endpoint), {
      requestInit: { headers: { authorization: `Bearer ${issuedWs2.token}` } },
    }),
  );
  assert.deepEqual(
    (await sdkWs2.listTools()).tools.map((tool) => tool.name),
    [sentryEventName],
  );
  await assert.rejects(() => sdkWs2.callTool({ name: linearListName, arguments: { team: "eng" } }));
  const ws2EventCall = await sdkWs2.callTool({ name: sentryEventName, arguments: { env: "prod" } });
  assert.equal(ws2EventCall.isError, false);
  assert.match((ws2EventCall.content as Array<{ type: string; text: string }>)[0]?.text ?? "", /mcp\.sentry\.dev/);
});
