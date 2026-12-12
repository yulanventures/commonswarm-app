import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { extractSurface, assertClassified, loadTypeScript } from "../scripts/check-stock-protocol-inventory.mjs";

test("the inventory loads typescript from the first shell app that has it installed", (t) => {
  const root = mkdtempSync(join(tmpdir(), "inventory-typescript-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const host = (name) => pathToFileURL(join(root, name, "package.json")).href;
  mkdirSync(join(root, "bare"));
  const installed = join(root, "installed", "node_modules", "typescript");
  mkdirSync(installed, { recursive: true });
  writeFileSync(join(installed, "package.json"), JSON.stringify({ name: "typescript", main: "index.js" }));
  writeFileSync(join(installed, "index.js"), "module.exports = { from: 'installed' };");
  assert.deepEqual(loadTypeScript([host("bare"), host("installed")]), { from: "installed" });
  assert.throws(() => loadTypeScript([host("bare")]), /no shell app has it installed/);
});

test("the shell apps and root pin the same typescript, so the load order cannot change the compiler", () => {
  const pins = ["desktop", "web", "mobile"].map((app) => {
    const manifest = JSON.parse(readFileSync(new URL(`../apps/${app}/package.json`, import.meta.url), "utf8"));
    return manifest.devDependencies?.typescript ?? manifest.dependencies?.typescript;
  });
  // The site build installs root's packages too, and Desktop's lookup walks up to root's typescript.
  const rootLock = JSON.parse(readFileSync(new URL("../../package-lock.json", import.meta.url), "utf8"));
  pins.push(rootLock.packages["node_modules/typescript"].version);
  assert.equal(new Set(pins).size, 1, `typescript pins differ (desktop, web, mobile, root lock): ${pins.join(", ")}`);
  assert.match(pins[0], /^\d+\.\d+\.\d+$/);
});

test("protocol declaration additions require individual security classifications", () => {
  const cases = [
    ["http", "PUT /extra", 'const endpoint = HttpApiEndpoint.put("extra", "/extra");', ""],
    ["http", "GET /server-only", "", 'const route = HttpRouter.add("GET", "/server-only", handler);'],
    ["rpc", "extra.read", 'const Extra = Rpc.make("extra.read", { payload: Input });', ""],
    ["event", "contract.ts:extra.arrived", 'const Event = Schema.Struct({ kind: Schema.Literal("extra.arrived") });', ""],
    ["subscription", "extra.stream", 'const Stream = Rpc.make("extra.stream", { stream: true });', ""],
  ];
  for (const [kind, key, contract, server] of cases) {
    const { surface, serverRoutes } = extractSurface(new Map([["contract.ts", contract]]), new Map([["server.ts", server]]));
    for (const route of serverRoutes) surface.http.add(route);
    const classified = { http: {}, rpc: kind === "subscription" ? { [key]: "unavailable" } : {}, event: {}, subscription: {} };
    assert.throws(() => assertClassified(surface, classified), (error) => error.message.includes(`unclassified ${kind}: ${key}`));
    classified[kind][key] = "unavailable";
    assert.doesNotThrow(() => assertClassified(surface, classified));
  }
});

const LOCAL_OWNER_WRITES = [
  "provider.auth.cancel", "provider.auth.complete", "provider.auth.logout", "provider.auth.removeMethod",
  "provider.auth.respond", "provider.auth.start", "provider.install.cancel", "provider.install.remove",
  "provider.install.start", "server.reclaimDatabaseSpace", "server.refreshUsageRates",
  "server.retryResourceTelemetry", "server.runStorageCleanup", "server.signalProcess", "server.updateProvider",
  "issueTrackers.bindProject", "issueTrackers.connect",
  "sourceControl.signInCancel", "sourceControl.signInStart", "sourceControl.signInWait",
  "mcpGateway.signIn.complete", "mcpGateway.signIn.start", "mcpGateway.signOut",
  "provider.mcpSignIn.complete", "provider.mcpSignIn.start", "tools.agentMcpServers",
  "server.acceptAcpRegistryUrlAuth", "server.disableAcpRegistryProvider", "server.logoutAcpRegistry",
  "server.prepareAcpRegistryAgent", "server.setAcpRegistryProvider", "server.uninstallAcpRegistryManagedBinary",
  "device.action", "device.close", "device.configure", "device.open", "device.shutdown",
  "peerLinks.answerRequest", "peerLinks.link", "peerLinks.unlink",
  "threadHandoff.adopt", "threadHandoff.cancel", "threadHandoff.start",
];
const LOCAL_OWNER_STREAMS = [
  "provider.auth.subscribe", "provider.install.subscribe",
  "server.getDatabaseStorage", "server.getStorageCleanupReport", "subscribeResourceTelemetry",
  "subscribeDeviceState",
];
const ITEM_10A_SCOPED_READS = [
  "server.getHostResources", "server.getProcessDiagnostics", "server.getProcessResourceHistory",
  "server.getResourceTelemetryHistory", "server.getTraceDiagnostics", "server.getUsageSummary",
];
const ITEM_10A_SCOPED_EVENTS = [
  "providerUsageLimits.ts:cliproxy", "providerUsageLimits.ts:http", "providerUsageLimits.ts:monthly",
  "providerUsageLimits.ts:other", "providerUsageLimits.ts:session", "providerUsageLimits.ts:weekly",
  "resourceTelemetry.ts:error", "resourceTelemetry.ts:hello", "resourceTelemetry.ts:historyChunk",
  "resourceTelemetry.ts:memoryPressure", "resourceTelemetry.ts:processTable", "resourceTelemetry.ts:snapshot",
  "server.ts:hostPressureUpdated", "server.ts:usageLimitSourcesUpdated",
];
const RESOURCE_TELEMETRY_UNAVAILABLE_EVENTS = [
  "resourceTelemetry.ts:cancelDesktopUpdate", "resourceTelemetry.ts:commitDesktopUpdate",
  "resourceTelemetry.ts:configure", "resourceTelemetry.ts:desktopTelemetry",
  "resourceTelemetry.ts:desktopTelemetryHello", "resourceTelemetry.ts:desktopUpdateStatus",
  "resourceTelemetry.ts:readHistory", "resourceTelemetry.ts:requestDesktopUpdate",
  "resourceTelemetry.ts:revealItemInFolder", "resourceTelemetry.ts:sampleNow",
  "resourceTelemetry.ts:serverReady", "resourceTelemetry.ts:setDiagnosticsDemand",
  "resourceTelemetry.ts:setExternalProcesses", "resourceTelemetry.ts:setHostPowerIntervals",
  "resourceTelemetry.ts:setSampleInterval", "resourceTelemetry.ts:setStreaming",
  "resourceTelemetry.ts:shellEnvironment", "resourceTelemetry.ts:shutdown",
];
const HOST_UPDATE_SURFACE = [
  "server.updateServer", "server.updateServerWithProgress", "server.getNpmRelease", "server.commitDesktopUpdate",
];

test("local owner dispositions are limited to the reviewed owner calls", () => {
  const surface = { http: new Set(), rpc: new Set(["extra.read", "provider.auth.start"]), event: new Set(), subscription: new Set() };
  const classified = (rpc) => ({ http: {}, rpc, event: {}, subscription: {} });
  assert.doesNotThrow(() => assertClassified(surface, classified({
    "extra.read": "unavailable", "provider.auth.start": "local_owner_write",
  })));
  for (const disposition of ["local_owner_write", "local_owner_stream"]) {
    assert.throws(
      () => assertClassified(surface, classified({ "extra.read": disposition, "provider.auth.start": "local_owner_write" })),
      (error) => error.message.includes("local owner disposition is not reviewed for rpc: extra.read"),
    );
  }
  // A stream call cannot be promoted to a write, and a write cannot be promoted to a stream.
  assert.throws(
    () => assertClassified(surface, classified({ "extra.read": "unavailable", "provider.auth.start": "local_owner_stream" })),
    (error) => error.message.includes("local owner disposition is not reviewed for rpc: provider.auth.start"),
  );
  const events = { http: new Set(), rpc: new Set(), event: new Set(["contract.ts:provider.auth.start"]), subscription: new Set() };
  assert.throws(
    () => assertClassified(events, { http: {}, rpc: {}, event: { "contract.ts:provider.auth.start": "local_owner_write" }, subscription: {} }),
    (error) => error.message.includes("local owner disposition is not reviewed for event"),
  );
});

test("the host update surface cannot leave the unavailable disposition", () => {
  for (const entry of HOST_UPDATE_SURFACE) {
    const surface = { http: new Set(), rpc: new Set([entry]), event: new Set(), subscription: new Set() };
    for (const disposition of ["scoped_read", "scoped_write", "scoped_stream", "local_owner_write", "local_owner_stream", "host_only"]) {
      assert.throws(
        () => assertClassified(surface, { http: {}, rpc: { [entry]: disposition }, event: {}, subscription: {} }),
        (error) => error.message.includes(`host update surface must stay unavailable for rpc: ${entry}`),
      );
    }
    assert.doesNotThrow(() => assertClassified(surface, { http: {}, rpc: { [entry]: "unavailable" }, event: {}, subscription: {} }));
  }
});

test("the committed inventory admits exactly the reviewed local owner calls and Item 10A surfaces", async () => {
  const { default: inventory } = await import("../../src/host/broker/stock-protocol-inventory.ts");
  const withDisposition = (kind, disposition) => Object.entries(inventory.classifications[kind])
    .filter(([, value]) => value === disposition).map(([key]) => key).sort();
  assert.deepEqual(withDisposition("rpc", "local_owner_write"), [...LOCAL_OWNER_WRITES].sort());
  assert.deepEqual(withDisposition("rpc", "local_owner_stream"), [...LOCAL_OWNER_STREAMS].sort());
  assert.deepEqual(withDisposition("subscription", "local_owner_stream"), [...LOCAL_OWNER_STREAMS].sort());
  assert.deepEqual(withDisposition("subscription", "local_owner_write"), []);
  for (const kind of ["http", "event"]) {
    assert.deepEqual(withDisposition(kind, "local_owner_write"), []);
    assert.deepEqual(withDisposition(kind, "local_owner_stream"), []);
  }
  for (const entry of ITEM_10A_SCOPED_READS) {
    assert.equal(inventory.classifications.rpc[entry], "scoped_read", entry);
  }
  for (const entry of ITEM_10A_SCOPED_EVENTS) {
    assert.equal(inventory.classifications.event[entry], "scoped_stream", entry);
  }
  for (const entry of RESOURCE_TELEMETRY_UNAVAILABLE_EVENTS) {
    assert.equal(inventory.classifications.event[entry], "unavailable", entry);
  }
  for (const entry of HOST_UPDATE_SURFACE) {
    assert.equal(inventory.classifications.rpc[entry], "unavailable");
  }
  assert.equal(inventory.classifications.subscription["server.updateServerWithProgress"], "unavailable");
  // Repository writes outside the bound root and the engine's own OAuth server stay closed.
  for (const entry of ["sourceControl.cloneRepository", "sourceControl.publishRepository"]) {
    assert.equal(inventory.classifications.rpc[entry], "unavailable", entry);
  }
  for (const entry of [
    "POST /api/pull-requests/diff", "GET /callback", "* /mcp/up/*", "GET /oauth/mcp/authorize",
    "POST /oauth/mcp/approval", "POST /oauth/mcp/decision", "POST /oauth/mcp/register",
    "POST /oauth/mcp/revoke", "POST /oauth/mcp/token",
  ]) {
    assert.equal(inventory.classifications.http[entry], "unavailable", entry);
  }
  for (const entry of Object.keys(inventory.classifications.http)) {
    if (entry.includes("/.well-known/oauth-")) assert.equal(inventory.classifications.http[entry], "unavailable", entry);
  }
  for (const entry of [
    "thread.pull-request.sync", "thread.pull-request-link.sync",
    "thread.pull-request-watch.sync", "thread.pull-request-watch.checks-reopen",
  ]) {
    assert.equal(inventory.classifications.event[`orchestrationV2.ts:${entry}`], "unavailable", entry);
  }
  for (const [entry, disposition] of Object.entries(inventory.classifications.event)) {
    if (/^(?:pullRequest|pullRequestReviewGuide|issue|threadPullRequest)\.ts:/.test(entry)) {
      assert.equal(disposition, "unavailable", entry);
    }
  }
  const scoped = {
    "pullRequests.submitReview": "scoped_write", "pullRequests.reviewGuide": "scoped_read",
    "pullRequests.generateReviewGuide": "unavailable",
    "git.preparePullRequestThread": "scoped_write", "git.resolvePullRequest": "scoped_read",
    "issueTrackers.list": "scoped_read", "issues.list": "scoped_read", "issues.create": "scoped_write",
    "server.discoverSourceControl": "scoped_read", "sourceControl.star": "scoped_write",
  };
  for (const [entry, disposition] of Object.entries(scoped)) {
    assert.equal(inventory.classifications.rpc[entry], disposition, entry);
  }
  assert.equal(inventory.classifications.event["orchestrationV2.ts:thread.issue-synced"], "scoped_stream");
  for (const entry of ["thread.issue.link", "thread.issue.unlink", "thread.pull-request.link", "thread.pull-request.unlink"]) {
    assert.equal(inventory.classifications.event[`orchestrationV2.ts:${entry}`], "scoped_write", entry);
  }
  for (const entry of Object.keys(inventory.classifications.rpc)) {
    if (entry.startsWith("provider.chatgpt.") || entry === "provider.consumeResetCredit" ||
        entry === "provider.uploadFeedback" || entry.startsWith("agentSessions.")) {
      assert.equal(inventory.classifications.rpc[entry], "unavailable", entry);
    }
  }
});

test("Item 6 admits MCP Apps, MCP sign-in, tool overrides and the ACP registry, and nothing of the engine's MCP server", async () => {
  const { default: inventory } = await import("../../src/host/broker/stock-protocol-inventory.ts");
  const { rpc, http, event } = inventory.classifications;
  assert.deepEqual(
    Object.fromEntries(["mcpApps.callTool", "mcpApps.readResource", "mcpApps.toolInfo", "mcpApps.updateModelContext",
      "mcpGateway.serverIcons", "mcpGateway.servers", "tools.list",
      "server.listAcpRegistryProviders", "server.listAcpRegistrySessions", "server.searchAcpRegistry",
      "server.importAcpRegistrySession", "server.deleteAcpRegistrySession", "agentSessions.scan", "agentSessions.import",
    ].map((key) => [key, rpc[key]])),
    {
      "mcpApps.callTool": "scoped_write", "mcpApps.readResource": "scoped_read", "mcpApps.toolInfo": "scoped_read",
      "mcpApps.updateModelContext": "scoped_write", "mcpGateway.serverIcons": "scoped_read",
      "mcpGateway.servers": "scoped_read", "tools.list": "scoped_read",
      "server.listAcpRegistryProviders": "scoped_read", "server.listAcpRegistrySessions": "scoped_read",
      "server.searchAcpRegistry": "scoped_read",
      // These create or delete threads and session files this binding does not own.
      "server.importAcpRegistrySession": "unavailable", "server.deleteAcpRegistrySession": "unavailable",
      "agentSessions.scan": "unavailable", "agentSessions.import": "unavailable",
    },
  );
  assert.equal(event["orchestrationV2.ts:thread.tool-overrides-updated"], "scoped_stream");
  assert.equal(event["orchestrationV2.ts:thread.tool-overrides.set"], "scoped_write");
  // The engine's own MCP server and OAuth endpoints belong to outside apps; CommonSwarm replaces them.
  for (const route of [
    "* /mcp/up/*", "GET /callback", "GET /oauth/mcp/authorize", "POST /oauth/mcp/approval", "POST /oauth/mcp/decision",
    "POST /oauth/mcp/register", "POST /oauth/mcp/revoke", "POST /oauth/mcp/token",
  ]) {
    assert.equal(http[route], "unavailable", route);
  }
  for (const key of Object.keys(http).filter((key) => key.includes("/.well-known/oauth"))) {
    assert.equal(http[key], "unavailable", key);
  }
  for (const key of Object.keys(event).filter((key) => key.startsWith("acpRegistry.ts:"))) {
    assert.equal(event[key], "unavailable", key);
  }
});

test("devices, peer links and handoff admit only the reviewed Item 10B and Item 8 surface", async () => {
  const { default: inventory } = await import("../../src/host/broker/stock-protocol-inventory.ts");
  const { rpc, http, event, subscription } = inventory.classifications;
  for (const entry of ["device.list", "device.detail", "peerLinks.list", "peerLinks.names", "threadHandoff.options"]) {
    assert.equal(rpc[entry], "scoped_read", entry);
  }
  // Remote hosts, Expo accounts, Simlock, client pairing and linked thread reads stay closed.
  for (const entry of [
    "device.testHost", "device.easAccount", "device.simlockIdentity", "peerLinks.pairClient", "peerLinks.pairLink",
    "peerLinks.subscribeThread", "peerLinks.threadHistoryPage", "peerLinks.threadItem", "guestShare.create",
  ]) {
    assert.equal(rpc[entry], "unavailable", entry);
  }
  assert.equal(subscription["peerLinks.subscribeThread"], "unavailable");
  assert.equal(http["* /api/device-hub/*"], "host_only");
  for (const [entry, disposition] of Object.entries(http)) {
    if (entry.includes("/api/guest/") || entry.includes("/api/links/thread/") || entry.includes("/api/auth/websocket-ticket") ||
        entry.includes("/api/peer-link/")) {
      assert.equal(disposition, "unavailable", entry);
    }
  }
  for (const entry of ["eas", "ssh", "simlock"]) assert.equal(event[`device.ts:${entry}`], "unavailable", entry);
  assert.equal(event["device.ts:local"], "scoped_stream");
  for (const entry of ["decline", "link", "use-existing"]) assert.equal(event[`peerLink.ts:${entry}`], "scoped_stream", entry);
  for (const entry of ["credential", "unsupported"]) assert.equal(event[`peerLink.ts:${entry}`], "unavailable", entry);
  for (const entry of ["handoff_request", "link_request"]) {
    assert.equal(event[`orchestrationV2.ts:${entry}`], "scoped_stream", entry);
    assert.equal(event[`orchestrationV2.ts:${entry}.record`], "unavailable", entry);
  }
  for (const entry of ["thread.handoff.update", "thread.link-origin.adopt"]) {
    assert.equal(event[`orchestrationV2.ts:${entry}`], "unavailable", entry);
  }
  for (const [entry, disposition] of Object.entries(event)) {
    if (entry.startsWith("guestStream.ts:") || entry.startsWith("orchestrationV2.ts:thread.guest-")) {
      assert.equal(disposition, "unavailable", entry);
    }
  }
});

test("only scoped server preview opens, voice and media tickets stay unavailable", async () => {
  const { default: inventory } = await import("../../src/host/broker/stock-protocol-inventory.ts");
  const { http, rpc, event, subscription } = inventory.classifications;
  const pick = (entries, match) => Object.keys(entries).filter(match).sort();
  // The ticket and tunnel stay private.
  const routes = pick(http, (key) => /\/api\/voice\/|\/ws\/voice$|\/api\/preview|\/api\/auth\/websocket-ticket/.test(key));
  assert.deepEqual(routes, [
    "GET /api/preview-stream/*", "GET /api/preview/tunnel", "GET /api/voice/cloud/keys",
    "GET /api/voice/cloud/openrouter/callback", "GET /api/voice/cloud/openrouter/models", "GET /api/voice/models",
    "GET /api/voice/status", "GET /api/voice/synthesis/:provider/models", "GET /api/voice/synthesis/audio",
    "GET /ws/voice", "POST /api/auth/websocket-ticket", "POST /api/auth/websocket-ticket/:use",
    "POST /api/preview-stream/upload", "POST /api/voice/acceleration", "POST /api/voice/cloud/:provider/key",
    "POST /api/voice/cloud/:provider/transcribe", "POST /api/voice/cloud/openrouter/sign-in",
    "POST /api/voice/cloud/openrouter/sign-in/code", "POST /api/voice/cloud/openrouter/sign-in/status",
    "POST /api/voice/model-unload-timeout", "POST /api/voice/models/cancel", "POST /api/voice/models/download",
    "POST /api/voice/models/link", "POST /api/voice/models/prepare", "POST /api/voice/models/remove",
    "POST /api/voice/models/select", "POST /api/voice/models/unload", "POST /api/voice/post-process",
    "POST /api/voice/synthesis/:provider/stream", "POST /api/voice/synthesis/local/models/cancel",
    "POST /api/voice/synthesis/local/models/download", "POST /api/voice/synthesis/local/models/link",
    "POST /api/voice/synthesis/local/models/remove", "POST /api/voice/synthesis/local/prepare",
    "POST /api/voice/synthesis/math", "POST /api/voice/synthesis/timings", "POST /api/voice/transcribe",
  ]);
  for (const route of routes) assert.equal(http[route], route === "GET /api/preview-stream/*" ? "scoped_stream"
    : route === "POST /api/preview-stream/upload" ? "scoped_write" : "unavailable", route);
  const previewRpc = [
    "preview.adjust", "preview.clearProfile", "preview.close", "preview.list", "preview.open", "preview.reportProfiles",
    "preview.reportStatus", "preview.resize", "preview.stopLocalServer", "subscribeDiscoveredLocalServers",
    "subscribeHtmlPreviewTheme", "subscribePreviewEvents",
  ];
  assert.deepEqual(pick(rpc, (key) => key.startsWith("preview.") || /^subscribe(?:PreviewEvents|HtmlPreviewTheme|DiscoveredLocalServers)$/.test(key)), previewRpc);
  const dispositions = {
    "preview.adjust": "scoped_write", "preview.close": "scoped_write", "preview.list": "scoped_read",
    "preview.open": "scoped_write", "preview.resize": "scoped_write", subscribePreviewEvents: "scoped_stream",
  };
  for (const method of previewRpc) assert.equal(rpc[method], dispositions[method] ?? "unavailable", method);
  for (const method of ["subscribeDiscoveredLocalServers", "subscribeHtmlPreviewTheme", "subscribePreviewEvents"]) {
    assert.equal(subscription[method], method === "subscribePreviewEvents" ? "scoped_stream" : "unavailable", method);
  }
  const events = pick(event, (key) => /^(?:preview|previewAutomation|desktopBrowser|speech)\.ts:/.test(key));
  assert.equal(events.length, 31);
  for (const key of events) assert.equal(event[key], key.startsWith("preview.ts:") ? "scoped_stream" : "unavailable", key);
});
