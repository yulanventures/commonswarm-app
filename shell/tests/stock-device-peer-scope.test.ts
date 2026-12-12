import assert from "node:assert/strict";
import test from "node:test";

import {
  cleanStockValue, isLinkLocalOrMetadataHost, safePeerLinkUrl, scopedLocalOwnerSettingsPatch, scopedRpcInput,
  scopedThread, scopedThreadHandoffState, scopedTurnItem, type StockBinding,
} from "../../src/host/broker/stock-scope.ts";
import {
  STOCK_DEVICE_HUB_BASE_PATH, scopedDeviceDetail, scopedDeviceServiceState, scopedPeerLinkList, scopedPeerLinkNames,
  scopedThreadHandoffOptions,
} from "../../src/host/broker/stock-device-peer.ts";
import { stockDeviceHubRequest, stockDeviceHubResponseHeaders } from "../../src/host/broker/stock-device-hub.ts";
import { stockPreviewNavigationUrl } from "../../src/host/broker/stock-preview-rpc.ts";
import { stockPreviewStreamTarget } from "../../src/host/broker/stock-preview-wire.ts";

const owner: StockBinding = {
  ownerId: "owner-1", workspaceId: "workspace-1", seatId: "seat-1", projectId: "project-a", threadId: "thread-a",
  engineId: "local", deviceId: "device-1", deviceGeneration: 1, bindingId: "binding-1", epoch: 1,
  canWrite: true, localOwner: true, keyId: "key-1", role: "owner",
};
const host: StockBinding = {
  ...owner, kind: "host", seatId: "", projectId: "", threadId: "", bindingId: "", epoch: 0, allowedProviders: ["codex"],
};
const remote: StockBinding = { ...owner, localOwner: false };
const viewer: StockBinding = { ...owner, role: "viewer" };
const readOnly: StockBinding = { ...owner, canWrite: false };
const SECRET = "pairing-secret-value";
const clean = (scope: StockBinding) => (value: unknown) => cleanStockValue(value, scope, (text) => text.includes(SECRET));
const input = (method: string, payload: unknown, scope: StockBinding = owner) =>
  scopedRpcInput(method, payload, scope, () => false);

// Names are built from parts so this file holds no literal internal or metadata host.
const metadataName = ["metadata", "goog"].join(".");
const internalName = ["svc", ["inter", "nal"].join("")].join(".");
const linkLocal = [169, 254, 169, 254].join(".");

test("the link-local and metadata guard strips every trailing root dot", () => {
  for (const name of [metadataName, internalName]) {
    assert.equal(isLinkLocalOrMetadataHost(name), true, name);
    assert.equal(isLinkLocalOrMetadataHost(`${name}.`), true, `${name} with one dot`);
    assert.equal(isLinkLocalOrMetadataHost(`${name}..`), true, `${name} with two dots`);
    assert.equal(isLinkLocalOrMetadataHost(`${name}...`), true, `${name} with three dots`);
  }
  assert.equal(isLinkLocalOrMetadataHost(`${linkLocal}..`), true);
  assert.equal(isLinkLocalOrMetadataHost("peer.example.com.."), false);
});

test("peer link addresses refuse credentials, other schemes, queries and metadata or link-local literals", () => {
  assert.equal(safePeerLinkUrl("https://peer.example.com:3773"), "https://peer.example.com:3773/");
  assert.equal(safePeerLinkUrl("http://100.64.1.2:3773/"), "http://100.64.1.2:3773/");
  for (const bad of [
    "https://user:pass@peer.example.com/", "https://user@peer.example.com/", "ftp://peer.example.com/",
    "file:///etc/passwd", "javascript:alert(1)", "https://peer.example.com/?token=1", "https://peer.example.com/#x",
    `http://${linkLocal}/`, `http://${metadataName}/`, `http://${metadataName}../`, `https://${internalName}/`,
    "http://[fe80::1]/", `http://[::ffff:${linkLocal}]/`, "http://[fd00:ec2::254]/", "", " ", 7,
  ]) {
    assert.equal(safePeerLinkUrl(bad), null, String(bad));
  }
});

test("device calls pin the local host and refuse tool updates and host retries", () => {
  assert.deepEqual(input("device.list", {}), {});
  assert.deepEqual(input("device.list", { inspectOnly: true }), { inspectOnly: true });
  assert.equal(input("device.list", { updateTool: "hub" }), null);
  assert.equal(input("device.list", { retryHostId: "local" }), null);
  assert.deepEqual(input("device.detail", { deviceId: "sim-1" }), { hostId: "local", deviceId: "sim-1" });
  for (const hostId of ["ssh-box", "eas", "simlock", "", "LOCAL"]) {
    assert.equal(input("device.detail", { hostId, deviceId: "sim-1" }), null, hostId);
    assert.equal(input("device.shutdown", { hostId, deviceId: "sim-1", platform: "ios" }), null, hostId);
    assert.equal(input("device.action", { hostId, deviceId: "sim-1", type: "shake" }), null, hostId);
  }
  assert.deepEqual(input("device.open", { threadId: "thread-a", deviceId: "sim-1", platform: "ios" }), {
    threadId: "thread-a", hostId: "local", deviceId: "sim-1", platform: "ios",
  });
  assert.equal(input("device.open", { threadId: "thread-b", deviceId: "sim-1", platform: "ios" }), null);
  assert.equal(input("device.close", { threadId: "thread-b" }), null);
  assert.equal(input("device.action", { deviceId: "sim-1", type: "setToggle", setting: "airplane", value: true }), null);
  assert.equal(input("device.action", { deviceId: "sim-1", type: "sendPush", appId: "a", payload: "x".repeat(5_000) }), null);
  assert.equal(input("device.configure", {}), null);
  assert.deepEqual(input("device.configure", { enabled: true }), { enabled: true });
});

test("remote, viewer and read-only sessions get no device, link or move input", () => {
  const calls: ReadonlyArray<readonly [string, unknown]> = [
    ["device.list", {}], ["device.detail", { deviceId: "sim-1" }], ["device.configure", { enabled: true }],
    ["device.open", { threadId: "thread-a", deviceId: "sim-1", platform: "ios" }], ["subscribeDeviceState", {}],
    ["peerLinks.list", {}], ["peerLinks.names", {}], ["peerLinks.unlink", { environmentId: "env-b" }],
    ["peerLinks.link", { url: "https://peer.example.com", pairingCode: "pairing-code", access: "auto" }],
    ["threadHandoff.options", { threadId: "thread-a" }], ["threadHandoff.adopt", { threadId: "thread-a" }],
    ["threadHandoff.start", { threadId: "thread-a", environmentId: "env-b" }],
  ];
  for (const scope of [remote, viewer]) {
    for (const [method, payload] of calls) assert.equal(input(method, payload, scope), null, `${method} ${JSON.stringify(scope)}`);
  }
  for (const [method, payload] of calls.filter(([method]) => !["device.list", "device.detail", "peerLinks.list",
    "peerLinks.names", "threadHandoff.options"].includes(method))) {
    assert.equal(input(method, payload, readOnly), null, `${method} read-only`);
  }
});

test("thread moves and link answers name only the bound thread, never from the host scope", () => {
  for (const method of ["threadHandoff.options", "threadHandoff.adopt", "threadHandoff.cancel"]) {
    assert.deepEqual(input(method, { threadId: "thread-a" }), { threadId: "thread-a" }, method);
    assert.equal(input(method, { threadId: "thread-b" }), null, method);
    assert.equal(input(method, { threadId: "" }, host), null, method);
  }
  assert.equal(input("threadHandoff.start", { threadId: "thread-b", environmentId: "env-b" }), null);
  assert.equal(input("peerLinks.answerRequest", { threadId: "thread-b", turnItemId: "item-1", answer: { type: "decline" } }), null);
  assert.deepEqual(input("peerLinks.answerRequest", { threadId: "thread-a", turnItemId: "item-1", answer: { type: "decline" } }), {
    threadId: "thread-a", turnItemId: "item-1", answer: { type: "decline" },
  });
  assert.deepEqual(input("peerLinks.list", {}, host), {});
  assert.equal(input("threadHandoff.start", { threadId: "", environmentId: "env-b" }, host), null);
});

test("link inputs guard every address and refuse short pairing codes", () => {
  const base = { url: "https://peer.example.com", pairingCode: "pairing-code-1", access: "approval-required" };
  assert.deepEqual(input("peerLinks.link", base), { ...base, url: "https://peer.example.com/" });
  assert.equal(input("peerLinks.link", { ...base, pairingCode: "short" }), null);
  assert.equal(input("peerLinks.link", { ...base, url: `http://${metadataName}../` }), null);
  assert.equal(input("peerLinks.link", { ...base, alternateUrls: ["https://ok.example.com", `http://${linkLocal}/`] }), null);
  assert.equal(input("peerLinks.link", { ...base, access: "root" }), null);
  assert.equal(input("peerLinks.answerRequest", {
    threadId: "thread-a", turnItemId: "item-1",
    answer: { type: "link", urls: ["https://user:pw@peer.example.com"], access: "auto", pairingCode: "pairing-code-1" },
  }), null);
  assert.equal(input("peerLinks.answerRequest", {
    threadId: "thread-a", turnItemId: "item-1", answer: { type: "link", urls: [], access: "auto", pairingCode: "pairing-code-1" },
  }), null);
});

test("the owner settings patch admits the device and linked environment switches but never Simlock", () => {
  assert.deepEqual(scopedLocalOwnerSettingsPatch({ patch: { enableDeviceSupport: true } })?.patch, { enableDeviceSupport: true });
  assert.deepEqual(scopedLocalOwnerSettingsPatch({ patch: { linkedEnvironmentsEnabled: false } })?.patch, {
    linkedEnvironmentsEnabled: false,
  });
  assert.equal(scopedLocalOwnerSettingsPatch({ patch: { simlockDeviceHostsEnabled: true } }), null);
  assert.equal(scopedLocalOwnerSettingsPatch({ patch: { enableDeviceSupport: "yes" } }), null);
  assert.equal(scopedLocalOwnerSettingsPatch({ patch: { deviceHosts: [] } }), null);
});

const rawState = (extra: Record<string, unknown> = {}) => ({
  supportsHostRetry: true, supportsToolUpdate: true, supportsToolInspection: true, supportsEasHosts: true,
  supportsSimlockHosts: true, hostStatus: "ready",
  hostStatuses: { local: { status: "ready" }, "ssh-box": { status: "failed", detail: "ssh-box unreachable" } },
  hosts: [
    { id: "local", kind: "local", label: "This machine", platforms: [{ platform: "ios", available: true }],
      hubInstalled: true, agentDeviceInstalled: true },
    { id: "ssh-box", kind: "ssh", label: "Build box", platforms: [], hubInstalled: true, agentDeviceInstalled: false },
  ],
  easHosts: [{ id: "eas", kind: "eas", label: "Expo", platforms: [], hubInstalled: false, agentDeviceInstalled: false }],
  simlockHosts: [{ id: "simlock", kind: "simlock", label: "Pool", platforms: [], hubInstalled: false, agentDeviceInstalled: false }],
  devices: [
    { hostId: "local", id: "sim-1", platform: "ios", name: "Phone", version: "18.0", booted: true, physical: false },
    { hostId: "ssh-box", id: "sim-2", platform: "android", name: "Remote", version: "15", booted: true, physical: false },
  ],
  sessions: [
    { threadId: "thread-a", hostId: "local", deviceId: "sim-1", platform: "ios", openedAt: "2026-12-11T00:00:00Z" },
    { threadId: "thread-b", hostId: "local", deviceId: "sim-1", platform: "ios", openedAt: "2026-12-11T00:00:00Z" },
  ],
  onboardingCompleted: true, agentAccessEnabled: false, hubBasePath: "/engine/private/hub", revision: 3,
  ...extra,
});

test("device state projects only the local host, its devices and the bound thread's sessions", () => {
  const projected = scopedDeviceServiceState(rawState(), owner, clean(owner));
  assert.ok(projected);
  const value = projected.value;
  assert.deepEqual((value.hosts as unknown[]).map((h) => (h as { id: string }).id), ["local"]);
  assert.deepEqual(Object.keys(value.hostStatuses as object), ["local"]);
  assert.deepEqual((value.devices as unknown[]).map((d) => (d as { id: string }).id), ["sim-1"]);
  assert.deepEqual((value.sessions as unknown[]).map((s) => (s as { threadId: string }).threadId), ["thread-a"]);
  assert.equal(value.hubBasePath, STOCK_DEVICE_HUB_BASE_PATH);
  for (const key of ["supportsHostRetry", "supportsToolUpdate", "supportsEasHosts", "supportsSimlockHosts", "easHosts", "simlockHosts"]) {
    assert.equal(Object.hasOwn(value, key), false, key);
  }
  assert.doesNotMatch(JSON.stringify(value), /ssh-box|Build box|engine\/private|simlock|Expo/);
  assert.deepEqual([...projected.observed.devices], ["sim-1"]);
  const hosted = scopedDeviceServiceState(rawState(), host, clean(host));
  assert.deepEqual(hosted?.value.sessions, []);
});

test("device detail answers only for the requested local device", () => {
  const raw = {
    hostId: "local", deviceId: "sim-1", readAt: "2026-12-11T00:00:00Z",
    settings: { appearance: "dark", voiceOver: true, secretField: "x" }, foregroundApp: { id: "com.example", extra: 1 },
  };
  assert.deepEqual(scopedDeviceDetail(raw, "sim-1", clean(owner)), {
    hostId: "local", deviceId: "sim-1", readAt: "2026-12-11T00:00:00Z",
    settings: { appearance: "dark", voiceOver: true }, foregroundApp: { id: "com.example" },
  });
  assert.equal(scopedDeviceDetail(raw, "sim-2", clean(owner)), null);
  assert.equal(scopedDeviceDetail({ ...raw, hostId: "ssh-box" }, "sim-1", clean(owner)), null);
});

test("peer link rows drop whole when an identity is not valid as raw text or cleaning changes it", () => {
  const row = (environmentId: string) => ({
    environmentId, label: "VPS", urls: ["https://peer.example.com/", "http://127.0.0.1:3773/"], access: "auto",
    linkedAt: "2026-12-11T00:00:00Z", expiresAt: "2027-12-11T00:00:00Z", lastReachedAt: null, lastError: null,
    status: "reachable", token: "drop-me",
  });
  const listed = scopedPeerLinkList({ links: [row("env-b"), row(`env-${SECRET}`), row("../bad")] }, clean(owner));
  assert.deepEqual((listed?.links as unknown[]).map((link) => (link as { environmentId: string }).environmentId), ["env-b"]);
  assert.deepEqual((listed?.links as { urls: string[] }[])[0]!.urls, ["https://peer.example.com/"]);
  assert.equal(JSON.stringify(listed).includes("drop-me"), false);
  assert.deepEqual(scopedPeerLinkNames({ links: [{ environmentId: "env-b", label: "VPS", urls: ["x"] }] }, clean(owner)), {
    links: [{ environmentId: "env-b", label: "VPS" }],
  });
  assert.deepEqual(scopedPeerLinkNames({}, clean(owner)), null);
  assert.deepEqual(scopedThreadHandoffOptions({ options: [] }, clean(owner)), { options: [] });
});

test("the bound thread's move and origin project for the local owner only, with peer identities checked", () => {
  const row = {
    id: "thread-a", projectId: "project-a", title: "T",
    handoff: {
      state: "departing", handoffId: "handoff-1", environmentId: "env-b", label: "VPS", projectId: "peer-project",
      sentBundle: { attachmentId: "a", branch: null, tip: "t", snapshot: "s" }, confirmingImport: true,
    },
    linkOrigin: { sessionId: "peer-session-secretish", label: "Laptop", access: "approval-required", extra: 1 },
  };
  const projected = scopedThread(row, owner, clean(owner));
  assert.deepEqual(projected?.handoff, {
    state: "departing", handoffId: "handoff-1", environmentId: "env-b", label: "VPS", projectId: "peer-project",
    confirmingImport: true,
  });
  assert.deepEqual(projected?.linkOrigin, { sessionId: "link", label: "Laptop", access: "approval-required" });
  const shared = scopedThread(row, remote, clean(remote));
  assert.equal(Object.hasOwn(shared ?? {}, "handoff"), false);
  assert.equal(Object.hasOwn(shared ?? {}, "linkOrigin"), false);
  assert.equal(scopedThreadHandoffState({ state: "departed", handoffId: "h", environmentId: "env-b", label: "x" }, clean(owner)), null);
});

test("link and move request items reach the local owner only", () => {
  const item = {
    id: "item-1", threadId: "thread-a", type: "handoff_request", ordinal: 1, status: "completed",
    handoffStatus: "pending", environmentId: "env-b", projectId: "peer-project", continuationPrompt: "go",
  };
  const ownerItem = scopedTurnItem(item, owner, clean(owner));
  assert.equal(ownerItem?.projectId, "peer-project");
  assert.equal(ownerItem?.handoffStatus, "pending");
  assert.equal(scopedTurnItem(item, remote, clean(remote)), null);
  assert.equal(scopedTurnItem({ ...item, type: "link_request", linkStatus: "pending", reason: "r" }, remote, clean(remote)), null);
});

const hubUrl = (rest: string) => `app://commonswarm/api/device-hub/scoped/0f0e0d0c-0b0a-4909-8807-060504030201/${rest}`;

test("the device hub proxy rebuilds each request from the allowlist and refuses encoded or dot segments", () => {
  assert.deepEqual(stockDeviceHubRequest(hubUrl("vendor/serve-sim/helper/sim-1/stream.mjpeg?hostId=local&wsTicket=t"), "GET"), {
    key: "0f0e0d0c-0b0a-4909-8807-060504030201", method: "GET", deviceIds: ["sim-1"],
    enginePath: "/api/device-hub/vendor/serve-sim/helper/sim-1/stream.mjpeg?hostId=local",
  });
  assert.deepEqual(stockDeviceHubRequest(hubUrl("vendor/serve-emu/api/fold?device=emulator-5554"), "POST")?.deviceIds, [
    "emulator-5554",
  ]);
  for (const [rest, method] of [
    ["vendor/serve-sim/helper/sim-1/../../ws", "GET"], ["vendor/serve-sim/helper/sim-1%2f..%2fws/stream.mjpeg", "GET"],
    ["vendor/serve-sim//helper/sim-1/ax", "GET"], ["vendor/serve-sim/webrtc/offer?device=sim-1", "POST"],
    ["vendor/serve-sim/helper/sim-1/webrtc/offer", "POST"], ["vendor/serve-sim/api/fold?device=sim-1", "POST"],
    ["vendor/serve-sim/appstate?device=sim-1&hostId=ssh-box", "GET"], ["vendor/serve-sim/appstate?token=1", "GET"],
    ["vendor/serve-sim/helper/ws?device=sim-1", "GET"], ["vendor/serve-sim/api/accessibility", "DELETE"],
    ["vendor/other/api", "GET"], ["vendor/serve-sim/appstate?device=a&device=b", "GET"],
  ] as const) {
    assert.equal(stockDeviceHubRequest(hubUrl(rest), method), null, `${method} ${rest}`);
  }
  assert.equal(stockDeviceHubRequest("app://commonswarm/api/device-hub/scoped/not-a-key/vendor/serve-sim/api", "GET"), null);
});

// The hub's WebKit inspector bridge binds every interface with no token or Origin check. Its
// start route must never be proxied, in any spelling, until that bind is fixed.
test("the device hub proxy refuses every WebKit inspector path over HTTP and WS", () => {
  const inspector = [
    "devtools", ".sim/devtools", "vendor/serve-sim/devtools", "vendor/serve-sim/.sim/devtools",
    "vendor/serve-sim/devtools/release", "vendor/serve-sim/devtools/highlight", "vendor/serve-sim/devtools/page/sim-1",
    "vendor/serve-sim/devtools/browser/0f0e0d0c-0b0a-4909-8807-060504030201", "vendor/serve-sim/json/list",
    "vendor/serve-sim/json/version", "vendor/serve-emu/devtools", "vendor/serve-sim/helper/sim-1/devtools",
    "vendor/serve-sim/DEVTOOLS", "vendor/serve-sim/devtools/", "vendor/serve-sim/%64evtools",
    "vendor/serve-sim/%2esim/devtools", "vendor/serve-sim/.sim%2fdevtools", "vendor/serve-sim/./devtools",
    "vendor/serve-sim/api/../devtools", "vendor/serve-sim/helper/sim-1/../../devtools", "vendor/serve-sim//devtools",
  ];
  for (const rest of inspector) {
    for (const method of ["GET", "POST"] as const) {
      for (const suffix of ["", "?device=sim-1", "?hostId=local"]) {
        assert.equal(stockDeviceHubRequest(hubUrl(rest + suffix), method), null, `${method} ${rest}${suffix}`);
      }
    }
  }
  // The only socket the scoped prefix opens is the preview stream at exactly `<key>/ws`.
  const stream = "?threadId=thread-1&tabId=tab-1&maxWidth=800&maxHeight=600";
  assert.ok(stockPreviewStreamTarget(hubUrl("ws") + stream), "positive control: the preview stream socket parses");
  for (const rest of [...inspector, "devtools/ws", "vendor/serve-sim/devtools/ws", "ws/../devtools", "ws/devtools"]) {
    assert.equal(stockPreviewStreamTarget(hubUrl(rest) + stream), null, `WS ${rest}`);
  }
  assert.ok(stockDeviceHubRequest(hubUrl("vendor/serve-sim/api"), "GET"), "positive control: an allowlisted route parses");
});

test("preview navigation refuses the inspector bridge ports on every loopback spelling", () => {
  const hosts = ["localhost", "app.localhost", "127.0.0.1", "127.1.2.3", "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0"];
  for (const host of hosts) {
    for (const port of [9222, 9223, 9250, 9271]) {
      assert.equal(stockPreviewNavigationUrl(`http://${host}:${port}/json/list`, new Set(), 49152), null, `${host}:${port}`);
    }
    for (const port of [9221, 9272]) {
      assert.ok(stockPreviewNavigationUrl(`http://${host}:${port}/`, new Set(), 49152), `positive control ${host}:${port}`);
    }
  }
  // Non-loopback hosts keep these ports: the gate refuses only what this machine itself serves.
  assert.ok(stockPreviewNavigationUrl("https://example.com:9222/", new Set(), 49152));
});

test("the device hub proxy answers with an allowlisted type, no-store and a closed policy", () => {
  const multipart = stockDeviceHubResponseHeaders(new Headers({ "content-type": "multipart/x-mixed-replace; boundary=frame" }));
  assert.equal(multipart?.get("content-type"), "multipart/x-mixed-replace; boundary=frame");
  assert.equal(multipart?.get("cache-control"), "no-store");
  assert.equal(multipart?.get("x-content-type-options"), "nosniff");
  assert.match(multipart?.get("content-security-policy") ?? "", /default-src 'none'/);
  assert.equal(stockDeviceHubResponseHeaders(new Headers({ "content-type": "text/html" })), null);
  assert.equal(stockDeviceHubResponseHeaders(new Headers({ "content-type": "image/svg+xml" })), null);
});
