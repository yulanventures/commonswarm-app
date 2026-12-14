import assert from "node:assert/strict";
import test from "node:test";
import type {
  LocalProviderAuthStateInfo,
  LocalProviderInstallStateInfo,
  LocalProviderSummaryInfo,
} from "../apps/web/src/agents/desktop-onboarding.ts";
import {
  newAgentAdditionalProviderRows,
  newAgentProviderRows,
  newAgentProviderView,
  readyProviderIds,
  selectNewAgentProvider,
  setupPrompt,
} from "../apps/web/src/agents/new-agent-providers.ts";

function provider(instanceId = "codex", changes: Partial<LocalProviderSummaryInfo> = {}): LocalProviderSummaryInfo {
  return {
    instanceId, driver: instanceId, displayName: instanceId, installed: true, enabled: true,
    availability: "available", checkedAt: "2001-01-01T00:00:00Z", version: null, status: "ready",
    message: null, hasCustomBinaryPath: false, setup: { canInstall: true, canAuthenticate: true },
    auth: { status: "authenticated", canLogout: true, type: null },
    models: [{ slug: "model", name: "Model", isDefault: true }], ...changes,
  };
}

const signedOut = { status: "unauthenticated", canLogout: false, type: null } as const;
const noSetup = { canInstall: false, canAuthenticate: false };
const codex = provider();
const claude = provider("claudeAgent");

test("only absent or failed initial lists fall back, including owner refusals and empty errors", () => {
  const empty = { providers: [], loading: false, error: null };
  assert.equal(newAgentProviderView(false, empty), "fallback");
  assert.equal(newAgentProviderView(true, { ...empty, loading: true }), "checking");
  assert.equal(newAgentProviderView(true, empty), "readiness");
  for (const error of ["local_owner_required", "IPC failed", ""]) {
    assert.equal(newAgentProviderView(true, { ...empty, error }), "fallback");
    assert.equal(newAgentProviderView(true, { ...empty, error, providers: [codex] }), "readiness");
  }
});

test("checking and successful empty lists keep both rows with no actions", () => {
  for (const summaries of [null, []]) {
    assert.deepEqual(newAgentProviderRows(summaries).map(({ label, state, action }) => [label, state, action]), [
      ["Codex", summaries ? "missing" : "checking", null],
      ["Claude Code", summaries ? "missing" : "checking", null],
    ]);
  }
});

test("only ready optional providers appear, in fixed order after Codex and Claude Code", () => {
  const extras = ["muse", "grok", "antigravity"].map((id) => provider(id));
  const rows = newAgentProviderRows([...extras, provider("other"), claude, codex]);
  assert.deepEqual(rows.map((r) => r.label), ["Codex", "Claude Code", "Antigravity", "Grok", "Muse"]);
  assert.ok(rows.every((r) => r.state === "ready" && r.action === null));
  assert.equal(newAgentProviderRows(extras.map((r) => ({ ...r, auth: signedOut }))).length, 2);
});

for (const [reason, changes, action] of [
  ["missing", { driver: "claudeAgent" }, null],
  ["disabled", { enabled: false, installed: false }, "Turn on"],
  ["not_installed", { installed: false }, "Install"],
  ["not_installed", { installed: false, setup: noSetup }, null],
  ["not_installed", { installed: false, hasCustomBinaryPath: true }, null],
  ["unavailable", { availability: "unavailable" }, "Check"],
  ["signed_out", { auth: signedOut, status: "warning" }, "Sign in"],
  ["signed_out", { auth: signedOut, setup: noSetup }, "Check"],
  ["sign_in_unknown", { auth: { ...signedOut, status: "unknown" } }, "Sign in"],
  ["sign_in_unknown", { auth: { ...signedOut, status: "unknown" }, setup: noSetup }, "Check"],
  ["unhealthy", { status: "error" }, "Check"],
  ["stale_check", { checkedAt: null }, "Check"],
  ["stale_check", { checkedAt: "bad" }, "Check"],
  ["no_model", { models: [] }, "Check"],
] as const) {
  test(`${reason} → ${action ?? "no action"} (${Object.keys(changes).join(", ")})`, () => {
    const [row] = newAgentProviderRows([provider("codex", changes)]);
    assert.equal(row!.state, reason);
    assert.equal(row!.action, action);
    const status = reason === "missing" ? "Unavailable"
      : reason === "not_installed" && !action ? "Not installed"
      : ["unhealthy", "unavailable", "stale_check", "no_model"].includes(reason) ? "Not working"
      : undefined;
    assert.equal(row!.status, status);
  });
}

test("model_unavailable maps to Check even though the dialog never requests a model", () => {
  assert.deepEqual(setupPrompt("model_unavailable", codex), { action: "Check", status: "Not working" });
});

test("selection prefers display order, preserves a ready choice, clears lost choices and picks newly ready rows", () => {
  const both = newAgentProviderRows([claude, codex]);
  const one = newAgentProviderRows([claude]);
  const none = new Set<string>();
  assert.equal(selectNewAgentProvider(both, null), "codex");
  assert.equal(selectNewAgentProvider(both, "claudeAgent"), "claudeAgent");
  assert.equal(selectNewAgentProvider(one, "codex"), null);
  assert.equal(selectNewAgentProvider(newAgentProviderRows([]), null), null);
  assert.equal(selectNewAgentProvider(one, null), "claudeAgent");
  assert.equal(selectNewAgentProvider(newAgentProviderRows([{ ...codex, installed: false }]), "codex"), null);
  assert.deepEqual([...readyProviderIds(both)], ["codex", "claudeAgent"]);
  assert.deepEqual([...readyProviderIds(newAgentProviderRows(null))], []);

  // A cleared choice is not silently replaced by a row that was already ready.
  const codexOnly = newAgentProviderRows([codex, { ...claude, auth: signedOut }]);
  assert.equal(selectNewAgentProvider(codexOnly, "claudeAgent", readyProviderIds(both)), null);
  assert.equal(selectNewAgentProvider(codexOnly, null, readyProviderIds(codexOnly)), null);
  assert.equal(selectNewAgentProvider(codexOnly, null, readyProviderIds(codexOnly), "claudeAgent"), null);
  // Finishing setup selects that row, even over a default that was already ready.
  assert.equal(selectNewAgentProvider(both, null, readyProviderIds(codexOnly), "claudeAgent"), "claudeAgent");
  assert.equal(selectNewAgentProvider(both, "codex", readyProviderIds(codexOnly), "claudeAgent"), "claudeAgent");
  assert.equal(selectNewAgentProvider(both, null, readyProviderIds(codexOnly)), "claudeAgent");
  assert.equal(selectNewAgentProvider(both, "codex", readyProviderIds(codexOnly)), "codex");
  // A row the person set up earlier does not take over again once it was already ready.
  assert.equal(selectNewAgentProvider(both, "codex", readyProviderIds(both), "claudeAgent"), "codex");
  assert.equal(selectNewAgentProvider(both, null, none, "grok"), "codex");
});

const install: LocalProviderInstallStateInfo = {
  instanceId: "codex", phase: "downloading", downloadedBytes: 421, totalBytes: 1000,
  operationId: "install", installedVersion: null, version: null, canRemove: false, message: "Downloading.",
};

test("active installs override even a ready snapshot and expose progress and cancellation", () => {
  for (const [phase, message, totalBytes, expected] of [
    ["downloading", "Downloading.", 1000, "Downloading. 42%"],
    ["extracting", "Unpacking.", null, "Unpacking."],
    ["verifying", "Checking the install.", 0, "Checking the install."],
  ] as const) {
    const [row] = newAgentProviderRows([codex], {}, { codex: { ...install, phase, message, totalBytes } });
    assert.ok(row?.state === "installing");
    assert.equal(row.status, expected);
    assert.equal(row.action, "Cancel");
    assert.equal(row.canCancel, true);
  }
});

test("failed install restores Install with fixed text, cancelled and completed installs disappear", () => {
  const absent = { ...codex, installed: false };
  const message = "Installation failed. Try again.";
  const [row] = newAgentProviderRows([absent], {}, { codex: { ...install, phase: "failed", message } });
  assert.ok(row?.state === "not_installed");
  assert.equal(row.action, "Install");
  assert.equal(row.failure, message);
  for (const phase of ["cancelled", "installed", "idle"] as const) {
    assert.deepEqual(newAgentProviderRows([codex], {}, { codex: { ...install, phase } }), newAgentProviderRows([codex]));
  }
});

const browser = { type: "browser", id: "browser", url: "https://example.org/", requiresConsent: true, acceptsCallback: true } as const;
const auth: LocalProviderAuthStateInfo = {
  instanceId: "claudeAgent", phase: "waiting", flowId: "flow", authorizationUrl: "https://example.org/fallback",
  expiresAt: null, message: null, interaction: browser,
};

function activeAuth(changes: Partial<LocalProviderAuthStateInfo>) {
  const event = { ...auth, ...changes };
  const row = newAgentProviderRows([codex, claude], { [event.instanceId]: event }).find((r) => r.instanceId === event.instanceId);
  assert.ok(row?.state === "signing-in");
  assert.equal(row.action, "Cancel");
  return row;
}

test("only waiting Claude with a required paste suppresses the browser URL", () => {
  assert.equal(activeAuth({}).pasteOnly, true);
  assert.equal(activeAuth({}).url, null);
  assert.equal(activeAuth({ instanceId: "codex" }).url, browser.url);
  assert.equal(activeAuth({ interaction: { ...browser, acceptsCallback: false } }).url, browser.url);
  assert.equal(activeAuth({ phase: "starting", flowId: null }).canCancel, false);
  assert.equal(activeAuth({ phase: "verifying" }).url, browser.url);
  assert.equal(activeAuth({ interaction: null }).url, auth.authorizationUrl);
});

test("device code keeps its browser fallback and credentials preserve secret field metadata", () => {
  const device = activeAuth({ interaction: { type: "deviceCode", id: "device", url: null, userCode: "ABC-123" } });
  assert.equal(device.deviceCode, "ABC-123");
  assert.equal(device.url, auth.authorizationUrl);
  const fields = [{ name: "key", label: "API key", secret: true }];
  const credentials = activeAuth({ interaction: { type: "credentials", id: "key", fields }, authorizationUrl: null });
  assert.equal(credentials.url, null);
  assert.deepEqual(credentials.fields, fields);
});

test("failed sign-in restores Sign in with fixed text, inactive flows expose no URL", () => {
  const message = "Sign-in failed. Try again.";
  const providers = [{ ...claude, auth: signedOut }];
  const [, row] = newAgentProviderRows(providers, { claudeAgent: { ...auth, phase: "failed", message } });
  assert.ok(row?.state === "signed_out");
  assert.equal(row.failure, message);
  assert.equal(row.action, "Sign in");
  assert.equal("url" in row, false);
  for (const phase of ["idle", "succeeded", "cancelled"] as const) {
    assert.deepEqual(newAgentProviderRows(providers, { claudeAgent: { ...auth, phase } }), newAgentProviderRows(providers));
  }
});

test("optional providers keep setup in Add provider without disappearing mid-flow, and promote when ready", () => {
  const grok = provider("grok");
  const rows = (authById = {}, installById = {}) =>
    newAgentProviderRows([codex, claude, grok], authById, installById).map((r) => r.instanceId);
  const more = (authById = {}, installById = {}) =>
    newAgentAdditionalProviderRows([codex, claude, grok], authById, installById);

  assert.deepEqual(rows(), ["codex", "claudeAgent", "grok"]);
  assert.deepEqual(more(), []);

  // While a flow is active, the optional provider stays visible in Add provider instead of vanishing.
  assert.deepEqual(rows({ grok: { ...auth, instanceId: "grok" } }), ["codex", "claudeAgent"]);
  assert.deepEqual(
    more({ grok: { ...auth, instanceId: "grok" } }).map((r) => [r.instanceId, r.state, r.action]),
    [["grok", "signing-in", "Cancel"]],
  );
  assert.deepEqual(rows({}, { grok: { ...install, instanceId: "grok" } }), ["codex", "claudeAgent"]);
  assert.deepEqual(
    more({}, { grok: { ...install, instanceId: "grok" } }).map((r) => [r.instanceId, r.state, r.action]),
    [["grok", "installing", "Cancel"]],
  );

  // Once setup completes and the provider is ready, it moves into the main Provider list.
  assert.deepEqual(rows({ grok: { ...auth, instanceId: "grok", phase: "succeeded" } }), ["codex", "claudeAgent", "grok"]);
  assert.deepEqual(more({ grok: { ...auth, instanceId: "grok", phase: "succeeded" } }), []);
});

test("disabled, uninstalled, and signed-out optional providers appear in Add provider with setup actions", () => {
  const antigravity = provider("antigravity", { enabled: false, installed: false });
  const cursor = provider("cursor", { enabled: false });
  const legacyGrok = provider("grok", { enabled: false });
  const muse = provider("muse", { auth: signedOut, status: "warning" });

  // When cursor (Grok Build) is present, disabled legacy grok is not duplicated alongside it.
  const withCursor = newAgentAdditionalProviderRows([codex, claude, antigravity, cursor, legacyGrok, muse]);
  assert.deepEqual(
    withCursor.map((r) => [r.instanceId, r.label, r.state, r.action]),
    [
      ["antigravity", "Antigravity", "disabled", "Turn on"],
      ["cursor", "Grok Build", "disabled", "Turn on"],
      ["muse", "Muse", "signed_out", "Sign in"],
    ],
  );

  // When cursor is absent (e.g. older host policy), grok is still offered in Add provider.
  const withoutCursor = newAgentAdditionalProviderRows([codex, claude, antigravity, legacyGrok, muse]);
  assert.deepEqual(
    withoutCursor.map((r) => [r.instanceId, r.label, r.state, r.action]),
    [
      ["antigravity", "Antigravity", "disabled", "Turn on"],
      ["grok", "Grok", "disabled", "Turn on"],
      ["muse", "Muse", "signed_out", "Sign in"],
    ],
  );

  // Finishing setup on Antigravity promotes it to the main list and selects it automatically.
  const beforeReady = readyProviderIds(newAgentProviderRows([codex, claude, antigravity]));
  const afterRows = newAgentProviderRows([codex, claude, provider("antigravity")]);
  assert.equal(selectNewAgentProvider(afterRows, "codex", beforeReady, "antigravity"), "antigravity");
});
