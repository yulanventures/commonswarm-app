import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import test from "node:test";
import { build as esbuild } from "esbuild";
import { chromium } from "playwright-core";
import {
  DiagnosticLogBuffer,
  formatDiagnosticLogText,
  normalizeDiagnosticAction,
} from "../packages/contracts/src/debug-log.ts";
import { StaleContextError } from "../packages/runtime/src/index.ts";
import { fileActionErrorMessage } from "../packages/runtime/src/workspace-files.ts";
import {
  MemoryRemoteAgentLaunchStorage,
  executeOrResumeRemoteAgentLaunch,
  type HostDeviceDescriptor,
} from "../packages/session-client/src/index.ts";
import { renameActiveSettingsWorkspace } from "../apps/web/src/settings/workspace-settings-model.ts";

const SHELL_ROOT = join(import.meta.dirname, "..");

function makeDevice(overrides: Partial<HostDeviceDescriptor> = {}): HostDeviceDescriptor {
  return {
    deviceId: "11111111-1111-4111-8111-111111111111",
    ownerUserId: "22222222-2222-4222-8222-222222222222",
    label: "MacBook Pro",
    deviceGeneration: 1,
    identityPubEd25519: "fake-pub-key",
    capabilities: { providers: ["codex", "claudeAgent", "muse"] },
    lastSeenAt: null,
    revokedAt: null,
    ...overrides,
  };
}

test("Files error messages stay redacted, use allowlisted diagnostic actions, and expose Retry + Copy debug log", () => {
  const timeoutMsg = fileActionErrorMessage({ code: "request_timeout", message: "Bearer secret_tok_999" }, "download");
  assert.match(timeoutMsg, /request timed out/i);
  assert.doesNotMatch(timeoutMsg, /secret_tok_999|Bearer/);

  const httpMsg = fileActionErrorMessage(
    { status: 502, message: "storage bad gateway secret=top_secret_val" },
    "preview",
  );
  assert.match(httpMsg, /HTTP 502/);
  assert.doesNotMatch(httpMsg, /top_secret_val/);

  const authMsg = fileActionErrorMessage({ status: 401, message: "jwt expired private_case_alpha" }, "download");
  assert.match(authMsg, /sign in again/i);
  assert.doesNotMatch(authMsg, /private_case_alpha/);

  for (const action of ["download_storage", "preview_storage", "upload_storage", "refresh_files", "remove_file"]) {
    assert.equal(
      normalizeDiagnosticAction(action),
      action,
      `storage renderer action ${action} must be in ALLOWED_DIAGNOSTIC_ACTIONS`,
    );
  }

  const buffer = new DiagnosticLogBuffer({ source: "renderer" });
  buffer.record({ category: "storage", action: "download_storage", code: "http_502", status: 502 });
  buffer.record({ category: "storage", action: "preview_storage", code: "request_timeout" });
  const exported = formatDiagnosticLogText({
    runtime: "desktop",
    appVersion: "0.3.16",
    platform: "darwin",
    arch: "arm64",
    entries: buffer.snapshot(),
  });
  assert.match(exported, /\[renderer\/storage\] download_storage \(http_502, HTTP 502\)/);
  assert.match(exported, /\[renderer\/storage\] preview_storage \(request_timeout\)/);

  const filesViewSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/files/FilesView.tsx"), "utf8");
  assert.match(filesViewSrc, /recordRendererError\("storage", "download_storage", error\)/);
  assert.match(filesViewSrc, /recordRendererError\("storage", "preview_storage", error\)/);
  assert.match(filesViewSrc, /data-file-error-retry=\{file\.fileId\}/);
  assert.match(filesViewSrc, /data-file-error-copy-debug-log=\{file\.fileId\}/);
  assert.match(filesViewSrc, /copySanitizedDebugLog\(/);
});

test("renameActiveSettingsWorkspace enforces live login, workspace, and viewGeneration before and after rename", async () => {
  let liveLoginId = "login-1";
  let liveWorkspaceId: string | null = "ws-a";
  let liveViewGen = 1;
  const calls: Array<{ workspaceId: string; name: string; expectedLoginId: string }> = [];

  const pinContext = () => {
    const capturedLogin = liveLoginId;
    const capturedWs = liveWorkspaceId;
    const capturedGen = liveViewGen;
    return {
      loginId: capturedLogin,
      userId: "user-1",
      workspaceId: capturedWs,
      viewGeneration: capturedGen,
      isCurrent: (wsId?: string | null) =>
        liveLoginId === capturedLogin &&
        liveViewGen === capturedGen &&
        (wsId === undefined || liveWorkspaceId === wsId),
    };
  };

  // Matching live context invokes controller rename with expectedLoginId.
  await renameActiveSettingsWorkspace({
    expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
    name: "Alpha Updated",
    pinContext,
    getActiveWorkspaceId: () => liveWorkspaceId,
    renameWorkspace: async (workspaceId, name, options) => {
      calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
    },
  });
  assert.deepEqual(calls, [
    { workspaceId: "ws-a", name: "Alpha Updated", expectedLoginId: "login-1" },
  ]);

  // Active workspace moved to ws-b before invoke -> rejects with StaleContextError without calling controller.
  liveWorkspaceId = "ws-b";
  liveViewGen = 2;
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
        name: "Stale Rename",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 1, "stale active workspace must never invoke renameWorkspace");

  // Same workspaceId but viewGeneration bumped -> rejects without calling controller.
  liveWorkspaceId = "ws-a";
  liveViewGen = 3;
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 1 },
        name: "Stale Gen Rename",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 1, "stale viewGeneration must never invoke renameWorkspace");

  // Context switches WHILE rename is in flight -> rejects with StaleContextError after await.
  await assert.rejects(
    () =>
      renameActiveSettingsWorkspace({
        expected: { loginId: "login-1", workspaceId: "ws-a", viewGeneration: 3 },
        name: "In Flight",
        pinContext,
        getActiveWorkspaceId: () => liveWorkspaceId,
        renameWorkspace: async (workspaceId, name, options) => {
          calls.push({ workspaceId, name, expectedLoginId: options.expectedLoginId });
          liveWorkspaceId = "ws-b";
          liveViewGen = 4;
        },
      }),
    StaleContextError,
  );
  assert.equal(calls.length, 2);
});
