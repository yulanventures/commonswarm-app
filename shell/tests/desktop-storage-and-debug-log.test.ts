/**
 * End-to-end & security verification for Desktop IPC storage transfers,
 * sanitized IPC error diagnostics, Composer failure formatting, and sanitized Debug Log export.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  CHAT_ATTACHMENT_MAX_BYTES,
  DiagnosticLogBuffer,
  formatDiagnosticLogText,
  sanitizeDiagnosticText,
  type EnvironmentTransportPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type ShellSessionTokens,
  type TransportStorageDownloadRequest,
  type TransportStorageUploadRequest,
} from "../packages/contracts/src/index.ts";
import {
  CloudRequestTimeoutError,
  CloudTransportError,
} from "../packages/cloud-transport/src/index.ts";
import {
  ChatSendRefusedError,
  ShellConnectionManager,
  WorkspaceController,
  isUncertainPostDeliveryError,
  prepareStagedAttachments,
} from "../packages/runtime/src/index.ts";
import { DESKTOP_APP_ORIGIN, DESKTOP_EVENT_CHANNELS, DESKTOP_IPC_CHANNELS } from "../apps/desktop/src/constants.ts";
import { DesktopHost } from "../apps/desktop/src/desktop-host.ts";
import { buildDesktopApplicationMenuTemplate } from "../apps/desktop/src/desktop-menu.ts";
import { sanitizeIpcError } from "../apps/desktop/src/ipc-guard.ts";
import { createDesktopMain, type ElectronAppRuntimeLike } from "../apps/desktop/src/main.ts";
import { createDesktopPreloadApi } from "../apps/desktop/src/preload.ts";
import { DesktopIpcTransportAdapter, DesktopIpcTransportError } from "../apps/desktop/src/renderer-transport.ts";
import type { ElectronSafeStoragePort } from "../apps/desktop/src/safe-storage.ts";
import {
  DesktopAccountManagerAdapter,
  DesktopBridgeTransportError,
  createSyncedDesktopTransport,
} from "../apps/web/src/desktop-bridge.ts";
import { formatSendFailureMessage } from "../apps/web/src/chat/send-error.ts";
import {
  copySanitizedDebugLog,
  exportSanitizedDebugLogText,
  recordRendererError,
  rendererDebugLog,
} from "../apps/web/src/lib/debug-log.ts";

function fakeAnonJwt(): string {
  const h = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm-test" })).toString("base64url");
  return `${h}.${p}.sig`;
}

function fakeSafeStorage(): ElectronSafeStoragePort {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (plain) => Buffer.from(`enc:${plain}`, "utf8"),
    decryptString: (buf) => {
      const s = buf.toString("utf8");
      if (!s.startsWith("enc:")) throw new Error("corrupt");
      return s.slice(4);
    },
  };
}

const WS_ID = "11111111-1111-4111-8111-111111111111";
const CH_ID = "22222222-2222-4222-8222-222222222222";
const FILE_ID = "33333333-3333-4333-8333-333333333333";
const USER_ID = "44444444-4444-4444-8444-444444444444";

class TestGoTrueAuth implements GoTrueAuthPort {
  buildPkceAuthorizeUrl(input: {
    provider: string;
    redirectTo: string;
    codeChallenge: string;
    state: string;
  }): string {
    const u = new URL("/auth/v1/authorize", "https://api.commonswarm.com");
    u.searchParams.set("provider", input.provider);
    u.searchParams.set("redirect_to", input.redirectTo);
    u.searchParams.set("code_challenge", input.codeChallenge);
    u.searchParams.set("code_challenge_method", "S256");
    u.searchParams.set("state", input.state);
    return u.toString();
  }
  async exchangePkceCode(): Promise<ShellSessionTokens> {
    const accessToken = [
      Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
      Buffer.from(
        JSON.stringify({
          sub: USER_ID,
          email: "owner@example.com",
          session_id: "sess-desktop-test",
          exp: Math.floor(Date.now() / 1000) + 3600,
        }),
      ).toString("base64url"),
      "secret-token-sig",
    ].join(".");
    return {
      accessToken,
      refreshToken: "rt-super-secret-refresh-token-value",
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
      user: { id: USER_ID, email: "owner@example.com", displayName: "The Owner" },
    };
  }
  async refreshSession(): Promise<ShellSessionTokens> {
    return this.exchangePkceCode();
  }
  async verifyUser() {
    return { id: USER_ID, email: "owner@example.com", displayName: "The Owner" };
  }
  async signOutLocal() {
    return { revoked: true };
  }
}

async function createAuthenticatedDesktopHarness(
  t: test.TestContext,
  transport: EnvironmentTransportPort,
  options?: { readonly now?: () => number },
) {
  const dataDir = mkdtempSync(join(tmpdir(), "cs-desktop-storage-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  const mainFrame = { url: `${DESKTOP_APP_ORIGIN}/index.html` };
  const stateListeners = new Set<(snap: unknown) => void>();
  const openedUrls: string[] = [];
  const host = new DesktopHost({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: fakeAnonJwt() },
    safeStorage: fakeSafeStorage(),
    dataDir,
    appVersion: "0.3.15",
    platform: "darwin",
    arch: "arm64",
    trustedOrigins: [DESKTOP_APP_ORIGIN],
    getMainFrame: () => mainFrame,
    openExternal: (url) => {
      openedUrls.push(url);
    },
    autoStartEmbeddedHost: false,
    disableAutoUpdate: true,
    goTrue: new TestGoTrueAuth(),
    transport,
    ...(options?.now ? { now: options.now } : {}),
    onStateChanged: (snap) => {
      for (const l of stateListeners) l(snap);
    },
  });
  t.after(() => host.destroy());

  await host.initialize();

  const preload = createDesktopPreloadApi({
    invoke: (channel, payload) =>
      host.handleIpc(channel as Parameters<DesktopHost["handleIpc"]>[0], { senderFrame: mainFrame }, payload),
    on: (channel, listener) => {
      if (channel === DESKTOP_EVENT_CHANNELS.STATE_CHANGED) {
        const wrapped = (snap: unknown) => listener({}, snap);
        stateListeners.add(wrapped);
      }
    },
    removeListener: () => {},
  });

  const desktopAccounts = new DesktopAccountManagerAdapter({
    bridge: preload,
    apiUrl: "https://api.commonswarm.com",
  });
  t.after(() => desktopAccounts.destroy());
  await desktopAccounts.restorePersistedAccount();

  const authCtrl = desktopAccounts.createDesktopAuthController();
  await authCtrl.beginOAuthSignIn({ provider: "github", purpose: "signed-out" });
  const authUrl = new URL(openedUrls[0]!);
  const redirectTo = new URL(authUrl.searchParams.get("redirect_to")!);
  const oauthState = authUrl.searchParams.get("state")!;
  await authCtrl.completeManualCallback(
    `${redirectTo.origin}${redirectTo.pathname}?code=desktop-test-1&state=${encodeURIComponent(oauthState)}`,
  );
  desktopAccounts.setActiveWorkspace(WS_ID);
  await desktopAccounts.waitForPendingSync();

  return { host, mainFrame, preload, desktopAccounts };
}

test("Desktop IPC uploadStorageBytes & downloadStorageBytes work end-to-end for chat attachments and Files tab", async (t) => {
  const uploadedObjects = new Map<string, { contentType: string; bytes: Uint8Array }>();
  const seenCommands: Array<Record<string, unknown>> = [];
  const uploadPathChat = "/storage/v1/object/upload/sign/swarm-files/staged/chat-1?token=signed-upload-secret";
  const uploadPathFile = "/storage/v1/object/upload/sign/swarm-files/files/file-1?token=signed-file-secret";
  const downloadPathFile = "/storage/v1/object/sign/swarm-files/files/file-1?token=signed-download-secret";

  const mockCloudTransport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>(_pinned: PinnedAccountContext, req: { readonly resource: string }): Promise<T> => {
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WS_ID, name: "Home", slug: "home" }] } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: CH_ID,
              kind: "public_channel",
              channel_id: CH_ID,
              slug: "engineering",
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [],
            },
          ],
        } as T;
      }
      if (req.resource === "channels") {
        return {
          channels: [
            {
              channel_id: CH_ID,
              slug: "engineering",
              visibility: "public",
              created_by_kind: "user",
              created_by_principal: USER_ID,
              archived_at: null,
            },
          ],
        } as T;
      }
      if (req.resource === "channel_members") return { members: [] } as T;
      if (req.resource === "conversation_history") return { messages: [], has_more: false } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "roster") return { agents: [] } as T;
      if (req.resource === "files") {
        return {
          files: [
            {
              file_id: FILE_ID,
              workspace_id: WS_ID,
              channel_id: null,
              name: "report.txt",
              content_type: "text/plain",
              size_bytes: 17,
              current_version: 1,
              committed_at: "2026-12-07T20:00:00Z",
              created_at: "2026-12-07T20:00:00Z",
            },
          ],
        } as T;
      }
      if (req.resource === "signals") return { signals: [] } as T;
      if (req.resource === "decision_queue") {
        return { queue: { workspace_id: WS_ID, generated_at: "2026-12-07T20:00:00Z", total: 0, truncated: false, asks: [] } } as T;
      }
      if (req.resource === "waiting_todos") return { queue: null } as T;
      if (req.resource === "home_overview") return { workspaces: [] } as T;
      return {} as T;
    },
    command: async <T,>(_pinned: PinnedAccountContext, req: { readonly command: Readonly<Record<string, unknown>> }): Promise<T> => {
      seenCommands.push({ ...req.command });
      const kind = req.command.kind;
      if (kind === "attachment_stage_create") {
        return {
          status: "committed",
          upload_id: req.command.upload_id,
          upload_path: uploadPathChat,
        } as T;
      }
      if (kind === "post_signal") {
        return {
          status: "committed",
          signal_id: "55555555-5555-4555-8555-555555555555",
          seq: 1,
          created_at: "2026-12-07T20:15:58Z",
        } as T;
      }
      if (kind === "file_version_create") {
        return {
          status: "committed",
          file_id: FILE_ID,
          version_n: 1,
          upload_path: uploadPathFile,
        } as T;
      }
      if (kind === "file_version_commit") {
        return {
          status: "committed",
          file_id: FILE_ID,
          version_n: 1,
        } as T;
      }
      if (kind === "file_download_url") {
        return {
          status: "committed",
          download_path: downloadPathFile,
          content_warning: "Untrusted file bytes.",
        } as T;
      }
      return { status: "committed" } as T;
    },
    uploadStorageBytes: async (_pinned: PinnedAccountContext, req: TransportStorageUploadRequest) => {
      const buf = new Uint8Array(await req.body.arrayBuffer());
      uploadedObjects.set(req.uploadPath, { contentType: req.contentType, bytes: buf });
      return { ok: true, status: 200 };
    },
    downloadStorageBytes: async (_pinned: PinnedAccountContext, req: TransportStorageDownloadRequest) => {
      const stored = uploadedObjects.get(uploadPathFile);
      assert.ok(stored, "expected file to be uploaded before download");
      assert.equal(req.downloadPath, downloadPathFile);
      const copy = new Uint8Array(stored.bytes.byteLength);
      copy.set(stored.bytes);
      return new Blob([copy], { type: stored.contentType });
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const { preload, desktopAccounts } = await createAuthenticatedDesktopHarness(t, mockCloudTransport);
  const syncedTransport = createSyncedDesktopTransport(preload, desktopAccounts);
  const connection = new ShellConnectionManager({ transport: syncedTransport });
  const controller = new WorkspaceController({
    accounts: desktopAccounts.asShellAccountManager(),
    connection,
  });
  t.after(() => controller.destroy());

  await controller.selectWorkspace(WS_ID);
  await controller.selectFeed({ kind: "channel", channelId: CH_ID });
  assert.equal(connection.supportsStorageUrlResolution(), false, "Desktop renderer must never resolve raw signed storage URLs");

  // 1. End-to-end chat attachment send through WorkspaceController.postSignal -> Desktop IPC -> uploadStorageBytes
  const chatPayload = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
  const chatFile = new File([chatPayload], "screenshot.png", { type: "image/png" });
  const prepared = prepareStagedAttachments([chatFile], [], () => "66666666-6666-4666-8666-666666666666");
  assert.equal(prepared.length, 1);

  const posted = await controller.postSignal({
    body: "Here is the screenshot",
    attachments: prepared,
  });
  assert.equal(posted, true, "postSignal must return true after uploading staged attachment over Desktop IPC");

  const storedChat = uploadedObjects.get(uploadPathChat);
  assert.ok(storedChat, "chat attachment bytes must reach main-process uploadStorageBytes");
  assert.equal(storedChat.contentType, "image/png");
  assert.deepEqual(Array.from(storedChat.bytes), Array.from(chatPayload));
  assert.ok(seenCommands.some((c) => c.kind === "attachment_stage_create"));
  assert.ok(seenCommands.some((c) => c.kind === "post_signal"));

  // 2. End-to-end Files tab upload + download through Desktop IPC
  const docBytes = new TextEncoder().encode("hello desktop files");
  const docFile = new File([docBytes], "report.txt", { type: "text/plain" });
  const uploadResult = await controller.uploadWorkspaceFile(docFile);
  assert.equal(uploadResult.status, "uploaded");
  const storedDoc = uploadedObjects.get(uploadPathFile);
  assert.ok(storedDoc, "Files tab upload bytes must reach main-process uploadStorageBytes");
  assert.deepEqual(Array.from(storedDoc.bytes), Array.from(docBytes));

  const downloaded = await controller.loadAttachmentMedia({ fileId: FILE_ID, versionN: 1, purpose: "download" });
  assert.ok(downloaded.blob, "Desktop download must return Blob via IPC downloadStorageBytes");
  assert.equal(downloaded.url, undefined, "Desktop download must never expose signed storage URL to renderer");
  assert.equal(await downloaded.blob.text(), "hello desktop files");

  // 3. DesktopIpcTransportAdapter supports uploadStorageBytes & downloadStorageBytes via issued desktop storage grants
  const ipcAdapter = new DesktopIpcTransportAdapter(preload);
  const pinned = desktopAccounts.pinContext()!;
  const issuedUpload = await ipcAdapter.command<{ upload_path: string }>(pinned, {
    commandId: "77777777-7777-4777-8777-777777777771",
    workspaceId: WS_ID,
    command: { kind: "file_version_create" },
  });
  const directPut = await ipcAdapter.uploadStorageBytes(pinned, {
    workspaceId: WS_ID,
    uploadPath: issuedUpload.upload_path,
    contentType: "text/plain",
    body: new Blob(["direct-ipc-put"], { type: "text/plain" }),
  });
  assert.deepEqual(directPut, { ok: true, status: 200 });
  const issuedDownload = await ipcAdapter.command<{ download_path: string }>(pinned, {
    commandId: "77777777-7777-4777-8777-777777777772",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  const directGet = await ipcAdapter.downloadStorageBytes(pinned, {
    workspaceId: WS_ID,
    downloadPath: issuedDownload.download_path,
    maxBytes: 1024,
  });
  assert.equal(await directGet.text(), "direct-ipc-put");
});

test("Desktop IPC storage channels enforce sender trust, pinned context, safe paths, and 25 MB byte ceiling", async (t) => {
  let uploadCalls = 0;
  let downloadCalls = 0;
  const noopTransport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>() => ({}) as T,
    command: async <T,>() => ({}) as T,
    uploadStorageBytes: async () => {
      uploadCalls += 1;
      return { ok: true, status: 200 };
    },
    downloadStorageBytes: async () => {
      downloadCalls += 1;
      return new Blob(["ok"], { type: "text/plain" });
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const { host, mainFrame, desktopAccounts } = await createAuthenticatedDesktopHarness(t, noopTransport);
  const pinned = desktopAccounts.pinContext()!;
  const validContext = {
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  };

  // Untrusted sender frame rejected
  const untrusted = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
    { senderFrame: { url: "https://evil.example/" } },
    {
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: "/storage/v1/object/upload/sign/swarm-files/a",
      contentType: "text/plain",
      bytes: new Uint8Array([1, 2]),
    },
  );
  assert.equal(untrusted.ok, false);
  assert.equal(untrusted.error.code, "untrusted_frame");

  // Stale context rejected
  const stale = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
    { senderFrame: mainFrame },
    {
      context: { ...validContext, viewGeneration: validContext.viewGeneration + 99 },
      workspaceId: WS_ID,
      uploadPath: "/storage/v1/object/upload/sign/swarm-files/a",
      contentType: "text/plain",
      bytes: new Uint8Array([1, 2]),
    },
  );
  assert.equal(stale.ok, false);
  assert.equal(stale.error.code, "stale_context");

  // Unsafe uploadPath & downloadPath rejected
  for (const badPath of [
    "https://evil.example/storage/v1/object/x",
    "//evil.example/storage/v1/object/x",
    "/storage/v1/../../etc/passwd",
    "/storage/v1/%2e%2e/secret",
    "/rest/v1/workspaces",
    "/storage/v1/bad\r\nheader",
  ]) {
    const badUp = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
      { senderFrame: mainFrame },
      {
        context: validContext,
        workspaceId: WS_ID,
        uploadPath: badPath,
        contentType: "text/plain",
        bytes: new Uint8Array([1]),
      },
    );
    assert.equal(badUp.ok, false, `expected reject for uploadPath ${badPath}`);
    assert.equal(badUp.error.code, "unsafe_storage_path");

    const badDown = await host.handleIpc(
      DESKTOP_IPC_CHANNELS.TRANSPORT_DOWNLOAD_STORAGE,
      { senderFrame: mainFrame },
      {
        context: validContext,
        workspaceId: WS_ID,
        downloadPath: badPath,
      },
    );
    assert.equal(badDown.ok, false, `expected reject for downloadPath ${badPath}`);
    assert.equal(badDown.error.code, "unsafe_storage_path");
  }

  // Oversized upload (> 25 MB) rejected with 413 file_too_large before hitting transport
  const oversized = new Uint8Array(CHAT_ATTACHMENT_MAX_BYTES + 1);
  const tooBigRes = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
    { senderFrame: mainFrame },
    {
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: "/storage/v1/object/upload/sign/swarm-files/big",
      contentType: "application/octet-stream",
      bytes: oversized,
    },
  );
  assert.equal(tooBigRes.ok, false);
  assert.equal(tooBigRes.error.code, "file_too_large");
  assert.equal(tooBigRes.error.status, 413);

  // Header injection in contentType rejected
  const badCt = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
    { senderFrame: mainFrame },
    {
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: "/storage/v1/object/upload/sign/swarm-files/ok",
      contentType: "text/plain\r\nX-Injected: 1",
      bytes: new Uint8Array([1]),
    },
  );
  assert.equal(badCt.ok, false);
  assert.equal(badCt.error.code, "invalid_payload");

  // Forbidden credential field rejected
  const credField = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_UPLOAD_STORAGE,
    { senderFrame: mainFrame },
    {
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: "/storage/v1/object/upload/sign/swarm-files/ok",
      contentType: "text/plain",
      bytes: new Uint8Array([1]),
      accessToken: "should-never-be-accepted",
    },
  );
  assert.equal(credField.ok, false);
  assert.equal(credField.error.code, "forbidden_credential_field");

  // Oversized download maxBytes rejected
  const badMax = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_DOWNLOAD_STORAGE,
    { senderFrame: mainFrame },
    {
      context: validContext,
      workspaceId: WS_ID,
      downloadPath: "/storage/v1/object/sign/swarm-files/ok",
      maxBytes: CHAT_ATTACHMENT_MAX_BYTES + 100,
    },
  );
  assert.equal(badMax.ok, false);
  assert.equal(badMax.error.code, "invalid_payload");

  assert.equal(uploadCalls, 0);
  assert.equal(downloadCalls, 0);
});

test("sanitizeIpcError preserves redacted status & detail, scrubs JSON credentials and multi-cookie headers, and preserves Composer diagnostics", () => {
  const secretJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSIsImV4cCI6OTk5fQ.signatureSecret";
  const serverErr = new CloudTransportError(
    503,
    "upstream_unavailable",
    `Cloud command failed with Bearer topsecret123 and ${secretJwt}`,
    `Gateway overloaded for ?token=signed123 refresh_token=rt999`,
  );
  const sanitized = sanitizeIpcError(serverErr);
  assert.equal(sanitized.code, "upstream_unavailable");
  assert.equal(sanitized.status, 503);
  assert.ok(!sanitized.message.includes("topsecret123"));
  assert.ok(!sanitized.message.includes(secretJwt));
  assert.ok(sanitized.detail && !sanitized.detail.includes("signed123") && !sanitized.detail.includes("rt999"));

  // Quoted JSON credential keys and multi-cookie headers are scrubbed from IPC message and omitted from raw detail
  const rawCredErr = new CloudTransportError(
    502,
    "provider_error",
    `Upstream {"password": "synthetic_json_pw_987", "access_token": "synthetic_json_tok_654"} Cookie: first=abc111; session_id=synthetic_second_cookie_222; csrf=synthetic_third_cookie_333`,
    `{"password": "synthetic_json_pw_987", "cookie": "first=abc111; session_id=synthetic_second_cookie_222"}`,
  );
  const sanitizedCred = sanitizeIpcError(rawCredErr);
  for (const secret of [
    "synthetic_json_pw_987",
    "synthetic_json_tok_654",
    "abc111",
    "synthetic_second_cookie_222",
    "synthetic_third_cookie_333",
  ]) {
    assert.equal(sanitizedCred.message.includes(secret), false, `IPC message must not leak ${secret}`);
    assert.equal((sanitizedCred.detail ?? "").includes(secret), false, `IPC detail must not leak ${secret}`);
  }
  assert.equal(sanitizedCred.detail, undefined, "raw JSON/header dumps must not cross IPC in detail");

  // Non-CloudTransportError arbitrary detail property is never forwarded across IPC
  const arbitraryDetailErr = Object.assign(new Error("Relay failed"), {
    code: "relay_fail",
    detail: "Cookie: a=1; second=synthetic_provider_cookie_444",
  });
  const sanitizedArbitrary = sanitizeIpcError(arbitraryDetailErr);
  assert.equal(sanitizedArbitrary.detail, undefined);

  // DesktopBridgeTransportError and DesktopIpcTransportError preserve uncertain-delivery retry semantics
  const bridge503 = new DesktopBridgeTransportError(sanitized.code, sanitized.message, {
    status: sanitized.status,
    detail: sanitized.detail,
  });
  assert.equal(isUncertainPostDeliveryError(bridge503), true);

  const timeoutSanitized = sanitizeIpcError(new CloudRequestTimeoutError(20_000));
  assert.equal(timeoutSanitized.code, "request_timeout");
  assert.equal(timeoutSanitized.status, 408);
  const bridgeTimeout = new DesktopBridgeTransportError(timeoutSanitized.code, timeoutSanitized.message, {
    status: timeoutSanitized.status,
  });
  assert.equal(bridgeTimeout.name, "CloudRequestTimeoutError");
  assert.equal(isUncertainPostDeliveryError(bridgeTimeout), true);

  const ipcTimeout = new DesktopIpcTransportError(timeoutSanitized.code, timeoutSanitized.message, {
    status: timeoutSanitized.status,
  });
  assert.equal(isUncertainPostDeliveryError(ipcTimeout), true);

  const definitive409 = new DesktopBridgeTransportError("channel_archived", "Channel is archived.", {
    status: 409,
    detail: "This channel is archived.",
  });
  assert.equal(isUncertainPostDeliveryError(definitive409), false);

  // Composer formatSendFailureMessage shows concise actionable diagnostics instead of swallowing cause
  assert.equal(formatSendFailureMessage(new ChatSendRefusedError("Custom refusal.")), "Custom refusal.");
  assert.equal(
    formatSendFailureMessage(new DesktopBridgeTransportError("file_too_large", "Too big", { status: 413 })),
    "Attachment is larger than the 25 MB file limit.",
  );
  assert.equal(
    formatSendFailureMessage(
      new DesktopBridgeTransportError("upstream_unavailable", "Cloud command failed", {
        status: 503,
        detail: "The storage backend is temporarily unavailable.",
      }),
    ),
    "The storage backend is temporarily unavailable.",
  );
  assert.equal(
    formatSendFailureMessage(
      new DesktopBridgeTransportError("storage_down", "Storage service failed", { status: 502 }),
    ),
    "Not sent: Storage service failed (storage_down, HTTP 502). Your message is still here.",
  );
  assert.equal(
    formatSendFailureMessage(new Error("This transport does not support file uploads.")),
    "Not sent: This transport does not support file uploads. Your message is still here.",
  );
  assert.equal(
    formatSendFailureMessage(new Error("Operation failed.")),
    "Not sent. Your message is still here.",
  );
});

test("Preload boundary enforces storage upload/download shape, byte cap, and backing ArrayBuffer cap with zero invoke calls in both preload.ts and preload-entry.cjs", async () => {
  const req = createRequire(import.meta.url);
  const cjsPreload = req(join(process.cwd(), "shell/apps/desktop/src/preload-entry.cjs")) as {
    buildBridge: (ipc: {
      invoke: (channel: string, payload?: unknown) => Promise<unknown>;
      on: () => void;
      removeListener: () => void;
    }) => {
      uploadStorage: (input: unknown) => Promise<{ ok: boolean; error?: { code: string; status?: number } }>;
      downloadStorage: (input: unknown) => Promise<{ ok: boolean; error?: { code: string; status?: number } }>;
    };
  };

  const validContext = { loginId: "login-1", workspaceId: WS_ID, viewGeneration: 1 };
  const validUploadPath = "/storage/v1/object/upload/sign/swarm-files/a";
  const validDownloadPath = "/storage/v1/object/sign/swarm-files/a";

  for (const impl of ["ts", "cjs"] as const) {
    const invoked: Array<{ channel: string; payload: unknown }> = [];
    const fakeIpc = {
      invoke: async (channel: string, payload?: unknown) => {
        invoked.push({ channel, payload });
        return { ok: true, data: { ok: true, status: 200 } };
      },
      on: () => {},
      removeListener: () => {},
    };
    const bridge = impl === "ts" ? createDesktopPreloadApi(fakeIpc) : cjsPreload.buildBridge(fakeIpc);

    // 1. Oversized Uint8Array (> 25 MB) rejected before invoke
    const overUint8 = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "application/octet-stream",
      bytes: new Uint8Array(CHAT_ATTACHMENT_MAX_BYTES + 1),
    } as never);
    assert.equal(overUint8.ok, false, `${impl}: oversized Uint8Array must fail`);
    assert.equal(overUint8.error?.code, "file_too_large");
    assert.equal(overUint8.error?.status, 413);

    // 2. Oversized ArrayBuffer (> 25 MB) rejected before invoke
    const overAb = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "application/octet-stream",
      bytes: new ArrayBuffer(CHAT_ATTACHMENT_MAX_BYTES + 1),
    } as never);
    assert.equal(overAb.ok, false, `${impl}: oversized ArrayBuffer must fail`);
    assert.equal(overAb.error?.code, "file_too_large");

    // 3. Small Uint8Array view backed by oversized ArrayBuffer (> 25 MB) rejected before invoke
    const giantBacking = new ArrayBuffer(CHAT_ATTACHMENT_MAX_BYTES + 64);
    const sneakySlice = new Uint8Array(giantBacking, 0, 16);
    const overBacking = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "application/octet-stream",
      bytes: sneakySlice,
    } as never);
    assert.equal(overBacking.ok, false, `${impl}: oversized backing ArrayBuffer slice must fail`);
    assert.equal(overBacking.error?.code, "file_too_large");

    // 4. Bad shape, credential fields, unsafe paths, CRLF contentType, and oversized maxBytes rejected before invoke
    const badCred = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "text/plain",
      bytes: new Uint8Array([1, 2]),
      accessToken: "secret",
    } as never);
    assert.equal(badCred.ok, false);
    assert.equal(badCred.error?.code, "forbidden_credential_field");

    const badPath = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: "https://evil.example/storage/v1/x",
      contentType: "text/plain",
      bytes: new Uint8Array([1]),
    } as never);
    assert.equal(badPath.ok, false);
    assert.equal(badPath.error?.code, "unsafe_storage_path");

    const badCrlf = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "text/plain\r\nX-Evil: 1",
      bytes: new Uint8Array([1]),
    } as never);
    assert.equal(badCrlf.ok, false);
    assert.equal(badCrlf.error?.code, "invalid_payload");

    const badDownMax = await bridge.downloadStorage({
      context: validContext,
      workspaceId: WS_ID,
      downloadPath: validDownloadPath,
      maxBytes: CHAT_ATTACHMENT_MAX_BYTES + 1,
    } as never);
    assert.equal(badDownMax.ok, false);
    assert.equal(badDownMax.error?.code, "invalid_payload");

    assert.equal(invoked.length, 0, `${impl}: invalid/oversized preload calls must never reach ipcRenderer.invoke`);

    // 5. Valid bounded slice is normalized to an exact standalone Uint8Array before invoke
    const boundedBacking = new ArrayBuffer(64);
    const slice = new Uint8Array(boundedBacking, 16, 4);
    slice.set([10, 20, 30, 40]);
    const okRes = await bridge.uploadStorage({
      context: validContext,
      workspaceId: WS_ID,
      uploadPath: validUploadPath,
      contentType: "text/plain",
      bytes: slice,
    } as never);
    assert.equal(okRes.ok, true);
    assert.equal(invoked.length, 1);
    const sentBytes = (invoked[0]!.payload as { bytes: Uint8Array }).bytes;
    assert.equal(sentBytes.byteLength, 4);
    assert.equal(sentBytes.byteOffset, 0);
    assert.equal(sentBytes.buffer.byteLength, 4);
    assert.deepEqual(Array.from(sentBytes), [10, 20, 30, 40]);
  }
});

test("Debug log ring buffer uses strict trusted templates (zero JSON credentials, cookies, or private text), merges main+renderer logs, and wires Help menu & UI contracts", async (t) => {
  // 1. Bounded ring buffer + strict closed-allowlist actions and codes
  const buf = new DiagnosticLogBuffer({ source: "renderer", capacity: 3 });
  const knownActions = ["send_signal", "upload_storage", "download_storage", "read:files", "command:post_signal"] as const;
  for (let i = 0; i < knownActions.length; i += 1) {
    buf.record({
      category: "chat",
      action: knownActions[i]!,
      code: `http_${500 + i}`,
      status: 500 + i,
    });
  }
  assert.equal(buf.size, 3, "ring buffer must enforce bounded capacity");
  const snap = buf.snapshot();
  assert.deepEqual(
    snap.map((e) => e.action),
    ["download_storage", "read:files", "command:post_signal"],
  );

  // Even if untrusted callers try to inject private text, secrets, or identifier-shaped sentinels
  // via code/action/summary, export uses strictly closed allowlists and trusted templates.
  const injectedBuf = new DiagnosticLogBuffer({ source: "renderer", capacity: 10 });
  injectedBuf.record({
    category: "chat",
    action: "private_action_omega",
    code: "private_case_alpha",
    status: 502,
  });
  injectedBuf.record({
    category: "chat",
    action: "send_signal",
    code: '{"password":"synthetic_json_pw_987"}',
    status: 502,
  });
  const formatted = formatDiagnosticLogText({
    runtime: "desktop",
    appVersion: "0.3.15",
    platform: "darwin",
    arch: "arm64",
    entries: [
      ...snap,
      ...injectedBuf.snapshot(),
      // Simulate tampered IPC entry carrying untrusted summary text & identifier sentinel
      {
        timestamp: "2026-12-07T20:15:58.000Z",
        source: "main",
        level: "error",
        category: "relay",
        action: "session:close",
        code: "ws_1006",
        summary: "Private ordinary text about Q4 acquisition and Cookie: a=1; second=synthetic_cookie_2",
      },
    ],
  });
  for (const forbidden of [
    "private_action_omega",
    "private_case_alpha",
    "synthetic_json_pw_987",
    "synthetic_cookie_2",
    "Private ordinary text",
    "Q4 acquisition",
  ]) {
    assert.equal(formatted.includes(forbidden), false, `exported debug log must never contain ${JSON.stringify(forbidden)}`);
  }
  assert.ok(formatted.includes("Version: 0.3.15"));
  assert.ok(formatted.includes("OS: darwin arm64"));
  assert.ok(formatted.includes("Session transport closed (ws_1006)."));
  assert.equal(
    sanitizeDiagnosticText('{"password":"synthetic_pw_1"} Cookie: a=1; session=synthetic_c2').includes("synthetic_pw_1"),
    false,
  );
  assert.equal(
    sanitizeDiagnosticText('{"password":"synthetic_pw_1"} Cookie: a=1; session=synthetic_c2').includes("synthetic_c2"),
    false,
  );

  // 2. Main-process DesktopHost records IPC + relay failures using closed allowlists & trusted templates only
  // (never retaining synthetic JSON credentials, multiple cookies, ordinary private text, or identifier-shaped sentinels).
  const failingTransport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async () => {
      throw new CloudTransportError(502, "private_case_alpha", "Read failed");
    },
    command: async () => {
      throw new CloudTransportError(
        502,
        "private_case_alpha",
        'Upstream {"password": "synthetic_json_pw_987"} Cookie: first=aaa111; second=synthetic_cookie_222',
        "Ordinary private note: meet Jordan at 3pm about board offer",
      );
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };
  const { host, mainFrame, preload, desktopAccounts } = await createAuthenticatedDesktopHarness(t, failingTransport);
  const pinned = desktopAccounts.pinContext()!;
  const validCtx = {
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  };
  // Known command kind + unknown identifier-shaped server error code `private_case_alpha`
  await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND,
    { senderFrame: mainFrame },
    {
      context: validCtx,
      commandId: "77777777-7777-4777-8777-777777777777",
      workspaceId: WS_ID,
      command: { kind: "post_signal", body: "SUPER_PRIVATE_MESSAGE_BODY_NEVER_LOG" },
    },
  );
  // Identifier-shaped sentinels in resource, command.kind, and unknown channel (including rejected requests)
  await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
    { senderFrame: mainFrame },
    {
      context: validCtx,
      resource: "private_resource_beta",
      workspaceId: WS_ID,
    },
  );
  await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_COMMAND,
    { senderFrame: mainFrame },
    {
      context: validCtx,
      commandId: "88888888-8888-4888-8888-888888888888",
      workspaceId: WS_ID,
      command: { kind: "private_command_gamma" },
    },
  );
  await host.handleIpc(
    "commonswarm:private_channel_delta" as never,
    { senderFrame: mainFrame },
    {},
  );
  // Rejected untrusted-frame read carrying even an identifier-shaped resource
  await host.handleIpc(
    DESKTOP_IPC_CHANNELS.TRANSPORT_READ,
    { senderFrame: { url: "https://evil.example/" } },
    {
      context: validCtx,
      resource: "private_rejected_resource_zeta",
      workspaceId: WS_ID,
    },
  );
  // Also simulate a relay session close
  host.debugLog.record({
    level: "warn",
    category: "relay",
    action: "session:close",
    code: "ws_1006",
  });

  // Untrusted sender rejected on APP_GET_DEBUG_LOG
  const untrustedLog = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.APP_GET_DEBUG_LOG,
    { senderFrame: { url: "https://evil.example/" } },
  );
  assert.equal(untrustedLog.ok, false);
  assert.equal(untrustedLog.error.code, "untrusted_frame");

  // Non-empty payload rejected on APP_GET_DEBUG_LOG
  const badPayloadLog = await host.handleIpc(
    DESKTOP_IPC_CHANNELS.APP_GET_DEBUG_LOG,
    { senderFrame: mainFrame },
    { extra: true },
  );
  assert.equal(badPayloadLog.ok, false);
  assert.equal(badPayloadLog.error.code, "unknown_field");

  // Merge main + renderer diagnostic events (including identifier-shaped sentinels via renderer transport)
  rendererDebugLog.clear();
  const failingSyncedTransport = createSyncedDesktopTransport(preload, desktopAccounts);
  await assert.rejects(() =>
    failingSyncedTransport.read(pinned, { resource: "private_resource_beta", workspaceId: WS_ID }),
  );
  await assert.rejects(() =>
    failingSyncedTransport.command(pinned, {
      commandId: "99999999-9999-4999-8999-999999999999",
      workspaceId: WS_ID,
      command: { kind: "private_command_gamma" },
    }),
  );
  recordRendererError(
    "chat",
    "send_signal",
    new DesktopBridgeTransportError(
      "private_case_alpha",
      'Ordinary private text: draft says buy ACME {"password":"synthetic_renderer_pw"} Cookie: c1=1; c2=synthetic_renderer_cookie',
      { status: 502, detail: "Ordinary private server text: secret project codename Helios" },
    ),
  );
  let copiedText = "";
  const copyRes = await copySanitizedDebugLog({
    desktopBridge: preload,
    writeClipboard: (text) => {
      copiedText = text;
      return true;
    },
  });
  assert.equal(copyRes.copied, true);
  assert.ok(copiedText.includes("[main/transport] transport:command:post_signal (unknown_error, HTTP 502): Request failed with HTTP 502."));
  assert.ok(copiedText.includes("[renderer/chat] send_signal (unknown_error, HTTP 502): Message send failed with HTTP 502."));
  assert.ok(copiedText.includes("[main/transport] transport:read (unknown_error, HTTP 502): Request failed with HTTP 502."));
  assert.ok(copiedText.includes("[main/transport] transport:command (unknown_error, HTTP 502): Request failed with HTTP 502."));
  assert.ok(copiedText.includes("[main/ipc] unknown_channel (unknown_channel): IPC channel is not supported."));
  for (const leaked of [
    "private_case_alpha",
    "private_resource_beta",
    "private_command_gamma",
    "private_channel_delta",
    "private_rejected_resource_zeta",
    "SUPER_PRIVATE_MESSAGE_BODY_NEVER_LOG",
    "synthetic_json_pw_987",
    "aaa111",
    "synthetic_cookie_222",
    "meet Jordan at 3pm",
    "board offer",
    "synthetic_renderer_pw",
    "synthetic_renderer_cookie",
    "buy ACME",
    "codename Helios",
    "owner@example.com",
    "rt-super-secret",
  ]) {
    assert.equal(copiedText.includes(leaked), false, `exported debug log must never contain ${JSON.stringify(leaked)}`);
  }

  const exportedOnly = await exportSanitizedDebugLogText({ desktopBridge: preload });
  assert.ok(exportedOnly.eventCount >= 2);
  rendererDebugLog.clear();

  // 3. macOS and Linux/Windows Help menu includes "Copy Debug Log" and main.ts copies sanitized log + notifies renderer
  let macCopied = false;
  const macMenu = buildDesktopApplicationMenuTemplate({
    appName: "CommonSwarm",
    platform: "darwin",
    onCheckForUpdates: () => {},
    onCopyDebugLog: () => {
      macCopied = true;
    },
  });
  const macHelp = macMenu.find((item) => item.label === "Help");
  assert.ok(macHelp, "macOS menu must include Help menu");
  const macCopyItem = macHelp.submenu?.find((item) => item.label === "Copy Debug Log");
  assert.ok(macCopyItem && typeof macCopyItem.click === "function");
  macCopyItem.click();
  assert.equal(macCopied, true);

  const linuxMenu = buildDesktopApplicationMenuTemplate({
    appName: "CommonSwarm",
    platform: "linux",
    onCheckForUpdates: () => {},
    onCopyDebugLog: () => {},
  });
  const linuxHelp = linuxMenu.find((item) => item.label === "Help");
  assert.ok(linuxHelp?.submenu?.some((item) => item.label === "Copy Debug Log"));

  // Exercise createDesktopMain menu click -> clipboard write + COPY_DEBUG_LOG_REQUESTED push
  const menuDir = mkdtempSync(join(tmpdir(), "cs-desktop-menu-debug-"));
  t.after(() => rmSync(menuDir, { recursive: true, force: true }));
  let capturedTemplate: readonly { label?: string; submenu?: readonly { label?: string; click?: () => void }[] }[] = [];
  let clipboardText = "";
  const sentEvents: Array<{ channel: string; data: unknown }> = [];
  const fakeRuntime: ElectronAppRuntimeLike = {
    app: {
      getName: () => "CommonSwarm",
      setName: () => {},
      setAppUserModelId: () => {},
      setAsDefaultProtocolClient: () => true,
      requestSingleInstanceLock: () => true,
      getPath: () => menuDir,
      getVersion: () => "0.3.15",
      quit: () => {},
      on: () => {},
    },
    platform: "darwin",
    arch: "arm64",
    menu: {
      buildFromTemplate: (tpl) => {
        capturedTemplate = tpl;
        return tpl;
      },
      setApplicationMenu: () => {},
    },
    ipcMain: { handle: () => {} },
    shell: { openExternal: async () => {} },
    clipboard: {
      writeText: (text) => {
        clipboardText = text;
      },
    },
    dialog: { showSaveDialog: async () => ({ canceled: true }) },
    safeStorage: fakeSafeStorage(),
    session: {
      webRequest: { onHeadersReceived: () => {} },
      clearStorageData: async () => {},
      clearCache: async () => {},
      on: () => {},
    },
    createBrowserWindow: () => ({
      webContents: {
        mainFrame: { url: `${DESKTOP_APP_ORIGIN}/index.html` },
        send: (channel, data) => {
          sentEvents.push({ channel, data });
        },
        on: () => {},
        setWindowOpenHandler: () => {},
      },
      loadURL: async () => {},
      focus: () => {},
    }),
  };
  const mainApp = createDesktopMain({
    electron: fakeRuntime,
    config: { apiUrl: "https://api.commonswarm.com", anonKey: fakeAnonJwt() },
    preloadPath: "/tmp/preload.cjs",
    disableAutoUpdate: true,
    embeddedHost: null,
  });
  const started = await mainApp.start();
  t.after(() => started.host.destroy());
  const helpMenu = capturedTemplate.find((m) => m.label === "Help");
  const copyDebugItem = helpMenu?.submenu?.find((i) => i.label === "Copy Debug Log");
  assert.ok(copyDebugItem?.click, "createDesktopMain must wire Help -> Copy Debug Log");
  copyDebugItem.click();
  assert.ok(clipboardText.includes("CommonSwarm Debug Log (sanitized metadata)"));
  assert.ok(clipboardText.includes("Version: 0.3.15"));
  assert.ok(sentEvents.some((e) => e.channel === DESKTOP_EVENT_CHANNELS.COPY_DEBUG_LOG_REQUESTED));

  // 4. UI surface contract checks: inline in Composer and inside Settings -> Advanced only
  const composerSrc = readFileSync(join(process.cwd(), "shell/apps/web/src/chat/Composer.tsx"), "utf8");
  assert.ok(composerSrc.includes("data-composer-copy-debug-log"), "Composer must render inline Copy debug log action on send failure");
  assert.ok(composerSrc.includes("formatSendFailureMessage"), "Composer must use formatSendFailureMessage");

  const settingsSrc = readFileSync(join(process.cwd(), "shell/apps/web/src/settings/SettingsView.tsx"), "utf8");
  const advPanelIdx = settingsSrc.indexOf("data-settings-advanced-panel");
  const copyBtnIdx = settingsSrc.indexOf("data-settings-copy-debug-log");
  assert.ok(advPanelIdx > 0 && copyBtnIdx > advPanelIdx, "Copy debug log in Settings must live inside the collapsed Advanced panel");
});

test("Desktop storage grants preserve real 3-part HS256 JWT signed URLs for upload, preview, and download while keeping JWTs out of IPC", async (t) => {
  const WS_B = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const realUploadJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1cmwiOiJzd2FybS1maWxlcy9maWxlLTEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwNzIwMH0.UploadSig0123456789_-abcdef";
  const realChatJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1cmwiOiJzd2FybS1maWxlcy9zdGFnZWQvY2hhdC0xIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjE3MDAwMDcyMDB9.ChatSig0123456789_-abcdef";
  const realDownloadJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1cmwiOiJzd2FybS1maWxlcy9maWxlLTEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMDYwMH0.DownloadSig0123456789_-abcdef";

  const uploadPathFile = `/storage/v1/object/upload/sign/swarm-files/files/file-1?token=${realUploadJwt}`;
  const uploadPathChat = `/storage/v1/object/upload/sign/swarm-files/staged/chat-1?token=${realChatJwt}`;
  const downloadPathFile = `/storage/v1/object/sign/swarm-files/files/file-1?token=${realDownloadJwt}`;

  let nowMs = 1_700_000_000_000;
  const uploadedObjects = new Map<string, { contentType: string; bytes: Uint8Array }>();
  const seenUploadPaths: string[] = [];
  const seenDownloadPaths: string[] = [];

  const mockCloudTransport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>(_pinned: PinnedAccountContext, req: { readonly resource: string }): Promise<T> => {
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { workspace_id: WS_ID, name: "Home", slug: "home" },
            { workspace_id: WS_B, name: "Other", slug: "other" },
          ],
        } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: CH_ID,
              kind: "public_channel",
              channel_id: CH_ID,
              slug: "engineering",
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [],
            },
          ],
        } as T;
      }
      if (req.resource === "channels") {
        return {
          channels: [
            {
              channel_id: CH_ID,
              slug: "engineering",
              visibility: "public",
              created_by_kind: "user",
              created_by_principal: USER_ID,
              archived_at: null,
            },
          ],
        } as T;
      }
      if (req.resource === "channel_members") return { members: [] } as T;
      if (req.resource === "conversation_history") return { messages: [], has_more: false } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "roster") return { agents: [] } as T;
      if (req.resource === "files") {
        return {
          files: [
            {
              file_id: FILE_ID,
              workspace_id: WS_ID,
              channel_id: null,
              name: "preview.png",
              content_type: "image/png",
              size_bytes: 12,
              current_version: 1,
              committed_at: "2026-12-07T20:00:00Z",
              created_at: "2026-12-07T20:00:00Z",
            },
          ],
        } as T;
      }
      if (req.resource === "signals") return { signals: [] } as T;
      if (req.resource === "decision_queue") {
        return { queue: { workspace_id: WS_ID, generated_at: "2026-12-07T20:00:00Z", total: 0, truncated: false, asks: [] } } as T;
      }
      if (req.resource === "waiting_todos") return { queue: null } as T;
      if (req.resource === "home_overview") return { workspaces: [] } as T;
      return {} as T;
    },
    command: async <T,>(_pinned: PinnedAccountContext, req: { readonly command: Readonly<Record<string, unknown>> }): Promise<T> => {
      const kind = req.command.kind;
      if (kind === "attachment_stage_create") {
        return {
          status: "committed",
          upload_id: req.command.upload_id,
          upload_path: uploadPathChat,
          upload_token: realChatJwt,
        } as T;
      }
      if (kind === "post_signal") {
        return {
          status: "committed",
          signal_id: "77777777-7777-4777-8777-777777777777",
          seq: 1,
          created_at: "2026-12-07T20:15:58Z",
        } as T;
      }
      if (kind === "file_version_create") {
        return {
          status: "committed",
          file_id: FILE_ID,
          version_n: 1,
          upload_path: uploadPathFile,
          upload_token: realUploadJwt,
        } as T;
      }
      if (kind === "file_version_commit") {
        return { status: "committed", file_id: FILE_ID, version_n: 1 } as T;
      }
      if (kind === "file_download_url") {
        return {
          status: "committed",
          download_path: downloadPathFile,
          download_url_expires_in_seconds: 120,
          content_warning: "Untrusted file bytes.",
        } as T;
      }
      return { status: "committed" } as T;
    },
    uploadStorageBytes: async (_pinned: PinnedAccountContext, req: TransportStorageUploadRequest) => {
      seenUploadPaths.push(req.uploadPath);
      const token = new URL(req.uploadPath, "https://api.commonswarm.com").searchParams.get("token");
      if (!token || token.includes("[redacted-jwt]") || token.split(".").length !== 3) {
        return { ok: false, status: 400 };
      }
      const buf = new Uint8Array(await req.body.arrayBuffer());
      uploadedObjects.set(req.uploadPath, { contentType: req.contentType, bytes: buf });
      return { ok: true, status: 200 };
    },
    downloadStorageBytes: async (_pinned: PinnedAccountContext, req: TransportStorageDownloadRequest) => {
      seenDownloadPaths.push(req.downloadPath);
      const token = new URL(req.downloadPath, "https://api.commonswarm.com").searchParams.get("token");
      if (!token || token.includes("[redacted-jwt]") || token.split(".").length !== 3) {
        throw new Error("Storage download failed (HTTP 400).");
      }
      assert.equal(req.downloadPath, downloadPathFile);
      const stored = uploadedObjects.get(uploadPathFile);
      assert.ok(stored, "expected file to be uploaded before download");
      return new Blob([new Uint8Array(stored.bytes)], { type: stored.contentType });
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const { preload, desktopAccounts } = await createAuthenticatedDesktopHarness(t, mockCloudTransport, {
    now: () => nowMs,
  });

  const syncedTransport = createSyncedDesktopTransport(preload, desktopAccounts);
  const connection = new ShellConnectionManager({ transport: syncedTransport });
  const controller = new WorkspaceController({
    accounts: desktopAccounts.asShellAccountManager(),
    connection,
  });
  t.after(() => controller.destroy());

  await controller.selectWorkspace(WS_ID);
  await controller.selectFeed({ kind: "channel", channelId: CH_ID });

  // 1. Direct IPC check: command responses replace real JWT paths with opaque grants and strip upload_token.
  const activeContext = {
    loginId: desktopAccounts.getActiveAccount()!.loginId,
    workspaceId: WS_ID,
    viewGeneration: desktopAccounts.getViewGeneration(),
  };
  const uploadCmdRes = await preload.command({
    context: activeContext,
    commandId: "88888888-8888-4888-8888-888888888881",
    workspaceId: WS_ID,
    command: { kind: "file_version_create" },
  });
  assert.equal(uploadCmdRes.ok, true);
  const uploadCmdJson = JSON.stringify(uploadCmdRes.data);
  assert.equal(uploadCmdJson.includes(realUploadJwt), false, "raw upload JWT must never cross IPC");
  assert.equal(uploadCmdJson.includes("[redacted-jwt]"), false, "upload grant handle must not be corrupted");
  assert.equal(uploadCmdJson.includes("upload_token"), false, "upload_token must not cross IPC");
  const uploadGrantHandle = (uploadCmdRes.data as { upload_path: string }).upload_path;
  assert.match(uploadGrantHandle, /^\/storage\/v1\/desktop-grant\/upload\/[0-9a-f-]+$/i);

  const downloadCmdRes = await preload.command({
    context: activeContext,
    commandId: "88888888-8888-4888-8888-888888888882",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(downloadCmdRes.ok, true);
  const downloadCmdJson = JSON.stringify(downloadCmdRes.data);
  assert.equal(downloadCmdJson.includes(realDownloadJwt), false, "raw download JWT must never cross IPC");
  assert.equal(downloadCmdJson.includes("[redacted-jwt]"), false, "download grant handle must not be corrupted");
  const downloadGrantHandle = (downloadCmdRes.data as { download_path: string }).download_path;
  assert.match(downloadGrantHandle, /^\/storage\/v1\/desktop-grant\/download\/[0-9a-f-]+$/i);

  // 2. End-to-end WorkspaceController upload, chat attachment, image preview, and download with real HS256 JWTs.
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 10, 20, 30, 40]);
  const uploadResult = await controller.uploadWorkspaceFile(
    new File([pngBytes], "preview.png", { type: "image/png" }),
  );
  assert.equal(uploadResult.status, "uploaded");
  assert.equal(seenUploadPaths.at(-1), uploadPathFile);

  const chatPrepared = prepareStagedAttachments(
    [new File([pngBytes], "chat.png", { type: "image/png" })],
    [],
    () => "99999999-9999-4999-8999-999999999999",
  );
  const posted = await controller.postSignal({ body: "Check image", attachments: chatPrepared });
  assert.equal(posted, true);
  assert.equal(seenUploadPaths.at(-1), uploadPathChat);

  const preview = await controller.loadAttachmentMedia({ fileId: FILE_ID, versionN: 1, purpose: "preview" });
  assert.ok(preview.blob, "preview must return blob over Desktop IPC");
  assert.deepEqual(new Uint8Array(await preview.blob.arrayBuffer()), pngBytes);
  assert.equal(seenDownloadPaths.at(-1), downloadPathFile);

  const download = await controller.loadAttachmentMedia({ fileId: FILE_ID, versionN: 1, purpose: "download" });
  assert.ok(download.blob, "download must return blob over Desktop IPC");
  assert.deepEqual(new Uint8Array(await download.blob.arrayBuffer()), pngBytes);

  // 3. Grant security fencing: forged handle, wrong kind, cross-workspace, and expiry all fail closed with 403.
  const networkCallsBeforeFencing = seenDownloadPaths.length + seenUploadPaths.length;

  const forgedRes = await preload.downloadStorage({
    context: activeContext,
    workspaceId: WS_ID,
    downloadPath: "/storage/v1/desktop-grant/download/00000000-0000-4000-8000-000000000000",
  });
  assert.equal(forgedRes.ok, false);
  assert.equal(forgedRes.error?.code, "storage_grant_invalid");
  assert.equal(forgedRes.error?.status, 403);

  const wrongKindRes = await preload.downloadStorage({
    context: activeContext,
    workspaceId: WS_ID,
    downloadPath: uploadGrantHandle,
  });
  assert.equal(wrongKindRes.ok, false);
  assert.equal(wrongKindRes.error?.code, "storage_grant_invalid");
  assert.equal(wrongKindRes.error?.status, 403);

  const wrongKindUploadRes = await preload.uploadStorage({
    context: activeContext,
    workspaceId: WS_ID,
    uploadPath: downloadGrantHandle,
    contentType: "image/png",
    bytes: pngBytes,
  });
  assert.equal(wrongKindUploadRes.ok, false);
  assert.equal(wrongKindUploadRes.error?.code, "storage_grant_invalid");
  assert.equal(wrongKindUploadRes.error?.status, 403);

  // Cross-workspace reuse fails closed.
  desktopAccounts.setActiveWorkspace(WS_B);
  await desktopAccounts.waitForPendingSync();
  const wsBContext = {
    loginId: desktopAccounts.getActiveAccount()!.loginId,
    workspaceId: WS_B,
    viewGeneration: desktopAccounts.getViewGeneration(),
  };
  const crossWsRes = await preload.downloadStorage({
    context: wsBContext,
    workspaceId: WS_B,
    downloadPath: downloadGrantHandle,
  });
  assert.equal(crossWsRes.ok, false);
  assert.equal(crossWsRes.error?.code, "storage_grant_invalid");
  assert.equal(crossWsRes.error?.status, 403);

  // Switch back to WS_ID and advance clock past 120s TTL -> expired grant fails closed.
  desktopAccounts.setActiveWorkspace(WS_ID);
  await desktopAccounts.waitForPendingSync();
  nowMs += 121_000;
  const expiredRes = await preload.downloadStorage({
    context: {
      loginId: desktopAccounts.getActiveAccount()!.loginId,
      workspaceId: WS_ID,
      viewGeneration: desktopAccounts.getViewGeneration(),
    },
    workspaceId: WS_ID,
    downloadPath: downloadGrantHandle,
  });
  assert.equal(expiredRes.ok, false);
  assert.equal(expiredRes.error?.code, "storage_grant_invalid");
  assert.equal(expiredRes.error?.status, 403);

  assert.equal(
    seenDownloadPaths.length + seenUploadPaths.length,
    networkCallsBeforeFencing,
    "rejected grant handles must never hit cloud storage transport",
  );
});

test("Desktop storage commands reject account-scope cross-workspace requests, stale mid-flight disclosures, malformed responses, and direct non-grant signed paths", async (t) => {
  const WS_B = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const realDownloadJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1cmwiOiJzd2FybS1maWxlcy9maWxlLTEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMDYwMH0.DirectDownloadSig0123456789_-";
  const realUploadJwt =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1cmwiOiJzd2FybS1maWxlcy9maWxlLTEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwNzIwMH0.DirectUploadSig0123456789_-";
  const directDownloadSignedPath = `/storage/v1/object/sign/swarm-files/files/file-1?token=${realDownloadJwt}`;
  const directUploadSignedPath = `/storage/v1/object/upload/sign/swarm-files/files/file-1?token=${realUploadJwt}`;

  let commandCalls = 0;
  let uploadStorageCalls = 0;
  let downloadStorageCalls = 0;
  let commandBehavior: (req: { readonly command: Readonly<Record<string, unknown>> }) => Promise<unknown> = async () => ({
    status: "committed",
  });

  const mockCloudTransport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async <T,>(): Promise<T> => ({} as T),
    command: async <T,>(_pinned: PinnedAccountContext, req: { readonly command: Readonly<Record<string, unknown>> }): Promise<T> => {
      commandCalls += 1;
      return (await commandBehavior(req)) as T;
    },
    uploadStorageBytes: async () => {
      uploadStorageCalls += 1;
      return { ok: true, status: 200 };
    },
    downloadStorageBytes: async () => {
      downloadStorageCalls += 1;
      return new Blob([new Uint8Array([1, 2, 3])], { type: "application/octet-stream" });
    },
  };

  const { preload, desktopAccounts } = await createAuthenticatedDesktopHarness(t, mockCloudTransport);
  const wsAContext = () => ({
    loginId: desktopAccounts.getActiveAccount()!.loginId,
    workspaceId: WS_ID,
    viewGeneration: desktopAccounts.getViewGeneration(),
  });

  // 1. Account-scope storage commands (including cross-workspace WS_B) fail closed before dispatch with zero command calls.
  for (const kind of ["file_download_url", "file_version_create", "attachment_stage_create"] as const) {
    const res = await preload.command({
      context: wsAContext(),
      commandId: `11111111-1111-4111-8111-11111111111${kind.length % 10}`,
      workspaceId: WS_B,
      scope: "account",
      command: { kind, file_id: FILE_ID, version_n: 1 },
    });
    assert.equal(res.ok, false, `account-scope ${kind} must be rejected`);
    assert.equal(res.error?.code, "invalid_payload");
    assert.equal(res.error?.status, 400);
  }
  assert.equal(commandCalls, 0, "account-scope storage commands must never reach transport.command");

  // 2. Direct same-origin signed paths without an issued desktop grant handle fail closed with zero storage calls.
  const directDownloadRes = await preload.downloadStorage({
    context: wsAContext(),
    workspaceId: WS_ID,
    downloadPath: directDownloadSignedPath,
  });
  assert.equal(directDownloadRes.ok, false);
  assert.equal(directDownloadRes.error?.code, "storage_grant_invalid");
  assert.equal(directDownloadRes.error?.status, 403);

  const directUploadRes = await preload.uploadStorage({
    context: wsAContext(),
    workspaceId: WS_ID,
    uploadPath: directUploadSignedPath,
    contentType: "image/png",
    bytes: new Uint8Array([0x89, 0x50, 0x4e, 0x47]),
  });
  assert.equal(directUploadRes.ok, false);
  assert.equal(directUploadRes.error?.code, "storage_grant_invalid");
  assert.equal(directUploadRes.error?.status, 403);
  assert.equal(downloadStorageCalls, 0, "direct signed downloadPath must never hit downloadStorageBytes");
  assert.equal(uploadStorageCalls, 0, "direct signed uploadPath must never hit uploadStorageBytes");

  // 3. Mid-flight workspace switch while file_download_url (encrypted_v2_decrypted) is pending rejects with stale_context
  //    and never discloses decrypted content_b64 to the new view.
  let resolveInFlight!: (value: unknown) => void;
  commandBehavior = () =>
    new Promise((resolve) => {
      resolveInFlight = resolve;
    });
  const pendingDownload = preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222221",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  // Switch workspace while the command is in flight.
  desktopAccounts.setActiveWorkspace(WS_B);
  await desktopAccounts.waitForPendingSync();
  resolveInFlight({
    status: "committed",
    download_mode: "encrypted_v2_decrypted",
    download_path: null,
    content_b64: "c2VjcmV0LWZpbGUtYnl0ZXM=",
    content_type: "text/plain",
  });
  const staleRes = await pendingDownload;
  assert.equal(staleRes.ok, false, "stale mid-flight storage response must be rejected");
  assert.equal(staleRes.error?.code, "stale_context");
  assert.equal(JSON.stringify(staleRes).includes("c2VjcmV0LWZpbGUtYnl0ZXM="), false);

  // Switch back to WS_ID for malformed storage response checks.
  desktopAccounts.setActiveWorkspace(WS_ID);
  await desktopAccounts.waitForPendingSync();

  // 4. Malformed or unsafe server storage responses fail closed and never leak raw paths.
  commandBehavior = async () => ({
    status: "committed",
    download_path: "/storage/v1/../../etc/passwd?token=secret",
  });
  const badPathRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222222",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(badPathRes.ok, false);
  assert.equal(badPathRes.error?.code, "unsafe_storage_path");
  assert.equal(badPathRes.error?.status, 502);

  // Mixed encrypted_v2_decrypted + valid same-origin relative download_path + content_b64 fails closed (502, zero response data).
  commandBehavior = async () => ({
    status: "committed",
    download_mode: "encrypted_v2_decrypted",
    download_path: directDownloadSignedPath,
    content_b64: "c2VjcmV0LWlubGluZS1wYXlsb2Fk",
  });
  const mixedModeRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222223",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(mixedModeRes.ok, false);
  assert.equal(mixedModeRes.error?.code, "invalid_storage_response");
  assert.equal(mixedModeRes.error?.status, 502);
  assert.equal("data" in mixedModeRes ? mixedModeRes.data : undefined, undefined);
  assert.equal(JSON.stringify(mixedModeRes).includes("c2VjcmV0LWlubGluZS1wYXlsb2Fk"), false);
  assert.equal(JSON.stringify(mixedModeRes).includes("desktop-grant"), false);

  // Mixed content_b64 + valid same-origin relative download_path (without download_mode) also fails closed (502).
  commandBehavior = async () => ({
    status: "committed",
    download_path: directDownloadSignedPath,
    content_b64: "c2VjcmV0LWlubGluZS1wYXlsb2Fk",
  });
  const mixedContentRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222225",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(mixedContentRes.ok, false);
  assert.equal(mixedContentRes.error?.code, "invalid_storage_response");
  assert.equal(mixedContentRes.error?.status, 502);
  assert.equal("data" in mixedContentRes ? mixedContentRes.data : undefined, undefined);

  // Inline encrypted_v2_decrypted with null path but missing content_b64 fails closed (502).
  commandBehavior = async () => ({
    status: "committed",
    download_mode: "encrypted_v2_decrypted",
    download_path: null,
  });
  const missingB64Res = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222226",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(missingB64Res.ok, false);
  assert.equal(missingB64Res.error?.code, "invalid_storage_response");
  assert.equal(missingB64Res.error?.status, 502);
  assert.equal("data" in missingB64Res ? missingB64Res.data : undefined, undefined);

  // Mixed encrypted_v2 upload_mode + valid same-origin relative upload_path fails closed (502, zero response data).
  commandBehavior = async () => ({
    status: "committed",
    upload_mode: "encrypted_v2",
    upload_path: directUploadSignedPath,
  });
  const mixedUploadRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222227",
    workspaceId: WS_ID,
    command: { kind: "file_version_create" },
  });
  assert.equal(mixedUploadRes.ok, false);
  assert.equal(mixedUploadRes.error?.code, "invalid_storage_response");
  assert.equal(mixedUploadRes.error?.status, 502);
  assert.equal("data" in mixedUploadRes ? mixedUploadRes.data : undefined, undefined);

  // Legitimate inline encrypted_v2_decrypted (download_path: null + bounded string content_b64) succeeds.
  commandBehavior = async () => ({
    status: "committed",
    download_mode: "encrypted_v2_decrypted",
    download_path: null,
    content_b64: "aGVsbG8=",
    content_type: "text/plain",
  });
  const validInlineRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222228",
    workspaceId: WS_ID,
    command: { kind: "file_download_url", file_id: FILE_ID, version_n: 1 },
  });
  assert.equal(validInlineRes.ok, true);
  assert.equal((validInlineRes.data as { content_b64?: string }).content_b64, "aGVsbG8=");

  // Non-object storage response fails closed.
  commandBehavior = async () => "unexpected-string";
  const nonObjRes = await preload.command({
    context: wsAContext(),
    commandId: "22222222-2222-4222-8222-222222222224",
    workspaceId: WS_ID,
    command: { kind: "file_version_create" },
  });
  assert.equal(nonObjRes.ok, false);
  assert.equal(nonObjRes.error?.code, "invalid_storage_response");
  assert.equal(nonObjRes.error?.status, 502);

  assert.equal(downloadStorageCalls, 0);
  assert.equal(uploadStorageCalls, 0);
});
