import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  CloudRequestTimeoutError,
  CloudTransportAdapter,
  CloudTransportError,
} from "../packages/cloud-transport/src/index.ts";
import {
  CHAT_ATTACHMENT_MAX,
  CHAT_ATTACHMENT_MAX_BYTES,
  FILE_CONTENT_WARNING,
  resolveSafeStorageUrl,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL,
  ChatSendRefusedError,
  DM_ATTACHMENTS_REFUSAL,
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  attachmentFallbackBody,
  attachmentStageCreateCommand,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  feedAttachmentEligibility,
  fileDownloadUrlCommand,
  formatAttachmentBytes,
  isUncertainPostDeliveryError,
  normalizeAttachmentFileName,
  postSignalCommand,
  prepareStagedAttachments,
  signalFromRow,
  stagedPostSignalTimeoutMs,
} from "../packages/runtime/src/index.ts";

const USER_ID = "00000000-0000-4000-8000-000000000001";
const WORKSPACE_ID = "10000000-0000-4000-8000-000000000001";
const GENERAL_ID = "20000000-0000-4000-8000-000000000001";
const OPEN_CHANNEL_ID = "20000000-0000-4000-8000-000000000002";
const PRIVATE_CHANNEL_ID = "20000000-0000-4000-8000-000000000003";
const DM_ID = "20000000-0000-4000-8000-000000000004";
const GROUP_DM_ID = "20000000-0000-4000-8000-000000000005";
const ARCHIVED_CHANNEL_ID = "20000000-0000-4000-8000-000000000006";

const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ANON_JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "commonswarm" })}.sig`;

function makeFile(name: string, bytes: Uint8Array | string, type = "application/octet-stream"): File {
  const payload = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  const copy = new Uint8Array(payload.byteLength);
  copy.set(payload);
  return new File([copy], name, { type });
}

function neverResolvingCancelStream(chunks: Uint8Array[]): {
  stream: ReadableStream<Uint8Array>;
  wasCancelled: () => boolean;
  chunksRead: () => number;
} {
  let cancelled = false;
  let index = 0;
  let readCount = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (index < chunks.length) {
        readCount += 1;
        controller.enqueue(chunks[index++]!);
      } else {
        controller.close();
      }
    },
    cancel() {
      cancelled = true;
      // Deliberately never resolves: callers must invoke cancel() WITHOUT awaiting it.
      return new Promise<void>(() => {});
    },
  });
  return {
    stream,
    wasCancelled: () => cancelled,
    chunksRead: () => readCount,
  };
}

test("prepareStagedAttachments enforces allowlist, caps, safe names, non-SVG raster preview, and clipboard paste naming", () => {
  const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const svgFile = makeFile("diagram.svg", "<svg xmlns='http://www.w3.org/2000/svg'/>", "image/svg+xml");
  const htmlFile = makeFile("report.html", "<h1>hi</h1>", "text/html");
  const tarGz = makeFile("logs.tar.gz", "gzip-bytes", "application/gzip");
  const pasted1 = makeFile("image.png", pngBytes, "image/png");
  const pasted2 = makeFile("image.png", pngBytes, "image/png");

  let seq = 0;
  const staged = prepareStagedAttachments(
    [pasted1, pasted2, svgFile, htmlFile, tarGz],
    [],
    () => `00000000-0000-4000-8000-${String(++seq).padStart(12, "0")}`,
    Date.UTC(2026, 11, 1, 12, 0, 0),
  );

  assert.equal(staged.length, 5);
  assert.equal(staged[0]!.name, "pasted-image-2026-12-01T12-00-00.png");
  assert.equal(staged[1]!.name, "pasted-image-2026-12-01T12-00-00-2.png");
  assert.equal(staged[0]!.isImage, true);
  assert.equal(staged[1]!.isImage, true);
  // Active content formats (.svg, .html) must NEVER be marked inline-previewable.
  assert.equal(staged[2]!.isImage, false);
  assert.equal(staged[2]!.contentType, "image/svg+xml");
  assert.equal(staged[3]!.isImage, false);
  assert.equal(staged[3]!.contentType, "text/html");
  assert.equal(staged[4]!.contentType, "application/gzip");
  assert.equal(staged[4]!.isImage, false);

  // Empty file refused
  assert.throws(() => prepareStagedAttachments([makeFile("empty.txt", "")]), /empty/i);
  // Disallowed extension refused
  assert.throws(() => prepareStagedAttachments([makeFile("script.sh", "#!/bin/sh")]), /does not use a file type/i);
  // Unsafe filenames refused
  assert.throws(() => prepareStagedAttachments([makeFile(".hidden.png", pngBytes, "image/png")]), /valid name/i);
  assert.throws(() => prepareStagedAttachments([makeFile("a/b.png", pngBytes, "image/png")]), /valid name/i);
  // Cap at 8 files across existing + new
  const five = Array.from({ length: 5 }, (_, i) => makeFile(`f${i}.txt`, "ok", "text/plain"));
  const existing = prepareStagedAttachments(five);
  const fourMore = Array.from({ length: 4 }, (_, i) => makeFile(`g${i}.txt`, "ok", "text/plain"));
  assert.throws(() => prepareStagedAttachments(fourMore, existing), new RegExp(`up to ${CHAT_ATTACHMENT_MAX}`));

  // Oversize file refused
  const fakeBig = { name: "huge.png", type: "image/png", size: CHAT_ATTACHMENT_MAX_BYTES + 1 } as File;
  assert.throws(() => prepareStagedAttachments([fakeBig]), /25 MB/);

  // Helpers
  assert.equal(normalizeAttachmentFileName({ name: "notes.pdf", type: "application/pdf" }, new Set()), "notes.pdf");
  assert.equal(formatAttachmentBytes(512), "512 B");
  assert.equal(formatAttachmentBytes(2048), "2.0 KB");
  assert.equal(formatAttachmentBytes(3 * 1024 * 1024), "3.0 MB");
  assert.equal(attachmentFallbackBody([]), "");
  assert.equal(attachmentFallbackBody([{ name: "shot.png" }]), "Attached shot.png");
  assert.equal(attachmentFallbackBody([{ name: "a.png" }, { name: "b.pdf" }]), "Attached 2 files");
});

test("resolveSafeStorageUrl enforces same-origin /storage/v1/ paths and blocks traversal/off-origin", () => {
  const ok = resolveSafeStorageUrl("https://api.commonswarm.com", "/storage/v1/object/upload/sign/swarm-files/staged/a/b?token=t1");
  assert.equal(ok.href, "https://api.commonswarm.com/storage/v1/object/upload/sign/swarm-files/staged/a/b?token=t1");

  const unsafe = [
    "https://evil.example/storage/v1/object/x",
    "//evil.example/storage/v1/object/x",
    "/rest/v1/files",
    "/storage/v1/../../rest/v1/files",
    "/storage/v1/%2e%2e/rest/v1/files",
    "/storage/v1/object\\evil",
    "/storage/v1/object\nX-Inject: 1",
    "",
  ];
  for (const bad of unsafe) {
    assert.throws(() => resolveSafeStorageUrl("https://api.commonswarm.com", bad), /safe storage path/i, `expected reject for ${JSON.stringify(bad)}`);
  }
});

test("postSignalCommand emits staged_attachments only on channels and signalFromRow parses full metadata", () => {
  const uploadId = "f1111111-1111-4111-8111-111111111111";
  const digest = "a".repeat(64);
  const chCmd = postSignalCommand({
    body: "see attached",
    place: { kind: "channel", conversationId: OPEN_CHANNEL_ID },
    stagedAttachments: [{ uploadId: uploadId.toUpperCase(), sha256: digest.toUpperCase() }],
  });
  assert.deepEqual(chCmd.staged_attachments, [{ upload_id: uploadId, sha256: digest }]);
  assert.equal("attachments" in chCmd, false);

  const chNoAtt = postSignalCommand({
    body: "plain",
    place: { kind: "channel", conversationId: OPEN_CHANNEL_ID },
    stagedAttachments: [],
  });
  assert.equal("staged_attachments" in chNoAtt, false);

  const dmCmd = postSignalCommand({
    body: "never attach in dm",
    place: { kind: "conversation", conversationId: DM_ID },
    stagedAttachments: [{ uploadId, sha256: digest }],
  });
  assert.equal("staged_attachments" in dmCmd, false);
  assert.equal("attachments" in dmCmd, false);

  const fileId = "e1111111-1111-4111-8111-111111111111";
  const row = signalFromRow(
    {
      id: "s1",
      workspace_id: WORKSPACE_ID,
      from: USER_ID,
      from_kind: "user",
      kind: "note",
      body: "hi",
      created_at: "2026-12-01T12:00:00Z",
      attachments: [
        { file_id: fileId, version_n: 2, name: "shot.png", content_type: "image/png", size_bytes: 1234 },
        { file_id: "bad-no-name", version_n: 1 },
      ],
    },
    { workspaceId: WORKSPACE_ID, place: { kind: "channel", conversationId: OPEN_CHANNEL_ID }, nameOf: () => "Owner" },
  );
  assert.ok(row);
  assert.deepEqual(row.attachments, [
    { fileId, versionN: 2, name: "shot.png", contentType: "image/png", sizeBytes: 1234 },
  ]);
  assert.deepEqual(row.attachmentFileIds, [fileId, "bad-no-name"]);
});

interface HarnessOptions {
  commandHandler?: (req: TransportCommandRequest) => Promise<Record<string, unknown>>;
  historyHandler?: () => Record<string, unknown>;
  enableResolveStorageUrl?: boolean;
  uploadHandler?: (input: { workspaceId: string; uploadPath: string; contentType: string; body: Blob }) => Promise<{ ok: boolean; status: number }>;
  downloadHandler?: (input: { workspaceId: string; downloadPath: string; maxBytes?: number }) => Promise<Blob>;
}

async function createControllerHarness(options: HarnessOptions = {}) {
  const reads: TransportReadRequest[] = [];
  const commands: TransportCommandRequest[] = [];
  const uploads: Array<{ uploadPath: string; contentType: string; size: number }> = [];
  const downloads: Array<{ downloadPath: string; maxBytes?: number }> = [];

  const transport: EnvironmentTransportPort = {
    getCapabilities: (): EnvironmentCapabilities => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: true,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: false,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    async connect() {},
    async disconnect() {},
    async read<T>(_pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      reads.push(req);
      if (req.resource === "conversations") {
        return {
          conversations: [
            { conversation_id: GENERAL_ID, kind: "general", channel_id: null, slug: "general", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: OPEN_CHANNEL_ID, kind: "public_channel", channel_id: OPEN_CHANNEL_ID, slug: "engineering", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: PRIVATE_CHANNEL_ID, kind: "private_channel", channel_id: PRIVATE_CHANNEL_ID, slug: "exec", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: ARCHIVED_CHANNEL_ID, kind: "private_channel", channel_id: ARCHIVED_CHANNEL_ID, slug: "retired", joined: true, archived_at: null, unread_count: 0, members: [] },
            {
              conversation_id: DM_ID,
              kind: "dm",
              channel_id: null,
              slug: null,
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "user", id: "00000000-0000-4000-8000-000000000002", name: "Sam", left_at: null },
              ],
            },
            {
              conversation_id: GROUP_DM_ID,
              kind: "group_dm",
              channel_id: null,
              slug: null,
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [
                { kind: "user", id: USER_ID, name: "Owner", left_at: null },
                { kind: "user", id: "00000000-0000-4000-8000-000000000002", name: "Sam", left_at: null },
                { kind: "user", id: "00000000-0000-4000-8000-000000000003", name: "Alex", left_at: null },
              ],
            },
          ],
        } as T;
      }
      if (req.resource === "channels") {
        return {
          channels: [
            { channel_id: ARCHIVED_CHANNEL_ID, slug: "retired", visibility: "private", created_by_kind: "user", created_by_principal: USER_ID, archived_at: "2026-11-28T00:00:00Z" },
          ],
        } as T;
      }
      if (req.resource === "channel_members") return { members: [] } as T;
      if (req.resource === "conversation_history") {
        return (options.historyHandler ? options.historyHandler() : { messages: [], has_more: false }) as T;
      }
      if (req.resource === "members") return { members: [{ user_id: USER_ID, display_name: "Owner", role: "owner", revoked_at: null }] } as T;
      if (req.resource === "roster") return { agents: [] } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "todos") return { items: [] } as T;
      return {} as T;
    },
    async command<T>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      commands.push(req);
      if (options.commandHandler) return (await options.commandHandler(req)) as T;
      const kind = req.command.kind;
      if (kind === "attachment_stage_create") {
        return {
          status: "accepted",
          upload_id: req.command.upload_id,
          conversation_id: req.command.conversation_id,
          name: req.command.name,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/staged/${WORKSPACE_ID}/${String(req.command.upload_id)}?token=st1`,
        } as T;
      }
      if (kind === "file_download_url") {
        return {
          status: "accepted",
          download_path: `/storage/v1/object/sign/swarm-files/${WORKSPACE_ID}/${String(req.command.file_id)}/promoted-1?token=dl1`,
          content_warning: FILE_CONTENT_WARNING,
        } as T;
      }
      if (kind === "post_signal") {
        return {
          status: "accepted",
          signal: {
            id: "sig-new-1",
            workspace_id: WORKSPACE_ID,
            from: USER_ID,
            from_kind: "user",
            kind: "note",
            body: req.command.body,
            created_at: "2026-12-01T12:00:00Z",
            attachments: [],
          },
        } as T;
      }
      return { status: "accepted" } as T;
    },
    async uploadStorageBytes(_pinned, input) {
      uploads.push({ uploadPath: input.uploadPath, contentType: input.contentType, size: input.body.size });
      if (options.uploadHandler) return options.uploadHandler(input);
      return { ok: true, status: 200 };
    },
    async downloadStorageBytes(_pinned, input) {
      downloads.push({ downloadPath: input.downloadPath, ...(input.maxBytes !== undefined ? { maxBytes: input.maxBytes } : {}) });
      if (options.downloadHandler) return options.downloadHandler(input);
      return new Blob([new Uint8Array([1, 2, 3])], { type: "image/png" });
    },
    ...(options.enableResolveStorageUrl
      ? {
          resolveStorageUrl(storagePath: string): string {
            return resolveSafeStorageUrl("https://api.commonswarm.com", storagePath).href;
          },
        }
      : {}),
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const callbackUrl = "https://commonswarm.com/app/";
  const fakeJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_ID, session_id: "sess-1" })}.sig`;
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, state }) {
      return `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&state=${state}`;
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt,
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: USER_ID, email: "owner@example.test", displayName: "Owner" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt,
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "owner@example.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    goTrue,
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: [callbackUrl],
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl,
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `${callbackUrl}?code=owner-code&state=${attempt.state}`,
    replaceUrl: () => {},
  });
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.selectWorkspace(WORKSPACE_ID);
  return { controller, reads, commands, uploads, downloads };
}

test("WorkspaceController.postSignal enables attachments in private channels while blocking DMs, group DMs, and archived channels", async () => {
  const h = await createControllerHarness();
  const staged = prepareStagedAttachments([makeFile("secret.pdf", "pdf-bytes", "application/pdf")]);

  // 1. DM blocked before staging
  await h.controller.selectFeed({ kind: "conversation", conversationId: DM_ID });
  assert.deepEqual(
    feedAttachmentEligibility({ activeFeed: h.controller.getState().activeFeed, channels: h.controller.getState().channels }),
    { enabled: false, reason: DM_ATTACHMENTS_REFUSAL },
  );
  await assert.rejects(
    () => h.controller.postSignal({ body: "dm file", attachments: staged }),
    (err: unknown) => err instanceof ChatSendRefusedError && err.message === DM_ATTACHMENTS_REFUSAL,
  );
  assert.equal(h.commands.filter((c) => c.command.kind === "attachment_stage_create").length, 0);
  assert.equal(h.uploads.length, 0);

  // 2. Group DM blocked before staging
  await h.controller.selectFeed({ kind: "conversation", conversationId: GROUP_DM_ID });
  await assert.rejects(
    () => h.controller.postSignal({ body: "group dm file", attachments: staged }),
    (err: unknown) => err instanceof ChatSendRefusedError && err.message === DM_ATTACHMENTS_REFUSAL,
  );
  assert.equal(h.commands.filter((c) => c.command.kind === "attachment_stage_create").length, 0);

  // 3. Archived channel (archived while open, observed via loadChannelAccess) blocked before staging
  await h.controller.selectFeed({ kind: "channel", channelId: ARCHIVED_CHANNEL_ID });
  await h.controller.loadChannelAccess(ARCHIVED_CHANNEL_ID);
  assert.deepEqual(
    feedAttachmentEligibility({ activeFeed: h.controller.getState().activeFeed, channels: h.controller.getState().channels }),
    { enabled: false, reason: ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL },
  );
  await assert.rejects(
    () => h.controller.postSignal({ body: "archived file", attachments: staged }),
    (err: unknown) => err instanceof ChatSendRefusedError && err.message === ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL,
  );
  assert.equal(h.commands.filter((c) => c.command.kind === "attachment_stage_create").length, 0);

  // 4. Unarchived private channel stages, uploads, posts staged_attachments, and refreshes workspace files
  const filesReadsBefore = h.reads.filter((r) => r.resource === "files").length;
  await h.controller.selectFeed({ kind: "channel", channelId: PRIVATE_CHANNEL_ID });
  assert.deepEqual(
    feedAttachmentEligibility({ activeFeed: h.controller.getState().activeFeed, channels: h.controller.getState().channels }),
    { enabled: true },
  );
  const posted = await h.controller.postSignal({ body: "private attachment", attachments: staged });
  assert.equal(posted, true);
  const stageCmd = h.commands.find((c) => c.command.kind === "attachment_stage_create");
  assert.ok(stageCmd, "private channel must send attachment_stage_create");
  assert.equal(stageCmd.command.conversation_id, PRIVATE_CHANNEL_ID);
  assert.equal(h.uploads.length, 1);
  const postCmd = h.commands.find((c) => c.command.kind === "post_signal");
  assert.ok(postCmd);
  assert.equal(postCmd.command.conversation_id, PRIVATE_CHANNEL_ID);
  assert.equal((postCmd.command.staged_attachments as unknown[]).length, 1);
  // Allow background refreshFiles microtask to fire
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.ok(
    h.reads.filter((r) => r.resource === "files").length > filesReadsBefore,
    "posting staged attachments in a private channel refreshes workspace files",
  );
});

test("WorkspaceController.postSignal retires staged grants when the server refuses staging or post (e.g. channel archived in-flight)", async () => {
  // Case 1: server refuses attachment_stage_create because channel was archived -> zero PUTs, zero workspace files
  const stageRefused = await createControllerHarness({
    commandHandler: async (req) => {
      if (req.command.kind === "attachment_stage_create") {
        throw new CloudTransportError(409, "channel_archived", ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL);
      }
      return { status: "accepted" };
    },
  });
  await stageRefused.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  const staged1 = prepareStagedAttachments([makeFile("doc.pdf", "pdf", "application/pdf")]);
  await assert.rejects(
    () => stageRefused.controller.postSignal({ body: "oops", attachments: staged1 }),
    (err: unknown) => err instanceof CloudTransportError && err.code === "channel_archived",
  );
  assert.equal(stageRefused.uploads.length, 0);
  assert.equal(stageRefused.commands.filter((c) => c.command.kind === "file_version_create").length, 0);
  assert.equal(stageRefused.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);

  // Case 2: channel is archived AFTER private staging and BEFORE post_signal -> server refuses atomically
  // and controller clears cached staged state + rotates fresh uploadId
  const postRefused = await createControllerHarness({
    commandHandler: async (req) => {
      if (req.command.kind === "attachment_stage_create") {
        return {
          status: "accepted",
          upload_id: req.command.upload_id,
          conversation_id: req.command.conversation_id,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/staged/${WORKSPACE_ID}/${String(req.command.upload_id)}?token=st`,
        };
      }
      if (req.command.kind === "post_signal") {
        throw new CloudTransportError(409, "channel_archived", ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL);
      }
      return { status: "accepted" };
    },
  });
  await postRefused.controller.selectFeed({ kind: "channel", channelId: PRIVATE_CHANNEL_ID });
  const staged2 = prepareStagedAttachments([makeFile("doc.pdf", "pdf", "application/pdf")]);
  const originalUploadId = staged2[0]!.uploadId;
  await assert.rejects(
    () => postRefused.controller.postSignal({ body: "race", attachments: staged2 }),
    (err: unknown) => err instanceof CloudTransportError && err.code === "channel_archived",
  );
  assert.equal(postRefused.commands.filter((c) => c.command.kind === "file_version_create").length, 0);
  assert.equal(postRefused.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);
  assert.equal(staged2[0]!.staged, undefined, "retired staged grant must be cleared");
  assert.equal(staged2[0]!.uploaded, undefined);
  assert.notEqual(staged2[0]!.uploadId, originalUploadId, "retired upload_id must be rotated");
});

test("WorkspaceController.postSignal stages privately, computes SHA-256, posts via staged_attachments, and retries idempotently", async () => {
  let failPostOnce = true;
  const promotedFileId = "f9999999-9999-4999-8999-999999999999";
  const h = await createControllerHarness({
    commandHandler: async (req) => {
      if (req.command.kind === "attachment_stage_create") {
        return {
          status: "accepted",
          upload_id: req.command.upload_id,
          conversation_id: req.command.conversation_id,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/staged/${WORKSPACE_ID}/${String(req.command.upload_id)}?token=ok`,
        };
      }
      if (req.command.kind === "post_signal") {
        if (failPostOnce) {
          failPostOnce = false;
          throw new Error("temporary network drop");
        }
        return {
          status: "accepted",
          signal: {
            id: "sig-att-1",
            workspace_id: WORKSPACE_ID,
            from: USER_ID,
            from_kind: "user",
            kind: "note",
            body: req.command.body,
            created_at: "2026-12-01T12:00:00Z",
            attachments: [
              {
                file_id: promotedFileId,
                version_n: 1,
                name: "screenshot.png",
                content_type: "image/png",
                size_bytes: 17,
              },
            ],
          },
        };
      }
      return { status: "accepted" };
    },
  });

  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  const bytes = new TextEncoder().encode("hello-png-payload");
  const expectedSha = createHash("sha256").update(bytes).digest("hex");
  const staged = prepareStagedAttachments([makeFile("screenshot.png", bytes, "image/png")]);
  const progressEvents: string[] = [];

  // First attempt: stages privately + PUTs bytes, then post_signal fails transiently
  await assert.rejects(
    () => h.controller.postSignal({ body: "", attachments: staged, onProgress: (s) => progressEvents.push(s) }),
    /temporary network drop/,
  );
  assert.equal(h.commands.filter((c) => c.command.kind === "attachment_stage_create").length, 1);
  assert.equal(h.commands.filter((c) => c.command.kind === "file_version_create").length, 0);
  assert.equal(h.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);
  assert.equal(h.uploads.length, 1);
  assert.ok(h.uploads[0]!.uploadPath.includes(`/staged/${WORKSPACE_ID}/`));
  assert.equal(staged[0]!.sha256, expectedSha);
  assert.equal(staged[0]!.uploaded, true);

  // Retry: reuses pending staged upload without re-staging or re-uploading
  const ok = await h.controller.postSignal({ body: "", attachments: staged });
  assert.equal(ok, true);
  assert.equal(h.commands.filter((c) => c.command.kind === "attachment_stage_create").length, 1);
  assert.equal(h.uploads.length, 1);

  const postCmds = h.commands.filter((c) => c.command.kind === "post_signal");
  assert.equal(postCmds.length, 2);
  assert.equal(postCmds[1]!.command.body, "Attached screenshot.png");
  assert.deepEqual(postCmds[1]!.command.staged_attachments, [
    { upload_id: staged[0]!.uploadId.toLowerCase(), sha256: expectedSha },
  ]);
  assert.equal("attachments" in postCmds[1]!.command, false);
  assert.ok(progressEvents.some((s) => s.includes("Uploading screenshot.png")));
  assert.ok(progressEvents.includes("Posting message…"));

  // Promoted attachment metadata returned from server populates the timeline row
  const posted = h.controller.getState().signals.find((s) => s.id === "sig-att-1");
  assert.ok(posted);
  assert.equal(posted.attachments?.[0]?.fileId, promotedFileId);
  assert.equal(posted.attachments?.[0]?.name, "screenshot.png");
  assert.equal(posted.attachments?.[0]?.contentType, "image/png");
  assert.equal(posted.attachments?.[0]?.sizeBytes, bytes.byteLength);
});

test("WorkspaceController.postSignal on #general stages privately and posts via staged_attachments", async () => {
  const h = await createControllerHarness();
  await h.controller.selectFeed({ kind: "channel", channelId: GENERAL_ID });
  const staged = prepareStagedAttachments([makeFile("notes.md", "# hi", "text/markdown")]);

  const ok = await h.controller.postSignal({ body: "in general", attachments: staged });
  assert.equal(ok, true);
  assert.equal(h.reads.filter((r) => r.resource === "channel_visibility").length, 0);
  const stageCmd = h.commands.find((c) => c.command.kind === "attachment_stage_create");
  assert.ok(stageCmd);
  assert.equal(stageCmd.command.conversation_id, GENERAL_ID);
  assert.equal(h.uploads.length, 1);
});

test("WorkspaceController.loadAttachmentBlob validates download_path and returns FILE_CONTENT_WARNING", async () => {
  const h = await createControllerHarness();
  const res = await h.controller.loadAttachmentBlob({ fileId: "f1111111-1111-4111-8111-111111111111", versionN: 1 });
  assert.equal(res.contentWarning, FILE_CONTENT_WARNING);
  assert.equal(res.blob.size, 3);
  assert.equal(h.downloads.length, 1);

  // Unsafe server download_path must be rejected before downloadStorageBytes is called
  const bad = await createControllerHarness({
    commandHandler: async () => ({ status: "accepted", download_path: "https://evil.example/steal" }),
  });
  await assert.rejects(
    () => bad.controller.loadAttachmentBlob({ fileId: "f1111111-1111-4111-8111-111111111111", versionN: 1 }),
    /safe storage path/i,
  );
  assert.equal(bad.downloads.length, 0);
});

test("CloudTransportAdapter enforces storage same-origin, redirect:error, pinning, and streaming maxBytes (absent & understated Content-Length)", async () => {
  let current = true;
  const pinned: PinnedAccountContext = {
    loginId: "login-1",
    userId: USER_ID,
    workspaceId: WORKSPACE_ID,
    viewGeneration: 1,
    isCurrent: (ws) => current && (!ws || ws === WORKSPACE_ID),
  };

  const absentOverflow = neverResolvingCancelStream(
    Array.from({ length: 10 }, () => new Uint8Array(12)),
  );
  const understatedOverflow = neverResolvingCancelStream([
    new Uint8Array(10),
    new Uint8Array(20), // total 30 > maxBytes=16 despite Content-Length: 10
    ...Array.from({ length: 8 }, () => new Uint8Array(20)),
  ]);
  const headerOverflow = neverResolvingCancelStream([new Uint8Array(10)]);

  const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
  const adapter = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    getAccessToken: async () => "jwt-token",
    fetcher: (async (url: URL | string, init?: RequestInit) => {
      calls.push({ url: String(url), init });
      const href = String(url);
      if (init?.method === "PUT") {
        return new Response(null, { status: 200 });
      }
      if (href.includes("too-big-header")) {
        return new Response(headerOverflow.stream, {
          status: 200,
          headers: { "content-length": String(CHAT_ATTACHMENT_MAX_BYTES + 1) },
        });
      }
      if (href.includes("absent-cl-overflow")) {
        // Deliberately NO Content-Length header
        return new Response(absentOverflow.stream, { status: 200 });
      }
      if (href.includes("understated-cl-overflow")) {
        // Deliberately understated Content-Length header (10 < maxBytes=16)
        return new Response(understatedOverflow.stream, {
          status: 200,
          headers: { "content-length": "10" },
        });
      }
      return new Response(new Uint8Array([9, 8, 7]), {
        status: 200,
        headers: { "content-type": "image/png" },
      });
    }) as typeof fetch,
  });

  // 1. uploadStorageBytes uses PUT + redirect: "error" + content-type
  const putRes = await adapter.uploadStorageBytes(pinned, {
    workspaceId: WORKSPACE_ID,
    uploadPath: "/storage/v1/object/upload/sign/swarm-files/staged/a/b?token=1",
    contentType: "image/png",
    body: new Blob(["abc"]),
  });
  assert.deepEqual(putRes, { ok: true, status: 200 });
  assert.equal(calls[0]!.init?.method, "PUT");
  assert.equal(calls[0]!.init?.redirect, "error");

  // 2. Rejects unsafe upload/download paths before fetch
  await assert.rejects(
    () => adapter.uploadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, uploadPath: "https://evil.example/x", contentType: "text/plain", body: new Blob(["x"]) }),
    /safe upload path/i,
  );
  await assert.rejects(
    () => adapter.downloadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, downloadPath: "/storage/v1/../../etc/passwd" }),
    /safe download path/i,
  );

  // 3. Valid streaming download returns exact bytes & content-type
  const dl = await adapter.downloadStorageBytes(pinned, {
    workspaceId: WORKSPACE_ID,
    downloadPath: "/storage/v1/object/sign/swarm-files/a/b?token=1",
  });
  assert.equal(dl.size, 3);
  assert.equal(dl.type, "image/png");
  assert.deepEqual(new Uint8Array(await dl.arrayBuffer()), new Uint8Array([9, 8, 7]));

  // 4a. Oversize Content-Length header rejects immediately and invokes cancel without awaiting
  await assert.rejects(
    () => adapter.downloadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, downloadPath: "/storage/v1/too-big-header" }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 413 && err.code === "file_too_large",
  );
  assert.equal(headerOverflow.wasCancelled(), true);

  // 4b. Streaming overflow with ABSENT Content-Length rejects immediately without awaiting cancel()
  await assert.rejects(
    () => adapter.downloadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, downloadPath: "/storage/v1/absent-cl-overflow", maxBytes: 16 }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 413 && err.code === "file_too_large",
  );
  assert.equal(absentOverflow.wasCancelled(), true, "must invoke cancel() on absent Content-Length overflow");
  assert.ok(absentOverflow.chunksRead() <= 3, `must stop streaming on overflow (read ${absentOverflow.chunksRead()} chunks)`);

  // 4c. Streaming overflow with UNDERSTATED Content-Length rejects immediately without awaiting cancel()
  await assert.rejects(
    () => adapter.downloadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, downloadPath: "/storage/v1/understated-cl-overflow", maxBytes: 16 }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 413 && err.code === "file_too_large",
  );
  assert.equal(understatedOverflow.wasCancelled(), true, "must invoke cancel() on understated Content-Length overflow");
  assert.ok(understatedOverflow.chunksRead() <= 3, `must stop streaming on overflow (read ${understatedOverflow.chunksRead()} chunks)`);

  // 5. Pinned context fencing blocks stale transfers
  current = false;
  await assert.rejects(
    () => adapter.uploadStorageBytes(pinned, { workspaceId: WORKSPACE_ID, uploadPath: "/storage/v1/ok", contentType: "text/plain", body: new Blob(["x"]) }),
    /context changed/i,
  );

  // 6. Command builder shapes
  assert.deepEqual(
    attachmentStageCreateCommand({
      uploadId: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
      conversationId: OPEN_CHANNEL_ID.toUpperCase(),
      name: "a.png",
      declaredSizeBytes: 10,
      contentType: "image/png",
    }),
    {
      kind: "attachment_stage_create",
      upload_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      conversation_id: OPEN_CHANNEL_ID,
      name: "a.png",
      declared_size_bytes: 10,
      content_type: "image/png",
    },
  );
  assert.deepEqual(
    fileDownloadUrlCommand({ fileId: "f", versionN: 2 }),
    { kind: "file_download_url", file_id: "f", version_n: 2 },
  );
  // 7. Direct storage URL resolution validates origin & /storage/v1/ prefix without fetch
  assert.equal(
    adapter.resolveStorageUrl("/storage/v1/object/sign/swarm-files/a/b?token=1&download=pic.png"),
    "https://api.commonswarm.com/storage/v1/object/sign/swarm-files/a/b?token=1&download=pic.png",
  );
  assert.throws(() => adapter.resolveStorageUrl("https://evil.example/storage/v1/x"), /safe storage path/i);
  assert.throws(() => adapter.resolveStorageUrl("/storage/v1/../../etc/passwd"), /safe storage path/i);
});

test("multi-attachment post_signal raises timeout floor and confirms via authoritative same-commandId receipt replay", async () => {
  assert.equal(stagedPostSignalTimeoutMs(0), undefined);
  assert.equal(stagedPostSignalTimeoutMs(1), 60_000);
  assert.equal(stagedPostSignalTimeoutMs(7), 120_000);
  assert.equal(isUncertainPostDeliveryError(new CloudRequestTimeoutError(20_000)), true);
  assert.equal(isUncertainPostDeliveryError(new CloudTransportError(504, "http_504", "Gateway timeout")), true);
  assert.equal(isUncertainPostDeliveryError(new CloudTransportError(409, "channel_archived", "Archived")), false);
  assert.equal(isUncertainPostDeliveryError(new ChatSendRefusedError("No")), false);

  const files = Array.from({ length: 7 }, (_, i) => makeFile(`shot-${i + 1}.png`, `png-${i}`, "image/png"));
  const staged = prepareStagedAttachments(files);
  const receipts = new Map<string, Record<string, unknown>>();
  let postAttempts = 0;

  const h = await createControllerHarness({
    commandHandler: async (req) => {
      if (req.command.kind === "attachment_stage_create") {
        return {
          status: "accepted",
          upload_id: req.command.upload_id,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/staged/${WORKSPACE_ID}/${String(req.command.upload_id)}?token=st7`,
        };
      }
      if (req.command.kind === "post_signal") {
        postAttempts += 1;
        const stored = receipts.get(req.commandId);
        if (stored) return stored;
        const accepted = {
          status: "accepted",
          signal: {
            id: "sig-landed-7",
            workspace_id: WORKSPACE_ID,
            from: USER_ID,
            from_kind: "user",
            kind: "note",
            body: req.command.body,
            created_at: "2026-12-03T19:21:00Z",
            attachments: staged.map((item, idx) => ({
              file_id: `f0000000-0000-4000-8000-00000000000${idx + 1}`,
              version_n: 1,
              name: item.name,
              content_type: "image/png",
              size_bytes: item.sizeBytes,
            })),
          },
        };
        // Server commits on attempt 1 and stores command_id receipt, but client times out before reading 200.
        receipts.set(req.commandId, accepted);
        if (postAttempts === 1) {
          throw new CloudRequestTimeoutError(120_000);
        }
        return accepted;
      }
      return { status: "accepted" };
    },
  });

  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  const stableCmdId = "cmd-stable-7-pngs";
  const ok = await h.controller.postSignal({
    body: "Design references attached",
    commandId: stableCmdId,
    attachments: staged,
  });
  assert.equal(ok, true, "same-commandId receipt replay must confirm delivery cleanly");
  const postCmds = h.commands.filter((c) => c.command.kind === "post_signal");
  assert.equal(postCmds.length, 2);
  assert.equal(postCmds[0]!.commandId, stableCmdId);
  assert.equal(postCmds[1]!.commandId, stableCmdId);
  assert.equal(postCmds[0]!.timeoutMs, 120_000);
  assert.equal(postCmds[1]!.timeoutMs, 120_000);
  assert.ok(h.controller.getState().signals.some((s) => s.id === "sig-landed-7"));
});

test("two-attempt regression: matching timeline row from another tab with identical body/filename never clears an unconfirmed command", async () => {
  const stagedA = prepareStagedAttachments([makeFile("shot.png", "bytes-from-tab-a", "image/png")]);
  const stagedB = prepareStagedAttachments([makeFile("shot.png", "different-bytes-from-tab-b", "image/png")]);
  assert.notEqual(stagedA[0]!.uploadId, stagedB[0]!.uploadId);

  let allowTabAAccept = false;
  const h = await createControllerHarness({
    // Another tab (B) already posted an identical body & filename ("shot.png") under the same user!
    historyHandler: () => ({
      messages: [
        {
          id: "sig-from-tab-b",
          workspace_id: WORKSPACE_ID,
          from: USER_ID,
          from_kind: "user",
          kind: "note",
          body: "Design references",
          created_at: "2026-12-03T19:22:00Z",
          attachments: [
            {
              file_id: "fb000000-0000-4000-8000-000000000001",
              version_n: 1,
              name: "shot.png",
              content_type: "image/png",
              size_bytes: stagedB[0]!.sizeBytes,
            },
          ],
        },
      ],
      has_more: false,
    }),
    commandHandler: async (req) => {
      if (req.command.kind === "attachment_stage_create") {
        return {
          status: "accepted",
          upload_id: req.command.upload_id,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/staged/${WORKSPACE_ID}/${String(req.command.upload_id)}?token=sta`,
        };
      }
      if (req.command.kind === "post_signal") {
        if (!allowTabAAccept) {
          throw new CloudRequestTimeoutError(60_000);
        }
        return {
          status: "accepted",
          signal: {
            id: "sig-from-tab-a",
            workspace_id: WORKSPACE_ID,
            from: USER_ID,
            from_kind: "user",
            kind: "note",
            body: req.command.body,
            created_at: "2026-12-03T19:22:05Z",
            attachments: [
              {
                file_id: "fa000000-0000-4000-8000-000000000001",
                version_n: 1,
                name: "shot.png",
                content_type: "image/png",
                size_bytes: stagedA[0]!.sizeBytes,
              },
            ],
          },
        };
      }
      return { status: "accepted" };
    },
  });

  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  // Tab A's post times out on both initial call and automatic same-commandId replay.
  // Even though Tab B's matching message ("Design references" + "shot.png") is in history,
  // Tab A MUST reject so its draft and stagedA bytes stay preserved!
  await assert.rejects(
    () =>
      h.controller.postSignal({
        body: "Design references",
        commandId: "cmd-tab-a",
        attachments: stagedA,
      }),
    (err: unknown) => err instanceof CloudRequestTimeoutError,
  );
  // Staged upload metadata for Tab A remains intact (not wiped on uncertain timeout).
  assert.equal(stagedA[0]!.uploaded, true);
  assert.ok(stagedA[0]!.staged);

  // Subsequent user retry reuses the exact same commandId + stagedA uploadId and lands cleanly.
  allowTabAAccept = true;
  const ok = await h.controller.postSignal({
    body: "Design references",
    commandId: "cmd-tab-a",
    attachments: stagedA,
  });
  assert.equal(ok, true);
  const postCmds = h.commands.filter((c) => c.command.kind === "post_signal");
  assert.equal(postCmds.length, 3);
  assert.deepEqual(
    postCmds.map((c) => c.commandId),
    ["cmd-tab-a", "cmd-tab-a", "cmd-tab-a"],
  );
  assert.deepEqual(postCmds[2]!.command.staged_attachments, [
    { upload_id: stagedA[0]!.uploadId.toLowerCase(), sha256: stagedA[0]!.sha256 },
  ]);
  assert.ok(h.controller.getState().signals.some((s) => s.id === "sig-from-tab-a"));
});

test("WorkspaceController.loadAttachmentMedia resolves direct CORS-free signed URLs, caches previews, and respects forceFresh & downloads", async () => {
  let signSeq = 0;
  const h = await createControllerHarness({
    enableResolveStorageUrl: true,
    commandHandler: async (req) => {
      if (req.command.kind === "file_download_url") {
        signSeq += 1;
        return {
          status: "accepted",
          download_path: `/storage/v1/object/sign/swarm-files/${WORKSPACE_ID}/${String(req.command.file_id)}/promoted-1?token=tok-${signSeq}&download=shot.png`,
          download_url_expires_in_seconds: 300,
          content_warning: FILE_CONTENT_WARNING,
        };
      }
      return { status: "accepted" };
    },
  });

  const fileId = "f1111111-1111-4111-8111-111111111111";
  const first = await h.controller.loadAttachmentMedia({ fileId, versionN: 1, purpose: "preview" });
  assert.equal(first.blob, undefined);
  assert.equal(
    first.url,
    `https://api.commonswarm.com/storage/v1/object/sign/swarm-files/${WORKSPACE_ID}/${fileId}/promoted-1?token=tok-1&download=shot.png`,
  );
  assert.equal(first.contentWarning, FILE_CONTENT_WARNING);
  assert.equal(h.downloads.length, 0, "must never issue cross-origin storage fetch when direct URL resolution is supported");

  // Second preview hits ChatImagePreviewCache with zero extra RPCs.
  const cached = await h.controller.loadAttachmentMedia({ fileId, versionN: 1, purpose: "preview" });
  assert.equal(cached.url, first.url);
  assert.equal(signSeq, 1);

  // forceFresh invalidates the cached preview URL and signs a new one (e.g. after <img> onError).
  const refreshed = await h.controller.loadAttachmentMedia({ fileId, versionN: 1, purpose: "preview", forceFresh: true });
  assert.ok(refreshed.url?.includes("token=tok-2"));
  assert.equal(signSeq, 2);

  // Explicit download always signs a fresh URL rather than reusing preview cache.
  const dl = await h.controller.loadAttachmentMedia({ fileId, versionN: 1, purpose: "download" });
  assert.ok(dl.url?.includes("token=tok-3"));
  assert.equal(signSeq, 3);
  assert.equal(h.downloads.length, 0);
});

test("WorkspaceController.postSignal with inReplyToId sends private directed reply without mentions/conversation_id/broadcast and refuses attachments", async () => {
  const h = await createControllerHarness();
  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  const staged = prepareStagedAttachments([makeFile("pic.png", "png", "image/png")]);
  const askId = "99999999-0000-4000-8000-000000000001";

  await assert.rejects(
    () => h.controller.postSignal({ body: "Resolved", inReplyToId: askId, attachments: staged }),
    (err: unknown) => err instanceof ChatSendRefusedError && /private replies/i.test(err.message),
  );

  const ok = await h.controller.postSignal({
    body: "Is this resolved?",
    inReplyToId: askId,
    broadcastToChannel: true,
  });
  assert.equal(ok, true);
  const postCmd = h.commands.find((c) => c.command.kind === "post_signal");
  assert.ok(postCmd);
  assert.deepEqual(postCmd.command, {
    kind: "post_signal",
    signal_kind: "note",
    body: "Is this resolved?",
    to_user_id: null,
    to_agent_principal_id: null,
    in_reply_to: askId,
    about: null,
  });
});
