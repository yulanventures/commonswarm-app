import assert from "node:assert/strict";
import test from "node:test";
import {
  FILE_CONTENT_WARNING,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type TransportStorageDownloadRequest,
  type TransportStorageUploadRequest,
  type WorkspaceFileRecord,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  canPreviewWorkspaceFile,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  fileActionErrorMessage,
  fileTombstoneCommand,
  fileVersionCommitCommand,
  fileVersionCreateCommand,
  filterWorkspaceFiles,
  formatWorkspaceFileAge,
  isWorkspaceFileUuid,
  resolveWorkspaceFileUploader,
  sortWorkspaceFiles,
  truncateWorkspaceFileName,
  validateWorkspaceUploadFile,
} from "../packages/runtime/src/index.ts";
import { CloudAuthExpiredError, CloudTransportError } from "../packages/cloud-transport/src/index.ts";

const USER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_A = "22222222-2222-4222-8222-222222222222";
const WORKSPACE_B = "33333333-3333-4333-8333-333333333333";
const FILE_1 = "44444444-4444-4444-8444-444444444444";
const FILE_2 = "55555555-5555-4555-8555-555555555555";
const VER_1 = "66666666-6666-4666-8666-666666666666";
const AGENT_1 = "77777777-7777-4777-8777-777777777777";
const SHA_A = "a".repeat(64);

function makeFile(name: string, content: string | Uint8Array, type = ""): File {
  return new File([content], name, { type });
}

function makeFakeFileOfSize(name: string, size: number, type = "application/pdf"): File {
  const f = new File(["x"], name, { type });
  Object.defineProperty(f, "size", { value: size });
  return f;
}

class FakeFileTransport implements EnvironmentTransportPort {
  readonly capabilities: EnvironmentCapabilities = {
    supportsCloudWorkspaces: true,
    supportsRealtimeSignals: true,
    supportsLocalWorktrees: false,
    supportsInlineDiffs: false,
    supportsTerminal: false,
    supportsAcpProviders: false,
  };
  readonly commands: TransportCommandRequest[] = [];
  readonly reads: TransportReadRequest[] = [];
  readonly uploads: TransportStorageUploadRequest[] = [];
  readonly downloads: TransportStorageDownloadRequest[] = [];

  filesResponder: (req: TransportReadRequest) => Promise<Record<string, unknown>> = async () => ({ files: [] });
  commandResponder: (req: TransportCommandRequest) => Promise<Record<string, unknown>> = async (req) => {
    if (req.command.kind === "file_version_create") {
      return {
        status: "accepted",
        file_id: req.command.file_id,
        version_id: req.command.version_id,
        version_n: 1,
        name: req.command.name,
        upload_path: `/storage/v1/object/upload/sign/swarm-files/${req.workspaceId}/${req.command.file_id}/1?token=ok`,
      };
    }
    if (req.command.kind === "file_version_commit") {
      return {
        status: "accepted",
        file_id: req.command.file_id,
        version_id: req.command.version_id,
        version_n: 1,
      };
    }
    if (req.command.kind === "file_download_url") {
      return {
        status: "accepted",
        download_path: `/storage/v1/object/sign/swarm-files/${req.workspaceId}/${req.command.file_id}/1?token=ok`,
        content_warning: FILE_CONTENT_WARNING,
      };
    }
    if (req.command.kind === "file_tombstone") {
      return {
        status: "accepted",
        file_id: req.command.file_id,
        restorable_until: "2026-12-31T00:00:00Z",
      };
    }
    return { status: "accepted" };
  };
  uploadResponder: (req: TransportStorageUploadRequest) => Promise<{ ok: boolean; status: number }> = async () => ({
    ok: true,
    status: 200,
  });
  downloadResponder: (req: TransportStorageDownloadRequest) => Promise<Blob> = async () =>
    new Blob([new Uint8Array([1, 2, 3])], { type: "application/octet-stream" });

  async read<T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportReadRequest): Promise<T> {
    this.reads.push(request);
    if (request.resource === "workspaces") {
      return {
        workspaces: [
          { workspace_id: WORKSPACE_A, name: "Alpha", role: "owner", org_id: "org-1" },
          { workspace_id: WORKSPACE_B, name: "Beta", role: "member", org_id: "org-1" },
        ],
      } as T;
    }
    if (request.resource === "conversations") return { conversations: [] } as T;
    if (request.resource === "members") return { members: [] } as T;
    if (request.resource === "roster") return { agents: [] } as T;
    if (request.resource === "household") return { todos: [] } as T;
    if (request.resource === "home_overview") return { viewer_user_id: USER_ID, generated_at: new Date().toISOString(), workspaces: [] } as T;
    if (request.resource === "decision_queue") return { asks: [], total: 0, truncated: false } as T;
    if (request.resource === "waiting_todos") return { items: [], total: 0, truncated: false } as T;
    if (request.resource === "files") return (await this.filesResponder(request)) as T;
    return {} as T;
  }

  async command<T = Record<string, unknown>>(_pinned: PinnedAccountContext, request: TransportCommandRequest): Promise<T> {
    this.commands.push(request);
    return (await this.commandResponder(request)) as T;
  }

  async uploadStorageBytes(
    _pinned: PinnedAccountContext,
    request: TransportStorageUploadRequest,
  ): Promise<{ readonly ok: boolean; readonly status: number }> {
    this.uploads.push(request);
    return this.uploadResponder(request);
  }

  async downloadStorageBytes(_pinned: PinnedAccountContext, request: TransportStorageDownloadRequest): Promise<Blob> {
    this.downloads.push(request);
    return this.downloadResponder(request);
  }

  getCapabilities(): EnvironmentCapabilities {
    return this.capabilities;
  }

  async connect(): Promise<void> {}

  async disconnect(): Promise<void> {}

  async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
    return { unsubscribe() {} };
  }
}

const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ANON_JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "commonswarm" })}.sig`;

async function createHarness() {
  const fakeJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_ID, session_id: "sess-1" })}.sig`;
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.example.test", anonKey: ANON_JWT },
    storage: createMemoryKeyValueStorage(),
    locks: createInProcessLockPort(),
    registeredCallbackUrls: ["https://app.example.test/auth/callback"],
    goTrue: {
      buildPkceAuthorizeUrl: ({ provider, state }) =>
        `https://api.example.test/auth/v1/authorize?provider=${provider}&state=${state}`,
      exchangePkceCode: async () => ({
        accessToken: fakeJwt,
        refreshToken: "refresh-token",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "maya@example.test", displayName: "Maya" },
      }),
      verifyUser: async () => ({ id: USER_ID, email: "maya@example.test", displayName: "Maya" }),
      refreshSession: async (refreshToken) => ({
        accessToken: fakeJwt,
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_ID, email: "maya@example.test", displayName: "Maya" },
      }),
      signOutLocal: async () => ({ revoked: true }),
    },
  });
  const { attempt } = accounts.beginOAuthSignIn({
    provider: "github",
    purpose: "signed-out",
    callbackUrl: "https://app.example.test/auth/callback",
  });
  await accounts.completeOAuthCallback({
    rawCallbackUrl: `https://app.example.test/auth/callback?code=ok&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const transport = new FakeFileTransport();
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.selectWorkspace(WORKSPACE_A);
  return { accounts, transport, connection, controller };
}

test("workspace file command builders emit exact server keys and fail closed on invalid fields", () => {
  assert.equal(isWorkspaceFileUuid(FILE_1), true);
  assert.equal(isWorkspaceFileUuid("not-a-uuid"), false);
  assert.equal(isWorkspaceFileUuid("00000000-0000-0000-0000-000000000000"), false);

  const create = fileVersionCreateCommand({
    fileId: FILE_1.toUpperCase(),
    versionId: VER_1.toUpperCase(),
    name: "Q4-plan.pdf",
    declaredSizeBytes: 2048,
    contentType: "APPLICATION/PDF",
  });
  assert.deepEqual(create, {
    kind: "file_version_create",
    file_id: FILE_1,
    version_id: VER_1,
    name: "Q4-plan.pdf",
    declared_size_bytes: 2048,
    content_type: "application/pdf",
  });

  const createWithCas = fileVersionCreateCommand({
    fileId: FILE_1,
    versionId: VER_1,
    name: "Q4-plan.pdf",
    declaredSizeBytes: 2048,
    contentType: "application/pdf",
    ifVersion: 2,
  });
  assert.equal(createWithCas.if_version, 2);

  assert.throws(() => fileVersionCreateCommand({ fileId: "bad", versionId: VER_1, name: "a.pdf", declaredSizeBytes: 1, contentType: "application/pdf" }));
  assert.throws(() => fileVersionCreateCommand({ fileId: FILE_1, versionId: VER_1, name: ".hidden.txt", declaredSizeBytes: 1, contentType: "text/plain" }));
  assert.throws(() => fileVersionCreateCommand({ fileId: FILE_1, versionId: VER_1, name: "dir/file.txt", declaredSizeBytes: 1, contentType: "text/plain" }));
  assert.throws(() => fileVersionCreateCommand({ fileId: FILE_1, versionId: VER_1, name: "a.txt", declaredSizeBytes: 0, contentType: "text/plain" }));
  assert.throws(() => fileVersionCreateCommand({ fileId: FILE_1, versionId: VER_1, name: "a.txt", declaredSizeBytes: 10, contentType: "text/plain; charset=utf-8" }));
  assert.throws(() => fileVersionCreateCommand({ fileId: FILE_1, versionId: VER_1, name: "a.txt", declaredSizeBytes: 10, contentType: "text/plain", ifVersion: -1 }));

  assert.deepEqual(
    fileVersionCommitCommand({ fileId: FILE_1.toUpperCase(), versionId: VER_1, sha256: SHA_A.toUpperCase() }),
    { kind: "file_version_commit", file_id: FILE_1, version_id: VER_1, sha256: SHA_A },
  );
  assert.deepEqual(
    fileVersionCommitCommand({ fileId: FILE_1, versionId: VER_1 }),
    { kind: "file_version_commit", file_id: FILE_1, version_id: VER_1 },
  );
  assert.throws(() => fileVersionCommitCommand({ fileId: FILE_1, versionId: VER_1, sha256: "short" }));

  assert.deepEqual(fileTombstoneCommand(FILE_1.toUpperCase()), { kind: "file_tombstone", file_id: FILE_1 });
  assert.throws(() => fileTombstoneCommand("bad-id"));
});

test("validateWorkspaceUploadFile derives bare allowlisted MIME types and rejects unsafe names, empty files, oversized files, and disallowed extensions", () => {
  const md = validateWorkspaceUploadFile(makeFile("notes.md", "# hi", "text/markdown; charset=utf-8"));
  assert.deepEqual(md, { ok: true, name: "notes.md", contentType: "text/markdown", sizeBytes: 4 });

  const tgz = validateWorkspaceUploadFile(makeFile("logs.tar.gz", "gz-bytes", ""));
  assert.deepEqual(tgz, { ok: true, name: "logs.tar.gz", contentType: "application/gzip", sizeBytes: 8 });

  const empty = validateWorkspaceUploadFile(makeFile("empty.txt", ""));
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.match(empty.message, /empty/i);

  const huge = validateWorkspaceUploadFile(makeFakeFileOfSize("big.pdf", 25 * 1024 * 1024 + 1));
  assert.equal(huge.ok, false);
  if (!huge.ok) assert.match(huge.message, /25 MB/);

  const dot = validateWorkspaceUploadFile(makeFile(".env", "SECRET=1"));
  assert.equal(dot.ok, false);

  const slash = validateWorkspaceUploadFile(makeFile("a/b.txt", "hi"));
  assert.equal(slash.ok, false);

  const exe = validateWorkspaceUploadFile(makeFile("tool.exe", "MZ"));
  assert.equal(exe.ok, false);
  if (!exe.ok) assert.match(exe.message, /does not use a file type/i);
});

test("canPreviewWorkspaceFile permits only PNG/JPEG/GIF/WebP <= 25 MiB and never SVG or HTML", () => {
  assert.equal(canPreviewWorkspaceFile({ contentType: "image/png", sizeBytes: 1024 }), true);
  assert.equal(canPreviewWorkspaceFile({ contentType: "IMAGE/JPEG", sizeBytes: 1024 }), true);
  assert.equal(canPreviewWorkspaceFile({ contentType: "image/gif", sizeBytes: 1024 }), true);
  assert.equal(canPreviewWorkspaceFile({ contentType: "image/webp", sizeBytes: 25 * 1024 * 1024 }), true);

  assert.equal(canPreviewWorkspaceFile({ contentType: "image/svg+xml", sizeBytes: 500 }), false);
  assert.equal(canPreviewWorkspaceFile({ contentType: "text/html", sizeBytes: 500 }), false);
  assert.equal(canPreviewWorkspaceFile({ contentType: "application/pdf", sizeBytes: 500 }), false);
  assert.equal(canPreviewWorkspaceFile({ contentType: "image/png", sizeBytes: 25 * 1024 * 1024 + 1 }), false);
  assert.equal(canPreviewWorkspaceFile({ contentType: "image/png", sizeBytes: 0 }), false);
});

test("sortWorkspaceFiles, filterWorkspaceFiles, resolveWorkspaceFileUploader, formatWorkspaceFileAge, truncateWorkspaceFileName, and error mapping", () => {
  const mk = (id: string, name: string, contentType: string, uploadedAt: string | null): WorkspaceFileRecord => ({
    fileId: id,
    name,
    contentType,
    sizeBytes: 100,
    sha256: null,
    uploadedBy: null,
    uploadedAt,
    downloadUrl: null,
    contentWarning: FILE_CONTENT_WARNING,
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  });
  const sorted = sortWorkspaceFiles([
    mk("f1", "older.pdf", "application/pdf", "2026-11-29T10:00:00Z"),
    mk("f2", "no-date.txt", "text/plain", null),
    mk("f3", "newest.png", "image/png", "2026-11-30T15:00:00Z"),
    mk("f4", "alpha.csv", "text/csv", "2026-11-30T15:00:00Z"),
  ]);
  assert.deepEqual(
    sorted.map((f) => f.fileId),
    ["f4", "f3", "f1", "f2"],
  );

  assert.deepEqual(
    filterWorkspaceFiles(sorted, "PNG").map((f) => f.fileId),
    ["f3"],
  );
  assert.deepEqual(
    filterWorkspaceFiles(sorted, "text/csv").map((f) => f.fileId),
    ["f4"],
  );
  assert.equal(filterWorkspaceFiles(sorted, "   ").length, 4);

  const members = [{ userId: USER_ID, displayName: "Maya Okafor", email: "maya@example.test", role: "owner" as const, revokedAt: null }];
  const agents = [{ principalId: AGENT_1, name: "Builder", ownerUserId: USER_ID, transport: "local" as const, model: "claude" }];
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: USER_ID.toUpperCase(), uploadedByKind: "user" }, members, agents), "Maya Okafor");
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: AGENT_1, uploadedByKind: "agent" }, members, agents), "Builder");
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: FILE_2, uploadedByKind: "user" }, members, agents), "Former member");
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: FILE_2, uploadedByKind: "agent" }, members, agents), "Former agent");
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: "Dev Raman", uploadedByKind: null }, members, agents), "Dev Raman");
  assert.equal(resolveWorkspaceFileUploader({ uploadedBy: null, uploadedByKind: null }, members, agents), null);

  const now = Date.parse("2026-11-30T17:42:00Z");
  assert.equal(formatWorkspaceFileAge("2026-11-30T17:41:45Z", now).relative, "just now");
  assert.equal(formatWorkspaceFileAge("2026-11-30T17:38:00Z", now).relative, "4m ago");
  assert.equal(formatWorkspaceFileAge("2026-11-30T15:42:00Z", now).relative, "2h ago");
  assert.equal(formatWorkspaceFileAge("2026-11-27T17:42:00Z", now).relative, "3d ago");
  assert.deepEqual(formatWorkspaceFileAge("not-a-date", now), { relative: "", absolute: "" });

  const longEmoji = `${"🚀".repeat(40)}-report.pdf`;
  const truncated = truncateWorkspaceFileName(longEmoji, 24);
  assert.ok(truncated.endsWith(".pdf"));
  assert.ok(truncated.includes("…"));
  assert.equal(Array.from(truncated).length, 24);
  assert.equal(truncated.includes("\uFFFD"), false);

  assert.match(fileActionErrorMessage({ code: "file_too_large" }, "upload"), /25 MB/);
  assert.match(fileActionErrorMessage({ code: "file_type_refused" }, "upload"), /not accepted/i);
  assert.match(fileActionErrorMessage({ code: "workspace_quota_exceeded" }, "upload"), /storage limit/i);
  assert.match(fileActionErrorMessage({ code: "file_version_cap" }, "upload"), /version limit/i);
  assert.match(fileActionErrorMessage({ code: "file_tombstoned" }, "upload"), /holds this name/i);
  assert.match(fileActionErrorMessage({ code: "household_managed" }, "remove"), /Lists & docs/);
  assert.match(fileActionErrorMessage({ status: 429 }, "upload"), /Too many/i);
});

test("WorkspaceController.refreshFiles drops tombstoned and uncommitted (current_version < 1) rows while keeping currentVersion and uploadedByKind", async () => {
  const { controller, transport } = await createHarness();
  transport.filesResponder = async () => ({
    files: [
      {
        file_id: FILE_1,
        name: "live.pdf",
        current_version: 3,
        size_bytes: 4096,
        content_type: "application/pdf",
        sha256: SHA_A,
        uploaded_by_kind: "agent",
        uploaded_by: AGENT_1,
        committed_at: "2026-11-30T12:00:00Z",
        tombstoned_at: null,
      },
      {
        file_id: FILE_2,
        name: "pending-never-committed.pdf",
        current_version: 0,
        size_bytes: null,
        content_type: null,
        uploaded_by_kind: "user",
        uploaded_by: USER_ID,
        committed_at: null,
        tombstoned_at: null,
      },
      {
        file_id: VER_1,
        name: "removed.pdf",
        current_version: 1,
        size_bytes: 120,
        content_type: "application/pdf",
        tombstoned_at: "2026-11-30T11:00:00Z",
      },
    ],
  });

  await controller.refreshFiles();
  const files = controller.getState().files;
  assert.equal(files.length, 1);
  assert.equal(files[0]!.fileId, FILE_1);
  assert.equal(files[0]!.currentVersion, 3);
  assert.equal(files[0]!.uploadedByKind, "agent");
  assert.equal(files[0]!.uploadedBy, AGENT_1);
  assert.equal(files[0]!.contentWarning, FILE_CONTENT_WARNING);
});

test("WorkspaceController.uploadWorkspaceFile runs create -> PUT -> SHA-256 -> commit using server file_id and refreshes files", async () => {
  const { controller, transport } = await createHarness();
  const progress: string[] = [];
  let committed = false;

  // Simulate uploading a new version (v2) of an existing filename where the server reuses FILE_1.
  transport.commandResponder = async (req) => {
    if (req.command.kind === "file_version_create") {
      return {
        status: "accepted",
        file_id: FILE_1,
        version_id: req.command.version_id,
        version_n: 2,
        name: req.command.name,
        upload_path: `/storage/v1/object/upload/sign/swarm-files/${WORKSPACE_A}/${FILE_1}/2?token=tok`,
      };
    }
    if (req.command.kind === "file_version_commit") {
      committed = true;
      return { status: "accepted", file_id: req.command.file_id, version_id: req.command.version_id, version_n: 2 };
    }
    return { status: "accepted" };
  };
  transport.filesResponder = async () => ({
    files: committed
      ? [
          {
            file_id: FILE_1,
            name: "spec.md",
            current_version: 2,
            size_bytes: 11,
            content_type: "text/markdown",
            uploaded_by_kind: "user",
            uploaded_by: USER_ID,
            committed_at: "2026-11-30T17:00:00Z",
            tombstoned_at: null,
          },
        ]
      : [],
  });

  const result = await controller.uploadWorkspaceFile(makeFile("spec.md", "# hello v2\n", "text/plain"), {
    onProgress: (s) => progress.push(s),
  });
  assert.deepEqual(result, { status: "uploaded", fileId: FILE_1, versionN: 2, name: "spec.md" });
  assert.equal(transport.uploads.length, 1);
  assert.equal(transport.uploads[0]!.contentType, "text/markdown");

  const createCmd = transport.commands.find((c) => c.command.kind === "file_version_create");
  const commitCmd = transport.commands.find((c) => c.command.kind === "file_version_commit");
  assert.ok(createCmd);
  assert.ok(commitCmd);
  assert.equal(commitCmd.command.file_id, FILE_1, "commit must use server-returned file_id for existing names");
  assert.equal(commitCmd.command.version_id, createCmd.command.version_id);
  assert.match(String(commitCmd.command.sha256), /^[0-9a-f]{64}$/);
  assert.ok(progress.length >= 3);
  assert.equal(controller.getState().files.length, 1);
  assert.equal(controller.getState().files[0]!.currentVersion, 2);
});

test("WorkspaceController.uploadWorkspaceFile blocks unsafe upload_path, failed PUT, server refusals, 401 expiry, and workspace switches", async () => {
  const { controller, transport } = await createHarness();

  // 1. Unsafe upload_path rejected before any storage PUT
  transport.commandResponder = async (req) => ({
    status: "accepted",
    file_id: req.command.file_id,
    version_id: req.command.version_id,
    version_n: 1,
    upload_path: "https://evil.example/steal",
  });
  const badUrl = await controller.uploadWorkspaceFile(makeFile("a.txt", "hello"));
  assert.equal(badUrl.status, "refused");
  assert.equal(transport.uploads.length, 0);
  assert.equal(transport.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);

  // 2. Non-2xx storage PUT stops before commit
  transport.commandResponder = async (req) => ({
    status: "accepted",
    file_id: req.command.file_id,
    version_id: req.command.version_id,
    version_n: 1,
    upload_path: `/storage/v1/object/upload/sign/swarm-files/${WORKSPACE_A}/${req.command.file_id}/1?token=ok`,
  });
  transport.uploadResponder = async () => ({ ok: false, status: 413 });
  const put413 = await controller.uploadWorkspaceFile(makeFile("b.txt", "hello"));
  assert.equal(put413.status, "refused");
  if (put413.status === "refused") assert.match(put413.message, /25 MB/);
  assert.equal(transport.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);

  // 3. Server refusal code mapped cleanly
  transport.commandResponder = async () => {
    throw new CloudTransportError(409, "workspace_quota_exceeded", "quota exceeded");
  };
  const quota = await controller.uploadWorkspaceFile(makeFile("c.txt", "hello"));
  assert.equal(quota.status, "refused");
  if (quota.status === "refused") assert.match(quota.message, /storage limit/i);

  // 4. Context switch mid-create cancels without PUT or commit
  const uploadsBeforeSwitch = transport.uploads.length;
  let releaseCreate!: () => void;
  transport.commandResponder = async (req) => {
    await new Promise<void>((resolve) => {
      releaseCreate = resolve;
    });
    return {
      status: "accepted",
      file_id: req.command.file_id,
      version_id: req.command.version_id,
      version_n: 1,
      upload_path: `/storage/v1/object/upload/sign/swarm-files/${WORKSPACE_A}/${req.command.file_id}/1?token=ok`,
    };
  };
  const uploadPromise = controller.uploadWorkspaceFile(makeFile("switch.txt", "hello"));
  await new Promise((r) => setTimeout(r, 10));
  const selectB = controller.selectWorkspace(WORKSPACE_B);
  releaseCreate();
  const [cancelled] = await Promise.all([uploadPromise, selectB]);
  assert.deepEqual(cancelled, { status: "cancelled" });
  assert.equal(transport.uploads.length, uploadsBeforeSwitch);
  assert.equal(transport.commands.filter((c) => c.command.kind === "file_version_commit").length, 0);

  // 5. 401 expiry triggers authRecoveryRequired
  transport.commandResponder = async () => {
    throw new CloudAuthExpiredError("expired");
  };
  const expired = await controller.uploadWorkspaceFile(makeFile("d.txt", "hello"));
  assert.deepEqual(expired, { status: "cancelled" });
  assert.equal(controller.getState().authRecoveryRequired, true);
});

test("WorkspaceController.tombstoneWorkspaceFile removes file, fences stale refreshes, converges on file_tombstoned, and handles refusals/switches", async () => {
  const { controller, transport } = await createHarness();
  const initialRow = {
    file_id: FILE_1,
    name: "roadmap.pdf",
    current_version: 1,
    size_bytes: 500,
    content_type: "application/pdf",
    uploaded_by_kind: "user",
    uploaded_by: USER_ID,
    committed_at: "2026-11-30T10:00:00Z",
    tombstoned_at: null,
  };
  const secondRow = {
    file_id: FILE_2,
    name: "keep.md",
    current_version: 1,
    size_bytes: 120,
    content_type: "text/markdown",
    uploaded_by_kind: "user",
    uploaded_by: USER_ID,
    committed_at: "2026-11-30T09:00:00Z",
    tombstoned_at: null,
  };
  transport.filesResponder = async () => ({ files: [initialRow, secondRow] });
  await controller.refreshFiles();
  assert.equal(controller.getState().files.length, 2);

  // Start a slow refresh BEFORE tombstoning FILE_1; the stale refresh must NOT resurrect FILE_1.
  let releaseStaleRefresh!: () => void;
  transport.filesResponder = async () => {
    await new Promise<void>((resolve) => {
      releaseStaleRefresh = resolve;
    });
    return { files: [initialRow, secondRow] };
  };
  const staleRefresh = controller.refreshFiles();
  await new Promise((r) => setTimeout(r, 10));

  const removed = await controller.tombstoneWorkspaceFile(FILE_1);
  assert.deepEqual(removed, { status: "removed", fileId: FILE_1, restorableUntil: "2026-12-31T00:00:00Z" });
  assert.deepEqual(controller.getState().files.map((f) => f.fileId), [FILE_2]);

  releaseStaleRefresh();
  await staleRefresh;
  assert.deepEqual(
    controller.getState().files.map((f) => f.fileId),
    [FILE_2],
    "a refresh started before tombstone must not resurrect the removed file",
  );

  // Household-managed refusal preserves file in list
  transport.commandResponder = async () => {
    throw new CloudTransportError(403, "household_managed", "managed by Lists & docs");
  };
  const refused = await controller.tombstoneWorkspaceFile(FILE_2);
  assert.deepEqual(refused, { status: "refused", message: "Managed by Lists & docs." });
  assert.deepEqual(controller.getState().files.map((f) => f.fileId), [FILE_2]);

  // 409 file_tombstoned converges idempotently
  transport.commandResponder = async () => {
    throw new CloudTransportError(409, "file_tombstoned", "already tombstoned");
  };
  const already = await controller.tombstoneWorkspaceFile(FILE_2);
  assert.deepEqual(already, { status: "removed", fileId: FILE_2, restorableUntil: null });
  assert.deepEqual(controller.getState().files, []);
});

test("WorkspaceController.loadAttachmentBlob supports omitted versionN, validates UUID, and fences workspace switches", async () => {
  const { controller, transport } = await createHarness();
  const ok = await controller.loadAttachmentBlob({ fileId: FILE_1 });
  assert.equal(ok.contentWarning, FILE_CONTENT_WARNING);
  const dlCmd = transport.commands.find((c) => c.command.kind === "file_download_url");
  assert.deepEqual(dlCmd?.command, { kind: "file_download_url", file_id: FILE_1 });

  await assert.rejects(() => controller.loadAttachmentBlob({ fileId: "not-a-uuid" }), /valid file_id UUID/);

  // Workspace switch during storage byte download must reject with StaleContextError
  let releaseDownload!: () => void;
  transport.downloadResponder = async () => {
    await new Promise<void>((resolve) => {
      releaseDownload = resolve;
    });
    return new Blob([new Uint8Array([9, 9])]);
  };
  const dlPromise = controller.loadAttachmentBlob({ fileId: FILE_1, versionN: 2 });
  await new Promise((r) => setTimeout(r, 10));
  const selectB = controller.selectWorkspace(WORKSPACE_B);
  releaseDownload();
  await assert.rejects(async () => {
    await dlPromise;
  }, (err: unknown) => err instanceof Error && err.name === "StaleContextError");
  await selectB;
});
