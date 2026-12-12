import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { channelMentionPicker, mentionMatches } from "../apps/web/src/chat/mention-query.ts";
import { createChannelAccess } from "../apps/web/src/company/channel-access.ts";
import { markdownToSafeHast } from "../apps/web/src/upstream-shims/markdown/channel-content.ts";
import { CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import {
  BRAIN_SLUG_SEPARATORS,
  FILE_CONTENT_WARNING,
  type BrainMemoryRecord,
  type BrainTopicSummary,
  type ChannelRecord,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type GoTrueAuthPort,
  type PinnedAccountContext,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type WorkspaceFileRecord,
} from "../packages/contracts/src/index.ts";
import {
  ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL,
  CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
  ChatSendRefusedError,
  DM_ATTACHMENTS_REFUSAL,
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  brainFileName,
  brainLinkTopicNamesForContext,
  brainMemoriesForChannelView,
  brainPageTitleFromMarkdown,
  brainTopicFromFileName,
  brainTopicsForChannelView,
  brainTopicsFromFiles,
  canManageChannelForViewer,
  canonicalBrainTopic,
  channelAccessErrorMessage,
  channelAccessPermissions,
  channelLeadOptions,
  channelMemberAddCommand,
  channelMemberRemoveCommand,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  eligibleAttachmentFilesForChannel,
  feedAttachmentEligibility,
  fileActionErrorMessage,
  fileVersionCreateCommand,
  filesForChannelView,
  filterBrainMemories,
  filterBrainTopics,
  filterWorkspaceFiles,
  filterWorkspaceFilesByScope,
  normalizeBrainMemory,
  parseArtifactScopeProvenance,
  resolveBrainLinkTarget,
  resolveBrainTopicsForContext,
} from "../packages/runtime/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

const USER_OWNER = "00000000-0000-4000-8000-000000000001";
const USER_MEMBER = "00000000-0000-4000-8000-000000000002";
const AGENT_BUILDER = "00000000-0000-4000-8000-000000000011";
const AGENT_REVIEWER = "00000000-0000-4000-8000-000000000012";
const WORKSPACE_ID = "10000000-0000-4000-8000-000000000001";
const GENERAL_ID = "20000000-0000-4000-8000-000000000001";
const OPEN_CHANNEL_ID = "20000000-0000-4000-8000-000000000002";
const PRIVATE_CHANNEL_ID = "20000000-0000-4000-8000-000000000003";
const ARCHIVED_CHANNEL_ID = "20000000-0000-4000-8000-000000000004";
const DM_ID = "20000000-0000-4000-8000-000000000005";

const FILE_WS_RUNBOOK = "30000000-0000-4000-8000-000000000001";
const FILE_OPEN_RUNBOOK = "30000000-0000-4000-8000-000000000002";
const FILE_PRIV_SECRET = "30000000-0000-4000-8000-000000000003";
const FILE_WS_HANDBOOK = "30000000-0000-4000-8000-000000000004";
const FILE_OPEN_GUIDE = "30000000-0000-4000-8000-000000000005";

const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ANON_JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "commonswarm" })}.sig`;

function makeFile(name: string, body: string, type = "text/markdown"): File {
  return new File([body], name, { type });
}

interface ControllerHarnessOptions {
  readonly userId?: string;
  readonly role?: "owner" | "admin" | "member";
  readonly initialFiles?: Record<string, unknown>[];
  readonly builderOwner?: () => string;
  readonly history?: Record<string, unknown>[];
  readonly beforeChannelRead?: (id: string) => Promise<void>;
  readonly initialChannelMembers?: Record<string, Record<string, unknown>[]>;
  readonly fileBodies?: Record<string, string>;
  readonly memorySearchHandler?: (req: TransportReadRequest) => Promise<Record<string, unknown>>;
  readonly commandHandler?: (req: TransportCommandRequest) => Promise<Record<string, unknown>>;
}

async function createControllerHarness(options: ControllerHarnessOptions = {}) {
  const userId = options.userId ?? USER_OWNER;
  const role = options.role ?? "owner";
  const reads: TransportReadRequest[] = [];
  const commands: TransportCommandRequest[] = [];
  let fileRows: Record<string, unknown>[] = options.initialFiles ? [...options.initialFiles] : [];
  const fileBodies = new Map<string, string>(Object.entries(options.fileBodies ?? {}));
  const membersByChannel = new Map<string, Record<string, unknown>[]>(
    Object.entries(options.initialChannelMembers ?? {}).map(([k, v]) => [k.toLowerCase(), [...v]]),
  );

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
      if (req.resource === "workspaces") {
        return { workspaces: [{ workspace_id: WORKSPACE_ID, lead_agent_principal_id: AGENT_BUILDER }] } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            { conversation_id: GENERAL_ID, kind: "general", channel_id: null, slug: "general", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: OPEN_CHANNEL_ID, kind: "public_channel", channel_id: OPEN_CHANNEL_ID, slug: "launch-plan", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: PRIVATE_CHANNEL_ID, kind: "private_channel", channel_id: PRIVATE_CHANNEL_ID, slug: "exec-private", joined: true, archived_at: null, unread_count: 0, members: [] },
            { conversation_id: ARCHIVED_CHANNEL_ID, kind: "public_channel", channel_id: ARCHIVED_CHANNEL_ID, slug: "legacy-ops", joined: true, archived_at: null, unread_count: 0, members: [] },
            {
              conversation_id: DM_ID,
              kind: "dm",
              channel_id: null,
              slug: null,
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [
                { kind: "user", id: userId, name: "Viewer", left_at: null },
                { kind: "user", id: USER_MEMBER, name: "Sam", left_at: null },
              ],
            },
          ],
        } as T;
      }
      if (req.resource === "channels") {
        return {
          channels: [
            { channel_id: OPEN_CHANNEL_ID, slug: "launch-plan", visibility: "open", lead_mode: "workspace", created_by_kind: "user", created_by_principal: USER_OWNER, archived_at: null },
            { channel_id: PRIVATE_CHANNEL_ID, slug: "exec-private", visibility: "private", lead_mode: "agent", lead_agent_principal_id: AGENT_REVIEWER, created_by_kind: "user", created_by_principal: USER_OWNER, archived_at: null },
            { channel_id: ARCHIVED_CHANNEL_ID, slug: "legacy-ops", visibility: "open", created_by_kind: "user", created_by_principal: USER_OWNER, archived_at: "2026-11-25T00:00:00Z" },
          ],
        } as T;
      }
      if (req.resource === "channel_members") {
        const ch = typeof req.payload?.channelId === "string" ? req.payload.channelId.toLowerCase() : "";
        await options.beforeChannelRead?.(ch);
        return { members: membersByChannel.get(ch) ?? [] } as T;
      }
      if (req.resource === "members") {
        return {
          members: [
            { user_id: USER_OWNER, display_name: "Workspace Owner", role: role === "owner" ? "owner" : "owner", revoked_at: null },
            { user_id: USER_MEMBER, display_name: "Sam Member", role: userId === USER_MEMBER ? role : "member", revoked_at: null },
          ],
        } as T;
      }
      if (req.resource === "roster") {
        return {
          agents: [
            { principal_id: AGENT_BUILDER, name: "Builder", owner_user_id: options.builderOwner?.() ?? USER_OWNER, transport: "local", turn_only: false, model: "claude" },
            { principal_id: AGENT_REVIEWER, name: "Reviewer", owner_user_id: USER_MEMBER, transport: "hosted_mcp", model: "claude" },
          ],
        } as T;
      }
      if (req.resource === "files") {
        return { files: fileRows } as T;
      }
      if (req.resource === "todos") return { items: [] } as T;
      if (req.resource === "conversation_history") return { messages: options.history ?? [], has_more: false } as T;
      if (req.resource === "memory_search") {
        if (options.memorySearchHandler) return (await options.memorySearchHandler(req)) as T;
        return { memories: [] } as T;
      }
      return {} as T;
    },
    async command<T>(_pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      commands.push(req);
      if (options.commandHandler) return (await options.commandHandler(req)) as T;
      const kind = req.command.kind;
      if (kind === "file_version_create") {
        const fileId = String(req.command.file_id);
        const versionId = String(req.command.version_id);
        const chId = typeof req.command.channel_id === "string" ? req.command.channel_id.toLowerCase() : null;
        const chSlug =
          chId === OPEN_CHANNEL_ID
            ? "launch-plan"
            : chId === PRIVATE_CHANNEL_ID
              ? "exec-private"
              : null;
        const existing = fileRows.find((r) => String(r.file_id).toLowerCase() === fileId.toLowerCase());
        const nextVersion = existing ? Number(existing.current_version ?? 1) + 1 : 1;
        const nextRow = {
          file_id: fileId,
          name: req.command.name,
          content_type: req.command.content_type,
          declared_size_bytes: req.command.declared_size_bytes,
          current_version: nextVersion,
          uploaded_by_kind: "user",
          uploaded_by_id: userId,
          updated_at: "2026-12-01T12:00:00Z",
          scope: chId ? "channel" : "workspace",
          channel_id: chId,
          channel_slug: chSlug,
        };
        fileRows = [nextRow, ...fileRows.filter((r) => String(r.file_id).toLowerCase() !== fileId.toLowerCase())];
        return {
          status: "accepted",
          file_id: fileId,
          version_id: versionId,
          version_n: nextVersion,
          upload_path: `/storage/v1/object/upload/sign/swarm-files/${WORKSPACE_ID}/${fileId}/${versionId}?token=up1`,
        } as T;
      }
      if (kind === "file_version_commit") {
        return {
          status: "accepted",
          file_id: req.command.file_id,
          version_id: req.command.version_id,
          version_n: 1,
        } as T;
      }
      if (kind === "file_download_url") {
        const fileId = String(req.command.file_id).toLowerCase();
        return {
          status: "accepted",
          download_path: `/storage/v1/object/sign/swarm-files/${WORKSPACE_ID}/${fileId}/v1?token=dl1`,
          content_warning: FILE_CONTENT_WARNING,
        } as T;
      }
      if (kind === "post_signal") {
        return {
          status: "accepted",
          signal: {
            id: "sig-posted-1",
            workspace_id: WORKSPACE_ID,
            from: userId,
            from_kind: "user",
            kind: "note",
            body: req.command.body,
            created_at: "2026-12-01T12:00:00Z",
          },
        } as T;
      }
      if (kind === "channel_member_add") {
        const chId = String(req.command.channel_id).toLowerCase();
        const existing = membersByChannel.get(chId) ?? [];
        const adding = req.command.members as Array<{ kind: "user" | "agent"; id: string }>;
        for (const m of adding) {
          if (!existing.some((e) => e.kind === m.kind && String(e.id).toLowerCase() === m.id.toLowerCase())) {
            existing.push({
              channel_id: chId,
              workspace_id: WORKSPACE_ID,
              kind: m.kind,
              id: m.id.toLowerCase(),
              is_manager: false,
              created_at: "2026-12-01T12:00:00Z",
            });
          }
        }
        membersByChannel.set(chId, existing);
        return { ok: true, members: existing } as T;
      }
      if (kind === "channel_member_remove") {
        const chId = String(req.command.channel_id).toLowerCase();
        const target = req.command.member as { kind: "user" | "agent"; id: string };
        const next = (membersByChannel.get(chId) ?? []).filter(
          (e) => !(e.kind === target.kind && String(e.id).toLowerCase() === target.id.toLowerCase()),
        );
        membersByChannel.set(chId, next);
        return { ok: true, members: next } as T;
      }
      return { status: "accepted" } as T;
    },
    async uploadStorageBytes(_pinned, input) {
      const match = input.uploadPath.match(/\/swarm-files\/[^/]+\/([^/]+)\//);
      if (match?.[1]) {
        fileBodies.set(match[1].toLowerCase(), await input.body.text());
      }
      return { ok: true, status: 200 };
    },
    async downloadStorageBytes(_pinned, input) {
      const match = input.downloadPath.match(/\/swarm-files\/[^/]+\/([^/]+)\//);
      const fileId = match?.[1]?.toLowerCase() ?? "";
      const text = fileBodies.get(fileId) ?? `# fallback for ${fileId}\n`;
      return new Blob([text], { type: "text/markdown" });
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const callbackUrl = "https://commonswarm.com/app/";
  const fakeJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: userId, session_id: "sess-1" })}.sig`;
  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl({ provider, state }) {
      return `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&state=${state}`;
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt,
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "viewer@example.test", displayName: "Viewer" },
      };
    },
    async verifyUser() {
      return { id: userId, email: "viewer@example.test", displayName: "Viewer" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt,
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "viewer@example.test", displayName: "Viewer" },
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
  const { attempt } = accounts.beginOAuthSignIn({ provider: "github", purpose: "signed-out", callbackUrl });
  await accounts.completeOAuthCallback({ rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`, replaceUrl: () => {} });
  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.selectWorkspace(WORKSPACE_ID);
  return { controller, accounts, reads, commands, fileBodies, membersByChannel };
}

test("Scope provenance parsing, filtering, and channel-view inheritance/isolation", () => {
  assert.deepEqual(parseArtifactScopeProvenance({ scope: "workspace", channel_id: null, channel_slug: null }), {
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  });
  assert.deepEqual(
    parseArtifactScopeProvenance({
      scope: "channel",
      channel_id: OPEN_CHANNEL_ID.toUpperCase(),
      channel_slug: "Launch-Plan",
    }),
    {
      scope: "channel",
      channelId: OPEN_CHANNEL_ID,
      channelSlug: "launch-plan",
    },
  );
  // Supported legacy shapes (omitted/null scope) remain accepted.
  assert.deepEqual(parseArtifactScopeProvenance({}), {
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  });
  assert.deepEqual(parseArtifactScopeProvenance({ channel_id: null, channel_slug: null }), {
    scope: "workspace",
    channelId: null,
    channelSlug: null,
  });
  assert.deepEqual(parseArtifactScopeProvenance({ channel_id: PRIVATE_CHANNEL_ID, channel_slug: "exec-private" }), {
    scope: "channel",
    channelId: PRIVATE_CHANNEL_ID,
    channelSlug: "exec-private",
  });

  // Contradictory or malformed scope fields MUST fail closed (return null) rather than fall back to workspace scope.
  for (const malformed of [
    { scope: "channel", channel_id: null },
    { scope: "channel" },
    { scope: "channel", channel_id: "", channel_slug: "exec-private" },
    { scope: "channel", channel_id: "not-a-uuid", channel_slug: "exec-private" },
    { scope: "workspace", channel_id: OPEN_CHANNEL_ID },
    { scope: "workspace", channel_id: null, channel_slug: "launch-plan" },
    { scope: "team", channel_id: null },
    { channel_id: "not-a-uuid" },
    { channel_id: "" },
    { channel_id: null, channel_slug: "orphan-channel" },
    { channel_id: OPEN_CHANNEL_ID, channelId: PRIVATE_CHANNEL_ID },
    { scope: "channel", channel_id: OPEN_CHANNEL_ID, channel_slug: "   " },
  ]) {
    assert.equal(parseArtifactScopeProvenance(malformed), null, `must reject ${JSON.stringify(malformed)}`);
  }

  const files: WorkspaceFileRecord[] = [
    {
      fileId: "f-ws",
      name: "roadmap.pdf",
      contentType: "application/pdf",
      sizeBytes: 100,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "f-open",
      name: "roadmap.pdf",
      contentType: "application/pdf",
      sizeBytes: 120,
      sha256: null,
      uploadedBy: AGENT_BUILDER,
      uploadedAt: "2026-12-01T11:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: OPEN_CHANNEL_ID,
      channelSlug: "launch-plan",
    },
    {
      fileId: "f-priv",
      name: "board-deck.pdf",
      contentType: "application/pdf",
      sizeBytes: 140,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T12:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: PRIVATE_CHANNEL_ID,
      channelSlug: "exec-private",
    },
  ];

  assert.deepEqual(filterWorkspaceFilesByScope(files, { kind: "all" }).map((f) => f.fileId), ["f-ws", "f-open", "f-priv"]);
  assert.deepEqual(filterWorkspaceFilesByScope(files, { kind: "workspace" }).map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(filterWorkspaceFilesByScope(files, { kind: "channel", channelId: OPEN_CHANNEL_ID }).map((f) => f.fileId), ["f-open"]);
  assert.deepEqual(filterWorkspaceFiles(files, "#launch-plan").map((f) => f.fileId), ["f-open"]);

  // Channel view inside #launch-plan shows channel files first, then inherited workspace base, excluding #exec-private.
  assert.deepEqual(filesForChannelView(files, OPEN_CHANNEL_ID, "all").map((f) => f.fileId), ["f-open", "f-ws"]);
  assert.deepEqual(filesForChannelView(files, OPEN_CHANNEL_ID, "channel").map((f) => f.fileId), ["f-open"]);
  assert.deepEqual(filesForChannelView(files, OPEN_CHANNEL_ID, "workspace").map((f) => f.fileId), ["f-ws"]);
  // Outside a channel (#general -> null), only Workspace base files appear.
  assert.deepEqual(filesForChannelView(files, null, "all").map((f) => f.fileId), ["f-ws"]);

  // P1 Invariant #1: channel composer attachment picker combines exact channel files + workspace base files,
  // preserving duplicate-name disambiguation by fileId and excluding other channels.
  assert.deepEqual(
    eligibleAttachmentFilesForChannel(files, OPEN_CHANNEL_ID).map((f) => f.fileId),
    ["f-open", "f-ws"],
  );
  assert.deepEqual(
    eligibleAttachmentFilesForChannel(files, PRIVATE_CHANNEL_ID).map((f) => f.fileId),
    ["f-priv", "f-ws"],
  );
  assert.deepEqual(
    eligibleAttachmentFilesForChannel(files, null).map((f) => f.fileId),
    ["f-ws"],
  );
});

test("Malformed and contradictory channel rows stay out of workspace Brain links, memories, and attachment picker", async () => {
  const MALFORMED_CH_NULL_ID = "30000000-0000-4000-8000-000000000091";
  const MALFORMED_CH_BAD_UUID = "30000000-0000-4000-8000-000000000092";
  const MALFORMED_WS_WITH_CH = "30000000-0000-4000-8000-000000000093";
  const MALFORMED_BRAIN_CH_NULL = "30000000-0000-4000-8000-000000000094";

  // 1. Controller ingestion drops malformed/contradictory file, Brain, and memory rows at the boundary.
  const h = await createControllerHarness({
    initialFiles: [
      {
        file_id: FILE_WS_RUNBOOK,
        name: "brain--runbook.md",
        content_type: "text/markdown",
        size_bytes: 40,
        current_version: 1,
        scope: "workspace",
        channel_id: null,
        channel_slug: null,
      },
      {
        file_id: MALFORMED_BRAIN_CH_NULL,
        name: "brain--secret-leak.md",
        content_type: "text/markdown",
        size_bytes: 40,
        current_version: 1,
        scope: "channel",
        channel_id: null,
        channel_slug: "exec-private",
      },
      {
        file_id: MALFORMED_CH_NULL_ID,
        name: "board-draft.pdf",
        content_type: "application/pdf",
        size_bytes: 120,
        current_version: 1,
        scope: "channel",
        channel_id: null,
        channel_slug: "exec-private",
      },
      {
        file_id: MALFORMED_CH_BAD_UUID,
        name: "bad-channel.pdf",
        content_type: "application/pdf",
        size_bytes: 120,
        current_version: 1,
        scope: "channel",
        channel_id: "not-a-uuid",
        channel_slug: "exec-private",
      },
      {
        file_id: MALFORMED_WS_WITH_CH,
        name: "contradictory.pdf",
        content_type: "application/pdf",
        size_bytes: 120,
        current_version: 1,
        scope: "workspace",
        channel_id: PRIVATE_CHANNEL_ID,
        channel_slug: null,
      },
    ],
    memorySearchHandler: async () => ({
      memories: [
        {
          memory_id: "50000000-0000-4000-8000-000000000010",
          subject: "valid-ws",
          kind: "fact",
          statement: "Valid workspace fact.",
          scope: "workspace",
          channel_id: null,
          channel_slug: null,
        },
        {
          memory_id: "50000000-0000-4000-8000-000000000011",
          subject: "malformed-channel",
          kind: "fact",
          statement: "Must never downgrade into workspace.",
          scope: "channel",
          channel_id: null,
          channel_slug: "exec-private",
        },
      ],
    }),
  });

  assert.deepEqual(
    h.controller.getState().files.map((f) => f.fileId),
    [FILE_WS_RUNBOOK],
  );
  assert.deepEqual(
    h.controller.getState().brainTopics.map((t) => t.topic),
    ["runbook"],
  );
  const memories = await h.controller.refreshBrainMemories();
  assert.deepEqual(
    memories.map((m) => m.subject),
    ["valid-ws"],
  );
  assert.equal(normalizeBrainMemory({ memory_id: "m-bad", subject: "s", statement: "x", scope: "channel", channel_id: "bad" }), null);

  // 2. Direct helper defense-in-depth: malformed in-memory records NEVER surface in workspace links or attachment picker.
  const mixedFiles: WorkspaceFileRecord[] = [
    {
      fileId: "f-ws",
      name: "shared.pdf",
      contentType: "application/pdf",
      sizeBytes: 100,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: "f-malformed-null",
      name: "secret-null.pdf",
      contentType: "application/pdf",
      sizeBytes: 100,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T11:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: null,
      channelSlug: "exec-private",
    },
    {
      fileId: "f-malformed-bad-uuid",
      name: "secret-bad-uuid.pdf",
      contentType: "application/pdf",
      sizeBytes: 100,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T12:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: "not-a-uuid",
      channelSlug: "exec-private",
    },
    {
      fileId: "f-malformed-ws-with-ch",
      name: "contradictory-ws.pdf",
      contentType: "application/pdf",
      sizeBytes: 100,
      sha256: null,
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T13:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: PRIVATE_CHANNEL_ID,
      channelSlug: null,
    },
  ];

  assert.deepEqual(eligibleAttachmentFilesForChannel(mixedFiles, null).map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(eligibleAttachmentFilesForChannel(mixedFiles, OPEN_CHANNEL_ID).map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(eligibleAttachmentFilesForChannel(mixedFiles, PRIVATE_CHANNEL_ID).map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(filesForChannelView(mixedFiles, null, "all").map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(filterWorkspaceFilesByScope(mixedFiles, { kind: "workspace" }).map((f) => f.fileId), ["f-ws"]);
  assert.deepEqual(filterWorkspaceFilesByScope(mixedFiles, { kind: "all" }).map((f) => f.fileId), ["f-ws"]);

  const mixedTopics: BrainTopicSummary[] = [
    {
      fileId: FILE_WS_RUNBOOK,
      topic: "runbook",
      title: "runbook",
      updatedAt: null,
      updatedBy: null,
      excerpt: "",
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: MALFORMED_BRAIN_CH_NULL,
      topic: "secret-leak",
      title: "secret-leak",
      updatedAt: null,
      updatedBy: null,
      excerpt: "",
      scope: "channel",
      channelId: null,
      channelSlug: "exec-private",
    },
    {
      fileId: MALFORMED_CH_BAD_UUID,
      topic: "bad-uuid-topic",
      title: "bad-uuid-topic",
      updatedAt: null,
      updatedBy: null,
      excerpt: "",
      scope: "channel",
      channelId: "not-a-uuid",
      channelSlug: "exec-private",
    },
    {
      fileId: MALFORMED_WS_WITH_CH,
      topic: "contradictory-ws-topic",
      title: "contradictory-ws-topic",
      updatedAt: null,
      updatedBy: null,
      excerpt: "",
      scope: "workspace",
      channelId: PRIVATE_CHANNEL_ID,
      channelSlug: null,
    },
  ];

  assert.deepEqual(brainLinkTopicNamesForContext(mixedTopics, null), ["runbook"]);
  assert.deepEqual(brainLinkTopicNamesForContext(mixedTopics, OPEN_CHANNEL_ID), ["runbook"]);
  assert.equal(resolveBrainLinkTarget("secret-leak", mixedTopics, null), null);
  assert.equal(resolveBrainLinkTarget("bad-uuid-topic", mixedTopics, null), null);
  assert.equal(resolveBrainLinkTarget("contradictory-ws-topic", mixedTopics, null), null);
  assert.deepEqual(brainTopicsForChannelView(mixedTopics, null, "all").map((t) => t.topic), ["runbook"]);
  assert.deepEqual(filterBrainTopics(mixedTopics, "", { kind: "workspace" }).map((t) => t.topic), ["runbook"]);
  assert.deepEqual(filterBrainTopics(mixedTopics, "", { kind: "all" }).map((t) => t.topic), ["runbook"]);
});

test("CloudTransportAdapter sends validated scope filters on files, channel_id on channel_members, and PostgREST RPCs for memory_search/memory_get", async () => {
  const seen: Array<{ url: string; method: string; headers: Record<string, string>; body: unknown }> = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
    }
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : null;
    seen.push({ url, method: init?.method ?? "GET", headers, body });

    if (url.includes("/rest/v1/rpc/memory_search")) {
      if (body?.p_channel_id === ARCHIVED_CHANNEL_ID) {
        return new Response(JSON.stringify({ error: "channel_not_found" }), { status: 200 });
      }
      if (body?.p_query === "disabled") {
        return new Response("null", { status: 200 });
      }
      return new Response(
        JSON.stringify({
          workspace_id: WORKSPACE_ID,
          untrusted_content: true,
          memories: [
            {
              memory_id: "50000000-0000-4000-8000-000000000001",
              kind: "decision",
              subject: "deploy",
              statement: "Use batched rollout",
              scope: "channel",
              channel_id: OPEN_CHANNEL_ID,
              channel_slug: "launch-plan",
            },
          ],
        }),
        { status: 200 },
      );
    }
    if (url.includes("/rest/v1/rpc/memory_get")) {
      return new Response(
        JSON.stringify({
          workspace_id: WORKSPACE_ID,
          untrusted_content: true,
          memory: {
            memory_id: "50000000-0000-4000-8000-000000000001",
            kind: "decision",
            statement: "Use batched rollout",
          },
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify([]), { status: 200 });
  }) as typeof fetch;

  const userJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_OWNER, session_id: "sess-1" })}.sig`;
  const adapter = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    getAccessToken: async () => userJwt,
    fetcher: fetchImpl,
  });
  const pinned: PinnedAccountContext = {
    loginId: "login-1",
    userId: USER_OWNER,
    workspaceId: WORKSPACE_ID,
    isCurrent: () => true,
  };

  // 1. files scope filters
  await adapter.read(pinned, { resource: "files", workspaceId: WORKSPACE_ID, payload: { scope: "workspace" } });
  assert.match(seen.at(-1)!.url, /\/rest\/v1\/files\?.*channel_id=is\.null/);
  assert.equal(seen.at(-1)!.headers["accept-profile"], "swarm_read");

  await adapter.read(pinned, {
    resource: "files",
    workspaceId: WORKSPACE_ID,
    payload: { scope: "channel", channelId: OPEN_CHANNEL_ID },
  });
  assert.match(seen.at(-1)!.url, new RegExp(`channel_id=eq\\.${OPEN_CHANNEL_ID}`));

  await adapter.read(pinned, {
    resource: "files",
    workspaceId: WORKSPACE_ID,
    payload: { scope: "channel", channel: "launch-plan" },
  });
  assert.match(seen.at(-1)!.url, /channel_slug=eq\.launch-plan/);

  await adapter.read(pinned, { resource: "files", workspaceId: WORKSPACE_ID, payload: { scope: "channel" } });
  assert.match(seen.at(-1)!.url, /channel_id=not\.is\.null/);

  await assert.rejects(
    () =>
      adapter.read(pinned, {
        resource: "files",
        workspaceId: WORKSPACE_ID,
        payload: { scope: "workspace", channelId: OPEN_CHANNEL_ID },
      }),
    (err: unknown) => err instanceof CloudTransportError && err.code === "invalid_request",
  );

  // 2. channel_members view with channel_id filter
  await adapter.read(pinned, {
    resource: "channel_members",
    workspaceId: WORKSPACE_ID,
    payload: { channelId: OPEN_CHANNEL_ID },
  });
  assert.match(seen.at(-1)!.url, new RegExp(`/rest/v1/channel_members\\?.*channel_id=eq\\.${OPEN_CHANNEL_ID}`));

  // 3. memory_search RPC with scope + channelId + disabled/404 handling
  const memRes = await adapter.read<{ memories: unknown[] }>(pinned, {
    resource: "memory_search",
    workspaceId: WORKSPACE_ID,
    payload: { query: "deploy", scope: "channel", channelId: OPEN_CHANNEL_ID, limit: 15 },
  });
  assert.equal(memRes.memories.length, 1);
  assert.equal(seen.at(-1)!.method, "POST");
  assert.equal(seen.at(-1)!.headers["content-profile"], "swarm_read");
  assert.equal(seen.at(-1)!.headers["accept-profile"], "swarm_read");
  assert.deepEqual(seen.at(-1)!.body, {
    p_workspace_id: WORKSPACE_ID,
    p_query: "deploy",
    p_limit: 15,
    p_channel_id: OPEN_CHANNEL_ID,
    p_scope: "channel",
  });

  const disabledRes = await adapter.read<{ memories: unknown[] }>(pinned, {
    resource: "memory_search",
    workspaceId: WORKSPACE_ID,
    payload: { query: "disabled" },
  });
  assert.deepEqual(disabledRes.memories, []);

  await assert.rejects(
    () =>
      adapter.read(pinned, {
        resource: "memory_search",
        workspaceId: WORKSPACE_ID,
        payload: { scope: "channel", channelId: ARCHIVED_CHANNEL_ID },
      }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 404 && err.code === "channel_not_found",
  );

  // 4. memory_get RPC
  const MEMORY_UUID = "50000000-0000-4000-8000-000000000001";
  const getRes = await adapter.read<{ memory: Record<string, unknown> }>(pinned, {
    resource: "memory_get",
    workspaceId: WORKSPACE_ID,
    payload: { memoryId: MEMORY_UUID },
  });
  assert.equal(getRes.memory.memory_id, MEMORY_UUID);
  assert.deepEqual(seen.at(-1)!.body, { p_workspace_id: WORKSPACE_ID, p_memory_id: MEMORY_UUID });
});

test("fileVersionCreateCommand & WorkspaceController.uploadWorkspaceFile handle Workspace base, channel target, #general normalization, and archived refusal", async () => {
  const baseCmd = fileVersionCreateCommand({
    fileId: FILE_WS_HANDBOOK,
    versionId: "40000000-0000-4000-8000-000000000001",
    name: "notes.md",
    declaredSizeBytes: 12,
    contentType: "text/markdown",
  });
  assert.equal("channel_id" in baseCmd, false);
  assert.equal("channel" in baseCmd, false);

  const chCmd = fileVersionCreateCommand({
    fileId: FILE_OPEN_GUIDE,
    versionId: "40000000-0000-4000-8000-000000000002",
    name: "guide.md",
    declaredSizeBytes: 12,
    contentType: "text/markdown",
    channelId: OPEN_CHANNEL_ID,
    ifVersion: 2,
  });
  assert.equal(chCmd.channel_id, OPEN_CHANNEL_ID);
  assert.equal(chCmd.if_version, 2);

  assert.throws(
    () =>
      fileVersionCreateCommand({
        fileId: FILE_OPEN_GUIDE,
        versionId: "40000000-0000-4000-8000-000000000003",
        name: "guide.md",
        declaredSizeBytes: 12,
        contentType: "text/markdown",
        channelId: OPEN_CHANNEL_ID,
        channel: "launch-plan",
      }),
    /channel or channel_id, not both/i,
  );

  const h = await createControllerHarness();

  // Upload to Workspace base (default)
  const wsRes = await h.controller.uploadWorkspaceFile(makeFile("ws-doc.md", "# Workspace\n"));
  assert.equal(wsRes.status, "uploaded");
  const wsCmd = h.commands.filter((c) => c.command.kind === "file_version_create").at(-1)!;
  assert.equal("channel_id" in wsCmd.command, false);

  // Upload to open channel passes channel_id
  const openRes = await h.controller.uploadWorkspaceFile(makeFile("ch-doc.md", "# Launch\n"), {
    channelId: OPEN_CHANNEL_ID,
  });
  assert.equal(openRes.status, "uploaded");
  const openCmd = h.commands.filter((c) => c.command.kind === "file_version_create").at(-1)!;
  assert.equal(openCmd.command.channel_id, OPEN_CHANNEL_ID);

  // Upload targeting #general normalizes to Workspace base (omits channel_id)
  const genRes = await h.controller.uploadWorkspaceFile(makeFile("gen-doc.md", "# General\n"), {
    channelId: GENERAL_ID,
  });
  assert.equal(genRes.status, "uploaded");
  const genCmd = h.commands.filter((c) => c.command.kind === "file_version_create").at(-1)!;
  assert.equal("channel_id" in genCmd.command, false);

  // Upload targeting archived channel (observed via loadChannelAccess) refuses locally without sending any command
  await h.controller.loadChannelAccess(ARCHIVED_CHANNEL_ID);
  const beforeCount = h.commands.length;
  const archivedRes = await h.controller.uploadWorkspaceFile(makeFile("nope.md", "# Archived\n"), {
    channelId: ARCHIVED_CHANNEL_ID,
  });
  assert.deepEqual(archivedRes, { status: "refused", message: CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE });
  assert.equal(h.commands.length, beforeCount);
});

test("Brain-link resolution preserves BRAIN_SLUG_SEPARATORS, prioritizes [channel C > workspace base], and never leaks private/other channel topics", () => {
  assert.ok(Array.isArray(BRAIN_SLUG_SEPARATORS) && BRAIN_SLUG_SEPARATORS.length > 0);
  assert.equal(canonicalBrainTopic("launch-plan"), "launch-plan");
  assert.equal(brainFileName("launch-plan"), "brain--launch-plan.md");
  assert.equal(brainTopicFromFileName("brain--launch-plan.md"), "launch-plan");
  assert.equal(brainTopicFromFileName("not-brain.md"), null);
  assert.equal(brainPageTitleFromMarkdown("launch-plan", "# December Launch Plan\n\nBody"), "December Launch Plan");

  const files: WorkspaceFileRecord[] = [
    {
      fileId: FILE_WS_RUNBOOK,
      name: "brain--runbook.md",
      contentType: "text/markdown",
      sizeBytes: 100,
      sha256: null,
      currentVersion: 1,
      uploadedByKind: "user",
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T10:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: FILE_OPEN_RUNBOOK,
      name: "brain--runbook.md",
      contentType: "text/markdown",
      sizeBytes: 140,
      sha256: null,
      currentVersion: 2,
      uploadedByKind: "agent",
      uploadedBy: AGENT_BUILDER,
      uploadedAt: "2026-12-01T11:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: OPEN_CHANNEL_ID,
      channelSlug: "launch-plan",
    },
    {
      fileId: FILE_WS_HANDBOOK,
      name: "brain--team-handbook.md",
      contentType: "text/markdown",
      sizeBytes: 90,
      sha256: null,
      currentVersion: 1,
      uploadedByKind: "user",
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T09:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "workspace",
      channelId: null,
      channelSlug: null,
    },
    {
      fileId: FILE_OPEN_GUIDE,
      name: "brain--deploy.guide.md",
      contentType: "text/markdown",
      sizeBytes: 80,
      sha256: null,
      currentVersion: 1,
      uploadedByKind: "agent",
      uploadedBy: AGENT_BUILDER,
      uploadedAt: "2026-12-01T11:30:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: OPEN_CHANNEL_ID,
      channelSlug: "launch-plan",
    },
    {
      fileId: FILE_PRIV_SECRET,
      name: "brain--exec-only.md",
      contentType: "text/markdown",
      sizeBytes: 70,
      sha256: null,
      currentVersion: 1,
      uploadedByKind: "user",
      uploadedBy: USER_OWNER,
      uploadedAt: "2026-12-01T12:00:00Z",
      downloadUrl: null,
      contentWarning: FILE_CONTENT_WARNING,
      scope: "channel",
      channelId: PRIVATE_CHANNEL_ID,
      channelSlug: "exec-private",
    },
  ];

  const topics: readonly BrainTopicSummary[] = brainTopicsFromFiles(files);
  assert.equal(topics.length, 5, "duplicate slugs in distinct scopes stay distinct by fileId");

  // Inside #launch-plan: channel runbook shadows workspace runbook; team-handbook inherits; exec-only NEVER leaks!
  const inOpen = resolveBrainTopicsForContext(topics, OPEN_CHANNEL_ID);
  assert.deepEqual(
    [...inOpen.values()].map((t) => `${t.topic}:${t.fileId}`).sort(),
    [
      `deploy.guide:${FILE_OPEN_GUIDE}`,
      `runbook:${FILE_OPEN_RUNBOOK}`,
      `team-handbook:${FILE_WS_HANDBOOK}`,
    ],
  );
  assert.equal(resolveBrainLinkTarget("runbook", topics, OPEN_CHANNEL_ID)?.fileId, FILE_OPEN_RUNBOOK);
  assert.equal(resolveBrainLinkTarget("team-handbook", topics, OPEN_CHANNEL_ID)?.fileId, FILE_WS_HANDBOOK);
  assert.equal(resolveBrainLinkTarget("exec-only", topics, OPEN_CHANNEL_ID), null);

  // Outside a channel (#general / DM / Workspace doc): ONLY Workspace base topics resolve!
  const outside = resolveBrainTopicsForContext(topics, null);
  assert.deepEqual(
    [...outside.values()].map((t) => `${t.topic}:${t.fileId}`).sort(),
    [
      `runbook:${FILE_WS_RUNBOOK}`,
      `team-handbook:${FILE_WS_HANDBOOK}`,
    ],
  );
  assert.equal(resolveBrainLinkTarget("runbook", topics, null)?.fileId, FILE_WS_RUNBOOK);
  assert.equal(resolveBrainLinkTarget("deploy.guide", topics, null), null);
  assert.equal(resolveBrainLinkTarget("exec-only", topics, null), null);

  // Inside #exec-private: exec-only resolves, plus workspace base runbook & team-handbook (never #launch-plan's runbook or deploy.guide)
  const inPriv = resolveBrainTopicsForContext(topics, PRIVATE_CHANNEL_ID);
  assert.deepEqual(
    [...inPriv.values()].map((t) => `${t.topic}:${t.fileId}`).sort(),
    [
      `exec-only:${FILE_PRIV_SECRET}`,
      `runbook:${FILE_WS_RUNBOOK}`,
      `team-handbook:${FILE_WS_HANDBOOK}`,
    ],
  );

  // Markdown HAST witness with BRAIN_SLUG_SEPARATORS:
  // Bare word "runbook" only links inside backticks (`runbook`); slug-shaped names carrying
  // BRAIN_SLUG_SEPARATORS link in plain prose; private channel topics never link outside their channel.
  const collectBrainLinks = (node: unknown, out: string[] = []): string[] => {
    if (!node || typeof node !== "object") return out;
    const el = node as { tagName?: string; properties?: Record<string, unknown>; children?: unknown[] };
    if (el.tagName === "cs-brain-link") out.push(String(el.properties?.dataTopic ?? ""));
    if (Array.isArray(el.children)) {
      for (const child of el.children) collectBrainLinks(child, out);
    }
    return out;
  };
  const body = "See `runbook` (not bare runbook), deploy.guide, team-handbook, and exec-only.";
  const openLinks = collectBrainLinks(
    markdownToSafeHast(body, { brainTopics: brainLinkTopicNamesForContext(topics, OPEN_CHANNEL_ID) }),
  );
  assert.deepEqual(openLinks, ["runbook", "deploy.guide", "team-handbook"]);

  const dmLinks = collectBrainLinks(
    markdownToSafeHast(body, { brainTopics: brainLinkTopicNamesForContext(topics, null) }),
  );
  assert.deepEqual(dmLinks, ["runbook", "team-handbook"]);

  // Channel view ordering & scope filter helpers
  assert.deepEqual(
    brainTopicsForChannelView(topics, OPEN_CHANNEL_ID, "all").map((t) => t.fileId),
    [FILE_OPEN_GUIDE, FILE_OPEN_RUNBOOK, FILE_WS_RUNBOOK, FILE_WS_HANDBOOK],
  );
  assert.deepEqual(
    filterBrainTopics(topics, "", { kind: "channel", channelId: PRIVATE_CHANNEL_ID }).map((t) => t.fileId),
    [FILE_PRIV_SECRET],
  );
});

test("WorkspaceController Brain open/save disambiguates duplicate slugs by fileId and keeps SWARM_BRAIN_MEMORY posture intact", async () => {
  const h = await createControllerHarness({
    initialFiles: [
      {
        file_id: FILE_WS_RUNBOOK,
        name: "brain--runbook.md",
        content_type: "text/markdown",
        declared_size_bytes: 28,
        current_version: 1,
        uploaded_by_kind: "user",
        uploaded_by_id: USER_OWNER,
        updated_at: "2026-12-01T10:00:00Z",
        scope: "workspace",
        channel_id: null,
        channel_slug: null,
      },
      {
        file_id: FILE_OPEN_RUNBOOK,
        name: "brain--runbook.md",
        content_type: "text/markdown",
        declared_size_bytes: 32,
        current_version: 2,
        uploaded_by_kind: "agent",
        uploaded_by_id: AGENT_BUILDER,
        updated_at: "2026-12-01T11:00:00Z",
        scope: "channel",
        channel_id: OPEN_CHANNEL_ID,
        channel_slug: "launch-plan",
      },
    ],
    fileBodies: {
      [FILE_WS_RUNBOOK]: "# Workspace Runbook\n\nBase steps.",
      [FILE_OPEN_RUNBOOK]: "# Launch Runbook\n\nChannel steps.",
    },
    memorySearchHandler: async () => {
      throw new CloudTransportError(404, "not_found", "disabled");
    },
  });

  // selectWorkspace NEVER calls memory_search (SWARM_BRAIN_MEMORY posture preserved)
  assert.equal(h.reads.filter((r) => r.resource === "memory_search").length, 0);
  assert.equal(h.controller.getState().brainTopics.length, 2);

  // Explicit fileId opens exact workspace base doc vs exact channel doc, and never falls back to another scope if missing
  const wsPage = await h.controller.openBrainTopic({ fileId: FILE_WS_RUNBOOK });
  assert.equal(wsPage?.fileId, FILE_WS_RUNBOOK);
  assert.equal(wsPage?.scope, "workspace");
  assert.equal(wsPage?.title, "Workspace Runbook");
  const missingById = await h.controller.openBrainTopic({
    fileId: "99999999-9999-4999-8999-999999999999",
    topic: "runbook",
    channelId: null,
  });
  assert.equal(missingById, null);

  const openPage = await h.controller.openBrainTopic({ topic: "runbook", channelId: OPEN_CHANNEL_ID });
  assert.equal(openPage?.fileId, FILE_OPEN_RUNBOOK);
  assert.equal(openPage?.scope, "channel");
  assert.equal(openPage?.channelSlug, "launch-plan");
  assert.equal(openPage?.title, "Launch Runbook");

  // Save a new Brain page inside private channel -> passes channel_id on file_version_create
  const saved = await h.controller.saveBrainTopic({
    topic: "exec-notes",
    body: "# Exec Notes\n\nPrivate checklist.",
    channelId: PRIVATE_CHANNEL_ID,
  });
  assert.equal(saved?.scope, "channel");
  assert.equal(saved?.channelId, PRIVATE_CHANNEL_ID);
  assert.equal(saved?.channelSlug, "exec-private");
  const createCmd = h.commands.filter((c) => c.command.kind === "file_version_create").at(-1)!;
  assert.equal(createCmd.command.name, "brain--exec-notes.md");
  assert.equal(createCmd.command.channel_id, PRIVATE_CHANNEL_ID);

  // Updating an existing Brain page by explicit fileId forwards exact file_id, channel_id, and if_version
  await h.controller.saveBrainTopic({
    fileId: FILE_OPEN_RUNBOOK,
    topic: "runbook",
    body: "# Launch Runbook v3\n\nUpdated.",
    channelId: OPEN_CHANNEL_ID,
    ifVersion: 2,
  });
  const editCmd = h.commands.filter((c) => c.command.kind === "file_version_create").at(-1)!;
  assert.equal(editCmd.command.file_id, FILE_OPEN_RUNBOOK);
  assert.equal(editCmd.command.channel_id, OPEN_CHANNEL_ID);
  assert.equal(editCmd.command.if_version, 2);

  // Saving to archived channel (observed via loadChannelAccess) rejects cleanly without hitting transport
  await h.controller.loadChannelAccess(ARCHIVED_CHANNEL_ID);
  const countBefore = h.commands.length;
  await assert.rejects(
    () =>
      h.controller.saveBrainTopic({
        topic: "retired-doc",
        body: "# Nope",
        channelId: ARCHIVED_CHANNEL_ID,
      }),
    new RegExp(CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE),
  );
  assert.equal(h.commands.length, countBefore);

  // refreshBrainMemories fails closed to [] with zero error banner when SWARM_BRAIN_MEMORY is off
  const mems = await h.controller.refreshBrainMemories();
  assert.deepEqual(mems, []);
  assert.equal(h.controller.getState().error, null);
  assert.equal(h.controller.getState().brainMemoriesLoaded, true);

  // Structured memories normalize & filter cleanly when backend returns them
  const normalized = [
    normalizeBrainMemory({
      memory_id: "m-ws",
      kind: "fact",
      subject: "deploy",
      statement: "Run migrations before traffic cutover",
      scope: "workspace",
      channel_id: null,
      channel_slug: null,
    }),
    normalizeBrainMemory({
      memory_id: "m-ch",
      kind: "decision",
      subject: "deploy",
      statement: "Roll out at 22:10 UTC",
      scope: "channel",
      channel_id: OPEN_CHANNEL_ID,
      channel_slug: "launch-plan",
    }),
    normalizeBrainMemory({
      memory_id: "m-priv",
      kind: "decision",
      subject: "budget",
      statement: "Confidential Q1 plan",
      scope: "channel",
      channel_id: PRIVATE_CHANNEL_ID,
      channel_slug: "exec-private",
    }),
  ].filter((m): m is BrainMemoryRecord => m !== null);
  assert.deepEqual(brainMemoriesForChannelView(normalized, OPEN_CHANNEL_ID, "all").map((m) => m.memoryId), ["m-ch", "m-ws"]);
  assert.deepEqual(filterBrainMemories(normalized, "budget", { kind: "all" }).map((m) => m.memoryId), ["m-priv"]);
});

test("P1 Invariants: postSignal attaches both workspace-base and exact-channel files by unique fileId while refusing cross-channel files and archived/inaccessible channels", async () => {
  const h = await createControllerHarness({
    initialFiles: [
      {
        file_id: FILE_WS_RUNBOOK,
        name: "roadmap.pdf",
        content_type: "application/pdf",
        declared_size_bytes: 1024,
        current_version: 2,
        uploaded_by_kind: "user",
        uploaded_by_id: USER_OWNER,
        updated_at: "2026-12-01T10:00:00Z",
        scope: "workspace",
        channel_id: null,
        channel_slug: null,
      },
      {
        file_id: FILE_OPEN_RUNBOOK,
        name: "roadmap.pdf",
        content_type: "application/pdf",
        declared_size_bytes: 2048,
        current_version: 1,
        uploaded_by_kind: "agent",
        uploaded_by_id: AGENT_BUILDER,
        updated_at: "2026-12-01T11:00:00Z",
        scope: "channel",
        channel_id: OPEN_CHANNEL_ID,
        channel_slug: "launch-plan",
      },
      {
        file_id: FILE_PRIV_SECRET,
        name: "exec-deck.pdf",
        content_type: "application/pdf",
        declared_size_bytes: 4096,
        current_version: 1,
        uploaded_by_kind: "user",
        uploaded_by_id: USER_OWNER,
        updated_at: "2026-12-01T12:00:00Z",
        scope: "channel",
        channel_id: PRIVATE_CHANNEL_ID,
        channel_slug: "exec-private",
      },
    ],
  });

  // Inside #launch-plan: BOTH exact-channel roadmap.pdf AND workspace-base roadmap.pdf attach by unique fileId!
  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  const ok = await h.controller.postSignal({
    body: "Comparing channel and workspace roadmaps",
    existingAttachments: [
      { fileId: FILE_OPEN_RUNBOOK, versionN: 1, name: "roadmap.pdf", channelId: OPEN_CHANNEL_ID },
      { fileId: FILE_WS_RUNBOOK, versionN: 2, name: "roadmap.pdf", channelId: null },
    ],
  });
  assert.equal(ok, true);
  const postCmd = h.commands.filter((c) => c.command.kind === "post_signal").at(-1)!;
  assert.deepEqual(postCmd.command.attachments, [
    { file_id: FILE_OPEN_RUNBOOK, version_n: 1 },
    { file_id: FILE_WS_RUNBOOK, version_n: 2 },
  ]);

  // Attempting to attach a private-channel file inside #launch-plan fails closed before sending!
  const beforeMismatch = h.commands.length;
  await assert.rejects(
    () =>
      h.controller.postSignal({
        body: "leak attempt",
        existingAttachments: [{ fileId: FILE_PRIV_SECRET, versionN: 1, name: "exec-deck.pdf" }],
      }),
    (err: unknown) => err instanceof ChatSendRefusedError && /another channel/i.test(err.message),
  );
  assert.equal(h.commands.length, beforeMismatch);

  // Inside private channel: both private channel's file and workspace-base file are allowed
  await h.controller.selectFeed({ kind: "channel", channelId: PRIVATE_CHANNEL_ID });
  const privOk = await h.controller.postSignal({
    body: "Private review",
    existingAttachments: [
      { fileId: FILE_PRIV_SECRET, versionN: 1, name: "exec-deck.pdf" },
      { fileId: FILE_WS_RUNBOOK, versionN: 2, name: "roadmap.pdf" },
    ],
  });
  assert.equal(privOk, true);

  // Error copy for 409 channel_archived & uniform 404 channel_not_found / signal_attachment_unavailable
  assert.equal(
    fileActionErrorMessage(new CloudTransportError(409, "channel_archived", ""), "upload"),
    CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE,
  );
  assert.match(
    fileActionErrorMessage(new CloudTransportError(404, "channel_not_found", ""), "upload"),
    /no longer available/i,
  );
  assert.match(
    fileActionErrorMessage(new CloudTransportError(404, "signal_attachment_unavailable", ""), "upload"),
    /not available in this workspace/i,
  );
});

test("Channel agent-permission controls: exact wire payloads, canManageChannel parity, and open/private mutations", async () => {
  assert.deepEqual(
    channelMemberAddCommand({
      channelId: OPEN_CHANNEL_ID,
      members: [{ kind: "agent", id: AGENT_BUILDER }],
    }),
    {
      kind: "channel_member_add",
      channel_id: OPEN_CHANNEL_ID,
      members: [{ kind: "agent", id: AGENT_BUILDER }],
    },
  );
  assert.deepEqual(
    channelMemberRemoveCommand({
      channelId: PRIVATE_CHANNEL_ID,
      member: { kind: "agent", id: AGENT_REVIEWER },
    }),
    {
      kind: "channel_member_remove",
      channel_id: PRIVATE_CHANNEL_ID,
      member: { kind: "agent", id: AGENT_REVIEWER },
    },
  );
  assert.throws(() => channelMemberAddCommand({ channelId: OPEN_CHANNEL_ID, members: [] }), /1 to 100 members/i);
  assert.throws(() => channelMemberRemoveCommand({ channelId: "not-a-uuid", member: { kind: "agent", id: AGENT_BUILDER } }), /UUID/i);

  const openChannel: ChannelRecord = {
    channelId: OPEN_CHANNEL_ID,
    conversationId: OPEN_CHANNEL_ID,
    name: "launch-plan",
    slug: "launch-plan",
    isGeneral: false,
    isPrivate: false,
    unreadCount: 0,
    archivedAt: null,
    createdByKind: "user",
    createdByPrincipal: USER_OWNER,
  };
  const privateChannel: ChannelRecord = {
    ...openChannel,
    channelId: PRIVATE_CHANNEL_ID,
    conversationId: PRIVATE_CHANNEL_ID,
    name: "exec-private",
    slug: "exec-private",
    isPrivate: true,
  };
  const generalChannel: ChannelRecord = {
    ...openChannel,
    channelId: GENERAL_ID,
    conversationId: GENERAL_ID,
    name: "general",
    slug: "general",
    isGeneral: true,
  };
  const archivedChannel: ChannelRecord = {
    ...openChannel,
    channelId: ARCHIVED_CHANNEL_ID,
    conversationId: ARCHIVED_CHANNEL_ID,
    archivedAt: "2026-11-25T00:00:00Z",
  };
  const roster = [
    { principalId: AGENT_BUILDER, ownerUserId: USER_OWNER },
    { principalId: AGENT_REVIEWER, ownerUserId: USER_MEMBER },
  ];

  // Owner manages open & private channels; non-creator member does not unless human creator, agent creator's owner, or isManager on private channel.
  assert.equal(canManageChannelForViewer({ channel: openChannel, channelMembers: [], viewerUserId: USER_OWNER, viewerRole: "owner", roster }), true);
  assert.equal(canManageChannelForViewer({ channel: openChannel, channelMembers: [], viewerUserId: USER_MEMBER, viewerRole: "member", roster }), false);
  assert.equal(
    canManageChannelForViewer({
      channel: { ...openChannel, createdByPrincipal: USER_MEMBER },
      channelMembers: [],
      viewerUserId: USER_MEMBER,
      viewerRole: "member",
      roster,
    }),
    true,
  );
  assert.equal(
    canManageChannelForViewer({
      channel: { ...openChannel, createdByKind: "agent", createdByPrincipal: AGENT_REVIEWER },
      channelMembers: [],
      viewerUserId: USER_MEMBER,
      viewerRole: "member",
      roster,
    }),
    true,
  );
  assert.equal(
    canManageChannelForViewer({
      channel: privateChannel,
      channelMembers: [
        { channelId: PRIVATE_CHANNEL_ID, kind: "user", id: USER_MEMBER, isManager: true, createdAt: null },
      ],
      viewerUserId: USER_MEMBER,
      viewerRole: "member",
      roster,
    }),
    true,
  );

  // Open channel allows agents only; private allows agents + humans; #general & archived allow neither.
  assert.deepEqual(channelAccessPermissions({ channel: openChannel, canManage: true }), {
    canManageAgents: true,
    canManageHumans: false,
    isReadOnly: false,
  });
  assert.deepEqual(channelAccessPermissions({ channel: privateChannel, canManage: true }), {
    canManageAgents: true,
    canManageHumans: true,
    isReadOnly: false,
  });
  assert.deepEqual(channelAccessPermissions({ channel: generalChannel, canManage: true }), {
    canManageAgents: false,
    canManageHumans: false,
    isReadOnly: true,
  });
  assert.deepEqual(channelAccessPermissions({ channel: archivedChannel, canManage: true }), {
    canManageAgents: false,
    canManageHumans: false,
    isReadOnly: true,
  });

  // Controller end-to-end: load, admit, remove on BOTH open and private channels
  const h = await createControllerHarness({
    initialChannelMembers: {
      [OPEN_CHANNEL_ID]: [],
      [PRIVATE_CHANNEL_ID]: [
        { channel_id: PRIVATE_CHANNEL_ID, workspace_id: WORKSPACE_ID, kind: "user", id: USER_OWNER, is_manager: true, created_at: "2026-12-01T00:00:00Z" },
      ],
    },
  });

  await h.controller.loadChannelAccess(OPEN_CHANNEL_ID);
  assert.equal(h.controller.getState().channelMembersLoaded[OPEN_CHANNEL_ID], true);
  assert.equal(h.controller.getState().channels.find((c) => c.channelId === OPEN_CHANNEL_ID)?.createdByPrincipal, USER_OWNER);

  const admitOpen = await h.controller.admitChannelMembers(OPEN_CHANNEL_ID, [{ kind: "agent", id: AGENT_BUILDER }]);
  assert.equal(admitOpen.ok, true);
  assert.deepEqual(h.commands.at(-1)?.command, {
    kind: "channel_member_add",
    channel_id: OPEN_CHANNEL_ID,
    members: [{ kind: "agent", id: AGENT_BUILDER }],
  });
  assert.equal(h.controller.getState().channelMembersByChannel[OPEN_CHANNEL_ID]?.length, 1);

  const removeOpen = await h.controller.removeChannelMember(OPEN_CHANNEL_ID, { kind: "agent", id: AGENT_BUILDER });
  assert.equal(removeOpen.ok, true);
  assert.deepEqual(h.commands.at(-1)?.command, {
    kind: "channel_member_remove",
    channel_id: OPEN_CHANNEL_ID,
    member: { kind: "agent", id: AGENT_BUILDER },
  });
  assert.equal(h.controller.getState().channelMembersByChannel[OPEN_CHANNEL_ID]?.length, 0);

  const admitPriv = await h.controller.admitChannelMembers(PRIVATE_CHANNEL_ID, [{ kind: "agent", id: AGENT_REVIEWER }]);
  assert.equal(admitPriv.ok, true);
  assert.equal(
    h.controller.getState().channelMembersByChannel[PRIVATE_CHANNEL_ID]?.some(
      (m) => m.kind === "agent" && m.id === AGENT_REVIEWER,
    ),
    true,
  );

  // Archived channel refuses before transport
  await h.controller.loadChannelAccess(ARCHIVED_CHANNEL_ID);
  const cmdsBefore = h.commands.length;
  const archivedAttempt = await h.controller.admitChannelMembers(ARCHIVED_CHANNEL_ID, [{ kind: "agent", id: AGENT_BUILDER }]);
  assert.equal(archivedAttempt.ok, false);
  assert.equal(h.commands.length, cmdsBefore);

  // Error mapping sanity
  assert.match(channelAccessErrorMessage(new CloudTransportError(409, "channel_is_open", ""), "add"), /already have access/i);
  assert.match(channelAccessErrorMessage(new CloudTransportError(403, "forbidden", ""), "add"), /manager/i);
});

test("feedAttachmentEligibility unlocks private channels while blocking DMs, group DMs, and archived channels", () => {
  const channels: ChannelRecord[] = [
    { channelId: GENERAL_ID, conversationId: GENERAL_ID, name: "general", slug: "general", isGeneral: true, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: OPEN_CHANNEL_ID, conversationId: OPEN_CHANNEL_ID, name: "launch-plan", slug: "launch-plan", isGeneral: false, isPrivate: false, unreadCount: 0, archivedAt: null },
    { channelId: PRIVATE_CHANNEL_ID, conversationId: PRIVATE_CHANNEL_ID, name: "exec-private", slug: "exec-private", isGeneral: false, isPrivate: true, unreadCount: 0, archivedAt: null },
    { channelId: ARCHIVED_CHANNEL_ID, conversationId: ARCHIVED_CHANNEL_ID, name: "legacy-ops", slug: "legacy-ops", isGeneral: false, isPrivate: true, unreadCount: 0, archivedAt: "2026-11-25T00:00:00Z" },
  ];
  assert.deepEqual(feedAttachmentEligibility({ activeFeed: { kind: "channel", channelId: GENERAL_ID }, channels }), { enabled: true });
  assert.deepEqual(feedAttachmentEligibility({ activeFeed: { kind: "channel", channelId: OPEN_CHANNEL_ID }, channels }), { enabled: true });
  assert.deepEqual(feedAttachmentEligibility({ activeFeed: { kind: "channel", channelId: PRIVATE_CHANNEL_ID }, channels }), { enabled: true });
  assert.deepEqual(feedAttachmentEligibility({ activeFeed: { kind: "channel", channelId: ARCHIVED_CHANNEL_ID }, channels }), {
    enabled: false,
    reason: ARCHIVED_CHANNEL_ATTACHMENTS_REFUSAL,
  });
  assert.deepEqual(feedAttachmentEligibility({ activeFeed: { kind: "conversation", conversationId: DM_ID }, channels }), {
    enabled: false,
    reason: DM_ATTACHMENTS_REFUSAL,
  });
});

test("PR 4 web & runtime modules maintain strict security and OSS hygiene (no inline styles, no node:*, no WASM, no raw HTML)", () => {
  const newFiles = [
    "packages/runtime/src/brain.ts",
    "packages/runtime/src/channel-access.ts",
    "apps/web/src/components/ScopeBadge.tsx",
    "apps/web/src/components/BrainView.tsx",
    "apps/web/src/chat/ChannelContextPane.tsx",
  ];
  for (const rel of newFiles) {
    const src = readFileSync(join(SHELL_ROOT, rel), "utf8");
    assert.doesNotMatch(src, /\bstyle=\{\{/, `${rel} must not use inline style literals`);
    assert.doesNotMatch(src, /dangerouslySetInnerHTML|\.innerHTML\b/, `${rel} must not inject HTML`);
    assert.doesNotMatch(src, /from\s+["']node:|\bBuffer\b/, `${rel} must be browser-safe`);
    assert.doesNotMatch(src, /WebAssembly|\.wasm\b/i, `${rel} must not use WASM`);
  }
});

test("Company shares one active-channel read and validates every write against fresh membership", async () => {
  const user = { channel_id: PRIVATE_CHANNEL_ID, kind: "user", id: USER_MEMBER, is_manager: true };
  const h = await createControllerHarness({
    role: "member", userId: USER_MEMBER, initialChannelMembers: { [PRIVATE_CHANNEL_ID]: [user] },
  });
  const access = createChannelAccess(h.controller, h.accounts.pinContext());
  const reads = () => h.reads.filter((req) => req.resource === "channels" || req.resource === "channel_members");
  h.reads.length = 0;
  await Promise.all([access.load(PRIVATE_CHANNEL_ID), access.load(PRIVATE_CHANNEL_ID)]);
  assert.deepEqual(reads().map((req) => req.resource).sort(), ["channel_members", "channels"]);
  assert.deepEqual(reads().find((req) => req.resource === "channel_members")?.payload, { channelId: PRIVATE_CHANNEL_ID });

  const agent = { kind: "agent" as const, id: AGENT_BUILDER };
  assert.ok((await access.admit(PRIVATE_CHANNEL_ID, [agent])).ok);
  assert.equal(reads().length, 4);
  assert.deepEqual(h.commands.at(-1)?.command, {
    kind: "channel_member_add", channel_id: PRIVATE_CHANNEL_ID, members: [agent],
  });
  const before = h.commands.length;
  h.membersByChannel.set(PRIVATE_CHANNEL_ID, [{ ...user, is_manager: false }, { ...agent, channel_id: PRIVATE_CHANNEL_ID }]);
  await assert.rejects(access.remove(PRIVATE_CHANNEL_ID, agent), /access changed/);
  await assert.rejects(access.setLead(PRIVATE_CHANNEL_ID, { mode: "agent", principalId: agent.id }), /access changed/);
  assert.equal(reads().length, 8);
  h.membersByChannel.set(PRIVATE_CHANNEL_ID, [{ kind: "agent", id: AGENT_REVIEWER, channel_id: PRIVATE_CHANNEL_ID }]);
  await assert.rejects(access.validate(PRIVATE_CHANNEL_ID, "read"), /could not be verified/);
  assert.equal(h.commands.length, before);
});

test("channel lead choices require a live local seat, live owner and explicit admission in either visibility", async () => {
  const h = await createControllerHarness({
    initialChannelMembers: { [PRIVATE_CHANNEL_ID]: [
      { channel_id: PRIVATE_CHANNEL_ID, kind: "agent", id: AGENT_BUILDER },
    ] },
  });
  for (const channelId of [OPEN_CHANNEL_ID, PRIVATE_CHANNEL_ID]) {
    const admitted = await h.controller.loadChannelAccess(channelId);
    const { roster, members, channels } = h.controller.getState();
    const channel = channels.find((item) => item.channelId === channelId)!;
    assert.equal(channel.leadMode, channel.isPrivate ? "agent" : "workspace");
    assert.equal(channel.leadAgentPrincipalId, channel.isPrivate ? AGENT_REVIEWER : null);
    const seats = [...roster, { ...roster[0]!, principalId: "turn-only", turnOnly: true },
      { ...roster[0]!, principalId: "removed-owner", ownerUserId: "former-member" }];
    const options = channelLeadOptions(seats, members, admitted);
    assert.deepEqual(options.map((seat) => [seat.principalId, seat.admitted]), [[AGENT_BUILDER, channel.isPrivate]]);
  }
});

test("lead changes reuse an unanswered command, preserve the stored lead on refusal and apply the returned channel", async () => {
  let outcome: "unknown" | "refused" | "accepted" = "unknown";
  const h = await createControllerHarness({ commandHandler: async () => {
    if (outcome === "unknown") throw new Error("Connection interrupted");
    if (outcome === "refused") throw new CloudTransportError(403, "channel_lead_not_eligible", "");
    return { status: "accepted", channel: { channel_id: OPEN_CHANNEL_ID, lead_mode: "agent", lead_agent_principal_id: AGENT_BUILDER } };
  } });
  const stored = () => h.controller.getState().channels.find((channel) => channel.channelId === OPEN_CHANNEL_ID)!;
  await h.controller.loadChannelAccess(OPEN_CHANNEL_ID);
  const save = () => h.controller.setChannelLead(OPEN_CHANNEL_ID, { mode: "agent", principalId: AGENT_BUILDER });
  assert.equal((await save()).ok, false);
  outcome = "refused";
  assert.deepEqual(await save(), { ok: false, message: "Choose a live local agent admitted to this channel." });
  assert.equal(h.commands[0]?.commandId, h.commands[1]?.commandId);
  assert.equal(stored().leadMode, "workspace");
  outcome = "accepted";
  assert.equal((await save()).ok, true);
  assert.notEqual(h.commands[1]?.commandId, h.commands[2]?.commandId);
  assert.deepEqual(h.commands[2]?.command, { kind: "set_channel_lead", channel_id: OPEN_CHANNEL_ID, lead_mode: "agent", principal_id: AGENT_BUILDER });
  await h.controller.refreshConversations();
  assert.equal(stored().leadAgentPrincipalId, AGENT_BUILDER);
});

for (const switchContext of ["workspace", "session"] as const) {
  test(`a channel lead response cannot cross a ${switchContext} switch`, async () => {
    const pending = Promise.withResolvers<Record<string, unknown>>();
    const h = await createControllerHarness({ commandHandler: () => pending.promise });
    const saving = h.controller.setChannelLead(OPEN_CHANNEL_ID, { mode: "none" });
    assert.deepEqual(h.commands.at(-1)?.command, { kind: "set_channel_lead", channel_id: OPEN_CHANNEL_ID, lead_mode: "none" });
    if (switchContext === "workspace") h.accounts.setActiveWorkspace(null);
    else await h.accounts.signOutAll();
    pending.resolve({ status: "accepted", channel: { channel_id: OPEN_CHANNEL_ID, lead_mode: "none" } });
    assert.equal((await saving).ok, false);
    assert.ok(!h.controller.getState().channels.some((channel) => channel.leadMode === "none"));
  });
}

test("CloudTransportAdapter paginates /rest/v1/files past PostgREST 1000-row cap, deduplicates boundaries, and stops on context switch", async () => {
  const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const userJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: USER_OWNER, session_id: "sess-1" })}.sig`;

  const makeRow = (index: number, overrides: Record<string, unknown> = {}) => ({
    file_id: `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`,
    workspace_id: WORKSPACE_ID,
    name: `file-${index}.txt`,
    current_version: 1,
    tombstoned_at: null,
    size_bytes: 128,
    content_type: "text/plain",
    channel_id: null,
    channel_slug: null,
    scope: "workspace",
    ...overrides,
  });

  // Simulate 1,234 live rows with a boundary overlap (row 999 duplicated onto page 2 due to concurrent insert)
  // and a channel brain page sitting at row 1,233 (past PostgREST's 1,000-row single-page cap).
  const page0Rows = Array.from({ length: 1000 }, (_, i) => makeRow(i + 1));
  const page1Rows = [
    makeRow(1000), // overlap duplicate from page 0 boundary
    ...Array.from({ length: 233 }, (_, i) => makeRow(1001 + i)),
    makeRow(1234, {
      name: "brain--commonswarm.md",
      content_type: "text/markdown",
      channel_id: OPEN_CHANNEL_ID,
      channel_slug: "commonswarm",
      scope: "channel",
    }),
  ];

  const requests: URL[] = [];
  const fetchImpl: typeof fetch = async (input) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    requests.push(url);
    const offset = Number(url.searchParams.get("offset") ?? "0");
    assert.equal(url.searchParams.get("tombstoned_at"), "is.null");
    assert.equal(url.searchParams.get("current_version"), "gt.0");
    assert.equal(url.searchParams.get("order"), "committed_at.desc.nullslast,created_at.desc,file_id.desc");
    assert.equal(url.searchParams.get("limit"), "1000");
    const rows = offset === 0 ? page0Rows : offset === 1000 ? page1Rows : [];
    return new Response(JSON.stringify(rows), { status: 200, headers: { "content-type": "application/json" } });
  };

  const adapter = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    getAccessToken: async () => userJwt,
    fetcher: fetchImpl,
  });
  let current = true;
  const pinned: PinnedAccountContext = {
    loginId: "login-1",
    userId: USER_OWNER,
    workspaceId: WORKSPACE_ID,
    isCurrent: () => current,
  };

  const result = await adapter.read<{ files: Array<Record<string, unknown>> }>(pinned, {
    resource: "files",
    workspaceId: WORKSPACE_ID,
  });
  assert.equal(requests.length, 2, "fetched page 0 (1000 rows) and page 1 (235 rows, < 1000 so loop stops)");
  assert.equal(result.files.length, 1234, "deduplicated boundary overlap while preserving all 1234 distinct rows");
  assert.ok(
    result.files.some((row) => row.name === "brain--commonswarm.md" && row.channel_id === OPEN_CHANNEL_ID),
    "channel brain page past row 1000 is present",
  );

  // Context switch between page 0 and page 1 aborts fail-closed with 409 stale_context.
  const staleRequests: URL[] = [];
  const staleAdapter = new CloudTransportAdapter({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    getAccessToken: async () => userJwt,
    fetcher: async (input) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      staleRequests.push(url);
      if (staleRequests.length === 1) {
        current = false;
      }
      return new Response(JSON.stringify(page0Rows), { status: 200, headers: { "content-type": "application/json" } });
    },
  });
  current = true;
  await assert.rejects(
    () => staleAdapter.read(pinned, { resource: "files", workspaceId: WORKSPACE_ID }),
    (err: unknown) => err instanceof CloudTransportError && err.status === 409 && err.code === "stale_context",
  );
  assert.equal(staleRequests.length, 1, "stopped before issuing page 1 after context switched");
});

test("resolveChannelAccessLists hides removed agent UUIDs and revoked humans while splitting In/Not in channel cleanly", async () => {
  const { resolveChannelAccessLists } = await import("../packages/runtime/src/channel-access.ts");
  const resolved = resolveChannelAccessLists({
    channelMembers: [
      { channelId: OPEN_CHANNEL_ID, kind: "agent", id: "054027f8-207d-4336-9476-1572c6511652", isManager: false },
      { channelId: OPEN_CHANNEL_ID, kind: "agent", id: AGENT_BUILDER, isManager: false },
      { channelId: OPEN_CHANNEL_ID, kind: "user", id: "deadbeef-0000-4000-8000-000000000000", isManager: false },
      { channelId: OPEN_CHANNEL_ID, kind: "user", id: USER_OWNER, isManager: true },
    ],
    agents: [
      { principalId: AGENT_BUILDER, name: "CommonSwarm Lead", ownerUserId: USER_OWNER, transport: "local", turnOnly: false } as never,
      { principalId: AGENT_REVIEWER, name: "ChartingAlpha Lead", ownerUserId: USER_OWNER, transport: "local", turnOnly: false } as never,
    ],
    members: [
      { userId: USER_OWNER, displayName: "Owner", role: "admin", revokedAt: null } as never,
      { userId: "deadbeef-0000-4000-8000-000000000000", displayName: "Former", role: "member", revokedAt: "2026-12-01T00:00:00Z" } as never,
    ],
  });

  assert.deepEqual(resolved.admittedAgents, [{ id: AGENT_BUILDER, name: "CommonSwarm Lead" }]);
  assert.deepEqual(resolved.availableAgents.map((a) => a.principalId), [AGENT_REVIEWER]);
  assert.deepEqual(resolved.admittedHumans, [{ id: USER_OWNER, name: "Owner", isManager: true }]);
  assert.deepEqual(resolved.availableHumans, []);

  const pane = readFileSync(new URL("../apps/web/src/chat/ChannelContextPane.tsx", import.meta.url), "utf8");
  assert.ok(pane.includes("In #{channel.slug}"));
  assert.ok(pane.includes("Not in #{channel.slug}"));
  assert.ok(pane.includes("resolveChannelAccessLists"));
});

test("channel posts and replies recheck admission and never fall back to a lead for failed tags", async () => {
  for (const channelId of [OPEN_CHANNEL_ID, PRIVATE_CHANNEL_ID]) {
    const h = await createControllerHarness({ initialChannelMembers: {
      [channelId]: [{ channel_id: channelId, kind: "agent", id: AGENT_BUILDER }],
    } });
    await h.controller.selectFeed({ kind: "channel", channelId });
    await h.controller.loadChannelAccess(channelId);
    await h.controller.postSignal({ body: "@Builder check" });
    assert.deepEqual(h.commands.at(-1)?.command.mentions, [{ kind: "agent", id: AGENT_BUILDER }]);
    await h.controller.postSignal({ body: "@Builder check", parentSignalId: "root" });
    assert.deepEqual(h.commands.at(-1)?.command.mentions, [{ kind: "agent", id: AGENT_BUILDER }]);
    assert.equal(h.commands.at(-1)?.command.thread_root_id, "root");

    const count = h.commands.length;
    await assert.rejects(h.controller.postSignal({ body: "@Builder @Unknown" }), ChatSendRefusedError);
    h.membersByChannel.set(channelId, []);
    await assert.rejects(h.controller.postSignal({ body: "@Builder check", parentSignalId: "root" }), /no longer available/);
    assert.deepEqual(h.controller.getState().channelMembersByChannel[channelId], []);
    await assert.rejects(h.controller.postSignal({ body: "@Builder check" }), ChatSendRefusedError);
    assert.equal(h.commands.length, count);
    await h.controller.postSignal({ body: "ordinary post" });
    assert.deepEqual(h.commands.at(-1)?.command.mentions, []);
    assert.equal(h.commands.at(-1)?.command.to_agent_principal_id, null);
  }
});

test("channel posts keep the human message and target only the sender's own agents", async () => {
  for (const channelId of [GENERAL_ID, OPEN_CHANNEL_ID, PRIVATE_CHANNEL_ID]) {
    const h = await createControllerHarness({
      initialChannelMembers: { [channelId]: [
        { channel_id: channelId, kind: "agent", id: AGENT_BUILDER },
        { channel_id: channelId, kind: "agent", id: AGENT_REVIEWER },
        { channel_id: channelId, kind: "user", id: USER_OWNER },
        { channel_id: channelId, kind: "user", id: USER_MEMBER },
      ] },
    });
    await h.controller.selectFeed({ kind: "channel", channelId });
    const count = h.commands.length;
    const body = "@Reviewer do X";
    assert.equal(await h.controller.postSignal({ body }), true);
    assert.deepEqual(h.commands.slice(count).map((request) => request.command), [{
      kind: "post_signal", signal_kind: "note", body, about: null, conversation_id: channelId, mentions: [],
      to_agent_principal_id: null, to_user_id: null, in_reply_to: null,
    }]);
    await h.controller.postSignal({ body: "@Reviewer @Sam Member @Builder do X", parentSignalId: "root" });
    assert.deepEqual(h.commands.at(-1)?.command.mentions, [
      { kind: "user", id: USER_MEMBER }, { kind: "agent", id: AGENT_BUILDER },
    ]);
  }
});

test("a stale agent pick loses its target on the fresh send read without losing the post", async () => {
  for (const channelId of [GENERAL_ID, OPEN_CHANNEL_ID]) {
    let owner = USER_OWNER;
    const h = await createControllerHarness({
      builderOwner: () => owner,
      initialChannelMembers: { [channelId]: [{ channel_id: channelId, kind: "agent", id: AGENT_BUILDER }] },
    });
    await h.controller.selectFeed({ kind: "channel", channelId });
    const channelMembers = channelId === GENERAL_ID ? [] : await h.controller.loadChannelAccess(channelId);
    const state = h.controller.getState();
    const picker = channelMentionPicker({
      channel: state.channels.find((row) => row.channelId === channelId)!, channelMembers,
      members: state.members, agents: state.roster, viewerUserId: USER_OWNER,
    });
    const pick = mentionMatches(picker.candidates, "Buil")[0]!;
    assert.equal(pick.id, AGENT_BUILDER);
    owner = USER_MEMBER;
    const body = `@${pick.name} do X`;
    assert.equal(await h.controller.postSignal({ body }), true);
    assert.equal(h.commands.at(-1)?.command.body, body);
    assert.deepEqual(h.commands.at(-1)?.command.mentions, []);
    assert.equal(h.commands.at(-1)?.command.to_agent_principal_id, null);
  }
});

test("neither a stored lead nor an agent-authored thread adds a client recipient", async () => {
  const channelId = PRIVATE_CHANNEL_ID;
  const h = await createControllerHarness({
    history: [{ id: "root", from: AGENT_REVIEWER, from_kind: "agent", body: "Update",
      created_at: "2026-12-01T10:00:00Z", mentions: [{ kind: "agent", id: AGENT_REVIEWER, source: "lead" }] }],
    initialChannelMembers: { [channelId]: [
      { channel_id: channelId, kind: "agent", id: AGENT_REVIEWER },
      { channel_id: channelId, kind: "user", id: USER_OWNER },
    ] },
  });
  await h.controller.selectFeed({ kind: "channel", channelId });
  await h.controller.loadChannelAccess(channelId);
  const state = h.controller.getState();
  assert.equal(state.channels.find((row) => row.channelId === channelId)?.leadAgentPrincipalId, AGENT_REVIEWER);
  assert.equal(state.signals[0]?.author.id, AGENT_REVIEWER);
  const count = h.commands.length;
  await h.controller.postSignal({ body: "ordinary post" });
  await h.controller.postSignal({ body: "ordinary reply", parentSignalId: "root", broadcastToChannel: true });
  const base = { kind: "post_signal", signal_kind: "note", mentions: [], to_user_id: null,
    to_agent_principal_id: null, in_reply_to: null, about: null };
  assert.deepEqual(h.commands.slice(count).map(({ command }) => command), [
    { ...base, body: "ordinary post", conversation_id: channelId },
    { ...base, body: "ordinary reply", thread_root_id: "root", broadcast_to_channel: true },
  ]);
});

test("a stale @ admission and a lead selection cannot target another owner's local agent", async () => {
  let owner = USER_OWNER;
  const h = await createControllerHarness({ builderOwner: () => owner, commandHandler: async () => ({
    status: "accepted", channel: { channel_id: OPEN_CHANNEL_ID, lead_mode: "workspace", lead_agent_principal_id: null },
  }) });
  await h.controller.selectFeed({ kind: "channel", channelId: OPEN_CHANNEL_ID });
  owner = USER_MEMBER;
  const count = h.commands.length;
  const result = await h.controller.admitChannelMembers(OPEN_CHANNEL_ID, [{ kind: "agent", id: AGENT_BUILDER }],
    { name: "Builder", isPrivate: false, isCurrent: () => true });
  assert.equal(result.ok, false);
  assert.equal((await h.controller.setChannelLead(OPEN_CHANNEL_ID, { mode: "agent", principalId: AGENT_BUILDER })).ok, false);
  await h.controller.refreshWorkspaces();
  assert.equal(h.controller.getState().workspaces[0]?.workspaceLeadAgentPrincipalId, AGENT_BUILDER);
  assert.equal(h.commands.length, count);
  assert.equal((await h.controller.setChannelLead(OPEN_CHANNEL_ID, { mode: "workspace" })).ok, true);
  assert.deepEqual(h.commands.at(-1)?.command, { kind: "set_channel_lead", channel_id: OPEN_CHANNEL_ID, lead_mode: "workspace" });
});

test("general keeps workspace mentions and leaves untagged routing to the server", async () => {
  const h = await createControllerHarness();
  await h.controller.selectFeed({ kind: "channel", channelId: GENERAL_ID });
  await h.controller.postSignal({ body: "@Builder check" });
  assert.deepEqual(h.commands.at(-1)?.command.mentions, [{ kind: "agent", id: AGENT_BUILDER }]);
  await h.controller.postSignal({ body: "check" });
  assert.deepEqual(h.commands.at(-1)?.command.mentions, []);
  assert.equal(h.reads.some((read) => read.resource === "channel_members"), false);
});

test("a server-refused tag stays refused and removing the lead leaves ordinary posts unaddressed", async () => {
  const h = await createControllerHarness({
    initialChannelMembers: { [PRIVATE_CHANNEL_ID]: [
      { channel_id: PRIVATE_CHANNEL_ID, kind: "agent", id: AGENT_BUILDER },
    ] },
    commandHandler: async ({ command }) => {
      if (command.kind === "set_channel_lead") {
        return { status: "accepted", channel: { channel_id: PRIVATE_CHANNEL_ID, lead_mode: "none" } };
      }
      if (command.kind === "post_signal" && command.body === "@Builder check") {
        throw new CloudTransportError(403, "forbidden", "Access changed");
      }
      return { status: "accepted" };
    },
  });
  await h.controller.selectFeed({ kind: "channel", channelId: PRIVATE_CHANNEL_ID });
  await h.controller.loadChannelAccess(PRIVATE_CHANNEL_ID);
  await assert.rejects(h.controller.postSignal({ body: "@Builder check" }), /Not sent to Builder/);
  const posts = () => h.commands.filter((row) => row.command.kind === "post_signal");
  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0]?.command.mentions, [{ kind: "agent", id: AGENT_BUILDER }]);
  assert.deepEqual(await h.controller.setChannelLead(PRIVATE_CHANNEL_ID, { mode: "none" }), { ok: true });
  assert.equal(await h.controller.postSignal({ body: "ordinary post" }), true);
  assert.equal(posts().length, 2);
  assert.deepEqual(posts()[1]?.command.mentions, []);
  assert.equal(posts()[1]?.command.to_agent_principal_id, null);
});

test("losing the other owner as a private reader still permits plain posts and thread replies", async () => {
  const channelId = PRIVATE_CHANNEL_ID;
  const h = await createControllerHarness({ userId: USER_MEMBER, initialChannelMembers: {
    [channelId]: [
      { channel_id: channelId, kind: "agent", id: AGENT_BUILDER },
      { channel_id: channelId, kind: "user", id: USER_MEMBER },
      { channel_id: channelId, kind: "user", id: USER_OWNER },
    ],
  } });
  await h.controller.selectFeed({ kind: "channel", channelId });
  await h.controller.loadChannelAccess(channelId);
  const count = h.commands.length;
  h.membersByChannel.set(channelId, h.membersByChannel.get(channelId)!.filter((row) => row.id !== USER_OWNER));
  for (const parentSignalId of [null, "thread"]) {
    assert.equal(await h.controller.postSignal({ body: "@Builder private draft", parentSignalId }), true);
    assert.deepEqual(h.commands.at(-1)?.command.mentions, []);
    assert.equal(h.commands.at(-1)?.command.body, "@Builder private draft");
  }
  assert.equal(h.commands.length, count + 2);
});

test("the composer and channel tools share the active roster, with fresh validation on confirmation", async () => {
  const channelId = OPEN_CHANNEL_ID;
  const h = await createControllerHarness({ initialChannelMembers: {
    [channelId]: [{ channel_id: channelId, kind: "agent", id: AGENT_REVIEWER }],
  } });
  await h.controller.selectFeed({ kind: "channel", channelId });
  const start = h.reads.length;
  const access = createChannelAccess(h.controller, h.accounts.pinContext());
  const [first, second] = await Promise.all([access.load(channelId), h.controller.loadChannelAccess(channelId)]);
  assert.equal(first[0]?.id, AGENT_REVIEWER);
  assert.deepEqual(first, second);
  const accessReads = () => h.reads.slice(start).filter((row) => row.resource === "channel_members");
  assert.deepEqual(accessReads().map((row) => row.payload?.channelId), [channelId]);
  assert.equal(h.reads.slice(start).filter((row) => row.resource === "channels").length, 1);
  const target = [{ kind: "agent" as const, id: AGENT_BUILDER }];
  const confirmation = { name: "Builder", isPrivate: false, isCurrent: () => true };
  const dropped = await access.admit(channelId, target, { ...confirmation, isCurrent: () => false });
  assert.equal(dropped.ok, false);
  assert.equal(h.commands.some((row) => row.command.kind === "channel_member_add"), false);
  const before = accessReads().length;
  assert.equal((await access.admit(channelId, target, confirmation)).ok, true);
  assert.equal(accessReads().length, before + 1);
  assert.equal(h.commands.filter((row) => row.command.kind === "channel_member_add").length, 1);
});

test("switching channels fences a late roster and returning reads current access", async () => {
  const channelId = OPEN_CHANNEL_ID;
  const gate = Promise.withResolvers<void>();
  const h = await createControllerHarness({
    beforeChannelRead: () => gate.promise,
    initialChannelMembers: { [channelId]: [{ channel_id: channelId, kind: "agent", id: AGENT_BUILDER }] },
  });
  const access = createChannelAccess(h.controller, h.accounts.pinContext());
  await h.controller.selectFeed({ kind: "channel", channelId });
  const late = access.load(channelId);
  await h.controller.selectFeed({ kind: "channel", channelId: GENERAL_ID });
  gate.resolve();
  await assert.rejects(late, /could not be verified/);
  assert.equal(h.controller.getState().channelMembersLoaded[channelId], undefined);
  await h.controller.selectFeed({ kind: "channel", channelId });
  assert.equal((await access.load(channelId))[0]?.id, AGENT_BUILDER);
  await h.controller.selectFeed({ kind: "channel", channelId: GENERAL_ID });
  assert.equal(h.controller.getState().channelMembersByChannel[channelId], undefined);
  assert.deepEqual(h.controller.getState().channels.find((row) => row.channelId === channelId)?.admittedAgentIds,
    [AGENT_BUILDER]);
  h.membersByChannel.set(channelId, []);
  await h.controller.selectFeed({ kind: "channel", channelId });
  assert.deepEqual(await access.load(channelId), []);
  assert.deepEqual(h.reads.filter((read) => read.resource === "channel_members").map((read) => read.payload?.channelId),
    [channelId, channelId, channelId]);
});
