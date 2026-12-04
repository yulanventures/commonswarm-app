import assert from "node:assert/strict";
import { test } from "node:test";
import { CloudAuthExpiredError, CloudTransportAdapter, CloudTransportError } from "../packages/cloud-transport/src/index.ts";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
  SubscriptionHandle,
  TransportCommandRequest,
  TransportReadRequest,
} from "../packages/contracts/src/index.ts";
import {
  REACTION_PICKER_EMOJIS,
  ShellAccountManager,
  ShellConnectionManager,
  WorkspaceController,
  addReactionCommand,
  applyReactionToggle,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  formatReactionActors,
  groupSignalReactionRows,
  hasViewerReacted,
  joinReactionNames,
  parseSignalReactions,
  reactionEmojiLabel,
  reactionErrorMessage,
  reactionPickerMove,
  reactionPillAriaLabel,
  removeReactionCommand,
} from "../packages/runtime/src/index.ts";
import { SIGNAL_REACTION_MAX_PER_ACTOR, SIGNAL_REACTION_SHORTCODES, normalizeReactionEmoji } from "../../src/protocol/signal-reactions.ts";

const USER_ID = "00000000-0000-4000-8000-000000000001";
const OTHER_USER_ID = "00000000-0000-4000-8000-000000000002";
const AGENT_ID = "00000000-0000-4000-8000-0000000000a1";
const WS_A = "10000000-0000-4000-8000-000000000001";
const WS_B = "10000000-0000-4000-8000-000000000002";
const CH_GENERAL = "20000000-0000-4000-8000-000000000001";
const SIG_1 = "30000000-0000-4000-8000-000000000001";
const SIG_2 = "30000000-0000-4000-8000-000000000002";
const SIG_ROOT = "30000000-0000-4000-8000-000000000010";
const SIG_REPLY = "30000000-0000-4000-8000-000000000011";

const b64 = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const ANON_JWT = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role: "anon", ref: "commonswarm" })}.sig`;

function makeGoTruePort(userId = USER_ID): GoTrueAuthPort {
  const fakeJwt = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: userId, session_id: "sess-1" })}.sig`;
  return {
    buildPkceAuthorizeUrl({ provider, state }) {
      return `https://api.commonswarm.com/auth/v1/authorize?provider=${provider}&state=${state}`;
    },
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt,
        refreshToken: "ref-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "maya@example.test", displayName: "Maya Okafor" },
      };
    },
    async verifyUser() {
      return { id: userId, email: "maya@example.test", displayName: "Maya Okafor" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt,
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: userId, email: "maya@example.test", displayName: "Maya Okafor" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

async function createControllerHarness(options: {
  readonly onRead?: (req: TransportReadRequest, pinned: PinnedAccountContext) => Promise<Record<string, unknown>>;
  readonly onCommand?: (req: TransportCommandRequest, pinned: PinnedAccountContext) => Promise<Record<string, unknown>>;
  readonly initialMessages?: readonly Record<string, unknown>[];
}) {
  const callbackUrl = "https://commonswarm.com/app/";
  const accounts = new ShellAccountManager({
    config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
    goTrue: makeGoTruePort(USER_ID),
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
    rawCallbackUrl: `${callbackUrl}?code=ok&state=${attempt.state}`,
    replaceUrl: () => {},
  });

  const commandLog: TransportCommandRequest[] = [];
  const readLog: TransportReadRequest[] = [];
  const messages = options.initialMessages ?? [
    {
      id: SIG_1,
      workspace_id: WS_A,
      from: OTHER_USER_ID,
      from_kind: "user",
      kind: "note",
      body: "Ship tonight?",
      created_at: "2026-12-01T10:00:00.000000Z",
      thread_root_id: null,
      attachments: [],
      recipients: [],
      mentions: [],
      reactions: [
        { emoji: "👀", count: 1, actors: [{ kind: "agent", id: AGENT_ID }] },
        { emoji: "👍", count: 1, actors: [{ kind: "user", id: OTHER_USER_ID }] },
      ],
    },
    {
      id: SIG_2,
      workspace_id: WS_A,
      from: USER_ID,
      from_kind: "user",
      kind: "note",
      body: "Ready when you are.",
      created_at: "2026-12-01T10:01:00.000000Z",
      thread_root_id: null,
      attachments: [],
      recipients: [],
      mentions: [],
      reactions: [],
    },
  ];

  const caps: EnvironmentCapabilities = {
    supportsCloudWorkspaces: true,
    supportsRealtimeSignals: true,
    supportsLocalWorktrees: false,
    supportsInlineDiffs: false,
    supportsTerminal: false,
    supportsAcpProviders: false,
  };
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => caps,
    async connect() {},
    async disconnect() {},
    async read<T = Record<string, unknown>>(pinned: PinnedAccountContext, req: TransportReadRequest): Promise<T> {
      readLog.push(req);
      if (options.onRead) {
        const custom = await options.onRead(req, pinned);
        if (custom !== undefined) return custom as T;
      }
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { workspace_id: WS_A, name: "Northwind", role: "owner" },
            { workspace_id: WS_B, name: "Harbor", role: "member" },
          ],
        } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: CH_GENERAL,
              channel_id: null,
              kind: "general",
              slug: "general",
              joined: true,
              archived_at: null,
              unread_count: 0,
              members: [],
            },
          ],
        } as T;
      }
      if (req.resource === "conversation_history") {
        if (req.payload?.after_id) {
          return { messages: [], has_more: false, next_before: null, next_after: null } as T;
        }
        return {
          messages: req.workspaceId === WS_A ? messages : [],
          has_more: false,
          next_before: null,
          next_after: messages.length > 0 ? { created_at: String(messages.at(-1)!.created_at), id: String(messages.at(-1)!.id) } : null,
        } as T;
      }
      if (req.resource === "members") {
        return {
          members: [
            { user_id: USER_ID, display_name: "Maya Okafor", role: "owner" },
            { user_id: OTHER_USER_ID, display_name: "Dev Raman", role: "admin" },
          ],
        } as T;
      }
      if (req.resource === "roster") {
        return {
          agents: [{ principal_id: AGENT_ID, name: "Builder", owner_user_id: USER_ID, transport: "local" }],
        } as T;
      }
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "household") return { todos: [] } as T;
      if (req.resource === "home_overview") return { viewer_user_id: USER_ID, generated_at: new Date().toISOString(), workspaces: [] } as T;
      if (req.resource === "decision_queue") return { queue: null } as T;
      if (req.resource === "waiting_todos") return { queue: null } as T;
      if (req.resource === "signal_reactions") return { reactions: [], truncated: false } as T;
      return {} as T;
    },
    async command<T = Record<string, unknown>>(pinned: PinnedAccountContext, req: TransportCommandRequest): Promise<T> {
      commandLog.push(req);
      if (options.onCommand) return (await options.onCommand(req, pinned)) as T;
      return { status: "accepted", ok: true, added: req.command.kind === "add_reaction", removed: req.command.kind === "remove_reaction" } as T;
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };

  const connection = new ShellConnectionManager({ transport });
  const controller = new WorkspaceController({ accounts, connection });
  await controller.selectWorkspace(WS_A);
  return { accounts, connection, controller, commandLog, readLog };
}

test("reaction picker emojis and exact add/remove command builders stay synchronized with protocol", () => {
  assert.deepEqual(REACTION_PICKER_EMOJIS, [...new Set(Object.values(SIGNAL_REACTION_SHORTCODES))]);
  assert.equal(REACTION_PICKER_EMOJIS.length, 12);
  for (const emoji of REACTION_PICKER_EMOJIS) {
    assert.equal(normalizeReactionEmoji(emoji), emoji);
    assert.ok(reactionEmojiLabel(emoji).length > 0 && reactionEmojiLabel(emoji) !== emoji, `missing label for ${emoji}`);
  }

  // Exact keys: kind, signal_id, emoji (no source key for human reactions)
  assert.deepEqual(addReactionCommand(SIG_1.toUpperCase(), ":+1:"), {
    kind: "add_reaction",
    signal_id: SIG_1,
    emoji: "👍",
  });
  assert.deepEqual(removeReactionCommand(SIG_1.toUpperCase(), "👀"), {
    kind: "remove_reaction",
    signal_id: SIG_1,
    emoji: "👀",
  });
  assert.throws(() => addReactionCommand("not-a-uuid", "👍"), /UUID/i);
  assert.throws(() => removeReactionCommand("not-a-uuid", "👍"), /UUID/i);
  assert.throws(() => addReactionCommand(SIG_1, "not-an-emoji"), /valid emoji/i);
  assert.throws(() => addReactionCommand(SIG_1, "👍🚀"), /valid emoji/i);
  assert.throws(() => removeReactionCommand(SIG_1, " "), /valid emoji/i);
});

test("parseSignalReactions and groupSignalReactionRows preserve server order and fail closed on malformed rows", () => {
  const parsed = parseSignalReactions([
    { emoji: "👀", count: 2, actors: [{ kind: "agent", id: AGENT_ID }, { kind: "user", id: USER_ID }, { kind: "user", id: USER_ID.toUpperCase() }] },
    { emoji: "bad", count: 3, actors: [{ kind: "user", id: USER_ID }] },
    { emoji: "🚀", count: 1, actors: [{ kind: "robot", id: "x" }] },
    null,
    { emoji: "👍", count: 1, actors: [{ kind: "user", id: OTHER_USER_ID }] },
  ]);
  assert.deepEqual(parsed, [
    { emoji: "👀", count: 2, actors: [{ kind: "agent", id: AGENT_ID }, { kind: "user", id: USER_ID }] },
    { emoji: "👍", count: 1, actors: [{ kind: "user", id: OTHER_USER_ID }] },
  ]);

  // Flat rows from swarm_read.signal_reactions ordered by microsecond timestamp + reaction_id
  const grouped = groupSignalReactionRows([
    { reaction_id: "r3", signal_id: SIG_1.toUpperCase(), kind: "user", id: USER_ID, emoji: "👍", created_at: "2026-12-01T10:00:01.000500Z" },
    { reaction_id: "r1", signal_id: SIG_1, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:00:01.000100Z" },
    { reaction_id: "r2", signal_id: SIG_1, kind: "user", id: OTHER_USER_ID, emoji: "👍", created_at: "2026-12-01T10:00:01.000200Z" },
    // Duplicate same actor + emoji ignored
    { reaction_id: "r4", signal_id: SIG_1, kind: "user", id: USER_ID.toUpperCase(), emoji: "👍", created_at: "2026-12-01T10:00:02.000000Z" },
    // Malformed rows dropped
    { reaction_id: "r5", signal_id: SIG_1, kind: "unknown", id: USER_ID, emoji: "🚀", created_at: "2026-12-01T10:00:03.000000Z" },
    { reaction_id: "r6", signal_id: SIG_1, kind: "user", id: USER_ID, emoji: "plain", created_at: "2026-12-01T10:00:03.000000Z" },
    { reaction_id: "r7", signal_id: SIG_1, kind: "user", id: USER_ID, emoji: "🚀", created_at: "not-a-date" },
  ]);
  assert.deepEqual(grouped.get(SIG_1), [
    { emoji: "👀", count: 1, actors: [{ kind: "agent", id: AGENT_ID }] },
    { emoji: "👍", count: 2, actors: [{ kind: "user", id: OTHER_USER_ID }, { kind: "user", id: USER_ID }] },
  ]);
});

test("applyReactionToggle, actor summaries, aria labels, and picker keyboard navigation", () => {
  const initial = [{ emoji: "👍", count: 1, actors: [{ kind: "user" as const, id: OTHER_USER_ID }] }];
  const addedExisting = applyReactionToggle(initial, { emoji: "👍", viewerUserId: USER_ID, mode: "add" });
  assert.equal(addedExisting[0]!.count, 2);
  assert.equal(hasViewerReacted(addedExisting[0]!, USER_ID), true);

  // Repeat add is idempotent
  assert.deepEqual(applyReactionToggle(addedExisting, { emoji: "👍", viewerUserId: USER_ID, mode: "add" }), addedExisting);

  // Add second emoji independently
  const addedSecond = applyReactionToggle(addedExisting, { emoji: "🚀", viewerUserId: USER_ID, mode: "add" });
  assert.deepEqual(addedSecond.map((g) => [g.emoji, g.count]), [["👍", 2], ["🚀", 1]]);

  // Removing last actor drops the emoji group; removing one of two keeps the group
  const removedSecond = applyReactionToggle(addedSecond, { emoji: "🚀", viewerUserId: USER_ID, mode: "remove" });
  assert.deepEqual(removedSecond.map((g) => g.emoji), ["👍"]);
  const removedFirst = applyReactionToggle(removedSecond, { emoji: "👍", viewerUserId: USER_ID, mode: "remove" });
  assert.deepEqual(removedFirst, initial);

  // Actor formatting puts "you" first and caps long lists cleanly
  const names = formatReactionActors(addedExisting[0]!, USER_ID, (actor) => (actor.id === OTHER_USER_ID ? "Dev Raman" : "Agent"));
  assert.equal(names, "you and Dev Raman");
  assert.equal(reactionPillAriaLabel(addedExisting[0]!, names, true), "👍 2, you and Dev Raman; remove yours");
  assert.equal(reactionPillAriaLabel(initial[0]!, "Dev Raman", false), "👍 1, Dev Raman; add yours");
  assert.equal(joinReactionNames(["you", "A", "B", "C", "D", "E", "F"], 5), "you, A, B, C, D and 2 others");

  // Error copy maps server limits and missing messages cleanly
  assert.equal(
    reactionErrorMessage(new CloudTransportError(409, "reaction_limit_reached", "msg", "Server limit sentence")),
    "Server limit sentence",
  );
  assert.match(
    reactionErrorMessage(new CloudTransportError(409, "reaction_limit_reached", "msg", null)),
    new RegExp(String(SIGNAL_REACTION_MAX_PER_ACTOR)),
  );
  assert.equal(
    reactionErrorMessage(new CloudTransportError(404, "signal_not_found", "msg")),
    "That message is no longer available.",
  );

  // Grid keyboard moves across 6 columns (desktop) and 4 columns (coarse pointer)
  assert.equal(reactionPickerMove("ArrowRight", 11, 12, 6), 0);
  assert.equal(reactionPickerMove("ArrowLeft", 0, 12, 6), 11);
  assert.equal(reactionPickerMove("ArrowDown", 1, 12, 6), 7);
  assert.equal(reactionPickerMove("ArrowUp", 7, 12, 6), 1);
  assert.equal(reactionPickerMove("ArrowDown", 2, 12, 4), 6);
  assert.equal(reactionPickerMove("Home", 8, 12, 6), 0);
  assert.equal(reactionPickerMove("End", 2, 12, 6), 11);
  assert.equal(reactionPickerMove("Enter", 2, 12, 6), null);
});

test("CloudTransportAdapter signal_reactions validates UUIDs, batches at 50, paginates, and enforces context pinning", async () => {
  const requests: URL[] = [];
  let current = true;
  const pinned: PinnedAccountContext = {
    userId: USER_ID,
    loginId: "login-1",
    workspaceId: WS_A,
    viewGeneration: 1,
    isCurrent: (ws) => current && (ws === undefined || ws === WS_A),
  };

  const makeAdapter = (responder: (url: URL, init?: RequestInit) => Response | Promise<Response>) =>
    new CloudTransportAdapter({
      config: { apiUrl: "https://api.commonswarm.com", anonKey: ANON_JWT },
      getAccessToken: async () => "token",
      fetcher: (async (url: URL | string, init?: RequestInit) => {
        const parsed = new URL(String(url));
        requests.push(parsed);
        return responder(parsed, init);
      }) as typeof fetch,
    });

  // 1. Filters out injection/non-UUID strings and batches >50 ids
  const adapter = makeAdapter((url, init) => {
    assert.equal(url.pathname, "/rest/v1/signal_reactions");
    assert.equal((init?.headers as Record<string, string>)["accept-profile"], "swarm_read");
    assert.equal(url.searchParams.get("workspace_id"), `eq.${WS_A}`);
    assert.equal(url.searchParams.get("order"), "created_at.asc,reaction_id.asc");
    return Response.json([{ reaction_id: "r1", signal_id: SIG_1, kind: "user", id: USER_ID, emoji: "👍", created_at: "2026-12-01T10:00:00Z" }]);
  });
  const ids = [
    SIG_1.toUpperCase(),
    "invalid),workspace_id=neq.0",
    ...Array.from({ length: 52 }, (_, i) => `40000000-0000-4000-8000-${String(i + 1).padStart(12, "0")}`),
  ];
  const res = await adapter.read<{ reactions: unknown[]; truncated: boolean }>(pinned, {
    resource: "signal_reactions",
    workspaceId: WS_A,
    payload: { signalIds: ids },
  });
  assert.equal(requests.length, 2, "53 valid UUIDs split into 2 batches of 50 + 3");
  assert.equal(requests[0]!.searchParams.get("signal_id")!.includes("invalid"), false);
  assert.equal(res.truncated, false);
  assert.equal(res.reactions.length, 2);

  // 2. Paginates within a batch when a page hits the 500-row cap
  const pageOffsets: string[] = [];
  const pagedAdapter = makeAdapter((url) => {
    const offset = url.searchParams.get("offset") ?? "0";
    pageOffsets.push(offset);
    if (offset === "0") {
      return Response.json(Array.from({ length: 500 }, (_, i) => ({ reaction_id: `r${i}`, signal_id: SIG_1, kind: "user", id: USER_ID, emoji: "👍", created_at: "2026-12-01T10:00:00Z" })));
    }
    return Response.json([{ reaction_id: "r500", signal_id: SIG_1, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:00:01Z" }]);
  });
  const paged = await pagedAdapter.read<{ reactions: unknown[]; truncated: boolean }>(pinned, {
    resource: "signal_reactions",
    workspaceId: WS_A,
    payload: { signalIds: [SIG_1] },
  });
  assert.deepEqual(pageOffsets, ["0", "500"]);
  assert.equal(paged.reactions.length, 501);
  assert.equal(paged.truncated, false);

  // 3. Rejects non-array malformed responses and 401 auth errors
  const malformedAdapter = makeAdapter(() => Response.json({ not: "a list" }));
  await assert.rejects(
    () => malformedAdapter.read(pinned, { resource: "signal_reactions", workspaceId: WS_A, payload: { signalIds: [SIG_1] } }),
    (error: unknown) => error instanceof CloudTransportError && error.code === "malformed_response",
  );

  const authAdapter = makeAdapter(() => Response.json({ message: "JWT expired" }, { status: 401 }));
  await assert.rejects(
    () => authAdapter.read(pinned, { resource: "signal_reactions", workspaceId: WS_A, payload: { signalIds: [SIG_1] } }),
    (error: unknown) => error instanceof CloudAuthExpiredError,
  );

  // 4. Context change during read throws 409 stale_context
  const staleAdapter = makeAdapter(async () => {
    current = false;
    return Response.json([]);
  });
  await assert.rejects(
    () => staleAdapter.read(pinned, { resource: "signal_reactions", workspaceId: WS_A, payload: { signalIds: [SIG_1] } }),
    (error: unknown) => error instanceof CloudTransportError && error.code === "stale_context",
  );
});

test("WorkspaceController.toggleReaction supports optimistic add/remove, concurrent multi-emoji isolation, dedupe, and rollback on server refusal", async () => {
  const resolvers = new Map<string, { resolve: (v: Record<string, unknown>) => void; reject: (e: unknown) => void }>();
  const { controller, commandLog } = await createControllerHarness({
    onCommand: (req) =>
      new Promise((resolve, reject) => {
        const key = `${String(req.command.kind)}:${String(req.command.emoji)}`;
        resolvers.set(key, { resolve, reject });
      }),
  });

  // Start concurrent adds for 👍 and 🚀 on SIG_1
  const pThumbs = controller.toggleReaction(SIG_1, "👍");
  const pRocket = controller.toggleReaction(SIG_1, "🚀");
  // Duplicate in-flight click on 👍 is deduped without sending a second command
  const dup = await controller.toggleReaction(SIG_1, "👍");
  assert.deepEqual(dup, { ok: true, changed: false, pending: true });
  assert.equal(commandLog.length, 2);
  assert.deepEqual(commandLog[0]!.command, { kind: "add_reaction", signal_id: SIG_1, emoji: "👍" });
  assert.deepEqual(commandLog[1]!.command, { kind: "add_reaction", signal_id: SIG_1, emoji: "🚀" });

  // Optimistic state shows both immediately
  const optimistic = controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!;
  assert.deepEqual(optimistic.map((g) => [g.emoji, g.count]), [["👀", 1], ["👍", 2], ["🚀", 1]]);

  // Reject 🚀 with 409 reaction_limit_reached while accepting 👍
  resolvers.get("add_reaction:🚀")!.reject(
    new CloudTransportError(409, "reaction_limit_reached", "limit", "You already have 64 reactions on this message. Remove one to add another."),
  );
  resolvers.get("add_reaction:👍")!.resolve({ status: "accepted", ok: true, added: true });

  const [rThumbs, rRocket] = await Promise.all([pThumbs, pRocket]);
  assert.deepEqual(rThumbs, { ok: true, changed: true });
  assert.equal(rRocket.ok, false);
  assert.match((rRocket as { ok: false; message: string }).message, /64 reactions/);

  // Only 🚀 rolled back; 👍 stays committed!
  const after = controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!;
  assert.deepEqual(after.map((g) => [g.emoji, g.count]), [["👀", 1], ["👍", 2]]);

  // Toggling 👍 again sends remove_reaction and removes viewer's reaction cleanly
  const pRemove = controller.toggleReaction(SIG_1, "👍");
  assert.deepEqual(commandLog[2]!.command, { kind: "remove_reaction", signal_id: SIG_1, emoji: "👍" });
  resolvers.get("remove_reaction:👍")!.resolve({ status: "accepted", ok: true, removed: true });
  assert.deepEqual(await pRemove, { ok: true, changed: true });
  assert.deepEqual(controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!.map((g) => [g.emoji, g.count]), [
    ["👀", 1],
    ["👍", 1],
  ]);
});

test("WorkspaceController fences stale reaction polls, overlays pending toggles, preserves truncated/older pages, and fences workspace switches", async () => {
  let resolvePoll: ((v: Record<string, unknown>) => void) | null = null;
  let resolveToggle: ((v: Record<string, unknown>) => void) | null = null;
  let pollMode: "hold" | "live" | "truncated" = "hold";

  const { controller, readLog } = await createControllerHarness({
    onRead: async (req) => {
      if (req.resource !== "signal_reactions") return undefined as unknown as Record<string, unknown>;
      if (pollMode === "hold") {
        return await new Promise((resolve) => {
          resolvePoll = resolve;
        });
      }
      if (pollMode === "truncated") {
        // Only SIG_2 returned under truncated: true -> SIG_1 must NOT be wiped
        return {
          reactions: [{ reaction_id: "rt1", signal_id: SIG_2, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:02:00Z" }],
          truncated: true,
        };
      }
      // Live poll brings an agent 👀 on SIG_2 and omits viewer's still-pending 🔥 on SIG_1
      return {
        reactions: [
          { reaction_id: "r1", signal_id: SIG_1, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:00:01Z" },
          { reaction_id: "r2", signal_id: SIG_1, kind: "user", id: OTHER_USER_ID, emoji: "👍", created_at: "2026-12-01T10:00:02Z" },
          { reaction_id: "r3", signal_id: SIG_2, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:01:05Z" },
        ],
        truncated: false,
      };
    },
    onCommand: async () =>
      await new Promise((resolve) => {
        resolveToggle = resolve;
      }),
  });

  // 1. A slow poll started BEFORE toggleReaction must NOT overwrite the reaction after toggle settles
  const stalePoll = controller.refreshActiveFeed();
  // Wait a microtask for readNewerSignals -> refreshActiveReactions to enter onRead
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(resolvePoll !== null, "refreshActiveReactions started");

  const toggleFire = controller.toggleReaction(SIG_1, "🔥");
  resolveToggle!({ status: "accepted", ok: true, added: true });
  await toggleFire;
  assert.equal(controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!.some((g) => g.emoji === "🔥"), true);

  // Now the pre-mutation poll resolves WITHOUT 🔥 -> reactionMutationSeq drops it!
  resolvePoll!({
    reactions: [{ reaction_id: "r1", signal_id: SIG_1, kind: "agent", id: AGENT_ID, emoji: "👀", created_at: "2026-12-01T10:00:01Z" }],
    truncated: false,
  });
  await stalePoll;
  assert.equal(
    controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!.some((g) => g.emoji === "🔥"),
    true,
    "stale pre-mutation poll did not erase committed reaction",
  );

  // 2. A live poll running WHILE a toggle is in flight overlays the pending toggle AND merges new remote reactions
  pollMode = "live";
  const toggleRocket = controller.toggleReaction(SIG_1, "🚀");
  await controller.refreshActiveFeed();
  const sig1During = controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!;
  const sig2During = controller.getState().signals.find((s) => s.id === SIG_2)!.reactions!;
  assert.equal(sig1During.some((g) => g.emoji === "🚀"), true, "pending toggle overlaid on live poll");
  assert.deepEqual(sig2During, [{ emoji: "👀", count: 1, actors: [{ kind: "agent", id: AGENT_ID }] }], "remote agent 👀 merged");
  resolveToggle!({ status: "accepted", ok: true, added: true });
  await toggleRocket;

  // 3. Truncated signal_reactions poll never wipes omitted signals
  pollMode = "truncated";
  await controller.refreshActiveFeed();
  assert.equal(controller.getState().signals.find((s) => s.id === SIG_1)!.reactions!.length > 0, true);

  // 4. Switching workspace while a reaction command is in flight fences state cleanly
  const inFlightBeforeSwitch = controller.toggleReaction(SIG_1, "🎉");
  await controller.selectWorkspace(WS_B);
  resolveToggle!({ status: "accepted", ok: true, added: true });
  const switchRes = await inFlightBeforeSwitch;
  assert.deepEqual(switchRes, { ok: false, message: "Context changed." });
  assert.equal(controller.getState().activeWorkspaceId, WS_B);
  assert.equal(controller.getState().signals.length, 0);

  // Verify signal_reactions reads carried the active thread root & replies when open
  assert.ok(readLog.some((r) => r.resource === "signal_reactions"));
});

test("WorkspaceController refreshes reactions for an open thread even when its root is older than the newest 50 signals", async () => {
  const olderBatch = [
    {
      id: SIG_ROOT,
      workspace_id: WS_A,
      from: OTHER_USER_ID,
      from_kind: "user",
      kind: "note",
      body: "Old thread root",
      created_at: "2026-12-01T08:00:00.000000Z",
      thread_root_id: null,
      attachments: [],
      recipients: [],
      mentions: [],
      reactions: [],
    },
    {
      id: SIG_REPLY,
      workspace_id: WS_A,
      from: AGENT_ID,
      from_kind: "agent",
      kind: "note",
      body: "Old thread reply",
      created_at: "2026-12-01T08:01:00.000000Z",
      thread_root_id: SIG_ROOT,
      attachments: [],
      recipients: [],
      mentions: [],
      reactions: [],
    },
    ...Array.from({ length: 55 }, (_, i) => ({
      id: `50000000-0000-4000-8000-${String(i + 1).padStart(12, "0")}`,
      workspace_id: WS_A,
      from: OTHER_USER_ID,
      from_kind: "user",
      kind: "note",
      body: `msg ${i}`,
      created_at: new Date(Date.UTC(2026, 11, 1, 9, i)).toISOString(),
      thread_root_id: null,
      attachments: [],
      recipients: [],
      mentions: [],
      reactions: [],
    })),
  ];
  let queriedIds: string[] = [];
  const { controller } = await createControllerHarness({
    initialMessages: olderBatch,
    onRead: async (req) => {
      if (req.resource !== "signal_reactions") return undefined as unknown as Record<string, unknown>;
      queriedIds = (req.payload?.signalIds as string[]) ?? [];
      return {
        reactions: [
          { reaction_id: "tr1", signal_id: SIG_ROOT, kind: "user", id: OTHER_USER_ID, emoji: "🎉", created_at: "2026-12-01T10:10:00Z" },
          { reaction_id: "tr2", signal_id: SIG_REPLY, kind: "agent", id: AGENT_ID, emoji: "✅", created_at: "2026-12-01T10:11:00Z" },
        ],
        truncated: false,
      };
    },
  });

  controller.setActiveThreadRoot(SIG_ROOT);
  await controller.refreshActiveFeed();

  assert.ok(queriedIds.includes(SIG_ROOT), "open thread root included in reaction refresh");
  assert.ok(queriedIds.includes(SIG_REPLY), "open thread reply included in reaction refresh");
  assert.equal(controller.getState().signals.find((s) => s.id === SIG_ROOT)!.reactions![0]!.emoji, "🎉");
  assert.equal(controller.getState().signals.find((s) => s.id === SIG_REPLY)!.reactions![0]!.emoji, "✅");
});

test("WorkspaceController.toggleReaction routes 401 CloudAuthExpiredError into authRecoveryRequired and rolls back", async () => {
  const { controller } = await createControllerHarness({
    onCommand: async () => {
      throw new CloudAuthExpiredError("session expired");
    },
  });

  const result = await controller.toggleReaction(SIG_2, "🚀");
  assert.equal(result.ok, false);
  assert.equal(controller.getState().authRecoveryRequired, true);
  assert.equal(controller.getState().signals.find((s) => s.id === SIG_2)!.reactions, undefined);
});
