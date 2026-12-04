import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  shellViewStateStorageKey,
  type AgentSeatRecord,
  type ChannelRecord,
  type ConversationRecord,
  type ShellAccountRecord,
  type WorkspaceSummary,
} from "../packages/contracts/src/index.ts";
import {
  EMPTY_SCOPED_WORKSPACE_OVERLAY,
  LastViewStore,
  VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT,
  buildPersistableWorkspaceView,
  readScopedWorkspaceOverlay,
  resolveInitialWorkspaceId,
  resolveNextCommittedOverlay,
  resolveRestoredChannelPaneTab,
  resolveRestoredDirectAgentId,
  resolveRestoredFeed,
  workspaceViewContextKey,
  type DraftOwnershipCoordinator,
  type DraftStoragePort,
  type LockedLoginErasureHook,
  type PendingWorkspaceOverlayRestore,
  type PersistedWorkspaceViewPatch,
  type ScopedWorkspaceOverlay,
} from "../packages/runtime/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function createMockStorage(): DraftStoragePort & { readonly data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (key) => (data.has(key) ? data.get(key)! : null),
    setItem: (key, value) => {
      data.set(key, value);
    },
    removeItem: (key) => {
      data.delete(key);
    },
    keys: () => [...data.keys()],
  };
}

function makeAccount(loginId: string, userId: string): ShellAccountRecord {
  return {
    loginId,
    userId,
    email: `${loginId}@example.test`,
    displayName: loginId,
    provider: "github",
    signInMethod: "oauth",
    signedInAt: "2026-12-03T18:00:00.000Z",
    sessionExpiresAt: "2026-12-04T18:00:00.000Z",
  };
}

function createMockOwnership(initial: readonly ShellAccountRecord[]): DraftOwnershipCoordinator & {
  signOut(loginId: string): void;
  signOutAll(): void;
  switchActive(loginId: string): void;
} {
  let accounts = [...initial];
  let activeLoginId = initial[0]?.loginId ?? null;
  const changeListeners = new Set<() => void>();
  const erasureHooks = new Set<LockedLoginErasureHook>();

  return {
    hasDurableOwnership: (loginId) => accounts.some((a) => a.loginId === loginId),
    withOwnedLoginLock: async (loginId, fn) => {
      const owned = accounts.some((a) => a.loginId === loginId);
      return fn(owned);
    },
    onLockedLoginErasure: (hook) => {
      erasureHooks.add(hook);
      return () => erasureHooks.delete(hook);
    },
    getAccounts: () => accounts,
    getActiveAccount: () => accounts.find((a) => a.loginId === activeLoginId) ?? null,
    onChange: (listener) => {
      changeListeners.add(listener);
      return () => changeListeners.delete(listener);
    },
    signOut: (loginId) => {
      accounts = accounts.filter((a) => a.loginId !== loginId);
      if (activeLoginId === loginId) activeLoginId = accounts[0]?.loginId ?? null;
      for (const hook of erasureHooks) hook([loginId], { all: false });
      for (const listener of changeListeners) listener();
    },
    signOutAll: () => {
      const ids = accounts.map((a) => a.loginId);
      accounts = [];
      activeLoginId = null;
      for (const hook of erasureHooks) hook(ids, { all: true });
      for (const listener of changeListeners) listener();
    },
    switchActive: (loginId) => {
      activeLoginId = loginId;
      for (const listener of changeListeners) listener();
    },
  };
}

test("LastViewStore persists workspace and view per account across reload with zero cross-account bleed", async () => {
  const storage = createMockStorage();
  const alice = makeAccount("login-alice", "u-alice");
  const bob = makeAccount("login-bob", "u-bob");
  const ownership = createMockOwnership([alice, bob]);
  const originHash = "origin123";

  const store = new LastViewStore({ originHash, storage, accounts: ownership });
  store.rememberWorkspaceView(alice.loginId, "ws-2", {
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-billing" },
    directAgentId: null,
    channelPaneTab: "waiting",
  });
  store.rememberWorkspaceView(bob.loginId, "ws-1", {
    section: "todos",
    activeFeed: { kind: "conversation", conversationId: "dm-1" },
    directAgentId: null,
    channelPaneTab: null,
  });
  await store.flush();

  assert.ok(storage.data.has(shellViewStateStorageKey(originHash, alice.loginId)));
  assert.ok(storage.data.has(shellViewStateStorageKey(originHash, bob.loginId)));

  // Simulate full browser reload with a brand-new LastViewStore reading the same storage.
  const reloaded = new LastViewStore({ originHash, storage, accounts: ownership });
  const aliceAccount = reloaded.getAccountView(alice.loginId);
  assert.equal(aliceAccount?.lastWorkspaceId, "ws-2");
  const aliceWs = reloaded.getWorkspaceView(alice.loginId, "ws-2");
  assert.deepEqual(aliceWs?.activeFeed, { kind: "channel", channelId: "ch-billing" });
  assert.equal(aliceWs?.section, "channels");
  assert.equal(aliceWs?.channelPaneTab, "waiting");

  const bobAccount = reloaded.getAccountView(bob.loginId);
  assert.equal(bobAccount?.lastWorkspaceId, "ws-1");
  const bobWs = reloaded.getWorkspaceView(bob.loginId, "ws-1");
  assert.equal(bobWs?.section, "todos");
  assert.deepEqual(bobWs?.activeFeed, { kind: "conversation", conversationId: "dm-1" });
});

test("LastViewStore erases durable state inside sign-out lock, fails closed without ownership, and sweeps orphans", async () => {
  const storage = createMockStorage();
  const alice = makeAccount("login-alice", "u-alice");
  const bob = makeAccount("login-bob", "u-bob");
  const ownership = createMockOwnership([alice, bob]);
  const originHash = "origin456";

  // Pre-seed an orphan bucket from a previously removed account.
  const orphanKey = shellViewStateStorageKey(originHash, "login-orphan");
  storage.setItem(orphanKey, JSON.stringify({ v: 1, w: "ws-old", ws: [] }));

  const store = new LastViewStore({ originHash, storage, accounts: ownership });
  // Binding immediately sweeps orphans.
  assert.equal(storage.data.has(orphanKey), false);

  store.rememberWorkspaceView(alice.loginId, "ws-2", { section: "brain" });
  store.rememberWorkspaceView(bob.loginId, "ws-1", { section: "files" });
  await store.flush();

  // Sign out Alice: Alice's key is erased synchronously, Bob's survives.
  ownership.signOut(alice.loginId);
  assert.equal(storage.data.has(shellViewStateStorageKey(originHash, alice.loginId)), false);
  assert.equal(store.getAccountView(alice.loginId), null);
  assert.equal(storage.data.has(shellViewStateStorageKey(originHash, bob.loginId)), true);

  // Stale write for signed-out Alice must be refused and never recreate her key.
  store.rememberWorkspaceView(alice.loginId, "ws-2", { section: "channels" });
  await store.flush();
  assert.equal(storage.data.has(shellViewStateStorageKey(originHash, alice.loginId)), false);

  // Sign out all: sweeps Bob too.
  ownership.signOutAll();
  assert.equal(storage.data.size, 0);

  // Without an ownership coordinator, LastViewStore fails closed to memory-only (never writes storage).
  const memOnly = new LastViewStore({ originHash, storage, accounts: null });
  memOnly.rememberWorkspaceView("login-unowned", "ws-1", { section: "settings" });
  await memOnly.flush();
  assert.equal(storage.data.size, 0);
  assert.equal(memOnly.getAccountView("login-unowned")?.lastWorkspaceId, "ws-1");
});

test("LastViewStore rejects corrupted payloads, strips invalid enum values, and caps LRU workspaces", async () => {
  const storage = createMockStorage();
  const alice = makeAccount("login-alice", "u-alice");
  const ownership = createMockOwnership([alice]);
  const originHash = "origin789";
  const key = shellViewStateStorageKey(originHash, alice.loginId);

  storage.setItem(key, "{not valid json");
  const store = new LastViewStore({ originHash, storage, accounts: ownership });
  assert.equal(store.getAccountView(alice.loginId), null);

  storage.setItem(
    key,
    JSON.stringify({
      v: 1,
      w: "ws-1",
      ws: [
        {
          w: "ws-1",
          s: "__proto__",
          f: { k: "channel", id: "ch-\u0000bad" },
          a: "ag-1",
          p: "evil-tab",
          u: 100,
        },
      ],
    }),
  );
  const parsed = store.getWorkspaceView(alice.loginId, "ws-1");
  assert.equal(parsed?.section, "channels");
  assert.equal(parsed?.activeFeed, null);
  assert.equal(parsed?.directAgentId, "ag-1");
  assert.equal(parsed?.channelPaneTab, null);

  // LRU cap
  let t = 1000;
  const cappedStore = new LastViewStore({ originHash, storage, accounts: ownership, now: () => (t += 10) });
  for (let i = 0; i < VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT + 8; i += 1) {
    cappedStore.rememberWorkspaceView(alice.loginId, `ws-${i}`, { section: "channels" });
  }
  await cappedStore.flush();
  const finalState = cappedStore.getAccountView(alice.loginId);
  assert.equal(finalState?.byWorkspace.length, VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT);
  assert.equal(finalState?.lastWorkspaceId, `ws-${VIEW_STATE_MAX_WORKSPACES_PER_ACCOUNT + 7}`);
});

test("Pure restore resolvers prefer remembered workspace/feed/pane/agent and fall back safely when revoked", () => {
  const workspaces: WorkspaceSummary[] = [
    { workspaceId: "ws-arch", name: "Old", archivedAt: "2026-10-01T00:00:00Z", role: "member", unreadCount: 0, waitingCount: 0 },
    { workspaceId: "ws-1", name: "Alpha", archivedAt: null, role: "owner", unreadCount: 0, waitingCount: 0 },
    { workspaceId: "ws-2", name: "Beta", archivedAt: null, role: "owner", unreadCount: 0, waitingCount: 0 },
  ];
  assert.equal(resolveInitialWorkspaceId(workspaces, "WS-2"), "ws-2");
  assert.equal(resolveInitialWorkspaceId(workspaces, "ws-revoked"), "ws-1");
  assert.equal(resolveInitialWorkspaceId([], "ws-1"), null);

  const general: ChannelRecord = {
    channelId: "ch-gen",
    slug: "general",
    name: "general",
    conversationId: "conv-gen",
    isGeneral: true,
    isPrivate: false,
    archivedAt: null,
    unreadCount: 0,
  };
  const billing: ChannelRecord = {
    channelId: "ch-billing",
    slug: "billing",
    name: "billing",
    conversationId: "conv-billing",
    isGeneral: false,
    isPrivate: false,
    archivedAt: null,
    unreadCount: 0,
  };
  const dm: ConversationRecord = {
    conversationId: "dm-dev",
    kind: "dm",
    title: "Dev",
    peerAgentId: null,
    unreadCount: 0,
  };

  assert.deepEqual(
    resolveRestoredFeed([general, billing], [dm], { kind: "channel", channelId: "CH-BILLING" }),
    { kind: "channel", channelId: "ch-billing" },
  );
  assert.deepEqual(
    resolveRestoredFeed([general, billing], [dm], { kind: "conversation", conversationId: "dm-dev" }),
    { kind: "conversation", conversationId: "dm-dev" },
  );
  assert.deepEqual(
    resolveRestoredFeed([general, billing], [dm], { kind: "channel", channelId: "ch-deleted" }),
    { kind: "channel", channelId: "ch-gen" },
  );

  assert.equal(resolveRestoredChannelPaneTab(general, "waiting"), "waiting");
  assert.equal(resolveRestoredChannelPaneTab(general, "access"), null);
  assert.equal(resolveRestoredChannelPaneTab(billing, "access"), "access");

  const roster: AgentSeatRecord[] = [
    { principalId: "a-builder", name: "Builder", ownerUserId: "u-1", transport: "local", model: null },
  ];
  assert.equal(resolveRestoredDirectAgentId(roster, "A-BUILDER"), "a-builder");
  assert.equal(resolveRestoredDirectAgentId(roster, "a-removed"), null);
});

test("Same-commit account & workspace switch defers persistence until destination overlay commits", async () => {
  const storage = createMockStorage();
  const alice = makeAccount("login-alice", "u-alice");
  const bob = makeAccount("login-bob", "u-bob");
  const ownership = createMockOwnership([alice, bob]);
  const store = new LastViewStore({ originHash: "origin-commit-test", storage, accounts: ownership });

  // Seed Bob's saved destination view in ws-bob before switching from Alice's ws-alice.
  store.rememberWorkspaceView(bob.loginId, "ws-bob", {
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-bob" },
    directAgentId: null,
    channelPaneTab: "waiting",
  });
  await store.flush();

  const recordedWrites: Array<{
    readonly loginId: string;
    readonly workspaceId: string;
    readonly patch: PersistedWorkspaceViewPatch;
  }> = [];
  const origRemember = store.rememberWorkspaceView.bind(store);
  store.rememberWorkspaceView = (loginId, workspaceId, patch) => {
    recordedWrites.push({ loginId, workspaceId, patch });
    origRemember(loginId, workspaceId, patch);
  };

  const bobChannel: ChannelRecord = {
    channelId: "ch-bob",
    slug: "ops",
    name: "ops",
    conversationId: "conv-bob",
    isGeneral: false,
    isPrivate: false,
    archivedAt: null,
    unreadCount: 0,
  };
  const freshChannel: ChannelRecord = {
    channelId: "ch-fresh",
    slug: "general",
    name: "general",
    conversationId: "conv-fresh",
    isGeneral: true,
    isPrivate: false,
    archivedAt: null,
    unreadCount: 0,
  };
  const bobRoster: AgentSeatRecord[] = [
    { principalId: "agent-bob", name: "BobBot", ownerUserId: "u-bob", transport: "local", model: null },
  ];

  // Simulates React commit order in App.tsx: within a single commit, both effects see the SAME
  // render snapshot of `overlayState`, while `pendingRestoreRef.current` is mutated synchronously
  // by the restore/commit effect before the persistence effect executes.
  let committedOverlay: ScopedWorkspaceOverlay = {
    contextKey: workspaceViewContextKey(alice.loginId, "ws-alice"),
    directAgentId: "agent-alice-old",
    channelPaneTab: "files",
  };
  let pendingRestore: PendingWorkspaceOverlayRestore | null = {
    contextKey: workspaceViewContextKey(bob.loginId, "ws-bob")!,
    directAgentId: null,
    channelPaneTab: "waiting",
  };

  const runCommit = (renderInput: {
    readonly loginId: string;
    readonly workspaceId: string;
    readonly listsLoaded: boolean;
    readonly section: "channels" | "brain";
    readonly activeFeed: { readonly kind: "channel"; readonly channelId: string };
    readonly channels: readonly ChannelRecord[];
    readonly roster: readonly AgentSeatRecord[];
  }) => {
    const renderOverlay = committedOverlay;
    const activeContextKey = workspaceViewContextKey(renderInput.loginId, renderInput.workspaceId);
    const derived = readScopedWorkspaceOverlay(renderOverlay, activeContextKey);

    let queuedOverlay: ScopedWorkspaceOverlay | null = null;

    // Effect 1: resolveNextCommittedOverlay (runs first, mutates pendingRestore ref, queues setState).
    const plan = resolveNextCommittedOverlay({
      activeContextKey,
      listsLoaded: renderInput.listsLoaded,
      currentOverlay: renderOverlay,
      pendingRestore,
      section: renderInput.section,
      activeFeed: renderInput.activeFeed,
      roster: renderInput.roster,
      channels: renderInput.channels,
    });
    if (plan) {
      if (plan.consumePendingRestore) {
        pendingRestore = null;
      }
      queuedOverlay = plan.nextOverlay;
    }

    // Effect 2: persistence effect (runs in the SAME commit after pendingRestore was cleared,
    // still reading `renderOverlay` from the commit closure).
    const patch = buildPersistableWorkspaceView({
      loginId: renderInput.loginId,
      workspaceId: renderInput.workspaceId,
      listsLoaded: renderInput.listsLoaded,
      overlay: renderOverlay,
      pendingRestoreContextKey: pendingRestore?.contextKey ?? null,
      section: renderInput.section,
      activeFeed: renderInput.activeFeed,
    });
    if (patch) {
      store.rememberWorkspaceView(renderInput.loginId, renderInput.workspaceId, patch);
    }

    if (queuedOverlay) {
      committedOverlay = queuedOverlay;
    }
    return derived;
  };

  // Commit 1 after switching from (login-alice, ws-alice) -> (login-bob, ws-bob):
  // Outgoing overlay must NOT bleed into derived render values or queue a stale write.
  const commit1Derived = runCommit({
    loginId: bob.loginId,
    workspaceId: "ws-bob",
    listsLoaded: true,
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-bob" },
    channels: [bobChannel],
    roster: bobRoster,
  });
  assert.equal(commit1Derived.committed, false);
  assert.equal(commit1Derived.directAgentId, null);
  assert.equal(commit1Derived.channelPaneTab, null);
  assert.equal(pendingRestore, null);
  assert.equal(recordedWrites.length, 0, "must queue ZERO writes during the restore commit");
  // Even if interrupted right here, Bob's stored view remains untouched.
  assert.equal(store.getWorkspaceView(bob.loginId, "ws-bob")?.channelPaneTab, "waiting");

  // Commit 2: React commits the restored destination overlay; first write carries ONLY destination values.
  const commit2Derived = runCommit({
    loginId: bob.loginId,
    workspaceId: "ws-bob",
    listsLoaded: true,
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-bob" },
    channels: [bobChannel],
    roster: bobRoster,
  });
  assert.equal(commit2Derived.committed, true);
  assert.equal(commit2Derived.directAgentId, null);
  assert.equal(commit2Derived.channelPaneTab, "waiting");
  assert.equal(recordedWrites.length, 1);
  assert.equal(recordedWrites[0]!.loginId, bob.loginId);
  assert.equal(recordedWrites[0]!.workspaceId, "ws-bob");
  assert.deepEqual(recordedWrites[0]!.patch, {
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-bob" },
    directAgentId: null,
    channelPaneTab: "waiting",
  });

  // Now switch from (login-bob, ws-bob, channelPaneTab: "waiting") -> (login-bob, ws-fresh) with NO saved view.
  pendingRestore = null;
  runCommit({
    loginId: bob.loginId,
    workspaceId: "ws-fresh",
    listsLoaded: true,
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-fresh" },
    channels: [freshChannel],
    roster: [],
  });
  assert.equal(recordedWrites.length, 1, "must queue ZERO writes before reset overlay commits for ws-fresh");

  runCommit({
    loginId: bob.loginId,
    workspaceId: "ws-fresh",
    listsLoaded: true,
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-fresh" },
    channels: [freshChannel],
    roster: [],
  });
  assert.equal(recordedWrites.length, 2);
  assert.equal(recordedWrites[1]!.workspaceId, "ws-fresh");
  assert.deepEqual(recordedWrites[1]!.patch, {
    section: "channels",
    activeFeed: { kind: "channel", channelId: "ch-fresh" },
    directAgentId: null,
    channelPaneTab: null,
  });
  assert.deepEqual(
    readScopedWorkspaceOverlay(EMPTY_SCOPED_WORKSPACE_OVERLAY, null),
    { committed: false, directAgentId: null, channelPaneTab: null },
  );
});

test("bootstrap.ts and App.tsx wire LastViewStore with lock-fenced persistence and context-scoped overlay commit", () => {
  const bootstrapSrc = readFileSync(resolve(SHELL_ROOT, "apps/web/src/bootstrap.ts"), "utf8");
  const appSrc = readFileSync(resolve(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");

  assert.match(bootstrapSrc, /new LastViewStore\(/);
  assert.match(bootstrapSrc, /lastView\.reconcileAccounts\(/);
  assert.match(appSrc, /resolveInitialWorkspaceId\(/);
  assert.match(appSrc, /readScopedWorkspaceOverlay\(/);
  assert.match(appSrc, /resolveNextCommittedOverlay\(/);
  assert.match(appSrc, /buildPersistableWorkspaceView\(/);
  assert.match(appSrc, /rememberWorkspaceView\(/);
  assert.doesNotMatch(appSrc, /const \[directAgentId,\s*setDirectAgentId\]\s*=\s*useState/);
  assert.doesNotMatch(appSrc, /const \[channelPaneTab,\s*setChannelPaneTab\]\s*=\s*useState/);
});
