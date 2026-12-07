import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import type {
  EnvironmentTransportPort,
  PinnedAccountContext,
  ShellAccountRecord,
  TransportCommandRequest,
  TransportReadRequest,
  WorkspaceSummary,
} from "../packages/contracts/src/index.ts";
import {
  ShellAccountManager,
  ShellConnectionManager,
  StaleContextError,
  WORKSPACE_NAME_MAX_LENGTH,
  WorkspaceController,
  canArchiveWorkspace,
  canRenameWorkspace,
  createInProcessLockPort,
  createMemoryKeyValueStorage,
  normalizeWorkspaceNameInput,
  resolveNextWorkspaceAfterArchive,
} from "../packages/runtime/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const WS_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const WS_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const WS_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const USER_1 = "11111111-1111-4111-8111-111111111111";
const USER_2 = "22222222-2222-4222-8222-222222222222";

function createTestHarness(initialWorkspaces: Array<{
  workspace_id: string;
  name: string;
  role: "owner" | "admin" | "member";
  archived_at?: string | null;
}>) {
  const storage = createMemoryKeyValueStorage();
  const accounts = new ShellAccountManager({
    config: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.sig",
    },
    storage,
    locks: createInProcessLockPort(),
    goTrue: {
      buildPkceAuthorizeUrl: () => "https://api.commonswarm.com/auth/v1/authorize",
      exchangePkceCode: async () => { throw new Error("unused"); },
      refreshSession: async () => { throw new Error("unused"); },
      fetchUser: async () => { throw new Error("unused"); },
      revokeSession: async () => {},
    },
  });

  let serverWorkspaces = initialWorkspaces.map((w) => ({
    org_id: "org-1",
    archived_at: null,
    ...w,
  }));

  const commands: Array<{
    readonly workspaceId: string;
    readonly pinnedWorkspaceId: string | null;
    readonly scope?: "workspace" | "account";
    readonly command: Readonly<Record<string, unknown>>;
  }> = [];

  let commandHook: ((req: TransportCommandRequest, pinned: PinnedAccountContext) => Promise<void>) | null = null;
  let readHook: ((req: TransportReadRequest, pinned: PinnedAccountContext) => Promise<void>) | null = null;

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      apiUrl: "https://api.commonswarm.com",
      realtime: false,
      selfServeWorkspaces: true,
      desktop: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    subscribeWorkspaceSignals: () => ({ unsubscribe: () => {} }),
    read: async <T = Record<string, unknown>>(
      pinned: PinnedAccountContext,
      req: TransportReadRequest,
    ): Promise<T> => {
      if (readHook) {
        await readHook(req, pinned);
      }
      if (req.resource === "workspaces") {
        return { workspaces: serverWorkspaces.filter((w) => !w.archived_at) } as T;
      }
      if (req.resource === "conversations") {
        return {
          conversations: [
            {
              conversation_id: `gen-${req.workspaceId}`,
              kind: "general",
              channel_id: null,
              slug: "general",
              archived_at: null,
              joined: true,
              members: [],
              unread_count: 0,
              mention_count: 0,
            },
          ],
        } as T;
      }
      if (req.resource === "roster") return { agents: [] } as T;
      if (req.resource === "members") return { members: [] } as T;
      if (req.resource === "workspace_overview") return { overview: null } as T;
      if (req.resource === "files") return { files: [] } as T;
      if (req.resource === "todos") return { todos: [] } as T;
      return {} as T;
    },
    command: async <T = Record<string, unknown>>(
      pinned: PinnedAccountContext,
      req: TransportCommandRequest,
    ): Promise<T> => {
      // Enforce the exact same strict workspace fence that DesktopHost enforces.
      if (req.scope !== "account" && !pinned.isCurrent(req.workspaceId)) {
        throw new StaleContextError("Target workspace does not match active workspace.");
      }
      commands.push({
        workspaceId: req.workspaceId,
        pinnedWorkspaceId: pinned.workspaceId,
        scope: req.scope,
        command: req.command,
      });
      if (commandHook) {
        await commandHook(req, pinned);
      }
      if (req.command.kind === "rename_workspace" && typeof req.command.name === "string") {
        serverWorkspaces = serverWorkspaces.map((w) =>
          w.workspace_id === req.workspaceId ? { ...w, name: req.command.name as string } : w,
        );
      } else if (req.command.kind === "archive_workspace") {
        serverWorkspaces = serverWorkspaces.map((w) =>
          w.workspace_id === req.workspaceId ? { ...w, archived_at: "2026-12-07T18:00:00Z" } : w,
        );
      }
      return { ok: true } as T;
    },
  };

  const connection = new ShellConnectionManager({ accounts, transport });
  const controller = new WorkspaceController({ accounts, connection });

  const signIn = async (userId: string, email: string): Promise<ShellAccountRecord> => {
    return await accounts.commitSignedInSession({
      accessToken: `at-${userId}`,
      refreshToken: `rt-${userId}`,
      expiresAt: Math.floor(Date.now() / 1000) + 3_600,
      user: { id: userId, email, label: email },
    });
  };

  return {
    accounts,
    controller,
    commands,
    signIn,
    setCommandHook(fn: typeof commandHook) {
      commandHook = fn;
    },
    setReadHook(fn: typeof readHook) {
      readHook = fn;
    },
  };
}

test("workspace-rail helpers: name normalization, role gating, and next-workspace selection", () => {
  assert.equal(normalizeWorkspaceNameInput("  Yulan Ventures  "), "Yulan Ventures");
  assert.throws(() => normalizeWorkspaceNameInput(""), /Enter a workspace name/);
  assert.throws(() => normalizeWorkspaceNameInput("   "), /Enter a workspace name/);
  assert.throws(() => normalizeWorkspaceNameInput("a".repeat(WORKSPACE_NAME_MAX_LENGTH + 1)), /80 characters/);
  assert.throws(() => normalizeWorkspaceNameInput("bad\nname"), /invalid control characters/);

  assert.equal(canRenameWorkspace({ role: "owner" }), true);
  assert.equal(canRenameWorkspace({ role: "admin" }), true);
  assert.equal(canRenameWorkspace({ role: "member" }), false);

  assert.equal(canArchiveWorkspace({ role: "owner" }), true);
  assert.equal(canArchiveWorkspace({ role: "admin" }), false);
  assert.equal(canArchiveWorkspace({ role: "member" }), false);

  const workspaces: WorkspaceSummary[] = [
    { workspaceId: WS_A, name: "Alpha", role: "owner", orgId: "o1", archivedAt: null },
    { workspaceId: WS_B, name: "Beta", role: "owner", orgId: "o1", archivedAt: null },
    { workspaceId: WS_C, name: "Archived", role: "owner", orgId: "o1", archivedAt: "2026-12-01T00:00:00Z" },
  ];
  assert.equal(resolveNextWorkspaceAfterArchive(workspaces, WS_B, WS_A), WS_A);
  assert.equal(resolveNextWorkspaceAfterArchive(workspaces, WS_A, WS_A), WS_B);
  assert.equal(resolveNextWorkspaceAfterArchive([workspaces[0]!], WS_A, WS_A), null);
});

test("WorkspaceController.renameWorkspace: renames active and inactive tiles under strict workspace fence, enforces roles and account fencing", async () => {
  const h = createTestHarness([
    { workspace_id: WS_A, name: "Yulan Ventures", role: "owner" },
    { workspace_id: WS_B, name: "RidgeHQ v2", role: "admin" },
    { workspace_id: WS_C, name: "Read Only", role: "member" },
  ]);
  const acct1 = await h.signIn(USER_1, "owner@commonswarm.com");
  await h.controller.loadAccountOverview();
  await h.controller.selectWorkspace(WS_A);

  // 1. Rename an INACTIVE workspace (WS_B) while viewing WS_A: obeys strict workspace fence and restores WS_A.
  const renamedB = await h.controller.renameWorkspace(WS_B, "  RidgeHQ Staging  ", {
    expectedLoginId: acct1.loginId,
  });
  assert.equal(renamedB?.name, "RidgeHQ Staging");
  assert.equal(h.commands.length, 1);
  assert.equal(h.commands[0]?.workspaceId, WS_B);
  assert.equal(h.commands[0]?.pinnedWorkspaceId, WS_B);
  assert.equal(h.commands[0]?.scope, undefined);
  assert.deepEqual(h.commands[0]?.command, { kind: "rename_workspace", name: "RidgeHQ Staging" });
  assert.equal(h.controller.getState().activeWorkspaceId, WS_A, "renaming an inactive tile must restore prior active workspace");
  assert.equal(
    h.controller.getState().workspaces.find((w) => w.workspaceId === WS_B)?.name,
    "RidgeHQ Staging",
  );

  // 2. Rename active workspace (WS_A) directly.
  const renamedA = await h.controller.renameWorkspace(WS_A, "Yulan HQ", {
    expectedLoginId: acct1.loginId,
  });
  assert.equal(renamedA?.name, "Yulan HQ");
  assert.equal(h.controller.getState().activeWorkspaceId, WS_A);

  // 3. Member role is rejected before sending any network command.
  await assert.rejects(
    h.controller.renameWorkspace(WS_C, "Should Fail", { expectedLoginId: acct1.loginId }),
    /owners and admins/i,
  );
  assert.equal(h.commands.length, 2);

  // 4. Stale expectedLoginId fails closed with StaleContextError.
  await assert.rejects(
    h.controller.renameWorkspace(WS_A, "Stale", { expectedLoginId: "stale-login" }),
    StaleContextError,
  );
  assert.equal(h.commands.length, 2);

  // 5. Failed rename on inactive tile restores previously active workspace cleanly.
  h.setCommandHook(async () => {
    throw new Error("server refused rename");
  });
  await assert.rejects(
    h.controller.renameWorkspace(WS_B, "Will Fail", { expectedLoginId: acct1.loginId }),
    /server refused rename/,
  );
  assert.equal(h.controller.getState().activeWorkspaceId, WS_A);
  h.setCommandHook(null);
});

test("WorkspaceController.archiveWorkspace: closes active, inactive, and last workspaces cleanly while enforcing owner-only and account fencing", async () => {
  const h = createTestHarness([
    { workspace_id: WS_A, name: "Yulan Ventures", role: "owner" },
    { workspace_id: WS_B, name: "RidgeHQ v2", role: "owner" },
    { workspace_id: WS_C, name: "Admin Only", role: "admin" },
  ]);
  const acct1 = await h.signIn(USER_1, "owner@commonswarm.com");
  await h.controller.loadAccountOverview();
  await h.controller.selectWorkspace(WS_A);

  // 1. Admin role cannot archive/close a workspace (owner-only invariant).
  await assert.rejects(
    h.controller.archiveWorkspace(WS_C, { expectedLoginId: acct1.loginId }),
    /owner/i,
  );
  assert.equal(h.commands.length, 0);

  // 2. Closing an INACTIVE workspace (WS_B) keeps the user on WS_A and removes WS_B from rail.
  const closeInactive = await h.controller.archiveWorkspace(WS_B, { expectedLoginId: acct1.loginId });
  assert.equal(closeInactive?.archivedWorkspaceId, WS_B);
  assert.equal(closeInactive?.nextWorkspaceId, WS_A);
  assert.equal(closeInactive?.loginId, acct1.loginId);
  assert.equal(closeInactive?.destinationViewGeneration, h.accounts.getViewGeneration());
  assert.equal(h.commands[0]?.workspaceId, WS_B);
  assert.equal(h.commands[0]?.pinnedWorkspaceId, WS_B);
  assert.deepEqual(h.commands[0]?.command, { kind: "archive_workspace" });
  assert.equal(h.controller.getState().activeWorkspaceId, WS_A);
  assert.deepEqual(
    h.controller.getState().workspaces.map((w) => w.workspaceId),
    [WS_A, WS_C],
  );

  // 3. Closing the ACTIVE workspace (WS_A) switches cleanly to remaining workspace WS_C.
  const closeActive = await h.controller.archiveWorkspace(WS_A, { expectedLoginId: acct1.loginId });
  assert.equal(closeActive?.archivedWorkspaceId, WS_A);
  assert.equal(closeActive?.nextWorkspaceId, WS_C);
  assert.equal(closeActive?.loginId, acct1.loginId);
  assert.equal(closeActive?.destinationViewGeneration, h.accounts.getViewGeneration());
  assert.equal(h.controller.getState().activeWorkspaceId, WS_C);
  assert.deepEqual(
    h.controller.getState().workspaces.map((w) => w.workspaceId),
    [WS_C],
  );

  // 4. Account switch mid-archive aborts cleanly without mutating the new account's state.
  const h2 = createTestHarness([
    { workspace_id: WS_A, name: "Solo Workspace", role: "owner" },
  ]);
  const soloAcct = await h2.signIn(USER_1, "solo@commonswarm.com");
  await h2.controller.loadAccountOverview();
  await h2.controller.selectWorkspace(WS_A);

  let releaseCmd: (() => void) | null = null;
  h2.setCommandHook(async () => {
    await new Promise<void>((resolveWait) => {
      releaseCmd = resolveWait;
    });
  });
  const pendingArchive = h2.controller.archiveWorkspace(WS_A, { expectedLoginId: soloAcct.loginId });
  await new Promise((r) => setTimeout(r, 15));
  await h2.signIn(USER_2, "other@commonswarm.com");
  releaseCmd!();
  await assert.rejects(
    pendingArchive,
    StaleContextError,
    "account switch mid-archive must abort fail-closed without updating new account state",
  );
  assert.equal(h2.controller.getState().activeAccount?.userId, USER_2);

  // 5. Closing the LAST workspace clears activeWorkspaceId to null and leaves empty workspaces list.
  const h3 = createTestHarness([
    { workspace_id: WS_A, name: "Last Workspace", role: "owner" },
  ]);
  const lastAcct = await h3.signIn(USER_1, "last@commonswarm.com");
  await h3.controller.loadAccountOverview();
  await h3.controller.selectWorkspace(WS_A);
  const closeLast = await h3.controller.archiveWorkspace(WS_A, { expectedLoginId: lastAcct.loginId });
  assert.equal(closeLast?.archivedWorkspaceId, WS_A);
  assert.equal(closeLast?.nextWorkspaceId, null);
  assert.equal(closeLast?.loginId, lastAcct.loginId);
  assert.equal(closeLast?.destinationViewGeneration, h3.accounts.getViewGeneration());
  assert.equal(h3.controller.getState().activeWorkspaceId, null);
  assert.deepEqual(h3.controller.getState().workspaces, []);
});

test("workspace-rail regressions: delayed failure after B -> C -> B never reverts to A, and navigation during post-archive destination selection never overwrites LastViewStore", async () => {
  // 1. Delayed failure on renameWorkspace AND archiveWorkspace after user navigates B -> C -> B.
  for (const op of ["rename", "archive"] as const) {
    const h = createTestHarness([
      { workspace_id: WS_A, name: "Alpha", role: "owner" },
      { workspace_id: WS_B, name: "Beta", role: "owner" },
      { workspace_id: WS_C, name: "Gamma", role: "owner" },
    ]);
    const acct = await h.signIn(USER_1, "owner@commonswarm.com");
    await h.controller.loadAccountOverview();
    await h.controller.selectWorkspace(WS_A);

    let rejectPending: ((err: Error) => void) | null = null;
    h.setCommandHook(async () => {
      await new Promise<void>((_resolve, reject) => {
        rejectPending = reject;
      });
    });

    const pendingOp =
      op === "rename"
        ? h.controller.renameWorkspace(WS_B, "Beta Updated", { expectedLoginId: acct.loginId })
        : h.controller.archiveWorkspace(WS_B, { expectedLoginId: acct.loginId });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(h.controller.getState().activeWorkspaceId, WS_B);

    // User navigates B -> C -> B while the old command is still in flight (bumping viewGeneration).
    await h.controller.selectWorkspace(WS_C);
    await h.controller.selectWorkspace(WS_B);
    const newerViewGen = h.accounts.getViewGeneration();
    assert.equal(h.controller.getState().activeWorkspaceId, WS_B);

    // Now the stale command rejects: error cleanup MUST NOT overwrite the newer B view with A!
    rejectPending!(new Error("delayed server failure"));
    await assert.rejects(pendingOp, /delayed server failure|changed in flight/);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(
      h.controller.getState().activeWorkspaceId,
      WS_B,
      `delayed ${op} failure after B -> C -> B must not revert active workspace to A`,
    );
    assert.equal(h.accounts.getViewGeneration(), newerViewGen);
  }

  // 2. Navigation during awaited post-archive selectWorkspace(nextWorkspaceId):
  //    closing WS_A picks WS_B, user navigates to WS_C while WS_B hydrates ->
  //    archiveWorkspace returns null and LastViewStore keeps WS_C (never overwritten with WS_B).
  const hDest = createTestHarness([
    { workspace_id: WS_A, name: "Alpha", role: "owner" },
    { workspace_id: WS_B, name: "Beta", role: "owner" },
    { workspace_id: WS_C, name: "Gamma", role: "owner" },
  ]);
  const acctDest = await hDest.signIn(USER_1, "owner@commonswarm.com");
  await hDest.controller.loadAccountOverview();
  await hDest.controller.selectWorkspace(WS_A);

  let releaseWsBHydration: (() => void) | null = null;
  let wsBHydrationStarted = false;
  hDest.setReadHook(async (req) => {
    if (req.resource === "conversations" && req.workspaceId === WS_B && !wsBHydrationStarted) {
      wsBHydrationStarted = true;
      await new Promise<void>((resolveWait) => {
        releaseWsBHydration = resolveWait;
      });
    }
  });

  const rememberedWorkspaces: Array<string | null> = [];
  const pendingArchive = hDest.controller.archiveWorkspace(WS_A, { expectedLoginId: acctDest.loginId });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(wsBHydrationStarted, true);
  assert.equal(hDest.controller.getState().activeWorkspaceId, WS_B);

  // User navigates to WS_C while WS_B is still hydrating.
  rememberedWorkspaces.push(WS_C);
  await hDest.controller.selectWorkspace(WS_C);
  assert.equal(hDest.controller.getState().activeWorkspaceId, WS_C);

  // Now the obsolete WS_B hydration finishes.
  releaseWsBHydration!();
  const archiveResult = await pendingArchive;
  assert.equal(
    archiveResult,
    null,
    "navigating away during post-archive destination hydration must return null so LastViewStore is not overwritten",
  );
  if (
    archiveResult &&
    hDest.accounts.getActiveAccount()?.loginId === archiveResult.loginId &&
    hDest.accounts.getActiveWorkspaceId() === archiveResult.nextWorkspaceId &&
    hDest.accounts.getViewGeneration() === archiveResult.destinationViewGeneration
  ) {
    rememberedWorkspaces.push(archiveResult.nextWorkspaceId);
  }
  assert.deepEqual(rememberedWorkspaces, [WS_C]);
  assert.equal(hDest.controller.getState().activeWorkspaceId, WS_C);
});

test("WorkspaceRail.tsx + App.tsx + kit: uses mirrored Menu, AlertDialog, Dialog, and anchoredCopyToast with role and account guards", () => {
  const railSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/shell/WorkspaceRail.tsx"), "utf8");
  assert.match(railSrc, /onContextMenu=/);
  assert.match(railSrc, /event\.key === "ContextMenu" \|\| \(event\.shiftKey && event\.key === "F10"\)/);
  assert.match(railSrc, /<MenuPopup[\s\S]*data-workspace-context-menu=""/);
  assert.match(railSrc, /data-workspace-menu-settings=""/);
  assert.match(railSrc, /canRenameWorkspace\(contextWorkspace\)/);
  assert.match(railSrc, /data-workspace-menu-rename=""/);
  assert.match(railSrc, /data-workspace-menu-copy-id=""/);
  assert.match(railSrc, /showAnchoredCopyErrorToast/);
  assert.match(railSrc, /anchoredToastManager\.add/);
  assert.match(railSrc, /canArchiveWorkspace\(contextWorkspace\)/);
  assert.match(railSrc, /variant="destructive"/);
  assert.match(railSrc, /data-workspace-menu-close=""/);
  assert.match(railSrc, /<AlertDialog\b/);
  assert.match(railSrc, /<AlertDialogPopup\b/);
  assert.match(railSrc, /data-workspace-close-confirm=""/);
  assert.match(railSrc, /activeLoginIdRef\.current/);
  assert.doesNotMatch(railSrc, /from\s+["']~\/components\//, "app code must import mirrored primitives via kit/index.ts");

  const appSrc = readFileSync(join(SHELL_ROOT, "apps/web/src/App.tsx"), "utf8");
  assert.match(appSrc, /openWorkspaceSettings:/);
  assert.match(appSrc, /renameWorkspace:/);
  assert.match(appSrc, /archiveWorkspace:/);
  assert.match(appSrc, /runtime\.accounts\.getViewGeneration\(\) === result\.destinationViewGeneration/);
  assert.match(appSrc, /rememberWorkspace\(result\.loginId,\s*result\.nextWorkspaceId\)/);
  assert.match(appSrc, /<StageNotice title="No workspaces" \/>/);
});
