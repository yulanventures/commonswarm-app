import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { AgentThreadStore } from "../packages/session-client/src/index.ts";
import { getMobileComposerCapabilities, resolveMobileDmRoute } from "../apps/mobile/src/agent-dm-model.ts";
import { deriveComposerToolbarState } from "../apps/mobile/src/lib/work-log-model.ts";
import {
  clearMobileDraft,
  getMobileDraft,
  mobileDraftKey,
  mobileDraftScope,
  retainMobileDraftScope,
  setMobileDraft,
  type MobileComposerDrafts,
} from "../apps/mobile/src/lib/mobile-composer-drafts.ts";
import {
  type MobileComposerSendDeps,
  presentMobileComposer,
  resolveMobileComposerSendPolicy,
  submitMobileChannelComposer,
} from "../apps/mobile/src/lib/mobile-composer-send.ts";
import type {
  AgentSeatRecord,
  ConversationRecord,
  PinnedAccountContext,
} from "../packages/contracts/src/index.ts";

type ComposerState = ReturnType<MobileComposerSendDeps["controller"]["getState"]>;

const dm: ConversationRecord = {
  conversationId: "dm",
  kind: "dm",
  title: "Agent",
  participantNames: [],
  peerAgentId: " AGENT ",
  unreadCount: 0,
  lastActivityAt: null,
};
const agent: AgentSeatRecord = {
  principalId: "agent",
  name: "Assistant",
  ownerUserId: " VIEWER ",
  transport: "local",
  model: null,
};
const otherAgent = { ...agent, ownerUserId: " OTHER " };
const viewer: PinnedAccountContext = {
  userId: "viewer",
  loginId: "login",
  workspaceId: "workspace",
  viewGeneration: 1,
  isCurrent: (workspaceId) => workspaceId === "workspace",
};

function makeComposer(overrides: Partial<ComposerState> = {}, pin: PinnedAccountContext | null = viewer) {
  const state: ComposerState = {
    activeWorkspaceId: "workspace",
    activeFeed: { kind: "conversation", conversationId: " DM " },
    activeThreadRootId: null,
    conversations: [dm],
    roster: [agent],
    members: [
      { userId: "other", displayName: "Team lead", email: null, role: "member", revokedAt: null },
    ],
    ...overrides,
  };
  const calls: { body: string; parentSignalId?: string }[] = [];
  const current = { state, pin };
  const deps: MobileComposerSendDeps = {
    accounts: { pinContext: () => current.pin },
    controller: {
      getState: () => current.state,
      async postSignal(input) {
        calls.push(input);
        return true;
      },
    },
  };
  return { deps, current, calls };
}

test("the owner can send a trimmed message to their agent", async () => {
  const { deps, calls } = makeComposer();
  assert.deepEqual(await submitMobileChannelComposer(deps, "  hello  "), { status: "sent" });
  assert.deepEqual(calls, [{ body: "hello" }]);
});

test("another owner's agent DM blocks messages and thread replies", async () => {
  for (const activeThreadRootId of [null, "thread"]) {
    const { deps, calls } = makeComposer({ roster: [otherAgent], activeThreadRootId });
    assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), {
      status: "blocked",
      reason: "owner_only",
    });
    assert.equal(calls.length, 0);
  }
});

test("a group DM is gated when only another owner's agent remains", async () => {
  const group = { ...dm, kind: "group_dm" as const, peerAgentId: null };
  const { deps, current, calls } = makeComposer({
    conversations: [{ ...group, soleActiveAgentId: " AGENT " }],
    roster: [otherAgent],
  });
  assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), {
    status: "blocked",
    reason: "owner_only",
  });
  assert.equal(calls.length, 0);
  current.state = { ...current.state, conversations: [group] };
  assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), { status: "sent" });
  assert.deepEqual(calls, [{ body: "hello" }]);
});

test("human DMs and channels accept messages", async () => {
  const { deps, current, calls } = makeComposer({
    conversations: [{ ...dm, peerAgentId: null, peerUserId: "other" }],
  });
  assert.deepEqual(await submitMobileChannelComposer(deps, "direct"), { status: "sent" });
  current.state = {
    ...current.state,
    activeFeed: { kind: "channel", channelId: "channel" },
    activeThreadRootId: "thread",
  };
  assert.deepEqual(await submitMobileChannelComposer(deps, "reply"), { status: "sent" });
  assert.deepEqual(calls, [{ body: "direct" }, { body: "reply", parentSignalId: "thread" }]);
});

test("missing agents, conversations, feeds and blank viewer IDs fail closed", async () => {
  for (const { deps, calls } of [
    makeComposer({ roster: [] }),
    makeComposer({ conversations: [] }),
    makeComposer({ activeFeed: null }),
    makeComposer({}, { ...viewer, userId: "   " }),
  ]) {
    assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), {
      status: "blocked",
      reason: "unresolved",
    });
    assert.equal(calls.length, 0);
  }
});

test("missing and stale account pins block sending", async () => {
  for (const pin of [null, { ...viewer, isCurrent: () => false }]) {
    const { deps, calls } = makeComposer({}, pin);
    assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), {
      status: "blocked",
      reason: "stale_context",
    });
    assert.equal(calls.length, 0);
  }
});

test("each send rechecks ownership after a roster or account switch", async () => {
  for (const change of ["roster", "account"]) {
    const { deps, current, calls } = makeComposer();
    assert.deepEqual(await submitMobileChannelComposer(deps, "first"), { status: "sent" });
    assert.equal(calls.length, 1);
    if (change === "roster") {
      current.state = { ...current.state, roster: [otherAgent] };
    } else {
      current.pin = { ...viewer, userId: "other", loginId: "other-login" };
    }
    assert.deepEqual(await submitMobileChannelComposer(deps, "second"), {
      status: "blocked",
      reason: "owner_only",
    });
    assert.deepEqual(calls, [{ body: "first" }]);
  }
});

test("empty drafts are blocked and a declined post returns not_sent", async () => {
  const { deps, calls } = makeComposer();
  assert.deepEqual(await submitMobileChannelComposer(deps, "   "), {
    status: "blocked",
    reason: "empty",
  });
  assert.equal(calls.length, 0);
  deps.controller.postSignal = async (input) => {
    calls.push(input);
    return false;
  };
  assert.deepEqual(await submitMobileChannelComposer(deps, "hello"), { status: "not_sent" });
  assert.deepEqual(calls, [{ body: "hello" }]);
});

test("composer presentation uses the agent and owner names or read-only fallbacks", () => {
  assert.deepEqual(presentMobileComposer({ kind: "allowed" }), { mode: "compose" });
  const { current } = makeComposer({ roster: [otherAgent] });
  const policy = resolveMobileComposerSendPolicy({ ...current.state, viewerUserId: viewer.userId });
  assert.deepEqual(presentMobileComposer(policy), {
    mode: "read_only",
    text: "Only Team lead can message Assistant",
  });
  assert.deepEqual(
    presentMobileComposer({ kind: "owner_only", agentId: "agent", agentName: null, ownerName: null }),
    { mode: "read_only", text: "Only its owner can message this agent" },
  );
  assert.deepEqual(presentMobileComposer({ kind: "unresolved" }), {
    mode: "read_only",
    text: "You can't send messages here",
  });
});

test("the mobile channels view gates its composer and routes sends through the policy", () => {
  const source = readFileSync(
    new URL("../apps/mobile/src/surfaces/MobileChannelsView.tsx", import.meta.url),
    "utf8",
  );
  assert.match(source, /submitMobileChannelComposer\(/);
  assert.match(source, /presentMobileComposer\(/);
  assert.match(source, /composer\.mode === "compose"/);
  assert.doesNotMatch(source, /controller\.postSignal\(/);
});

test("unidentified DM peers block dispatch, while human and plain group DMs stay writable", async () => {
  const store = new AgentThreadStore({
    apiUrl: "https://api.example.com",
    anonKey: "test",
    pinned: viewer,
    binding: null,
    device: null,
    getAccessToken: async () => "test",
  });
  const snapshot = store.getSnapshot();
  store.dispose();
  const { peerAgentId: _agentId, ...unknown } = dm;
  for (const [conversation, allowed] of [
    [unknown, false],
    [{ ...unknown, peerAgentId: "", peerUserId: "" }, false],
    [{ ...unknown, peerAgentId: "  ", peerUserId: "\t" }, false],
    [{ ...unknown, peerAgentId: " ", peerUserId: "other" }, true],
    [{ ...unknown, kind: "group_dm" }, true],
  ] as const) {
    const { current, deps, calls } = makeComposer({ conversations: [conversation] });
    const policy = resolveMobileComposerSendPolicy({ ...current.state, viewerUserId: viewer.userId });
    assert.deepEqual(policy, { kind: allowed ? "allowed" : "unresolved" });
    assert.equal(presentMobileComposer(policy).mode, allowed ? "compose" : "read_only");
    assert.deepEqual(
      await submitMobileChannelComposer(deps, "hello"),
      allowed ? { status: "sent" } : { status: "blocked", reason: "unresolved" },
    );
    assert.equal(calls.length, allowed ? 1 : 0);

    const route = resolveMobileDmRoute({ conversation, activeUserId: viewer.userId, binding: null, device: null });
    assert.equal(route.routeKind, "async_fallback");
    assert.equal(route.fallbackReason, allowed ? "teammate_or_group_dm" : "unidentified_peer");
    const state = { ...snapshot, mode: route.routeKind, fallbackReason: route.fallbackReason };
    assert.equal(getMobileComposerCapabilities(state).canSend, allowed);
    const toolbar = deriveComposerToolbarState({
      state,
      isOwnerLane: false,
      hostThreadAligned: true,
      hasSwitchableModelChoices: false,
    });
    assert.equal(toolbar.canSend, allowed);
  }
});

test("feed and thread drafts survive navigation only within their account and workspace generation", () => {
  const scope = mobileDraftScope("login", "workspace", 1);
  const channel = { kind: "channel", channelId: "A" } as const;
  const a = mobileDraftKey(scope, channel, null)!;
  const b = mobileDraftKey(scope, { kind: "channel", channelId: "B" }, null)!;
  const direct = mobileDraftKey(scope, { kind: "conversation", conversationId: "A" }, null)!;
  const reply = mobileDraftKey(scope, channel, "thread")!;
  const original = setMobileDraft({}, a, "channel");
  let drafts = original;
  for (const key of [b, direct, reply]) {
    assert.equal(getMobileDraft(drafts, key), "");
    drafts = setMobileDraft(drafts, key, "separate draft");
  }
  assert.equal(getMobileDraft(original, reply), "");
  assert.equal(getMobileDraft(drafts, mobileDraftKey(scope, channel, null)), "channel");
  assert.deepEqual(retainMobileDraftScope(drafts, scope), drafts);
  for (const next of [
    mobileDraftScope("second", "workspace", 1),
    mobileDraftScope("login", "other", 1),
    mobileDraftScope("login", "workspace", 2),
  ]) {
    assert.deepEqual(retainMobileDraftScope(drafts, next), {});
  }
});

test("a delayed send clears only the draft captured before navigation", async () => {
  const { deps, current, calls } = makeComposer();
  const scope = mobileDraftScope("login", "workspace", 1);
  const key = () => mobileDraftKey(scope, current.state.activeFeed, current.state.activeThreadRootId)!;
  const a = key();
  let drafts: MobileComposerDrafts = setMobileDraft({}, a, "from A");
  let finish!: (sent: boolean) => void;
  deps.controller.postSignal = (input) => {
    calls.push(input);
    return new Promise<boolean>((resolve) => {
      finish = resolve;
    });
  };
  const send = async () => {
    const capturedKey = key();
    const pinned = deps.accounts.pinContext();
    const result = await submitMobileChannelComposer(deps, getMobileDraft(drafts, capturedKey));
    if (result.status === "sent" && pinned?.isCurrent(current.state.activeWorkspaceId)) {
      drafts = clearMobileDraft(drafts, capturedKey);
    }
  };
  const pending = send();
  current.state = { ...current.state, activeFeed: { kind: "conversation", conversationId: "B" } };
  drafts = setMobileDraft(drafts, key(), "from B");
  assert.deepEqual(calls, [{ body: "from A" }]);
  assert.equal(getMobileDraft(drafts, a), "from A");
  finish(true);
  await pending;
  assert.equal(getMobileDraft(drafts, a), "");
  assert.equal(getMobileDraft(drafts, key()), "from B");
});

test("the channels view reads, submits and clears the keyed draft", () => {
  const source = readFileSync(
    new URL("../apps/mobile/src/surfaces/MobileChannelsView.tsx", import.meta.url),
    "utf8",
  );
  assert.doesNotMatch(source, /\[composerText,\s*setComposerText\]\s*=\s*useState\(""/);
  assert.match(source, /mobileDraftKey\(scopeKey, activeFeed, activeThreadRootId\)/);
  assert.match(source, /getMobileDraft\(drafts, draftKey\)/);
  assert.match(source, /setMobileDraft\(current, draftKey, text\)/);
  assert.match(source, /const capturedKey = draftKey/);
  assert.match(source, /submitMobileChannelComposer\(host, getMobileDraft\(drafts, capturedKey\)\)/);
  assert.match(source, /clearMobileDraft\(current, capturedKey\)/);
});
