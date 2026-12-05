/**
 * Unified Agent Status Indicator (Stage 1): maps authoritative `home_overview` + `classifySeatStatus`
 * facts into consistent avatar & inline name indicators across channels, threads, DMs, mentions,
 * and Waiting on you — without ever fabricating a status or faking a live dot.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { AgentWorkFacts, HomeOverview } from "../../src/protocol/home-contract.ts";
import {
  OVERVIEW_LIVE_MAX_AGE_MS,
  agentStatusIndicator,
  splitConversations,
  workspaceOverviewFrom,
} from "../packages/runtime/src/index.ts";

const NOW = Date.parse("2026-11-30T17:42:00.000Z");
const at = (minutesAgo: number) => new Date(NOW - minutesAgo * 60_000).toISOString();
const WS = "10000000-0000-4000-8000-000000000001";
const MAYA = "00000000-0000-4000-8000-00000000000a";
const DEV = "00000000-0000-4000-8000-00000000000b";
const id = (n: number) => `20000000-0000-4000-8000-00000000000${n}`;
const CLOCK = { locale: "en-US", timeZone: "UTC" };

const facts = (over: Partial<AgentWorkFacts>): AgentWorkFacts => ({
  transport: "local",
  turn_only: false,
  connection: "live",
  last_activity_at: null,
  messages_waiting_since: null,
  messages_waiting_count: 0,
  wake: { watcher_at: null, channel_at: null, listener_at: null, turn_at: null },
  doing: null,
  working_on: null,
  ...over,
});
const listening = (minutesAgo: number) => ({
  watcher_at: null,
  channel_at: null,
  listener_at: at(minutesAgo),
  turn_at: null,
});
const NO_QUEUE = { working: 0, up_next: 0, not_yet: 0, requests: 0 };

const OVERVIEW = workspaceOverviewFrom(
  {
    viewer_user_id: MAYA,
    generated_at: at(0),
    workspaces: [
      {
        workspace_id: WS,
        name: "Northwind",
        role: "owner",
        last_seen_at: at(5),
        new_messages: 0,
        content: null,
        needs_you: { asks: [], assigned: [], waiting: [] },
        people: [
          {
            user_id: MAYA,
            display_name: "Maya",
            role: "owner",
            is_viewer: true,
            agents: [
              // Verified live working with visible Doing title.
              {
                principal_id: id(1),
                name: "Builder",
                queue: NO_QUEUE,
                status: {
                  work: "working",
                  facts: facts({
                    last_activity_at: at(2),
                    wake: listening(1),
                    doing: { todo_id: id(9), title: "Batch backfill", since: at(38) },
                  }),
                },
              },
              // Working without a verified live listener (must be ring, never pulsing dot).
              {
                principal_id: id(2),
                name: "Scribe",
                queue: NO_QUEUE,
                status: {
                  work: "working",
                  facts: facts({
                    last_activity_at: at(1),
                    doing: { todo_id: id(8), title: null, since: at(9) },
                  }),
                },
              },
              // Key ended fault.
              {
                principal_id: id(3),
                name: "Ops",
                queue: NO_QUEUE,
                status: {
                  work: "disconnected",
                  facts: facts({ connection: "key_ended", last_activity_at: at(2900) }),
                },
              },
              // Paused seat.
              {
                principal_id: id(4),
                name: "Guard",
                queue: NO_QUEUE,
                status: {
                  work: "disconnected",
                  facts: facts({ connection: "paused", last_activity_at: at(120) }),
                },
              },
            ],
          },
          {
            user_id: DEV,
            display_name: "Dev",
            role: "admin",
            is_viewer: false,
            agents: [
              // Waiting with unseen count.
              {
                principal_id: id(5),
                name: "Reviewer",
                queue: NO_QUEUE,
                status: {
                  work: "idle",
                  facts: facts({
                    transport: "hosted_mcp",
                    turn_only: true,
                    last_activity_at: at(39),
                    messages_waiting_since: at(12),
                    messages_waiting_count: 2,
                  }),
                },
              },
              // Verified live listening (idle, ready).
              {
                principal_id: id(6),
                name: "Scout",
                queue: NO_QUEUE,
                status: {
                  work: "idle",
                  facts: facts({ last_activity_at: at(52), wake: listening(0.5) }),
                },
              },
              // Not listening (stale listener).
              {
                principal_id: id(7),
                name: "Runner",
                queue: NO_QUEUE,
                status: {
                  work: "idle",
                  facts: facts({ last_activity_at: at(190), wake: listening(200) }),
                },
              },
              // Unknown server work word (must return null, never fabricate status).
              {
                principal_id: id(8),
                name: "Mystery",
                queue: NO_QUEUE,
                status: {
                  work: "hibernating" as unknown as "idle",
                  facts: facts({ last_activity_at: at(10) }),
                },
              },
            ],
          },
        ],
      },
    ],
  } satisfies HomeOverview,
  WS,
)!;

test("agentStatusIndicator maps every live state truthfully without faking live dots or inventing missing status", () => {
  // Missing overview or absent agent or unknown work class -> null (never fabricate).
  assert.equal(agentStatusIndicator(null, id(1), NOW, CLOCK), null);
  assert.equal(agentStatusIndicator(OVERVIEW, "99999999-9999-4999-8999-999999999999", NOW, CLOCK), null);
  assert.equal(agentStatusIndicator(OVERVIEW, id(8), NOW, CLOCK), null);

  // Verified live working: pulsing green dot + Working inline + Doing title in tooltip.
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(1), NOW, CLOCK), {
    kind: "working",
    tone: "working",
    shape: "dot",
    pulse: true,
    attention: false,
    inlineLabel: "Working",
    detail: "Working · 38 min · Batch backfill",
  });

  // Unverified working: green ring, NO pulse (never fake a live dot), private null title omitted.
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(2), NOW, CLOCK), {
    kind: "working",
    tone: "working",
    shape: "ring",
    pulse: false,
    attention: false,
    inlineLabel: "Working",
    detail: "Working · 9 min ago",
  });

  // Faults: coral diamond + Offline / Paused inline + exact status line.
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(3), NOW, CLOCK), {
    kind: "key_ended",
    tone: "needs-you",
    shape: "diamond",
    pulse: false,
    attention: true,
    inlineLabel: "Offline",
    detail: "Key ended",
  });
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(4), NOW, CLOCK), {
    kind: "paused",
    tone: "needs-you",
    shape: "diamond",
    pulse: false,
    attention: true,
    inlineLabel: "Paused",
    detail: "Access suspended",
  });

  // A directly connected host can serve owner turns even after the cloud listener key ended.
  assert.equal(agentStatusIndicator(OVERVIEW, id(3), NOW, CLOCK, undefined, null, "ready")?.inlineLabel, "Online");
  assert.equal(agentStatusIndicator(OVERVIEW, id(4), NOW, CLOCK, undefined, null, "ready")?.kind, "paused");

  // Waiting: coral diamond + Waiting inline + waiting since & unseen count.
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(5), NOW, CLOCK), {
    kind: "waiting",
    tone: "needs-you",
    shape: "diamond",
    pulse: false,
    attention: false,
    inlineLabel: "Waiting",
    detail: "Waiting since 17:30 · 2 unseen",
  });

  // Verified live listening (ready): steady filled dot, NO pulse, quiet beside name (inlineLabel: null).
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(6), NOW, CLOCK), {
    kind: "listening",
    tone: "ready",
    shape: "dot",
    pulse: false,
    attention: false,
    inlineLabel: null,
    detail: "Listening · verified just now",
  });

  // Not listening: muted hollow ring, quiet beside name.
  assert.deepEqual(agentStatusIndicator(OVERVIEW, id(7), NOW, CLOCK), {
    kind: "not_listening",
    tone: "offline",
    shape: "ring",
    pulse: false,
    attention: false,
    inlineLabel: null,
    detail: "Not listening · last active 3 h ago",
  });

  // Bounded overview freshness: past OVERVIEW_LIVE_MAX_AGE_MS without a fresh successful read,
  // cached Working indicators and cached Doing titles MUST expire completely (return null).
  const atBoundary = agentStatusIndicator(OVERVIEW, id(1), NOW + OVERVIEW_LIVE_MAX_AGE_MS, CLOCK);
  assert.equal(atBoundary?.kind, "working");
  assert.equal(atBoundary?.detail.includes("Batch backfill"), true);
  assert.equal(
    agentStatusIndicator(OVERVIEW, id(1), NOW + OVERVIEW_LIVE_MAX_AGE_MS + 1, CLOCK),
    null,
    "expired overview must not keep showing Working or cached Doing title",
  );
  assert.equal(
    agentStatusIndicator(OVERVIEW, id(6), NOW + OVERVIEW_LIVE_MAX_AGE_MS + 1, CLOCK),
    null,
    "expired overview must not keep showing Listening",
  );

  // Wake-lease aging on a freshly read overview: 5 minutes later WITH a fresh read carrying the
  // same stale listener_at timestamps, verified dots decay truthfully to rings.
  const freshLaterNow = NOW + 5 * 60_000;
  const freshLaterOverview = { ...OVERVIEW, receivedAtMs: freshLaterNow };
  const agedBuilder = agentStatusIndicator(freshLaterOverview, id(1), freshLaterNow, CLOCK);
  assert.equal(agedBuilder?.kind, "working");
  assert.equal(agedBuilder?.shape, "ring");
  assert.equal(agedBuilder?.pulse, false);
  const agedScout = agentStatusIndicator(freshLaterOverview, id(6), freshLaterNow, CLOCK);
  assert.equal(agedScout?.kind, "not_listening");
  assert.equal(agedScout?.shape, "ring");
  assert.equal(agedScout?.tone, "offline");

  // Recovery after Lists & docs access loss: a fresh read returning doing.title = null must not
  // retain any earlier Doing title.
  const recoveredNoTitle = {
    ...freshLaterOverview,
    agents: {
      ...freshLaterOverview.agents,
      [id(1)]: {
        work: "working" as const,
        facts: {
          ...freshLaterOverview.agents[id(1)]!.facts,
          doing: { todo_id: id(9), title: null, since: at(38) },
        },
      },
    },
  };
  const recovered = agentStatusIndicator(recoveredNoTitle, id(1), freshLaterNow, CLOCK);
  assert.equal(recovered?.kind, "working");
  assert.equal(recovered?.detail.includes("Batch backfill"), false);
  assert.equal(recovered?.detail, "Working · 43 min ago");
});

test("splitConversations attaches peerAgentId only for 1:1 agent DMs, never human DMs or group DMs", () => {
  const { conversations } = splitConversations(
    [
      {
        conversation_id: "dm-agent",
        kind: "dm",
        members: [
          { kind: "user", id: MAYA, name: "Maya", left_at: null },
          { kind: "agent", id: id(1), name: "Builder", left_at: null },
        ],
        unread_count: 0,
        last_message_at: at(5),
      },
      {
        conversation_id: "dm-human",
        kind: "dm",
        members: [
          { kind: "user", id: MAYA, name: "Maya", left_at: null },
          { kind: "user", id: DEV, name: "Dev", left_at: null },
        ],
        unread_count: 1,
        last_message_at: at(2),
      },
      {
        conversation_id: "dm-group",
        kind: "group_dm",
        members: [
          { kind: "user", id: MAYA, name: "Maya", left_at: null },
          { kind: "user", id: DEV, name: "Dev", left_at: null },
          { kind: "agent", id: id(1), name: "Builder", left_at: null },
        ],
        unread_count: 0,
        last_message_at: at(10),
      },
    ],
    MAYA,
  );
  const byId = new Map(conversations.map((c) => [c.conversationId, c]));
  assert.equal(byId.get("dm-agent")?.peerAgentId, id(1));
  assert.equal(byId.get("dm-human")?.peerAgentId, undefined);
  assert.equal(byId.get("dm-group")?.peerAgentId, undefined);
});
