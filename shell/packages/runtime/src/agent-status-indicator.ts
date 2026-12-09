/**
 * Unified Agent Status Indicator presenter (Stage 1 `home_overview` + Stage 2 `AgentStatusBeacon`).
 *
 * Maps an agent's authoritative server status into one consistent indicator carried across
 * avatars and names everywhere an agent appears — channel timelines, thread replies, direct
 * messages, the mention picker, Waiting on you cards, and sidebar rows.
 *
 * Truthfulness invariants (matching `src/protocol/seat-status.ts`):
 * - Never fabricates a status when both `overview` and `beacon` are null/unavailable/stale (`null`).
 * - Never fakes a live filled dot: in Stage 1, `shape === "dot"` ONLY when `classifySeatStatus`
 *   verifies a live push listener within `WAKE_LEASE_STALE_MS`; in Stage 2, a fresh (`<= 60s`)
 *   valid Workspace-lane `AgentStatusBeacon` provides live coarse engine state (`working`,
 *   `waiting`, `error`, `ready`, `offline`) for non-removed seats, falling back cleanly to
 *   Stage 1 `home_overview` whenever the beacon is absent, invalid, or stale past 60s.
 * - Keeps calm idle states (`listening`, `ready`, `not_listening`, `offline`, `turn_only`) quiet
 *   beside the name (`inlineLabel === null`) while still carrying the corner indicator on the
 *   avatar and the full authoritative detail on hover/focus tooltip.
 */
import type { SeatIndicator, SeatStatusKind } from "../../../../src/protocol/seat-status.ts";
import { validateAgentStatusBeacon } from "../../session-client/src/relay-client.ts";
import {
  WORKSPACE_BEACON_TTL_MS,
  type AgentStatusBeacon,
} from "../../session-client/src/types.ts";
import { isAgentStatusBeaconFresh } from "../../session-client/src/workspace-status-store.ts";
import {
  OVERVIEW_LIVE_MAX_AGE_MS,
  agentDoingTitle,
  agentLive,
  agentStatus,
  isOverviewFresh,
  type AgentClock,
  type WorkspaceOverview,
} from "./overview.ts";

export type AgentStatusTone = "working" | "needs-you" | "ready" | "offline";

export interface AgentStatusIndicator {
  readonly kind: SeatStatusKind;
  readonly tone: AgentStatusTone;
  /** Truthful mark shape from `classifySeatStatus` or Stage 2 beacon: dot, ring, or diamond. */
  readonly shape: SeatIndicator;
  /** Calm breathing pulse ONLY for verified live active work (honours prefers-reduced-motion). */
  readonly pulse: boolean;
  /** True when the seat needs owner/manager attention (broken connection, error, or stale waiting). */
  readonly attention: boolean;
  /**
   * Compact inline label beside an agent's name in chat/threads ("Working", "Waiting",
   * "Error", "Paused", "Offline", "Removed"), or null for calm idle/offline states so chat stays quiet.
   */
  readonly inlineLabel: string | null;
  /** Authoritative tooltip / screen-reader sentence (+ Doing title if visible). */
  readonly detail: string;
  /** Next step a host-bound seat offers when its host is not paired or not verified. */
  readonly action?: "pair" | "verify" | null;
}

/**
 * Host presence for a seat bound to an owner host. A host-bound seat takes its status from its
 * host, never from the cloud wake key (`key_off` / `key_ended`).
 */
export interface HostBindingStatusInput {
  readonly state: "checking" | "starting" | "online" | "offline" | "not_paired" | "not_verified";
  readonly hostLabel: string;
  readonly lastSeenAgo?: string | null;
}

function hostBoundIndicator(host: HostBindingStatusInput): AgentStatusIndicator {
  switch (host.state) {
    case "online":
      return {
        kind: "listening",
        tone: "ready",
        shape: "dot",
        pulse: false,
        attention: false,
        inlineLabel: null,
        detail: `Online on ${host.hostLabel}`,
      };
    case "checking":
    case "starting":
      return {
        kind: "not_listening",
        tone: "offline",
        shape: "ring",
        pulse: false,
        attention: false,
        inlineLabel: "Connecting",
        detail: `Connecting to ${host.hostLabel}`,
      };
    case "not_paired":
      return {
        kind: "connection_off",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Not paired",
        detail: `${host.hostLabel} is not paired`,
        action: "pair",
      };
    case "not_verified":
      return {
        kind: "connection_off",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Not verified",
        detail: `${host.hostLabel} is not verified`,
        action: "verify",
      };
    case "offline":
      return {
        kind: "not_listening",
        tone: "offline",
        shape: "ring",
        pulse: false,
        attention: false,
        inlineLabel: "Offline",
        detail: host.lastSeenAgo
          ? `${host.hostLabel} is offline, last seen ${host.lastSeenAgo}`
          : `${host.hostLabel} is offline`,
      };
  }
}

function hostRunIndicator(
  state: AgentStatusBeacon["state"],
  doing: string | null,
): AgentStatusIndicator {
  switch (state) {
    case "working":
      return {
        kind: "working",
        tone: "working",
        shape: "dot",
        pulse: true,
        attention: false,
        inlineLabel: "Working",
        detail: doing ? `Working · ${doing}` : "Working",
      };
    case "waiting":
      return {
        kind: "waiting",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: false,
        inlineLabel: "Waiting",
        detail: "Waiting",
      };
    case "error":
      return {
        kind: "connection_off",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Error",
        detail: "Error",
      };
    case "ready":
      return {
        kind: "listening",
        tone: "ready",
        shape: "dot",
        pulse: false,
        attention: false,
        inlineLabel: null,
        detail: "Ready",
      };
    case "offline":
      return {
        kind: "not_listening",
        tone: "offline",
        shape: "ring",
        pulse: false,
        attention: false,
        inlineLabel: null,
        detail: "Offline",
      };
  }
}

/**
 * Resolves the unified status indicator for one agent from an optional fresh (`<= 60s`) Stage 2
 * `AgentStatusBeacon` (for non-removed seats) with truthful fallback to Stage 1 `home_overview`,
 * or `null` when live status is unavailable, stale, or unknown.
 */
export function agentStatusIndicator(
  overview: WorkspaceOverview | null,
  principalId: string,
  now: number,
  clock: AgentClock = {},
  maxAgeMs: number = OVERVIEW_LIVE_MAX_AGE_MS,
  beacon?: AgentStatusBeacon | null,
  liveOwnerState?: AgentStatusBeacon["state"],
  hostBinding?: HostBindingStatusInput | null,
): AgentStatusIndicator | null {
  if (!principalId) return null;

  const overviewFresh = overview !== null && isOverviewFresh(overview, now, maxAgeMs);
  const live = overviewFresh ? agentLive(overview, principalId) : null;
  const status = live ? agentStatus(live, now, clock) : null;
  const doing = live ? agentDoingTitle(live) : null;

  // Removed seats always remain "Removed" even if a live beacon was buffered before removal.
  if (status?.kind === "removed") {
    return {
      kind: status.kind,
      tone: "offline",
      shape: "diamond",
      pulse: false,
      attention: false,
      inlineLabel: "Removed",
      detail: status.line,
    };
  }

  // A connected owner lane observes this binding directly even when its cloud
  // listener has no wake lease. A paused seat still needs the owner's attention.
  if (liveOwnerState && status?.kind !== "paused") {
    if (liveOwnerState === "offline" || liveOwnerState === "ready") {
      return { ...hostRunIndicator("ready", null), inlineLabel: "Online", detail: "Connected to host" };
    }
    return hostRunIndicator(liveOwnerState, doing);
  }

  // Stage 2 live coarse `AgentStatusBeacon` upgrade (valid closed 6-key schema, matching seat &
  // workspace, fresh within 60s).
  if (beacon !== undefined && beacon !== null) {
    const validBeacon = validateAgentStatusBeacon(beacon);
    const workspaceMatches =
      overview === null ||
      (validBeacon !== null && validBeacon.workspace_id.toLowerCase() === overview.workspaceId.toLowerCase());
    if (
      validBeacon !== null &&
      validBeacon.principal_id.toLowerCase() === principalId.toLowerCase() &&
      workspaceMatches &&
      isAgentStatusBeaconFresh(validBeacon, now, WORKSPACE_BEACON_TTL_MS)
    ) {
      return hostRunIndicator(validBeacon.state, doing);
    }
  }

  // Stage 1 truthful fallback to live `home_overview`.
  if (!status || status.kind === "unknown") return null;

  switch (status.kind) {
    case "working":
      return {
        kind: status.kind,
        tone: "working",
        shape: status.indicator,
        pulse: status.indicator === "dot",
        attention: status.attention,
        inlineLabel: "Working",
        detail: doing ? `${status.line} · ${doing}` : status.line,
      };
    case "waiting":
      return {
        kind: status.kind,
        tone: "needs-you",
        shape: status.indicator,
        pulse: false,
        attention: status.attention,
        inlineLabel: "Waiting",
        detail: status.line,
      };
    case "paused":
      return {
        kind: status.kind,
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Paused",
        detail: status.line,
      };
    case "key_off":
    case "key_ended":
      if (hostBinding) return hostBoundIndicator(hostBinding);
      return {
        kind: status.kind,
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Offline",
        detail: status.line,
      };
    case "connection_off":
      return {
        kind: status.kind,
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: "Offline",
        detail: status.line,
      };
    case "listening":
      return {
        kind: status.kind,
        tone: "ready",
        shape: "dot",
        pulse: false,
        attention: false,
        inlineLabel: null,
        detail: status.line,
      };
    case "not_listening":
    case "turn_only":
      return {
        kind: status.kind,
        tone: "offline",
        shape: "ring",
        pulse: false,
        attention: false,
        inlineLabel: null,
        detail: status.line,
      };
  }
}
