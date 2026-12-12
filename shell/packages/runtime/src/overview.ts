/**
 * The live state of a workspace's agents.
 *
 * Two reads meet here, each for what it is complete about:
 *
 *   - WHO IS HERE comes from the roster, the list the app already reads: the agent view, asked
 *     for whole, which the server cuts only at its row cap (1000, removed agents included). The
 *     home overview is far short of that: it stops at 25 people and 50 agents, leaves out an
 *     agent whose owner is no longer a member, and counts removed agents toward its 50.
 *   - WHAT EACH IS DOING comes from the server's home overview, whose shapes are the repository's
 *     shared contract (`src/protocol/home-contract.ts`).
 *
 * The words a row says are not written here. They are the repository's one status vocabulary,
 * `classifySeatStatus` (`src/protocol/seat-status.ts`), which the site and the command line also
 * use, fed the way the site feeds it. The work class is the server's word; an agent the overview
 * does not describe, or describes with a word this build does not know, reads "Status
 * unavailable" by that function's own rule. Nothing here guesses a state.
 */
import type { AgentWorkFacts, HomeOverview } from "../../../../src/protocol/home-contract.ts";
import { classifySeatStatus, type SeatClockOptions, type SeatStatus } from "../../../../src/protocol/seat-status.ts";
import type { AgentSeatRecord, WorkspaceMemberRecord } from "../../contracts/src/index.ts";

export type ServerWorkWord = "working" | "idle" | "disconnected";

/** One agent as the overview describes it. */
export interface AgentLive {
  /** The server's word for the work class. Null when it sent a word this build does not know. */
  readonly work: ServerWorkWord | null;
  /** The facts behind the word, as sent. A field the server left out is left out. */
  readonly facts: Partial<AgentWorkFacts>;
}

/**
 * Maximum client-clock age of a successful `home_overview` read before live status indicators
 * expire (3× the 30s live poll interval). Prevents cached `Working` badges or `Doing` titles
 * from persisting across tab sleep, hung requests, or missed refreshes.
 */
export const OVERVIEW_LIVE_MAX_AGE_MS = 90_000;

/**
 * Maximum backward client-clock skew tolerated before a cached overview is treated as stale.
 * Allows ordinary NTP corrections while failing closed on large clock jumps or future stamps.
 */
export const OVERVIEW_MAX_CLOCK_SKEW_MS = 60_000;

export interface WorkspaceOverview {
  readonly workspaceId: string;
  /** Live facts by agent id, lower case. An agent the answer does not describe is not in it. */
  readonly agents: Readonly<Record<string, AgentLive>>;
  /** Summary counts from home_overview.needs_you for this workspace. */
  readonly needsYou: { readonly asks: number; readonly assigned: number; readonly waiting: number };
  readonly generatedAt: string;
  /** Client wall-clock timestamp (ms) when the successful overview read was issued. */
  readonly receivedAtMs: number;
}

export type AgentStatus = SeatStatus;
export type AgentClock = SeatClockOptions;

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): string => (typeof value === "string" ? value : "");
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

function workWord(value: unknown): ServerWorkWord | null {
  return value === "working" || value === "idle" || value === "disconnected" ? value : null;
}

/** The whole answer is malformed unless it has the three top-level fields the function always returns. */
export function isHomeOverview(value: unknown): value is HomeOverview {
  return isRecord(value) && typeof value.viewer_user_id === "string" && typeof value.generated_at === "string" && Array.isArray(value.workspaces);
}

/**
 * One workspace of the overview. Null when the answer is malformed, does not hold that
 * workspace, or carries a non-finite read timestamp: the caller treats that as a failed read,
 * never as a workspace with no agents.
 */
export function workspaceOverviewFrom(
  raw: unknown,
  workspaceId: string,
  receivedAtMs?: number,
): WorkspaceOverview | null {
  if (!isHomeOverview(raw)) return null;
  const parsedGenerated = Date.parse(raw.generated_at);
  const stampedAtMs = receivedAtMs !== undefined ? receivedAtMs : parsedGenerated;
  if (typeof stampedAtMs !== "number" || !Number.isFinite(stampedAtMs)) return null;
  const found = (raw.workspaces as unknown[]).find(
    (workspace) => isRecord(workspace) && text(workspace.workspace_id).toLowerCase() === workspaceId.toLowerCase(),
  );
  if (!isRecord(found)) return null;
  const agents: Record<string, AgentLive> = {};
  for (const person of list(found.people)) {
    if (!isRecord(person)) continue;
    for (const agent of list(person.agents)) {
      if (!isRecord(agent)) continue;
      const principalId = text(agent.principal_id).toLowerCase();
      if (!principalId) continue;
      const status = isRecord(agent.status) ? agent.status : {};
      agents[principalId] = {
        work: workWord(status.work),
        facts: (isRecord(status.facts) ? status.facts : {}) as Partial<AgentWorkFacts>,
      };
    }
  }
  const rawNeeds = isRecord(found.needs_you) ? found.needs_you : {};
  const needsYou = {
    asks: list(rawNeeds.asks).length,
    assigned: list(rawNeeds.assigned).length,
    waiting: list(rawNeeds.waiting).length,
  };
  return {
    workspaceId: text(found.workspace_id),
    agents,
    needsYou,
    generatedAt: raw.generated_at,
    receivedAtMs: stampedAtMs,
  };
}

/**
 * Whether a workspace overview is still within its bounded client-clock lifetime since the last
 * successful read. Fails closed on null, non-finite timestamps, expired age, or excessive
 * backward clock skew.
 */
export function isOverviewFresh(
  overview: WorkspaceOverview | null,
  now: number,
  maxAgeMs: number = OVERVIEW_LIVE_MAX_AGE_MS,
): boolean {
  if (!overview) return false;
  if (!Number.isFinite(now) || !Number.isFinite(overview.receivedAtMs) || !Number.isFinite(maxAgeMs) || maxAgeMs < 0) {
    return false;
  }
  const ageMs = now - overview.receivedAtMs;
  return ageMs <= maxAgeMs && ageMs >= -OVERVIEW_MAX_CLOCK_SKEW_MS;
}

/** The overview's facts for one agent, or undefined when it does not describe that agent. */
export function agentLive(overview: WorkspaceOverview | null, principalId: string): AgentLive | undefined {
  return overview?.agents[principalId.toLowerCase()];
}

/**
 * What a row says about an agent, by the shared status function. The inputs are the ones the
 * site gives it for the same facts (People & agents in the site's dashboard).
 */
export function agentStatus(live: AgentLive | undefined, now: number, clock: AgentClock = {}): AgentStatus {
  if (!live) return classifySeatStatus({ statusUnavailable: true, ...clock }, now);
  const { facts } = live;
  return classifySeatStatus(
    present({
      transport: facts.transport,
      turnOnly: facts.turn_only,
      connection: facts.connection,
      wake: facts.wake,
      lastActivityAt: facts.last_activity_at,
      workingOn: isRecord(facts.working_on) ? { at: facts.working_on.at, until: facts.working_on.until } : null,
      doingTodo: isRecord(facts.doing) ? { since: facts.doing.since } : null,
      // An unknown word is not turned into a known one, and no state is worked out in its place.
      // A connection fault the facts state is still said: the shared function puts those first.
      ...(live.work === null ? { statusUnavailable: true } : { serverWork: live.work }),
      waitingSince: facts.messages_waiting_since,
      unseenCount: facts.messages_waiting_count ?? null,
      ...clock,
    }),
    now,
  );
}

/** Leaves out the facts a read did not carry instead of passing them as undefined. */
function present<T extends object>(value: T): { [K in keyof T]?: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(value).filter(([, entry]) => entry !== undefined)) as
    { [K in keyof T]?: Exclude<T[K], undefined> };
}

/**
 * The to-do the agent holds in Doing, when the reader may see its title. The server sends a null
 * title to a reader without access to the workspace's lists; that is not replaced by anything.
 */
export function agentDoingTitle(live: AgentLive | undefined): string | null {
  const title = isRecord(live?.facts.doing) ? live.facts.doing.title : null;
  return typeof title === "string" && title.trim() !== "" ? title : null;
}

export interface AgentGroup {
  /** The owner, or null when the roster names an owner who is not among the members. */
  readonly owner: { readonly userId: string; readonly displayName: string; readonly isViewer: boolean } | null;
  readonly agents: readonly AgentSeatRecord[];
}

const byName = (a: { name: string; principalId: string }, b: { name: string; principalId: string }) =>
  a.name.localeCompare(b.name, undefined, { sensitivity: "base" }) || a.principalId.localeCompare(b.principalId);

/**
 * The roster's agents under the people who own them: the reader first, then by name; people
 * with no agents are left out; agents whose owner is not among the members come last, together,
 * so none is dropped. The order is the site's (`groupParticipantsByOwner`).
 */
export function groupAgentsByOwner(
  roster: readonly AgentSeatRecord[],
  /** The people of the workspace, or null when that list did not load. */
  members: readonly WorkspaceMemberRecord[] | null,
  viewerUserId: string | null,
): AgentGroup[] {
  // Without the people there is nobody to group under: every agent lands in the one group that
  // has no owner, in name order. Whether that group is "owner not among the members" or "the
  // people did not load" is the caller's to say; it knows which list it passed.
  const people = members ?? [];
  const known = new Set(people.map((member) => member.userId));
  const groups: AgentGroup[] = [...people]
    .sort(
      (a, b) =>
        Number(b.userId === viewerUserId) - Number(a.userId === viewerUserId) ||
        a.displayName.localeCompare(b.displayName, undefined, { sensitivity: "base" }) ||
        a.userId.localeCompare(b.userId),
    )
    .map((member) => ({
      owner: { userId: member.userId, displayName: member.displayName, isViewer: member.userId === viewerUserId },
      agents: roster.filter((agent) => agent.ownerUserId === member.userId).sort(byName),
    }))
    .filter((group) => group.agents.length > 0);
  const unresolved = roster.filter((agent) => !known.has(agent.ownerUserId)).sort(byName);
  if (unresolved.length > 0) groups.push({ owner: null, agents: unresolved });
  return groups;
}

/**
 * Whether the reader may rename this agent. The server's rule (`rename_agent`): the agent's
 * owner, or an owner or admin of the workspace. The server still judges every request.
 */
export function mayManageAgent(agent: AgentSeatRecord, members: readonly WorkspaceMemberRecord[], viewerUserId: string | null): boolean {
  if (!viewerUserId) return false;
  if (agent.ownerUserId === viewerUserId) return true;
  const role = members.find((member) => member.userId === viewerUserId)?.role;
  return role === "owner" || role === "admin";
}

/**
 * Whether a section keeps the overview fresh on the timer. Agents, Channels (including threads
 * and 1:1 agent DMs), and Waiting on you display live agent statuses, so those views keep the
 * overview fresh on open, visibility return, and the 30s timer. Sections that do not surface
 * live agent activity leave the overview alone after workspace load.
 */
export function sectionKeepsOverviewLive(section: string): boolean {
  return section === "roster" || section === "channels" || section === "todos";
}

/** How many of the roster's agents the server says are working. */
export function workingAgentCount(roster: readonly AgentSeatRecord[], overview: WorkspaceOverview | null): number {
  return roster.filter((agent) => agentLive(overview, agent.principalId)?.work === "working").length;
}

/**
 * Why a rename did not happen, as a sentence for the row, from what the request threw.
 *
 * The server's own sentence is used where it sends one for the person (a name already in use;
 * a name outside the rule). It is read only from the error's `detail`, which holds text the
 * server sent and nothing else. An answer the server did give is decided: nothing was renamed.
 * Anything else is an outcome nobody knows; the caller reads the list again and lets the name on
 * the row answer.
 */
export function renameRefusal(error: unknown): { readonly decided: boolean; readonly message: string } {
  const e = isRecord(error) ? error : {};
  const status = typeof e.status === "number" ? e.status : 0;
  const code = text(e.code);
  const said = text(e.detail).trim();
  const refused = (message: string) => ({ decided: true, message });
  if (code === "principal_name_taken") return refused(said || "Another agent already uses that name. Choose another.");
  if (status === 403 || code === "principal_not_owned") return refused("Your role cannot rename this agent.");
  if (code === "principal_revoked" || code === "principal_not_found") return refused("This agent was removed.");
  if (status === 401) return refused("Your session ended. Nothing was renamed.");
  if (status === 429) return refused("Too many changes just now. Try again later.");
  if (status === 426) return refused("This version of the app is out of date. Reload it, then rename.");
  if (status === 400) return refused(said || "That name cannot be used.");
  // Any other refusal the server put a sentence to was still an answer.
  if (status === 409 && said) return refused("The server refused this rename.");
  return { decided: false, message: "The rename could not be confirmed." };
}
