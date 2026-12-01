/**
 * Connecting a new agent through the app it lives in (docs/slices/slice-3.md, part 4).
 *
 * The hosts, their steps, statuses and sentences are the repository's one catalog
 * (`src/protocol/agent-hosts.ts`), the one the site shows. Nothing here types a host, a step or
 * a sentence again. This module only says which of them the new app offers and in what order,
 * and which of the catalog's notes are true of this app.
 */
import {
  AGENT_HOST_STATUS_LABELS,
  DESKTOP_SIGN_IN_LEAD,
  TURN_ONLY_NOTE,
  connectorHosts,
  hostSayName,
  joinPrompt,
  privacyNote,
  type AgentHostEntry,
  type AgentHostStep,
} from "../../../../src/protocol/agent-hosts.ts";

export {
  AGENT_CONNECTOR_ADDRESS,
  agentJoinedSentence,
  joinAttemptMatch,
  openDestination,
  takenAgentName,
  type AgentHostEntry,
  type AgentHostStep,
} from "../../../../src/protocol/agent-hosts.ts";

/** How often the agents are read while a join is watched for, and for how long (as the site). */
export const JOIN_WATCH_EVERY_MS = 5_000;
export const JOIN_WATCH_FOR_MS = 15 * 60_000;
/** When the waiting line adds what to check. */
export const JOIN_WAITING_HINT_MS = 120_000;

/**
 * The apps offered here: the catalog's connector routes, in its order, the primary ones first.
 * A host with no status joins with a key, which is a later part; it is not offered.
 */
export function connectableHosts(): { readonly primary: readonly AgentHostEntry[]; readonly more: readonly AgentHostEntry[] } {
  const hosts = connectorHosts();
  return { primary: hosts.filter((host) => host.joiner === "primary"), more: hosts.filter((host) => host.joiner !== "primary") };
}

/** An app's status in the catalog's words: said only when it is not Ready. */
export function hostStatusLabel(host: Pick<AgentHostEntry, "status">): string | null {
  return host.status && host.status !== "ready" ? AGENT_HOST_STATUS_LABELS[host.status] : null;
}

/** A host that is waiting on its maker's review has nothing to set up and nothing to wait for. */
export function hostCanJoin(host: Pick<AgentHostEntry, "status">): boolean {
  return host.status === "ready" || host.status === "untested";
}

/**
 * What a row in the list of apps says beside the name: only that an app cannot be connected
 * yet. "Not tested yet" is said once, on the app's own view, not on every row.
 */
export function hostRowStatus(host: Pick<AgentHostEntry, "status">): string | null {
  return hostCanJoin(host) ? null : hostStatusLabel(host);
}

/**
 * The sentence a person pastes into the app, for the name typed so far.
 *
 * It does not carry the workspace's name, and this function is not given it. The sentence is
 * read by a model in another app, and a workspace is named by its owners and admins: put inside
 * the sentence, that name would reach the model as words in an instruction, and quotation marks
 * do not keep it from being read as one. The person chooses the workspace where the choice is
 * theirs to make: on the approval page when the app signs in, or in their own words when the
 * agent asks. This screen says which one to choose (`WORKSPACE_CHOICE_LEAD`).
 */
export function hostJoinSentence(host: Pick<AgentHostEntry, "id" | "name">, name: string): string {
  return joinPrompt({ workspace: "", app: hostSayName(host), name });
}

/** Said under the sentence, before the workspace's name, which this screen shows and nothing copies. */
export const WORKSPACE_CHOICE_LEAD = "When asked which workspace, choose";

/** Said in place of the waiting line while the watch's reads are failing: it is not "nobody joined". */
export const JOIN_CHECK_FAILING = "Cannot check for it right now.";

/**
 * The notes under an app's steps, each the catalog's own sentence. The desktop sign-in note is
 * its first sentence only: on the site it goes on to name "Terminal agent under More apps",
 * which this app does not offer.
 */
export function hostNotes(host: AgentHostEntry): string[] {
  return [
    ...(hostCanJoin(host) ? [TURN_ONLY_NOTE, privacyNote(host.id === "other-app" ? "that app" : host.name)] : []),
    ...(host.desktopSignIn ? [DESKTOP_SIGN_IN_LEAD] : []),
    ...host.notes,
  ];
}

/** A step's text in pieces: plain words, and the two slots a screen fills in. */
export function stepPieces(text: string): Array<{ readonly kind: "text" | "workspace" | "email"; readonly value: string }> {
  return text
    .split(/(\{workspace\}|\{email\})/u)
    .filter(Boolean)
    .map((part) => (part === "{workspace}" ? { kind: "workspace" as const, value: part } : part === "{email}" ? { kind: "email" as const, value: part } : { kind: "text" as const, value: part }));
}

/** Whether a step's link is one any shell can open: an https address. An app link is not. */
export function stepLinkOpensEverywhere(step: Pick<AgentHostStep, "link">): boolean {
  try {
    return step.link ? new URL(step.link.href, "https://commonswarm.com").protocol === "https:" : false;
  } catch {
    return false;
  }
}

/** Under the name field when another agent here already has the typed name (the site's own words). */
export function takenNameNote(taken: string, workspaceName: string | null): string {
  return `“${taken}” is already in ${workspaceName?.trim() || "this workspace"}.`;
}

/** Said when the clipboard refuses and the text is selected instead (the site's own words). */
export const COPY_BLOCKED_NOTE = "Copy is blocked here. The text is selected; press Command or Control and C.";

/** The waiting line. After two minutes it adds what to check (the site's own hint). */
export function joinWaitingLine(name: string, workspaceName: string | null, waitedMs: number): string {
  const line = `Waiting for ${name.trim() || "your agent"}…`;
  if (waitedMs < JOIN_WAITING_HINT_MS) return line;
  return `${line} Not there yet? Check that you allowed ${workspaceName?.trim() || "this workspace"} on the approval page, then paste the sentence again.`;
}
