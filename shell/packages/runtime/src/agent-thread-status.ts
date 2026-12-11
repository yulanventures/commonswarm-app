/**
 * Live work status of an agent's bound engine thread, as a sidebar status indicator.
 *
 * The engine decides the status. This module only names it in CommonSwarm's own status
 * vocabulary so an agent row draws it with the same mark, tone and label as every other status.
 */
import type { AgentStatusIndicator } from "./agent-status-indicator.ts";

export type AgentThreadWorkState =
  | "approval"
  | "input"
  | "guest_request"
  | "working"
  | "connecting"
  | "reconnecting"
  | "offline"
  | "waiting"
  | "failed"
  | "plan_ready"
  | "done";

/** The engine's own status wording, as its thread list shows it. */
const WORK_STATE_BY_ENGINE_LABEL: ReadonlyMap<string, AgentThreadWorkState> = new Map([
  ["pending approval", "approval"],
  ["awaiting input", "input"],
  ["guest request", "guest_request"],
  ["working", "working"],
  ["connecting", "connecting"],
  ["reconnecting", "reconnecting"],
  ["offline", "offline"],
  ["waiting", "waiting"],
  ["failed", "failed"],
  ["plan ready", "plan_ready"],
  ["completed", "done"],
]);

/** Null for wording this build does not know, so an unknown status is never renamed. */
export function agentThreadWorkStateFromEngineLabel(label: string | null | undefined): AgentThreadWorkState | null {
  if (typeof label !== "string") return null;
  return WORK_STATE_BY_ENGINE_LABEL.get(label.trim().toLowerCase()) ?? null;
}

export const AGENT_THREAD_WORK_LABELS: Readonly<Record<AgentThreadWorkState, string>> = Object.freeze({
  approval: "Approval",
  input: "Input",
  guest_request: "Request",
  working: "Working",
  connecting: "Connecting",
  reconnecting: "Reconnecting",
  offline: "Offline",
  waiting: "Waiting",
  failed: "Failed",
  plan_ready: "Plan ready",
  done: "Done",
});

export function agentThreadStatusIndicator(
  state: AgentThreadWorkState,
  hostLabel?: string | null,
): AgentStatusIndicator {
  const label = AGENT_THREAD_WORK_LABELS[state];
  const where = hostLabel ? ` on ${hostLabel}` : "";
  switch (state) {
    case "approval":
      return { kind: "waiting", tone: "needs-you", shape: "diamond", pulse: false, attention: true, inlineLabel: label, detail: `Waiting for your approval${where}` };
    case "input":
      return { kind: "waiting", tone: "needs-you", shape: "diamond", pulse: false, attention: true, inlineLabel: label, detail: `Waiting for your answer${where}` };
    case "guest_request":
      return { kind: "waiting", tone: "needs-you", shape: "diamond", pulse: false, attention: true, inlineLabel: label, detail: `A guest is waiting${where}` };
    case "failed":
      return { kind: "paused", tone: "needs-you", shape: "diamond", pulse: false, attention: true, inlineLabel: label, detail: `The last run failed${where}` };
    case "working":
      return { kind: "working", tone: "working", shape: "dot", pulse: true, attention: false, inlineLabel: label, detail: `Working${where}` };
    case "connecting":
      return { kind: "not_listening", tone: "offline", shape: "ring", pulse: false, attention: false, inlineLabel: label, detail: `Connecting${where}` };
    case "reconnecting":
      return { kind: "not_listening", tone: "offline", shape: "ring", pulse: false, attention: false, inlineLabel: label, detail: `Reconnecting${where}` };
    case "offline":
      return { kind: "not_listening", tone: "offline", shape: "ring", pulse: false, attention: false, inlineLabel: label, detail: hostLabel ? `${hostLabel} is offline` : "Offline" };
    case "waiting":
      return { kind: "listening", tone: "ready", shape: "dot", pulse: false, attention: false, inlineLabel: label, detail: `Waiting on background work${where}` };
    case "plan_ready":
      return { kind: "listening", tone: "ready", shape: "dot", pulse: false, attention: false, inlineLabel: label, detail: `A plan is ready${where}` };
    case "done":
      return { kind: "listening", tone: "ready", shape: "dot", pulse: false, attention: false, inlineLabel: label, detail: `Finished${where}` };
  }
}

/**
 * A host-bound agent whose host cannot be reached until something changes. `needsPerson` is
 * true when the person fixes it in Settings (pair, update, sign in) and false when only the
 * host can (it has not published its identity yet): that one stays quiet.
 */
export function agentHostStatusIndicator(input: {
  readonly hostLabel: string;
  readonly presenceLabel: string;
  readonly needsPerson: boolean;
}): AgentStatusIndicator {
  return input.needsPerson
    ? {
        kind: "not_listening",
        tone: "needs-you",
        shape: "diamond",
        pulse: false,
        attention: true,
        inlineLabel: input.presenceLabel,
        detail: `${input.hostLabel}: ${input.presenceLabel}`,
        action: "pair",
      }
    : {
        kind: "not_listening",
        tone: "offline",
        shape: "ring",
        pulse: false,
        attention: false,
        inlineLabel: input.presenceLabel,
        detail: `${input.hostLabel}: ${input.presenceLabel}`,
      };
}

/** The local thread of an agent could not be opened on this computer. */
export function agentThreadUnavailableIndicator(hostLabel?: string | null): AgentStatusIndicator {
  return {
    kind: "not_listening",
    tone: "needs-you",
    shape: "diamond",
    pulse: false,
    attention: true,
    inlineLabel: "Unavailable",
    detail: hostLabel ? `The thread on ${hostLabel} is unavailable` : "The thread is unavailable",
  };
}

/**
 * Provider that runs an agent, for its icon. Each value is a provider driver the engine
 * registers. Null when the model text names none this build knows: an unknown provider gets no
 * icon rather than a guessed one.
 */
export type AgentProviderKind =
  | "claudeAgent"
  | "codex"
  | "antigravity"
  | "cursor"
  | "muse"
  | "opencode"
  | "kiro"
  | "pi";

/** Leading word of the model or provider text. Grok models run on the `cursor` driver. */
const PROVIDER_RULES: ReadonlyArray<readonly [AgentProviderKind, RegExp]> = [
  ["claudeAgent", /^(?:claude|anthropic|fable|opus|sonnet|haiku)(?:[^a-z]|$)/],
  ["codex", /^(?:codex|openai|chatgpt|gpt|o[134])(?:[^a-z]|$)/],
  ["antigravity", /^(?:antigravity|agy|gemini)(?:[^a-z]|$)/],
  ["cursor", /^(?:grok|xai|cursor)(?:[^a-z]|$)/],
  ["muse", /^muse(?:[^a-z]|$)/],
  ["opencode", /^opencode(?:[^a-z]|$)/],
  ["kiro", /^kiro(?:[^a-z]|$)/],
  ["pi", /^pi(?:[^a-z]|$)/],
];

/**
 * Map a roster `model` (or provider) string to the provider that runs it. Reads the leading
 * word only ("claude-fable-5", "gpt-5.2-codex", "gemini 3 pro"). A "provider/model" pair is
 * read provider first, then model.
 */
export function resolveAgentProviderKind(...texts: ReadonlyArray<string | null | undefined>): AgentProviderKind | null {
  for (const text of texts) {
    if (typeof text !== "string") continue;
    for (const part of text.trim().toLowerCase().split("/")) {
      const word = part.trim();
      if (!word) continue;
      for (const [kind, rule] of PROVIDER_RULES) {
        if (rule.test(word)) return kind;
      }
    }
  }
  return null;
}

const PROVIDER_LABELS: Readonly<Record<AgentProviderKind, string>> = Object.freeze({
  claudeAgent: "Claude",
  codex: "Codex",
  antigravity: "Antigravity",
  cursor: "Grok Build",
  muse: "Muse Code",
  opencode: "OpenCode",
  kiro: "Kiro",
  pi: "Pi",
});

export function agentProviderLabel(kind: AgentProviderKind): string {
  return PROVIDER_LABELS[kind];
}
