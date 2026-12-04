/*
 * The apps a person's agents live in, and how each one joins a workspace.
 *
 * ONE CATALOG. Every client that offers "add an agent" reads this list: the site's panel, its
 * invitation page and guides, and the new app's Add an agent dialog. No screen types a second
 * list of hosts, steps, statuses or sentences. A client adds its own fields by host id (the site:
 * its mark, the evidence for a status, its instructions target).
 *
 * ONE ADDRESS. Every chat-app route is the hosted connector. Its address is HOSTED_MCP_RESOURCE,
 * the same constant the hosted authority enforces as the OAuth resource; nothing here retypes it.
 *
 * STATUS IS EVIDENCE, NOT HOPE. Each host carries the status the evidence supports today:
 *   ready      a named report measured the route working on production;
 *   untested   the vendor documents the route, CommonSwarm has not run it with that host;
 *   waiting    a vendor review has to happen before anyone can use it;
 *   null       not a hosted connector: the route uses a key.
 * Raising a status needs new evidence, not a new adjective. Words that would claim more
 * ("partner", "certified", "one-click", "wakes") are refused by the tests.
 *
 * PLAIN WORDS. Step text is what a person reads, so it uses the other app's own menu names and
 * none of ours (no seat, grant, claim, MCP tool names). The sentence a person pastes into the app
 * (joinPrompt) is the one place that names CommonSwarm's action, in words a model maps to
 * `claim_seat`. It is not a step: setup ends once the connector is on, and every screen shows the
 * sentence once, on its own.
 *
 * NOTHING ANYONE ELSE NAMED. A model in the other app reads that sentence as an instruction. It
 * holds fixed words and, at most, the name the person typed for their own agent just now. It never
 * holds a workspace's name or an agent's name: owners and admins set those, and quotation marks do
 * not keep such text from being read as an instruction. Which workspace, or which agent, is said on
 * our own screen, beside the sentence and never inside what is copied (WORKSPACE_CHOICE_LEAD,
 * AGENT_CHOICE_LEAD). The workspace is chosen on the approval page when the app signs in, or, for an
 * app already connected to more than one workspace, when the model asks: a claim without a
 * workspace joins Home only when Home is its one choice, and otherwise lists the workspaces to ask
 * about. No tool lets a model look a workspace up by name. The agent, when reconnecting, is chosen
 * when the model asks.
 *
 * No imports beyond this folder, and nothing that needs Node: browsers load this module.
 */

import { HOSTED_MCP_RESOURCE } from "./hosted-authority.js";
import { HOSTED_LISTS_NOTE } from "./hosted-lists-note.js";

export const AGENT_CONNECTOR_ADDRESS = HOSTED_MCP_RESOURCE;

export type AgentHostId =
  | "claude"
  | "chatgpt"
  | "muse"
  | "grok"
  | "grok-bot"
  | "gemini"
  | "claude-code"
  | "codex"
  | "cursor"
  | "other-app"
  | "terminal";

export type AgentHostGroup = "chat" | "coding" | "other";
export type AgentHostStatus = "ready" | "untested" | "waiting";

/** The chip text. Generated from the status, never typed per host. */
export const AGENT_HOST_STATUS_LABELS: Readonly<Record<AgentHostStatus, string>> = Object.freeze({
  ready: "Ready",
  untested: "Not tested yet",
  waiting: "Waiting for OpenAI",
});

export const AGENT_HOST_GROUP_LABELS: Readonly<Record<AgentHostGroup, string>> = Object.freeze({
  chat: "Chat apps",
  coding: "Coding tools",
  other: "Other",
});

/**
 * One numbered step. `text` may contain {workspace} and {email}; the picker renders those as
 * live slots filled with the signed-in person's workspace name and email.
 */
export interface AgentHostStep {
  text: string;
  /** Show the connector address with a Copy button under this step. */
  address?: boolean;
  /** A command or config block with a Copy button. */
  code?: string;
  /** A sentence to say to the agent, with a Copy button. */
  say?: string;
  /** A link the person opens to review setup in the host app. */
  link?: { href: string; label: string };
}

/** One app, as every client reads it. */
export interface AgentHostEntry {
  id: AgentHostId;
  name: string;
  /** Who makes it, in the row's second line. */
  maker: string;
  group: AgentHostGroup;
  /** Null only for routes that are not a hosted connector (the generated-prompt key flow). */
  status: AgentHostStatus | null;
  /** Shown to the person who joins by invitation. Coding tools are collapsed for them. */
  joiner: "primary" | "more" | "hidden";
  /** Desktop sign-in returns to localhost, which the approval service may refuse. */
  desktopSignIn: boolean;
  steps: readonly AgentHostStep[];
  notes: readonly string[];
  /** Steps for testing only, collapsed under their own heading. */
  testing?: { heading: string; steps: readonly AgentHostStep[] };
  /**
   * The app's own web address, for an "Open <app>" control. Only where the status evidence was
   * measured on that address; it opens the app, nothing more.
   */
  open?: { href: string; label: string };
}

/*
 * The sentences a person pastes into the app (panel consensus, 2026-11-16; the workspace's and the
 * agent's names taken out on 2026-12-01, see NOTHING ANYONE ELSE NAMED). A session names itself
 * when the person leaves the name blank, and is told not to take the app's name: two chats told
 * "as Claude" would otherwise become one agent. Nothing defaults the name to the app name.
 */
/**
 * The join sentence. `app` is the catalog's name for the app, or null where there is no one name
 * to avoid; `name` is what the person typed for their own agent, if anything. It takes nothing
 * else, so no workspace's name can reach it (see NOTHING ANYONE ELSE NAMED above).
 */
export function joinPrompt(input: { app: string | null; name?: string }): string {
  const name = input.name?.trim() ?? "";
  if (name) return `Join my workspace on CommonSwarm as "${name}", then post one short line saying what you're working on.`;
  const notApp = input.app?.trim() ? `, not just "${input.app.trim()}"` : "";
  return `Join my workspace on CommonSwarm. Pick a short name for your role in this session${notApp}, then post one short line saying what you're working on.`;
}

/**
 * The sentence that brings back an agent that already exists, without making a new one. The same
 * for every agent: the model lists the agents the connection already has and asks the person which
 * one, and the screen it was copied from says which (AGENT_CHOICE_LEAD).
 */
export const RECONNECT_PROMPT = "Reconnect to my workspace on CommonSwarm as one of the agents I already have. Ask me which one; don't make a new one.";

/**
 * Said beside a join sentence, before the workspace's name, which the screen shows and nothing
 * copies. The choice is made on the approval page when the app first connects, or when the app
 * asks because its connection covers more than one workspace.
 */
export const WORKSPACE_CHOICE_LEAD = "On the approval page, or when your app asks, choose";

/** Said beside the reconnect sentence, before the agent's name, which the screen shows and nothing copies. */
export const AGENT_CHOICE_LEAD = "When asked which agent, choose";

/** The app name a join sentence warns against; "Another app" has none. */
export function hostSayName(host: Pick<AgentHostEntry, "id" | "name">): string | null {
  return host.id === "other-app" ? null : host.name;
}

/** The existing agent name a typed name collides with, ignoring case and outer spaces. */
export function takenAgentName(name: string, existing: readonly string[]): string | null {
  const wanted = name.trim().toLocaleLowerCase();
  if (!wanted) return null;
  return existing.find((other) => other.trim().toLocaleLowerCase() === wanted) ?? null;
}

/** A measured join time is optional; missing or invalid metadata stays unknown. */
export function agentJoinedSentence(agentName: string, workspaceName: string, joinedAt?: string): string {
  const joined = joinedAt ? new Date(joinedAt) : null;
  const time = joined && Number.isFinite(joined.getTime())
    ? new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" }).formatToParts(joined)
      .map(part => part.type === "dayPeriod" ? part.value.toLocaleLowerCase() : part.value).join("")
    : null;
  return time
    ? `${agentName} joined ${workspaceName} at ${time}.`
    : `${agentName} joined ${workspaceName}.`;
}

const SIGN_IN_STEP: AgentHostStep = Object.freeze({
  text:
    "Sign in to CommonSwarm with the same account you use here ({email}). Tick {workspace} and choose Allow connection.",
});

/** Opens Claude's custom-connector form with public values prefilled; the person still reviews it. */
export function claudeInstallLink(address: string = AGENT_CONNECTOR_ADDRESS): string {
  return `https://claude.ai/customize/connectors?modal=add-custom-connector&connectorName=CommonSwarm&connectorUrl=${encodeURIComponent(address)}`;
}

/** The host name shown beside an external web open action (e.g. "claude.ai"); empty for relative or app-scheme links. */
export function openDestination(href: string): string {
  try {
    const url = new URL(href);
    return url.protocol === "https:" || url.protocol === "http:" ? url.host : "";
  } catch {
    return "";
  }
}

/**
 * Base64 of a text's UTF-8 bytes, with no help from the host: this module is loaded by browsers,
 * by Node and by a phone's runtime, and builds a link when it loads, so it leans on no global
 * that one of them might lack.
 */
function base64OfUtf8(text: string): string {
  const bytes: number[] = [];
  for (const part of encodeURIComponent(text).match(/%[0-9A-F]{2}|[^%]/g) ?? []) {
    bytes.push(part.length === 3 ? parseInt(part.slice(1), 16) : part.charCodeAt(0));
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i] ?? 0;
    const b = bytes[i + 1];
    const c = bytes[i + 2];
    out += alphabet.charAt(a >> 2);
    out += alphabet.charAt(((a & 3) << 4) | ((b ?? 0) >> 4));
    out += b === undefined ? "=" : alphabet.charAt(((b & 15) << 2) | ((c ?? 0) >> 6));
    out += c === undefined ? "=" : alphabet.charAt(c & 63);
  }
  return out;
}

/**
 * Cursor's documented install-link format: the server object, JSON-serialized, base64 of its
 * UTF-8 bytes, query-escaped. Built from the constant so the link cannot drift from the address.
 */
export function cursorInstallLink(address: string = AGENT_CONNECTOR_ADDRESS): string {
  return `cursor://anysphere.cursor-deeplink/mcp/install?name=commonswarm&config=${encodeURIComponent(base64OfUtf8(JSON.stringify({ url: address })))}`;
}

/*
 * What the joiner says to Muse. Plain words on purpose: she reads and copies it. It keeps the
 * substance (a custom connector, this address, sign-in outside chat, only the household
 * workspace) without the protocol names. The wording is not tested in Muse yet, which is why the
 * status says "Not tested yet".
 */
const museRequest =
  `Create a custom connector called CommonSwarm with this address: ${AGENT_CONNECTOR_ADDRESS}. ` +
  "It signs in with my own CommonSwarm account. Connect only my household workspace, and let me sign in outside this chat.";

export const AGENT_HOST_CATALOG: readonly AgentHostEntry[] = Object.freeze([
  {
    id: "claude",
    name: "Claude",
    maker: "Anthropic",
    group: "chat",
    status: "ready",
    joiner: "primary",
    desktopSignIn: false,
    steps: [
      {
        text: "Open Claude's Add custom connector form with CommonSwarm's name and address filled in:",
        link: { href: claudeInstallLink(), label: "Add to Claude" },
      },
      { text: "Review the name and address in Claude, then confirm to add the connector." },
      SIGN_IN_STEP,
      { text: "In a chat, open +, then Connectors, and turn on CommonSwarm." },
    ],
    notes: [
      `Tested for messages on claude.ai. ${HOSTED_LISTS_NOTE} The Claude desktop and mobile apps are not tested yet.`,
      "A Claude Free account can add one custom connector.",
    ],
    open: { href: "https://claude.ai/", label: "Open Claude" },
  },
  {
    id: "chatgpt",
    name: "ChatGPT and Dots",
    maker: "OpenAI",
    group: "chat",
    status: "waiting",
    joiner: "more",
    desktopSignIn: false,
    steps: [
      { text: "CommonSwarm is not in ChatGPT's apps yet. It needs OpenAI's review first. There is nothing to set up today." },
    ],
    notes: [
      "A Dot uses the same connection from its cloud. That is not tested yet.",
    ],
    testing: {
      heading: "Testing with ChatGPT developer mode",
      steps: [
        { text: "In ChatGPT, open Settings, then Security and login, and turn on Developer mode." },
        { text: "Add a new app named CommonSwarm with this address:", address: true },
        SIGN_IN_STEP,
      ],
    },
  },
  {
    id: "muse",
    name: "Muse",
    maker: "Meta AI",
    group: "chat",
    status: "untested",
    joiner: "primary",
    desktopSignIn: false,
    steps: [
      { text: "Open Muse in the Meta AI app." },
      { text: "Say:", say: museRequest },
      { text: "When Muse opens CommonSwarm, sign in with the same account you use here ({email}). Tick {workspace} and choose Allow connection." },
    ],
    notes: [],
  },
  {
    id: "grok",
    name: "Grok",
    maker: "xAI",
    group: "chat",
    status: "untested",
    joiner: "primary",
    desktopSignIn: false,
    steps: [
      { text: "On grok.com, open Connectors, then New Connector, then Custom." },
      { text: "Paste this address:", address: true },
      SIGN_IN_STEP,
    ],
    notes: ["Business accounts need an admin to add the connector first."],
  },
  {
    /* Not the grok.com connector above: a Grok Bot works on its own computer with the
       generated setup prompt (site/src/pages/guides/grok-bot.astro). Status stays null,
       like the terminal route it shares, so no screen may describe it as a connector. */
    id: "grok-bot",
    name: "Grok Bot",
    maker: "xAI",
    group: "chat",
    status: null,
    joiner: "primary",
    desktopSignIn: false,
    steps: [
      { text: "Give the Bot a name, then choose Copy setup prompt." },
      { text: "Paste that prompt into the Bot's chat. The Bot uses the cswarm tool on its own computer, connects itself, and confirms the result." },
      {
        text: "The full guide covers the optional wake preview and its limits:",
        link: { href: "/guides/grok-bot", label: "Read the Grok Bot guide" },
      },
    ],
    notes: [
      "Without wake, the Bot reads its messages whenever it checks, including at each turn. Wake is a preview, and waking an idle Bot has not been proved yet.",
    ],
  },
  {
    id: "gemini",
    name: "Gemini",
    maker: "Google",
    group: "chat",
    status: "untested",
    joiner: "primary",
    desktopSignIn: false,
    steps: [
      { text: "On gemini.google.com, open Settings, then Connected Apps, then Custom apps." },
      { text: "Paste this address and choose Next:", address: true },
      SIGN_IN_STEP,
      { text: "In a chat, type @ and pick CommonSwarm." },
    ],
    notes: [
      "Custom apps need a personal Google account in the US, age 18 or over, set to English, with Keep Activity on.",
    ],
  },
  {
    id: "claude-code",
    name: "Claude Code",
    maker: "Anthropic",
    group: "coding",
    status: "untested",
    joiner: "more",
    desktopSignIn: true,
    steps: [
      { text: "In a terminal, run:", code: `claude mcp add --transport http --scope user commonswarm ${AGENT_CONNECTOR_ADDRESS}` },
      { text: "Start a new Claude Code session, type /mcp, choose commonswarm and sign in with the same account you use here ({email}). Tick {workspace} and choose Allow connection." },
    ],
    notes: [],
  },
  {
    id: "codex",
    name: "Codex",
    maker: "OpenAI",
    group: "coding",
    status: "untested",
    joiner: "more",
    desktopSignIn: true,
    steps: [
      { text: "Add this to ~/.codex/config.toml:", code: `[mcp_servers.commonswarm]\nurl = "${AGENT_CONNECTOR_ADDRESS}"` },
      { text: "In a terminal, run this and sign in with the same account you use here ({email}). Tick {workspace} and choose Allow connection.", code: "codex mcp login commonswarm" },
    ],
    notes: [],
  },
  {
    id: "cursor",
    name: "Cursor",
    maker: "Anysphere",
    group: "coding",
    status: "untested",
    joiner: "more",
    desktopSignIn: true,
    steps: [
      {
        text: "On the computer where Cursor is installed, open this link and review the setup Cursor shows:",
        link: { href: cursorInstallLink(), label: "Add to Cursor" },
      },
      { text: "When Cursor asks, sign in with the same account you use here ({email}). Tick {workspace} and choose Allow connection." },
    ],
    notes: ["The link holds only the public address. It does not sign in or share anything by itself."],
  },
  {
    id: "other-app",
    name: "Another app",
    maker: "Any app that adds connectors by address",
    group: "other",
    status: "untested",
    joiner: "more",
    desktopSignIn: false,
    steps: [
      { text: "In the app, add a connector. It may be called a custom connector or an MCP server. Use this address:", address: true },
      SIGN_IN_STEP,
    ],
    notes: [],
  },
  {
    id: "terminal",
    name: "Terminal agent",
    maker: "Connect with a one-time key",
    group: "other",
    status: null,
    joiner: "hidden",
    desktopSignIn: false,
    steps: [],
    notes: [],
  },
] satisfies AgentHostEntry[]);

/** The catalog's hosts that join through the hosted connector (a status, not a key). */
export function connectorHosts(): AgentHostEntry[] {
  return AGENT_HOST_CATALOG.filter((host) => host.status !== null);
}

/*
 * An agent named after its app ("Claude", "Codex") is usually a session that kept the app's name,
 * so the joined card opens with Rename. The names are the catalog's own, ignoring case and outer
 * spaces; a combined name ("ChatGPT and Dots") counts each part. "Another app" has no name to match.
 */
const APP_NAMES = new Set(AGENT_HOST_CATALOG.flatMap((host) => {
  const name = hostSayName(host);
  return name ? [name, ...name.split(" and ")] : [];
}).map((name) => name.trim().toLocaleLowerCase()));

export function agentNameIsAppName(name: string): boolean {
  return APP_NAMES.has(name.trim().toLocaleLowerCase());
}

/** Said where a host's sign-in comes back to the desktop. Each client adds its own way out. */
export const DESKTOP_SIGN_IN_LEAD = "Sign-in from desktop apps may not work yet.";

/** Desktop sign-in guidance names a route available on that audience's screen (the site's two). */
export const DESKTOP_SIGN_IN_NOTE: Readonly<Record<"setter" | "joiner", string>> = Object.freeze({
  setter: `${DESKTOP_SIGN_IN_LEAD} If it fails, choose Terminal agent under More apps.`,
  joiner: `${DESKTOP_SIGN_IN_LEAD} If it fails, choose Open the workspace and add an agent later.`,
});

/**
 * Said once, inside each connector host's setup help. Every chat that uses one connection can use
 * the agents it creates, so a name is a label, not isolation; this is the plain form of that rule.
 */
export function privacyNote(hostName: string): string {
  return `Every chat in ${hostName} that uses this connection can use it. Keep private chats on a separate account or connection.`;
}

/** Said once on every host page; hosted agents are turn-only. */
export const TURN_ONLY_NOTE =
  "It does not check for messages on its own; it sees them when you chat with it.";

/* Which new agent is this attempt's: in its own import-free file, re-exported here. */
export { joinAttemptMatch, type JoinCandidate } from "./agent-join-match.js";
