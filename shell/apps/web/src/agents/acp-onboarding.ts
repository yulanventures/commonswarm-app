/**
 * Pure domain & CLI command builder for first-class Hermes (`hermes-t3-acp`) and OpenClaw
 * (`openclaw-t3-acp`) native host onboarding in CommonSwarm `/app`.
 *
 * Security invariants:
 * - Zero DOM, zero Node imports, zero cloud-to-host command execution.
 * - Every user-supplied argument interpolated into copyable terminal commands is stripped of
 *   control/bidi characters and strictly POSIX single-quoted.
 * - Rejects `..` path traversal or relative paths for custom anchor directories.
 * - Always derives a `hermes` / `hermes-*` or `openclaw` / `openclaw-*` provider slug so
 *   Host Broker mandatory `owner_only` + empty `mcpServers` defaults are guaranteed.
 */

export type LocalAcpAgentKind = "hermes" | "openclaw";

export interface LocalAcpAgentSpec {
  readonly kind: LocalAcpAgentKind;
  readonly name: string;
  readonly subtitle: string;
  readonly binaryName: string;
  readonly defaultProviderId: string;
  readonly enforcedDefaults: readonly string[];
}

export const LOCAL_ACP_AGENT_CATALOG: readonly LocalAcpAgentSpec[] = Object.freeze([
  Object.freeze({
    kind: "hermes",
    name: "Hermes",
    subtitle: "Local host · ACP",
    binaryName: "hermes-t3-acp",
    defaultProviderId: "hermes",
    enforcedDefaults: Object.freeze(["owner_only", "mcpServers: []", "Isolated anchor"]),
  }),
  Object.freeze({
    kind: "openclaw",
    name: "OpenClaw",
    subtitle: "Local host · ACP",
    binaryName: "openclaw-t3-acp",
    defaultProviderId: "openclaw",
    enforcedDefaults: Object.freeze(["owner_only", "mcpServers: []", "Isolated anchor"]),
  }),
]);

export function getLocalAcpAgentSpec(kind: LocalAcpAgentKind): LocalAcpAgentSpec {
  return LOCAL_ACP_AGENT_CATALOG.find((entry) => entry.kind === kind) ?? LOCAL_ACP_AGENT_CATALOG[0]!;
}

const UNSAFE_CHARS_RE =
  /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function sanitizeAcpText(value: string): string {
  return value.replace(UNSAFE_CHARS_RE, "");
}

export function shellSingleQuote(value: string): string {
  const clean = sanitizeAcpText(value);
  return `'${clean.replace(/'/g, "'\\''")}'`;
}

export function deriveAcpProviderSlug(kind: LocalAcpAgentKind, rawName: string): string {
  const cleanName = sanitizeAcpText(rawName).trim().toLowerCase();
  if (!cleanName || cleanName === kind) return kind;
  const slug = cleanName
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  if (!slug || slug === kind) return kind;
  if (slug.startsWith(`${kind}-`)) {
    return slug.slice(0, 48).replace(/-+$/g, "") || kind;
  }
  return `${kind}-${slug}`.slice(0, 48).replace(/-+$/g, "") || kind;
}

export function validateOptionalAnchorPath(rawPath: string): {
  readonly normalized: string | null;
  readonly error: string | null;
} {
  const trimmed = sanitizeAcpText(rawPath).trim();
  if (!trimmed) return { normalized: null, error: null };
  if (!trimmed.startsWith("/")) {
    return { normalized: null, error: "Anchor directory must be an absolute path starting with /." };
  }
  const segments = trimmed.split(/[\\/]+/);
  if (segments.includes("..")) {
    return { normalized: null, error: "Anchor directory cannot contain '..' segments." };
  }
  if (trimmed === "/") {
    return { normalized: null, error: "Anchor directory cannot be '/'." };
  }
  return { normalized: trimmed, error: null };
}

export interface BuiltAcpOnboardingCommands {
  readonly spec: LocalAcpAgentSpec;
  readonly displayName: string;
  readonly providerId: string;
  readonly defaultAnchorDisplay: string;
  readonly discoverCommand: string;
  readonly addCommand: string;
  readonly anchorError: string | null;
}

export function buildAcpOnboardingCommands(params: {
  readonly kind: LocalAcpAgentKind;
  readonly agentName: string;
  readonly workspaceId?: string | null;
  readonly anchorRoot?: string;
}): BuiltAcpOnboardingCommands {
  const spec = getLocalAcpAgentSpec(params.kind);
  const displayName = sanitizeAcpText(params.agentName).trim().slice(0, 80) || spec.name;
  const providerId = deriveAcpProviderSlug(params.kind, displayName);
  const anchorCheck = validateOptionalAnchorPath(params.anchorRoot ?? "");
  const cleanWorkspaceId =
    typeof params.workspaceId === "string" && UUID_RE.test(params.workspaceId.trim())
      ? params.workspaceId.trim()
      : null;

  const parts: string[] = [
    "cswarm host add-acp-agent",
    `--kind ${params.kind}`,
    `--name ${shellSingleQuote(displayName)}`,
  ];
  if (providerId !== spec.defaultProviderId) {
    parts.push(`--provider-id ${shellSingleQuote(providerId)}`);
  }
  if (cleanWorkspaceId) {
    parts.push(`--workspace-id ${shellSingleQuote(cleanWorkspaceId)}`);
  }
  if (anchorCheck.normalized) {
    parts.push(`--anchor-root ${shellSingleQuote(anchorCheck.normalized)}`);
  }

  return Object.freeze({
    spec,
    displayName,
    providerId,
    defaultAnchorDisplay: `~/.commonswarm/acp-anchors/${providerId}`,
    discoverCommand: "cswarm host discover-acp",
    addCommand: parts.join(" "),
    anchorError: anchorCheck.error,
  });
}
