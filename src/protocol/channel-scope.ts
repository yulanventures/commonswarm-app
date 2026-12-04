/**
 * Pure scope provenance and selector helpers for supplemental channel Files & Brain
 * (ADR: design specification).
 *
 * Zero-dependency protocol module shared by Node, Deno edge functions, CLI, MCP, and UI.
 */

export const ARTIFACT_SCOPES = ["workspace", "channel"] as const;
export type ArtifactScope = typeof ARTIFACT_SCOPES[number];

export const ARTIFACT_READ_SCOPES = ["merged", "workspace", "channel"] as const;
export type ArtifactReadScope = typeof ARTIFACT_READ_SCOPES[number];

export interface ArtifactScopeProvenance {
  scope: ArtifactScope;
  channel_id: string | null;
  channel_slug: string | null;
}

export const SIGNAL_ATTACHMENT_SCOPE_MISMATCH_ERROR =
  "signal_attachment_scope_mismatch";

export const SIGNAL_ATTACHMENT_SCOPE_MISMATCH_MESSAGE =
  "A channel-scoped file can only be attached to messages in that same channel. Nothing was posted.";

export const CHANNEL_FILES_BRAIN_ARCHIVED_MESSAGE =
  "That channel is archived, so its files and Brain are read-only.";

const SCOPE_CHANNEL_SLUG_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const SCOPE_CHANNEL_SLUG_MAX = 32;
const SCOPE_RESERVED_CHANNEL_SLUGS: readonly string[] = ["all-signals", "general"];
const SCOPE_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isArtifactScope(value: unknown): value is ArtifactScope {
  return value === "workspace" || value === "channel";
}

export function isArtifactReadScope(value: unknown): value is ArtifactReadScope {
  return value === "merged" || value === "workspace" || value === "channel";
}

export function artifactScopeProvenance(
  channelId: string | null,
  channelSlug: string | null,
): ArtifactScopeProvenance {
  if (channelId === null) {
    return { scope: "workspace", channel_id: null, channel_slug: null };
  }
  return {
    scope: "channel",
    channel_id: channelId,
    channel_slug: channelSlug,
  };
}

export interface ParsedChannelTarget {
  channel: string | null;
  channel_id: string | null;
}

/**
 * Validates optional `{ channel?, channel_id? }` write/read selectors.
 * - Omitting both (or passing null/undefined) yields Workspace base (`{ channel: null, channel_id: null }`).
 * - Providing both non-null `channel` and non-null `channel_id` is refused.
 * - `channel` must normalize to a valid non-reserved channel slug (1..32 lowercase alphanumeric/hyphen).
 * - `channel_id` must be a valid UUID (v1-v8, RFC 4122 variant).
 */
export function parseOptionalChannelTarget(
  input: Record<string, unknown>,
):
  | { readonly ok: true; readonly target: ParsedChannelTarget }
  | { readonly ok: false; readonly reason: string } {
  const rawChannel = Object.hasOwn(input, "channel") ? input.channel : undefined;
  const rawChannelId = Object.hasOwn(input, "channel_id") ? input.channel_id : undefined;

  let channel: string | null = null;
  if (rawChannel !== undefined && rawChannel !== null) {
    if (typeof rawChannel !== "string") {
      return { ok: false, reason: "channel must be a valid channel slug" };
    }
    const normalized = rawChannel.trim().toLowerCase();
    if (
      normalized.length < 1 ||
      normalized.length > SCOPE_CHANNEL_SLUG_MAX ||
      !SCOPE_CHANNEL_SLUG_RE.test(normalized) ||
      SCOPE_RESERVED_CHANNEL_SLUGS.includes(normalized)
    ) {
      return { ok: false, reason: "channel must be a valid non-reserved channel slug" };
    }
    channel = normalized;
  }

  let channelId: string | null = null;
  if (rawChannelId !== undefined && rawChannelId !== null) {
    if (typeof rawChannelId !== "string" || !SCOPE_UUID_RE.test(rawChannelId)) {
      return { ok: false, reason: "channel_id must be a UUID" };
    }
    channelId = rawChannelId.toLowerCase();
  }

  if (channel !== null && channelId !== null) {
    return { ok: false, reason: "specify either channel or channel_id, not both" };
  }

  return { ok: true, target: { channel, channel_id: channelId } };
}

export interface ParsedReadScopeFilter {
  scope: ArtifactReadScope;
  channel: string | null;
  channel_id: string | null;
}

/**
 * Validates optional `{ scope?, channel?, channel_id? }` filters on `files` and `memory_search` reads.
 * Rejects contradictory `scope: "workspace"` combined with `channel` or `channel_id`.
 */
export function parseOptionalReadScopeFilter(
  input: Record<string, unknown>,
):
  | { readonly ok: true; readonly filter: ParsedReadScopeFilter }
  | { readonly ok: false; readonly reason: string } {
  const rawScope = Object.hasOwn(input, "scope") ? input.scope : undefined;
  let scope: ArtifactReadScope = "merged";
  if (rawScope !== undefined && rawScope !== null) {
    if (!isArtifactReadScope(rawScope)) {
      return { ok: false, reason: "scope must be merged, workspace, or channel" };
    }
    scope = rawScope;
  }
  const parsedTarget = parseOptionalChannelTarget(input);
  if (!parsedTarget.ok) return { ok: false, reason: parsedTarget.reason };
  if (
    scope === "workspace" &&
    (parsedTarget.target.channel !== null || parsedTarget.target.channel_id !== null)
  ) {
    return {
      ok: false,
      reason: "scope workspace cannot be combined with channel or channel_id",
    };
  }
  return {
    ok: true,
    filter: {
      scope,
      channel: parsedTarget.target.channel,
      channel_id: parsedTarget.target.channel_id,
    },
  };
}

/**
 * Pure check for whether a file's scope may attach to a signal placed in `placementChannelId`.
 * Workspace-base files (`fileChannelId === null`) attach anywhere; channel-scoped files attach
 * only to signals placed in that exact same channel.
 */
export function attachmentScopeMatchesPlacement(
  fileChannelId: string | null,
  placementChannelId: string | null,
): boolean {
  if (fileChannelId === null) return true;
  if (placementChannelId === null) return false;
  return fileChannelId.toLowerCase() === placementChannelId.toLowerCase();
}

/**
 * Canonical advisory lock key for `memory_save` (ADR Section 3.2):
 * `memory:<ws>:<channel_id ?? 'workspace'>:<subject_key>`.
 */
export function memorySaveLockKey(
  workspaceId: string,
  channelId: string | null,
  subjectKey: string,
): string {
  const scopeSegment = channelId === null ? "workspace" : channelId.toLowerCase();
  return `memory:${workspaceId.toLowerCase()}:${scopeSegment}:${subjectKey}`;
}
