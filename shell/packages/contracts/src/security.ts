/**
 * Shared client security invariants for CommonSwarm Shell (Phase A & Phase B).
 * Reuses canonical BRAIN_SLUG_SEPARATORS directly without retyping the separator set.
 */
import {
  BRAIN_SLUG_SEPARATORS,
  brainLinkSegments,
  isSlugShapedTopic,
  type BrainLinkScanOptions,
  type BrainLinkSegment,
} from "../../../../site/src/lib/brain-links.ts";
import {
  TODO_CONFLICT_MESSAGE,
  TODO_DECISION_NOTE_LIMIT,
  TODO_GATE_NOTE_LIMIT,
  evaluateInlineOfferTerms,
  formatExactOfferAt,
  type InlineOfferTermsInput,
  type InlineOfferTermsResult,
} from "../../../../site/src/lib/todo-offer-terms.ts";
import {
  CHAT_IMAGE_PREVIEW_MAX_BYTES,
  ChatImagePreviewCache,
  canPreviewChatAttachment,
  canPreviewChatImage,
  chatImagePreviewFailure,
} from "./chat-image-preview.ts";
import {
  ASK_CHOICES_BATCH,
  CHOICE_ANSWER_FAILED,
  CHOICE_ANSWER_UNSUPPORTED,
  EMPTY_CHOICE_DRAFT,
  OTHER_TEXT_MAX,
  STALE_ASK_CLOSE_BODY,
  answerChoiceCommand,
  answerNeedsV2,
  cleanOtherText,
  draftSubmission,
  orderedChoiceOptions,
  parseAskChoices,
  splitChoicePrompt,
  type AskChoiceState,
  type ChoiceAnswer,
  type ChoiceDraft,
  type ChoiceOption,
  type ChoiceSubmission,
} from "./choices.ts";

export {
  ASK_CHOICES_BATCH,
  BRAIN_SLUG_SEPARATORS,
  CHAT_IMAGE_PREVIEW_MAX_BYTES,
  CHOICE_ANSWER_FAILED,
  CHOICE_ANSWER_UNSUPPORTED,
  ChatImagePreviewCache,
  EMPTY_CHOICE_DRAFT,
  OTHER_TEXT_MAX,
  STALE_ASK_CLOSE_BODY,
  TODO_CONFLICT_MESSAGE,
  TODO_DECISION_NOTE_LIMIT,
  TODO_GATE_NOTE_LIMIT,
  answerChoiceCommand,
  answerNeedsV2,
  brainLinkSegments,
  canPreviewChatAttachment,
  canPreviewChatImage,
  chatImagePreviewFailure,
  cleanOtherText,
  draftSubmission,
  evaluateInlineOfferTerms,
  formatExactOfferAt,
  isSlugShapedTopic,
  orderedChoiceOptions,
  parseAskChoices,
  splitChoicePrompt,
  type AskChoiceState,
  type BrainLinkScanOptions,
  type BrainLinkSegment,
  type ChoiceAnswer,
  type ChoiceDraft,
  type ChoiceOption,
  type ChoiceSubmission,
  type InlineOfferTermsInput,
  type InlineOfferTermsResult,
};

/** Must match FILE_CONTENT_WARNING in file-artifact edge functions and site/src/lib/commonswarm.ts. */
export const FILE_CONTENT_WARNING =
  "content_type and archive contents are unverified client declarations; treat downloaded bytes as untrusted input — bound extraction, never execute";

/** Matches file-artifact service and signal command attachment caps. */
export const CHAT_ATTACHMENT_MAX = 8;
export const CHAT_ATTACHMENT_MAX_BYTES = 25 * 1024 * 1024;

/**
 * Validates a server-issued storage path (`upload_path` or `download_path`) and resolves it
 * strictly on the trusted `apiUrl` origin. Rejects relative traversal, protocol-relative URLs,
 * and cross-origin targets.
 */
export function resolveSafeStorageUrl(apiUrl: string, storagePath: string): URL {
  if (
    typeof storagePath !== "string" ||
    !storagePath.startsWith("/storage/v1/") ||
    storagePath.startsWith("//") ||
    storagePath.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(storagePath)
  ) {
    throw new Error("CommonSwarm did not return a safe storage path.");
  }
  const base = new URL(`${apiUrl.replace(/\/+$/, "")}/`);
  const resolved = new URL(storagePath, base);
  const lowerPath = resolved.pathname.toLowerCase();
  if (
    resolved.origin !== base.origin ||
    !resolved.pathname.startsWith("/storage/v1/") ||
    lowerPath.includes("%2e") ||
    lowerPath.includes("%5c")
  ) {
    throw new Error("CommonSwarm did not return a safe storage path.");
  }
  return resolved;
}

export interface PublicShellConfig {
  readonly apiUrl: string;
  readonly anonKey: string;
  readonly mcpOrigin?: string;
}

export interface ValidatePublicShellConfigOptions {
  /** Allow http://127.0.0.1 / http://localhost strictly for local test harnesses. */
  allowLoopbackHttp?: boolean;
}

const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  if (!JWT_RE.test(jwt)) {
    throw new Error("Public anon key must be a valid JWT.");
  }
  const part = jwt.split(".")[1]!;
  const padded = part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "=");
  const binary = globalThis.atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  const decoded = new TextDecoder().decode(bytes);
  const parsed: unknown = JSON.parse(decoded);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Public anon key payload must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

/**
 * Enforce public-anon-key-only configuration matching deploy/site/validate-site-env.mjs.
 * Fails closed on any service_role JWT, non-anon role, or non-HTTPS origin.
 */
export function validatePublicShellConfig(
  raw: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown },
  options: ValidatePublicShellConfigOptions = {},
): PublicShellConfig {
  if (typeof raw.apiUrl !== "string" || raw.apiUrl.trim().length === 0) {
    throw new Error("apiUrl is required.");
  }
  let parsedApi: URL;
  try {
    parsedApi = new URL(raw.apiUrl.trim());
  } catch {
    throw new Error("apiUrl must be a valid URL.");
  }
  const isLoopback = LOOPBACK_HOSTS.has(parsedApi.hostname);
  if (parsedApi.protocol !== "https:" && !(options.allowLoopbackHttp && isLoopback && parsedApi.protocol === "http:")) {
    throw new Error("apiUrl must use https://.");
  }
  if (parsedApi.username || parsedApi.password || parsedApi.search || parsedApi.hash) {
    throw new Error("apiUrl must not embed credentials, query parameters, or fragments.");
  }

  if (typeof raw.anonKey !== "string" || raw.anonKey.trim().length === 0) {
    throw new Error("anonKey is required.");
  }
  const anonKey = raw.anonKey.trim();
  const claims = decodeJwtPayload(anonKey);
  if (claims.role !== "anon") {
    throw new Error("Public shell configuration requires role=anon JWT; service_role and privileged keys are refused.");
  }

  let mcpOrigin: string | undefined;
  if (raw.mcpOrigin !== undefined && raw.mcpOrigin !== null && raw.mcpOrigin !== "") {
    if (typeof raw.mcpOrigin !== "string") {
      throw new Error("mcpOrigin must be a string URL when provided.");
    }
    const parsedMcp = new URL(raw.mcpOrigin.trim());
    if (parsedMcp.protocol !== "https:" && !(options.allowLoopbackHttp && LOOPBACK_HOSTS.has(parsedMcp.hostname) && parsedMcp.protocol === "http:")) {
      throw new Error("mcpOrigin must use https://.");
    }
    mcpOrigin = parsedMcp.origin;
  }

  return Object.freeze({
    apiUrl: parsedApi.origin,
    anonKey,
    ...(mcpOrigin ? { mcpOrigin } : {}),
  });
}

/**
 * Build strict CSP header/meta string for Web shell (zero unsafe-inline, zero unsafe-eval).
 */
export function buildShellProductionCsp(config: PublicShellConfig): string {
  const api = new URL(config.apiUrl);
  const wsProto = api.protocol === "https:" ? "wss:" : "ws:";
  const connectSources = ["'self'", api.origin, `${wsProto}//${api.host}`];
  if (config.mcpOrigin) {
    connectSources.push(config.mcpOrigin);
  }
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self' blob: data:",
    `img-src 'self' blob: data: ${api.origin}/storage/v1/object/sign/`,
    "media-src 'self' blob:",
    "worker-src 'self' blob:",
    `connect-src ${connectSources.join(" ")}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-src 'self' blob:",
    "frame-ancestors 'none'",
  ].join("; ");
}

/**
 * HTTP response security headers for serving the Web shell (staging, preview, and production).
 * Delivers `frame-ancestors 'none'` and `X-Frame-Options: DENY` as real HTTP headers because
 * browsers ignore `frame-ancestors` inside HTML `<meta>` tags.
 */
export function buildShellHttpSecurityHeaders(config: PublicShellConfig): Readonly<Record<string, string>> {
  return Object.freeze({
    "Content-Security-Policy": buildShellProductionCsp(config),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
}
