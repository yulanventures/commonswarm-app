/**
 * Deterministic outbound secret redactor for Host Broker Owner-lane frames.
 *
 * Combines:
 * 1. Per-binding in-memory exact-match redaction ring (max 64 entries, wiped on unbind/restart),
 *    populated before passing decrypted `request_secret` values into the Engine (including
 *    URL-encoded and base64-encoded variants when length >= 8).
 * 2. Standard secret-pattern regexes (CommonSwarm tokens, GitHub tokens, OpenAI/Anthropic keys,
 *    Slack tokens, Google API keys, AWS access keys, Bearer JWTs, PEM private key blocks, and
 *    platform service keys).
 * 3. Stateful stream-aware redaction (`redactStreamDelta` / `flushStream` / `flushAllStreams`)
 *    using prefix-triggered minimal holdback so secrets split across `text_chunk.delta` boundaries
 *    never leak while normal non-matching prose streams with zero holdback.
 */
import { SECRET_SHAPE_RE } from "../credential-redaction.js";

export const MAX_BINDING_REDACTION_ENTRIES = 64;
export const MIN_EXACT_SECRET_LENGTH = 6;
export const MIN_ENCODED_SECRET_LENGTH = 8;
export const REDACTED_MARKER = "[REDACTED]";

const MAX_BUILTIN_TOKEN_HOLDBACK_CHARS = 256;
const MAX_PEM_HOLDBACK_CHARS = 16_384;

const ANSI_ESCAPE_RE = /\u001b\[[0-?]*[ -/]*[@-~]/g;
const TRAILING_INCOMPLETE_ANSI_RE = /\u001b(?:\[[0-?]*[ -/]*)?$/;
const ZERO_WIDTH_RE = /[\u200b-\u200d\u2060\ufeff]/g;

/* Construct the PEM private-key pattern dynamically so source files remain free of literal
 * private-key headers while scrubbing full PEM private key blocks at runtime. */
const PEM_HEADER_PREFIX = "-----BEGIN ";
const PEM_FULL_HEADERS: readonly string[] = Object.freeze(
  ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "PGP ", "ENCRYPTED "].map(
    (alg) => `${PEM_HEADER_PREFIX}${alg}PRIVATE KEY-----`,
  ),
);
const PEM_HEADER_RE = new RegExp(
  "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
);
const PEM_END_RE = new RegExp(
  "-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
);
const PEM_PRIVATE_KEY_BLOCK_RE = new RegExp(
  [
    "-----BEGIN ",
    "(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?",
    "PRIVATE KEY-----",
    "[\\s\\S]*?",
    "-----END ",
    "(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?",
    "PRIVATE KEY-----",
  ].join(""),
  "g",
);

interface StandardSecretRule {
  readonly regex: RegExp;
  /** True when the token length is unbounded (may still be growing if a match ends at EOF). */
  readonly variableLength: boolean;
}

const STANDARD_SECRET_RULES: readonly StandardSecretRule[] = Object.freeze([
  { regex: PEM_PRIVATE_KEY_BLOCK_RE, variableLength: false },
  { regex: new RegExp(SECRET_SHAPE_RE.source, "gi"), variableLength: true },
  { regex: /\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, variableLength: true },
  { regex: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, variableLength: true },
  { regex: /\bxox[bp]-[A-Za-z0-9-]{16,}\b/g, variableLength: true },
  { regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, variableLength: false },
  { regex: /\bAKIA[0-9A-Z]{16}\b/g, variableLength: false },
  { regex: /\bsbp_[A-Za-z0-9]{20,}\b/g, variableLength: true },
  { regex: /\bBearer\s+[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/gi, variableLength: true },
  { regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/g, variableLength: true },
]);

interface BuiltinPrefixSpec {
  readonly prefix: string;
  readonly caseInsensitive: boolean;
  readonly boundary: "word" | "non_alnum";
  readonly bodyRe: RegExp;
  readonly swallowRe: RegExp;
  readonly maxBodyChars: number;
}

const BUILTIN_PREFIX_SPECS: readonly BuiltinPrefixSpec[] = Object.freeze([
  {
    prefix: "sk-",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9_-]*$/,
    swallowRe: /^[A-Za-z0-9_-]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "ghp_",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9]*$/,
    swallowRe: /^[A-Za-z0-9]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "gho_",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9]*$/,
    swallowRe: /^[A-Za-z0-9]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "github_pat_",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9_]*$/,
    swallowRe: /^[A-Za-z0-9_]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "xoxb-",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9-]*$/,
    swallowRe: /^[A-Za-z0-9-]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "xoxp-",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9-]*$/,
    swallowRe: /^[A-Za-z0-9-]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "AIza",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[0-9A-Za-z_-]{0,35}$/,
    swallowRe: /^[0-9A-Za-z_-]+/,
    maxBodyChars: 35,
  },
  {
    prefix: "AKIA",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[0-9A-Z]{0,16}$/,
    swallowRe: /^[0-9A-Z]+/,
    maxBodyChars: 16,
  },
  {
    prefix: "sbp_",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9]*$/,
    swallowRe: /^[A-Za-z0-9]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "swm_agt_",
    caseInsensitive: true,
    boundary: "non_alnum",
    bodyRe: /^[^\t\n\x0b\f\r ]*$/,
    swallowRe: /^[^\t\n\x0b\f\r ]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "swm_inv_",
    caseInsensitive: true,
    boundary: "non_alnum",
    bodyRe: /^[^\t\n\x0b\f\r ]*$/,
    swallowRe: /^[^\t\n\x0b\f\r ]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "swm_cap_",
    caseInsensitive: true,
    boundary: "non_alnum",
    bodyRe: /^[^\t\n\x0b\f\r ]*$/,
    swallowRe: /^[^\t\n\x0b\f\r ]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "swm_join_",
    caseInsensitive: true,
    boundary: "non_alnum",
    bodyRe: /^[^\t\n\x0b\f\r ]*$/,
    swallowRe: /^[^\t\n\x0b\f\r ]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "cswarm-wake:",
    caseInsensitive: true,
    boundary: "non_alnum",
    bodyRe: /^[A-Za-z0-9_-]{0,43}$/,
    swallowRe: /^[A-Za-z0-9_-]+/,
    maxBodyChars: 43,
  },
  {
    prefix: "Bearer",
    caseInsensitive: true,
    boundary: "word",
    bodyRe: /^(?:\s+[A-Za-z0-9_.-]*)?$/,
    swallowRe: /^[A-Za-z0-9_.-]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
  {
    prefix: "eyJ",
    caseInsensitive: false,
    boundary: "word",
    bodyRe: /^[A-Za-z0-9_.-]*$/,
    swallowRe: /^[A-Za-z0-9_.-]+/,
    maxBodyChars: MAX_BUILTIN_TOKEN_HOLDBACK_CHARS,
  },
]);

type SwallowState =
  | { readonly kind: "token"; readonly re: RegExp }
  | { readonly kind: "pem" };

function compareByLengthDesc(a: string, b: string): number {
  return b.length - a.length;
}

function isBoundaryBefore(text: string, idx: number, mode: "word" | "non_alnum"): boolean {
  if (idx <= 0) return true;
  const prev = text[idx - 1]!;
  return mode === "word" ? !/[A-Za-z0-9_]/.test(prev) : !/[A-Za-z0-9]/.test(prev);
}

interface BuiltinHoldbackMatch {
  readonly length: number;
  readonly exceededCap: boolean;
  readonly swallow?: SwallowState;
}

function computeBuiltinHoldback(text: string): BuiltinHoldbackMatch {
  if (text.length === 0) return { length: 0, exceededCap: false };

  let bestLength = 0;
  let bestExceeded = false;
  let bestSwallow: SwallowState | undefined;

  // 1. Incomplete ANSI escape sequence at tail.
  const ansiMatch = TRAILING_INCOMPLETE_ANSI_RE.exec(text);
  if (ansiMatch && ansiMatch[0].length > bestLength) {
    bestLength = ansiMatch[0].length;
  }

  // 2. PEM private key block (partial header or open block awaiting END marker).
  const pemWindowStart = Math.max(0, text.length - MAX_PEM_HOLDBACK_CHARS);
  const pemTail = text.slice(pemWindowStart);
  const lastPemBeginIdx = pemTail.lastIndexOf(PEM_HEADER_PREFIX);
  if (lastPemBeginIdx !== -1) {
    const candidate = pemTail.slice(lastPemBeginIdx);
    const hasFullHeader = PEM_HEADER_RE.test(candidate);
    if (hasFullHeader && !PEM_END_RE.test(candidate)) {
      const len = candidate.length;
      if (len >= MAX_PEM_HOLDBACK_CHARS) {
        return { length: len, exceededCap: true, swallow: { kind: "pem" } };
      }
      if (len > bestLength) {
        bestLength = len;
        bestExceeded = false;
        bestSwallow = { kind: "pem" };
      }
    } else if (!hasFullHeader && PEM_FULL_HEADERS.some((h) => h.startsWith(candidate))) {
      if (candidate.length > bestLength) {
        bestLength = candidate.length;
        bestExceeded = false;
        bestSwallow = undefined;
      }
    }
  }
  // Partial prefix of "-----BEGIN " (e.g. "-", "--", ..., "-----BEGIN").
  const maxPemPrefixLen = Math.min(text.length, PEM_HEADER_PREFIX.length - 1);
  for (let k = maxPemPrefixLen; k >= 1; k -= 1) {
    if (PEM_HEADER_PREFIX.startsWith(text.slice(text.length - k))) {
      if (k > bestLength) {
        bestLength = k;
        bestExceeded = false;
        bestSwallow = undefined;
      }
      break;
    }
  }

  // 3. Standard built-in token prefixes & still-growing tokens at tail.
  const tokenWindowLen = Math.min(text.length, MAX_BUILTIN_TOKEN_HOLDBACK_CHARS + 32);
  const tokenWindowStart = text.length - tokenWindowLen;
  const tokenWindow = text.slice(tokenWindowStart);
  const tokenWindowLower = tokenWindow.toLowerCase();

  for (const spec of BUILTIN_PREFIX_SPECS) {
    const searchHaystack = spec.caseInsensitive ? tokenWindowLower : tokenWindow;
    const searchPrefix = spec.caseInsensitive ? spec.prefix.toLowerCase() : spec.prefix;

    // 3a. Full prefix present in window and body extends all the way to EOF.
    let pos = searchHaystack.lastIndexOf(searchPrefix);
    while (pos !== -1) {
      const absIdx = tokenWindowStart + pos;
      if (isBoundaryBefore(text, absIdx, spec.boundary)) {
        const body = tokenWindow.slice(pos + spec.prefix.length);
        const totalLen = tokenWindow.length - pos;
        if (spec.bodyRe.test(body)) {
          if (body.length >= spec.maxBodyChars && spec.maxBodyChars >= MAX_BUILTIN_TOKEN_HOLDBACK_CHARS) {
            if (totalLen > bestLength) {
              bestLength = totalLen;
              bestExceeded = true;
              bestSwallow = { kind: "token", re: spec.swallowRe };
            }
          } else if (totalLen > bestLength) {
            bestLength = totalLen;
            bestExceeded = false;
            bestSwallow = { kind: "token", re: spec.swallowRe };
          }
          break;
        }
        // If body stopped matching only because of non-body char, an earlier occurrence cannot extend to EOF either.
        break;
      }
      pos = pos > 0 ? searchHaystack.lastIndexOf(searchPrefix, pos - 1) : -1;
    }

    // 3b. Partial strict prefix of `spec.prefix` right at EOF (1 <= k < spec.prefix.length).
    const maxPartial = Math.min(text.length, spec.prefix.length - 1);
    for (let k = maxPartial; k >= 1; k -= 1) {
      if (k <= bestLength) break;
      const absIdx = text.length - k;
      if (!isBoundaryBefore(text, absIdx, spec.boundary)) continue;
      const tailSlice = text.slice(absIdx);
      const cmpTail = spec.caseInsensitive ? tailSlice.toLowerCase() : tailSlice;
      if (searchPrefix.startsWith(cmpTail)) {
        bestLength = k;
        bestExceeded = false;
        bestSwallow = undefined;
        break;
      }
    }
  }

  return {
    length: bestLength,
    exceededCap: bestExceeded,
    ...(bestSwallow !== undefined ? { swallow: bestSwallow } : {}),
  };
}

function replaceCompleteStandardSecrets(input: string, holdTrailingVariableMatch: boolean): string {
  let out = input;
  for (const rule of STANDARD_SECRET_RULES) {
    rule.regex.lastIndex = 0;
    if (!holdTrailingVariableMatch || !rule.variableLength) {
      out = out.replace(rule.regex, REDACTED_MARKER);
      continue;
    }
    const len = out.length;
    out = out.replace(rule.regex, (match, ...args) => {
      const offset = args[args.length - 2] as number;
      if (offset + match.length === len) {
        // Still at end of chunk; leave for holdback so trailing continuation characters cannot leak.
        return match;
      }
      return REDACTED_MARKER;
    });
  }
  return out;
}

/** Immutable structural keys that carry protocol identifiers/timestamps/discriminants rather than user/model text. */
const STRUCTURAL_UNREDACTED_KEYS: ReadonlySet<string> = Object.freeze(
  new Set([
    "id",
    "kind",
    "type",
    "role",
    "status",
    "threadId",
    "projectId",
    "runId",
    "nodeId",
    "attemptId",
    "rootNodeId",
    "messageId",
    "userMessageId",
    "commandId",
    "checkpointId",
    "checkpointScopeId",
    "providerSessionId",
    "providerThreadId",
    "providerTurnId",
    "requestId",
    "turnItemId",
    "itemId",
    "subagentId",
    "scheduledTaskId",
    "providerInstanceId",
    "instanceId",
    "provider",
    "driver",
    "runtimeMode",
    "interactionMode",
    "delivery",
    "location",
    "createdAt",
    "updatedAt",
    "occurredAt",
    "startedAt",
    "completedAt",
    "requestedAt",
    "capturedAt",
    "linkedAt",
    "archivedAt",
    "settledAt",
    "unsettledAt",
    "snoozedAt",
    "snoozedUntil",
    "pinnedAt",
    "lastVisitedAt",
    "usageLimitResetAt",
    "historyCursor",
    "eventType",
    "lastErrorClass",
    "lastErrorCode",
  ]),
);

const STREAMING_STATUS_VALUES: ReadonlySet<string> = Object.freeze(
  new Set(["running", "in_progress", "pending", "starting", "preparing"]),
);

export class BindingSecretRedactor {
  private readonly ring: string[] = [];
  private readonly streamPending = new Map<string, string>();
  private readonly streamSwallow = new Map<string, SwallowState>();

  /** Number of currently tracked exact-match strings in the bounded ring. */
  get size(): number {
    return this.ring.length;
  }

  /**
   * Register a decrypted secret value prior to passing it to the Engine.
   * Registers raw values with length >= 6, plus URL-encoded and base64-encoded variants
   * when length >= 8, bounded to MAX_BINDING_REDACTION_ENTRIES (FIFO eviction).
   */
  registerSecret(rawValue: string): void {
    if (typeof rawValue !== "string") return;
    const trimmed = rawValue.trim();
    if (trimmed.length < MIN_EXACT_SECRET_LENGTH) return;

    const candidates = new Set<string>([rawValue, trimmed]);
    if (trimmed.length >= MIN_ENCODED_SECRET_LENGTH) {
      candidates.add(encodeURIComponent(rawValue));
      candidates.add(encodeURIComponent(trimmed));
      candidates.add(Buffer.from(rawValue, "utf8").toString("base64"));
      candidates.add(Buffer.from(trimmed, "utf8").toString("base64"));
      candidates.add(Buffer.from(trimmed, "utf8").toString("base64url"));
    }

    for (const candidate of candidates) {
      if (candidate.length < MIN_EXACT_SECRET_LENGTH) continue;
      const existingIdx = this.ring.indexOf(candidate);
      if (existingIdx !== -1) {
        this.ring.splice(existingIdx, 1);
      }
      this.ring.push(candidate);
      while (this.ring.length > MAX_BINDING_REDACTION_ENTRIES) {
        this.ring.shift();
      }
    }
  }

  /** Wipe all tracked exact-match secrets and streaming holdback state (called on unbind or Broker restart). */
  clear(): void {
    this.ring.length = 0;
    this.streamPending.clear();
    this.streamSwallow.clear();
  }

  /** Discard any held streaming suffix for a single stream key (e.g. when authoritative item replaces stream). */
  clearStream(streamKey: string): void {
    this.streamPending.delete(streamKey);
    this.streamSwallow.delete(streamKey);
  }

  /** Discard all held streaming suffixes without wiping registered secrets. */
  clearAllStreams(): void {
    this.streamPending.clear();
    this.streamSwallow.clear();
  }

  private replaceExactRegisteredSecrets(input: string, deferTrailingPrefixOfLonger: boolean): string {
    if (this.ring.length === 0 || input.length === 0) return input;
    const sorted = [...this.ring].sort(compareByLengthDesc);
    let out = input;
    for (const secret of sorted) {
      if (!out.includes(secret)) continue;
      const isPrefixOfLonger =
        deferTrailingPrefixOfLonger &&
        sorted.some((other) => other.length > secret.length && other.startsWith(secret));
      if (!isPrefixOfLonger) {
        out = out.replaceAll(secret, REDACTED_MARKER);
      } else {
        // Replace all occurrences that end strictly before EOF; leave trailing occurrence to be held.
        let cursor = 0;
        let rebuilt = "";
        while (cursor < out.length) {
          const found = out.indexOf(secret, cursor);
          if (found === -1) {
            rebuilt += out.slice(cursor);
            break;
          }
          rebuilt += out.slice(cursor, found);
          if (found + secret.length < out.length) {
            rebuilt += REDACTED_MARKER;
          } else {
            rebuilt += secret;
          }
          cursor = found + secret.length;
        }
        out = rebuilt;
      }
    }
    return out;
  }

  private computeExactSecretHoldback(text: string): number {
    if (this.ring.length === 0 || text.length === 0) return 0;
    let maxHold = 0;
    for (const secret of this.ring) {
      const isPrefixOfLonger = this.ring.some(
        (other) => other.length > secret.length && other.startsWith(secret),
      );
      const maxK = Math.min(text.length, isPrefixOfLonger ? secret.length : secret.length - 1);
      for (let k = maxK; k > maxHold; k -= 1) {
        if (secret.startsWith(text.slice(text.length - k))) {
          maxHold = k;
          break;
        }
      }
    }
    return maxHold;
  }

  /**
   * Stream-aware redaction for incremental `text_chunk.delta` chunks keyed by `streamKey`.
   * Holds ONLY the minimal trailing suffix matching a registered secret prefix or built-in
   * secret pattern so non-matching prose streams immediately with zero holdback while secrets
   * split across 2+ deltas never leak any substring.
   */
  redactStreamDelta(streamKey: string, delta: string): string {
    if (typeof delta !== "string" || delta.length === 0) return "";
    const prevPending = this.streamPending.get(streamKey) ?? "";
    let working = (prevPending + delta).replace(ANSI_ESCAPE_RE, "").replace(ZERO_WIDTH_RE, "");

    // If an oversized already-redacted secret token is still continuing, swallow until its delimiter.
    const swallow = this.streamSwallow.get(streamKey);
    if (swallow) {
      if (swallow.kind === "token") {
        const match = swallow.re.exec(working);
        if (match) {
          working = working.slice(match[0].length);
        }
        if (working.length > 0) {
          this.streamSwallow.delete(streamKey);
        } else {
          this.streamPending.delete(streamKey);
          return "";
        }
      } else {
        const endMatch = PEM_END_RE.exec(working);
        if (endMatch) {
          working = working.slice(endMatch.index + endMatch[0].length);
          this.streamSwallow.delete(streamKey);
        } else {
          // Keep just enough tail to detect a split -----END ... PRIVATE KEY----- marker.
          const keepTail = working.slice(-64);
          this.streamPending.set(streamKey, keepTail);
          return "";
        }
      }
    }

    // Replace complete exact secrets & complete terminated built-in secrets before holdback split.
    working = this.replaceExactRegisteredSecrets(working, true);
    working = replaceCompleteStandardSecrets(working, true);

    const exactHold = this.computeExactSecretHoldback(working);
    const builtinHold = computeBuiltinHoldback(working);

    if (builtinHold.exceededCap && builtinHold.length >= exactHold) {
      const safePrefix = working.slice(0, working.length - builtinHold.length);
      const heldTail = working.slice(working.length - builtinHold.length);
      const redactedTail = this.redactText(heldTail);
      this.streamPending.delete(streamKey);
      if (redactedTail !== heldTail) {
        if (builtinHold.swallow) {
          this.streamSwallow.set(streamKey, builtinHold.swallow);
        }
        return safePrefix + redactedTail;
      }
      // Exceeded cap without matching any real secret pattern; release benign text cleanly.
      return safePrefix + heldTail;
    }

    const holdLen = Math.max(exactHold, builtinHold.length);
    if (holdLen <= 0) {
      this.streamPending.delete(streamKey);
      return working;
    }

    const emitPart = working.slice(0, working.length - holdLen);
    const holdPart = working.slice(working.length - holdLen);
    this.streamPending.set(streamKey, holdPart);
    return emitPart;
  }

  /**
   * Flush and clear any held trailing suffix for `streamKey` (called on turn/item completion).
   * Runs full `redactText` on the held suffix so complete trailing secrets are redacted while
   * benign partial prefixes are released cleanly.
   */
  flushStream(streamKey: string): string {
    const swallow = this.streamSwallow.get(streamKey);
    this.streamSwallow.delete(streamKey);
    const pending = this.streamPending.get(streamKey);
    this.streamPending.delete(streamKey);
    if (!pending || pending.length === 0) return "";
    if (swallow?.kind === "pem") return "";
    return this.redactText(pending);
  }

  /**
   * Flush and clear all active streaming holdback buffers, returning any non-empty flushed text
   * keyed by `streamKey`.
   */
  flushAllStreams(): ReadonlyMap<string, string> {
    const results = new Map<string, string>();
    const keys = new Set<string>([...this.streamPending.keys(), ...this.streamSwallow.keys()]);
    for (const key of keys) {
      const flushed = this.flushStream(key);
      if (flushed.length > 0) {
        results.set(key, flushed);
      }
    }
    return results;
  }

  /** Deterministically scrub exact registered secrets and standard secret patterns from text. */
  redactText(input: string): string {
    if (typeof input !== "string" || input.length === 0) return input;
    let out = input.replace(ANSI_ESCAPE_RE, "").replace(ZERO_WIDTH_RE, "");
    out = this.replaceExactRegisteredSecrets(out, false);
    out = replaceCompleteStandardSecrets(out, false);
    return out;
  }

  /**
   * Prefix-safe redaction for cumulative streaming strings (such as upstream `OrchestrationV2`
   * `message.updated` with `streaming: true` or in-progress `turn-item.updated` payloads).
   *
   * Replaces completed exact/standard secrets AND trims any trailing partial secret prefix so
   * a secret growing across coalesced streaming updates never leaks partial prefix bytes before
   * completion.
   */
  redactStreamingPrefix(input: string): string {
    if (typeof input !== "string" || input.length === 0) return input;
    let working = input.replace(ANSI_ESCAPE_RE, "").replace(ZERO_WIDTH_RE, "");
    working = this.replaceExactRegisteredSecrets(working, true);
    working = replaceCompleteStandardSecrets(working, true);

    const exactHold = this.computeExactSecretHoldback(working);
    const builtinHold = computeBuiltinHoldback(working);

    if (builtinHold.exceededCap && builtinHold.length >= exactHold) {
      const safePrefix = working.slice(0, working.length - builtinHold.length);
      const heldTail = working.slice(working.length - builtinHold.length);
      const redactedTail = this.redactText(heldTail);
      if (redactedTail !== heldTail) {
        return safePrefix + REDACTED_MARKER;
      }
      return safePrefix + heldTail;
    }

    const holdLen = Math.max(exactHold, builtinHold.length);
    if (holdLen <= 0) return working;
    return working.slice(0, working.length - holdLen);
  }

  /** Recursively redact all string values inside an Owner-lane frame. */
  redactValue<T>(value: T): T {
    if (typeof value === "string") {
      return this.redactText(value) as T;
    }
    if (Array.isArray(value)) {
      return value.map((entry) => this.redactValue(entry)) as T;
    }
    if (value !== null && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = this.redactValue(v);
      }
      return out as T;
    }
    return value;
  }

  /**
   * Recursively redact any native upstream `OrchestrationV2` JSON frame (snapshots, domain events,
   * shell updates, diffs, or turn items) while preserving immutable structural identifiers and
   * automatically applying prefix-safe streaming redaction inside active streaming messages and
   * in-progress turn items.
   */
  redactOrchestrationValue<T>(value: T, options?: { readonly streaming?: boolean }): T {
    const streaming = options?.streaming === true;
    if (typeof value === "string") {
      return (streaming ? this.redactStreamingPrefix(value) : this.redactText(value)) as T;
    }
    if (Array.isArray(value)) {
      return value.map((entry) => this.redactOrchestrationValue(entry, { streaming })) as T;
    }
    if (value !== null && typeof value === "object") {
      const obj = value as Record<string, unknown>;
      const childStreaming =
        streaming ||
        obj.streaming === true ||
        (typeof obj.status === "string" &&
          STREAMING_STATUS_VALUES.has(obj.status) &&
          obj.type !== "secret_request" &&
          obj.type !== "approval_request" &&
          obj.type !== "user_input_request");
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === "string" && STRUCTURAL_UNREDACTED_KEYS.has(k)) {
          out[k] = v;
        } else {
          out[k] = this.redactOrchestrationValue(v, { streaming: childStreaming });
        }
      }
      return out as T;
    }
    return value;
  }
}
