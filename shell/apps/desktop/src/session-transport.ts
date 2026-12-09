/**
 * Main-process security-hardened session transport for CommonSwarm Desktop (P0-5).
 *
 * Solves packaged Electron's `app://commonswarm` Origin rejection against `services/host-relay`
 * and adds the local Host Broker Unix Domain Socket fast path:
 *
 * 1. Remote hosts (`wss://.../relay/v1`):
 *    - Strictly validates target URL against `TRUSTED_DEPLOYMENT_RELAY_ORIGINS` / configured
 *      `apiUrl` origin via `assertSafeRelayUrlForApiOrigin` (renderer can NEVER dial arbitrary URLs).
 *    - Opens native WebSocket from the Electron main process, omitting browser `Origin` (or using
 *      an optional `Authorization: Bearer <ticket>` upgrade header when configured).
 *    - Validates EVERY outbound and inbound frame strictly against the closed `cs-relay-v1`
 *      allowlist (`<= 64 KiB` frame ceiling, `<= 48 KiB` chunk ceiling, closed 6-key workspace
 *      beacon schema) before crossing IPC.
 *
 * 2. Local host fast path (`Host Broker` UDS `owner.sock`, mode `0600`/`0660`, OS peercred):
 *    - Probes the local machine's enrolled Host Broker `owner.sock` UDS socket (verifying POSIX
 *      socket type, owner UID, and non-world-accessible permissions `mode & 0o007 === 0`).
 *    - When the target `deviceId` matches the local Host Broker's `device_id`, forwards
 *      binding-scoped `hello`, signed `OwnerCommand` envelopes, `dm_image_chunk` uploads, and
 *      real Broker push events (`hello_ack`, `ThreadSnapshot`, `ThreadDelta`,
 *      `PendingRequestResolved`, `fence_binding`) directly over `owner.sock` — allowing local
 *      sessions to work end-to-end even when the Cloud Relay is offline or unreachable.
 *
 * 3. Context fencing:
 *    - Every open session is bound to the main-owned `PinnedAccountContext`. Account switch,
 *      workspace switch, sign-out, sign-out-all, or host shutdown closes all active remote and
 *      local UDS sessions immediately.
 */
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readlinkSync } from "node:fs";
import { createConnection, type Socket } from "node:net";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { PinnedAccountContext, PublicShellConfig } from "../../../packages/contracts/src/index.ts";
import { encodeBase64 } from "../../../packages/session-client/src/crypto.ts";
import {
  assertSafeRelayUrlForApiOrigin,
  deriveRelayUrlFromApiUrl,
  validateAgentStatusBeacon,
  type RelayWebSocketLike,
} from "../../../packages/session-client/src/relay-client.ts";
import {
  DESKTOP_MAIN_AUTH_SENTINEL,
  isInboundPolicy,
  MAX_FIRST_AUTH_FRAME_BYTES,
  MAX_LOGICAL_CHUNK_BYTES,
  MAX_RAW_BYTES_PER_BASE64_CHUNK,
  MAX_WS_FRAME_BYTES,
  RELAY_CLOSE_AUTH_FAILED,
  RELAY_CLOSE_FENCED,
  RELAY_CLOSE_FORBIDDEN,
  RELAY_CLOSE_NORMAL,
  RELAY_PROTOCOL,
} from "../../../packages/session-client/src/types.ts";
import { DesktopIpcSecurityError } from "./ipc-guard.ts";
import type { InstallationControlKeys } from "./installation-control-key.js";
import type { BrokerOwnerStatusResult } from "../../../../src/host/cli/owner-ipc.js";
import type { DiscoveredLocalHost } from "./local-discovery-types.ts";

export type DesktopSessionLane = "owner" | "workspace_status";
export type DesktopSessionTransportKind = "relay" | "local_broker_uds";

export interface DesktopSessionOpenRequest {
  readonly lane: DesktopSessionLane;
  readonly relayUrl?: string;
  readonly deviceId?: string;
  readonly deviceGeneration?: number;
  readonly bindingId?: string;
  readonly bindingEpoch?: number;
  readonly stockControlKeyEpoch?: number;
  readonly workspaceId?: string;
  readonly localOnly?: boolean;
}

export interface DesktopSessionOpenResult {
  readonly sessionId: string;
  readonly transportKind: DesktopSessionTransportKind;
}

export type DesktopSessionEvent =
  | {
      readonly sessionId: string;
      readonly kind: "open";
      readonly transportKind: DesktopSessionTransportKind;
    }
  | {
      readonly sessionId: string;
      readonly kind: "message";
      readonly data: string;
    }
  | {
      readonly sessionId: string;
      readonly kind: "close";
      readonly code: number;
      readonly reason: string;
    }
  | {
      readonly sessionId: string;
      readonly kind: "error";
      readonly message: string;
    };

export type DesktopRemoteWebSocketFactory = (
  url: string,
  options: {
    readonly headers: Readonly<Record<string, string>>;
  },
) => RelayWebSocketLike;

export type DesktopRelayTicketMinter = (
  pinned: PinnedAccountContext,
  request: DesktopSessionOpenRequest,
  signal?: AbortSignal,
) => Promise<string>;

export interface DesktopSessionTransportOptions {
  readonly config: PublicShellConfig;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly localBrokerSocketPath?: string | null;
  readonly localBrokerSocketPathResolver?: () => string | null;
  readonly installationKeys?: InstallationControlKeys;
  readonly getEmbeddedOwnerToken?: (owner: string, device: string, generation: number) => string | null;
  /**
   * Optional main-process `relay-auth` ticket minter. When configured, Electron main mints and
   * injects short-lived relay tickets strictly inside main for remote WebSocket auth/reauth and
   * refuses renderer-supplied raw tickets.
   */
  readonly mintRelayTicket?: DesktopRelayTicketMinter;
  /**
   * Optional explicitly pinned non-root Host Broker service UID (e.g. `_cs_broker` UID on
   * hardened 3-UID macOS/Linux hosts). When omitted, reads `CS_HOST_BROKER_UID` /
   * `COMMONSWARM_HOST_BROKER_UID`. Never accepts UID `0`.
   */
  readonly localBrokerTrustedUid?: number | null;
  readonly localBrokerConnectTimeoutMs?: number;
  readonly maxConcurrentSessions?: number;
  readonly remoteWebSocketFactory?: DesktopRemoteWebSocketFactory;
  /**
   * When true, defers opening the remote WebSocket until the renderer sends the first `auth`
   * frame and passes `Authorization: Bearer <ticket>` on the HTTP upgrade request (in addition
   * to omitting any `Origin` header). Defaults to false (immediate native main-process WS
   * connect with omitted `Origin` header + standard `cs-relay-v1` first-frame auth).
   */
  readonly useBearerAuthHeaderOnUpgrade?: boolean;
  /**
   * Optional dark opt-in flag enabling PQC Slice B Owner Relay E2EE v2 frames
   * (`RelayHelloV2`, `RelayHelloAckV2`, `RelayRecordV2`) across both remote WS and local UDS.
   * Defaults to false so existing v1 behavior is unchanged.
   */
  readonly enableRelayE2eeV2?: boolean;
  readonly onSessionEvent?: (event: DesktopSessionEvent) => void;
  readonly nowMs?: () => number;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const SAFE_STREAM_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/u;
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_OUTBOUND_TYPES = new Set(["auth", "reauth", "ping"]);
const OWNER_OUTBOUND_TYPES = new Set(["DesktopOwnerCommand", "OwnerCommand", "ChunkFrame", "ChunkAck", "hello"]);
const OWNER_V2_OUTBOUND_TYPES = new Set(["RelayHelloV2", "RelayRecordV2"]);
const CONTROL_INBOUND_TYPES = new Set(["auth_ok", "reauth_ok", "pong", "ping", "error"]);
const OWNER_INBOUND_TYPES = new Set([
  "delivery_error",
  "hello_ack",
  "ThreadSnapshot",
  "ThreadDelta",
  "PendingRequestResolved",
  "CommandAck",
  "ChunkAck",
  "ChunkFrame",
]);
const OWNER_V2_INBOUND_TYPES = new Set(["RelayHelloAckV2", "RelayRecordV2"]);

const DEFAULT_MAX_CONCURRENT_SESSIONS = 32;
const DEFAULT_LOCAL_BROKER_TIMEOUT_MS = 1_500;
const LOCAL_BROKER_RPC_TIMEOUT_MS = 15_000;
const MAX_UDS_BUFFER_BYTES = 4_194_304; // 4 MiB ceiling on unread UDS NDJSON buffer (large diffs / shell snapshots)
const MAX_QUEUED_PRE_OPEN_FRAMES = 32;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasForbiddenPrototypeKeys(value: unknown, depth = 0): boolean {
  if (depth > 16 || value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenPrototypeKeys(item, depth + 1));
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) return true;
    if (hasForbiddenPrototypeKeys(obj[key], depth + 1)) return true;
  }
  return false;
}

/**
 * Strictly validate a `cs-relay-v1` JSON frame crossing the Electron main/renderer boundary.
 */
export function validateDesktopSessionFrame(
  rawJson: string,
  direction: "outbound" | "inbound",
  lane: DesktopSessionLane,
  options?: { readonly enableRelayE2eeV2?: boolean },
): Record<string, unknown> {
  if (typeof rawJson !== "string" || rawJson.length === 0) {
    throw new DesktopIpcSecurityError("invalid_session_frame", "Session frame must be a non-empty JSON string.");
  }
  const byteLen = Buffer.byteLength(rawJson, "utf8");
  if (byteLen > MAX_WS_FRAME_BYTES) {
    throw new DesktopIpcSecurityError(
      "frame_too_large",
      `Session frame (${byteLen} bytes) exceeds 64 KiB cap.`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new DesktopIpcSecurityError("invalid_session_frame", "Session frame is not valid JSON.");
  }
  if (!isPlainRecord(parsed) || hasForbiddenPrototypeKeys(parsed)) {
    throw new DesktopIpcSecurityError("invalid_session_frame", "Session frame must be a safe JSON object.");
  }
  const type = parsed.type;
  if (typeof type !== "string") {
    throw new DesktopIpcSecurityError("invalid_session_frame", "Session frame missing string type.");
  }

  if (direction === "outbound") {
    if (CONTROL_OUTBOUND_TYPES.has(type)) {
      if (type === "auth") {
        if (byteLen > MAX_FIRST_AUTH_FRAME_BYTES) {
          throw new DesktopIpcSecurityError("frame_too_large", "First-frame auth exceeds 4 KiB ceiling.");
        }
        if (parsed.protocol !== RELAY_PROTOCOL || typeof parsed.ticket !== "string" || parsed.ticket.length === 0) {
          throw new DesktopIpcSecurityError("invalid_session_frame", "Invalid cs-relay-v1 auth frame.");
        }
      } else if (type === "reauth") {
        if (typeof parsed.ticket !== "string" || parsed.ticket.length === 0) {
          throw new DesktopIpcSecurityError("invalid_session_frame", "Invalid cs-relay-v1 reauth frame.");
        }
      }
      return parsed;
    }

    if (lane === "owner" && OWNER_OUTBOUND_TYPES.has(type)) {
      if (parsed.lane !== "owner") {
        throw new DesktopIpcSecurityError("invalid_session_frame", "Owner frame must declare lane: owner.");
      }
      if (type === "ChunkFrame") {
        if (
          typeof parsed.stream_id !== "string" ||
          !SAFE_STREAM_ID_RE.test(parsed.stream_id) ||
          typeof parsed.payload !== "string" ||
          Buffer.byteLength(parsed.payload, "utf8") > MAX_LOGICAL_CHUNK_BYTES
        ) {
          throw new DesktopIpcSecurityError("invalid_session_frame", "Invalid outbound ChunkFrame payload or ceiling.");
        }
      }
      return parsed;
    }

    if (lane === "owner" && options?.enableRelayE2eeV2 === true && OWNER_V2_OUTBOUND_TYPES.has(type)) {
      if (parsed.v !== 2 || parsed.lane !== "owner") {
        throw new DesktopIpcSecurityError("invalid_session_frame", "Owner v2 frame must declare v: 2 and lane: owner.");
      }
      if (type === "RelayRecordV2") {
        if (
          typeof parsed.ciphertext !== "string" ||
          Buffer.byteLength(parsed.ciphertext, "utf8") > MAX_LOGICAL_CHUNK_BYTES
        ) {
          throw new DesktopIpcSecurityError("invalid_session_frame", "Outbound RelayRecordV2 exceeds 48 KiB payload cap.");
        }
      }
      return parsed;
    }

    throw new DesktopIpcSecurityError(
      "forbidden_session_frame",
      `Outbound frame type "${type}" is not permitted on ${lane} lane.`,
    );
  }

  // Inbound direction (relay / local broker -> renderer).
  if (CONTROL_INBOUND_TYPES.has(type)) {
    return parsed;
  }
  if (lane === "workspace_status") {
    if (type !== "agent_status_beacon" || validateAgentStatusBeacon(parsed) === null) {
      throw new DesktopIpcSecurityError(
        "forbidden_session_frame",
        "Workspace status lane accepts only validated 6-key agent_status_beacon frames.",
      );
    }
    return parsed;
  }
  if (OWNER_INBOUND_TYPES.has(type)) {
    if (type === "ChunkFrame") {
      if (
        typeof parsed.payload !== "string" ||
        Buffer.byteLength(parsed.payload, "utf8") > MAX_LOGICAL_CHUNK_BYTES
      ) {
        throw new DesktopIpcSecurityError("invalid_session_frame", "Inbound ChunkFrame exceeds 48 KiB ceiling.");
      }
    }
    return parsed;
  }
  if (options?.enableRelayE2eeV2 === true && OWNER_V2_INBOUND_TYPES.has(type)) {
    if (parsed.v !== 2 || parsed.lane !== "owner") {
      throw new DesktopIpcSecurityError("invalid_session_frame", "Inbound owner v2 frame must declare v: 2 and lane: owner.");
    }
    if (type === "RelayRecordV2") {
      if (
        typeof parsed.ciphertext !== "string" ||
        Buffer.byteLength(parsed.ciphertext, "utf8") > MAX_LOGICAL_CHUNK_BYTES
      ) {
        throw new DesktopIpcSecurityError("invalid_session_frame", "Inbound RelayRecordV2 exceeds 48 KiB payload cap.");
      }
    }
    return parsed;
  }

  throw new DesktopIpcSecurityError(
    "forbidden_session_frame",
    `Inbound frame type "${type}" is not permitted on ${lane} lane.`,
  );
}

function defaultMainWebSocketFactory(
  url: string,
  _options: { readonly headers: Readonly<Record<string, string>> },
): RelayWebSocketLike {
  if (typeof globalThis.WebSocket !== "function") {
    throw new DesktopIpcSecurityError("transport_unavailable", "Main-process WebSocket runtime is unavailable.");
  }
  // Node / Electron main process WebSocket omits any browser `Origin` header (`app://commonswarm`).
  return new globalThis.WebSocket(url) as unknown as RelayWebSocketLike;
}

const MAX_UDS_SYMLINK_HOPS = 16;
export const HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH = "/opt/commonswarm/ipc-broker/owner.sock";

function parsePositiveNonRootUid(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 1 && value <= 2_147_483_647 ? value : null;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!/^[1-9]\d*$/u.test(trimmed)) return null;
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 2_147_483_647 ? parsed : null;
  }
  return null;
}

/**
 * Resolve an explicitly pinned non-root Host Broker service UID from environment
 * (`CS_HOST_BROKER_UID` or `COMMONSWARM_HOST_BROKER_UID`). Returns `null` if unset or invalid.
 */
export function resolveTrustedLocalBrokerUid(
  env: Readonly<Record<string, string | undefined>> = process.env,
): number | null {
  const raw = env.CS_HOST_BROKER_UID?.trim() || env.COMMONSWARM_HOST_BROKER_UID?.trim();
  if (!raw) return null;
  return parsePositiveNonRootUid(raw);
}

// The installer writes this stamp under a root-owned installation tree. Use
// its UID as installation metadata independently of the stamp's PF freshness.
export function readInstalledBrokerUid(
  lstat: typeof lstatSync = lstatSync,
  readFile: typeof readFileSync = readFileSync,
): number | null {
  try {
    for (const path of ["/", "/opt", "/opt/commonswarm", "/opt/commonswarm/pf-stamp"]) {
      const stat = lstat(path);
      if (!stat.isDirectory() || stat.uid !== 0 || (stat.mode & 0o022) !== 0) return null;
    }
    const path = "/opt/commonswarm/pf-stamp/engine-pf.json";
    const stat = lstat(path);
    if (!stat.isFile() || stat.uid !== 0 || (stat.mode & 0o022) !== 0 || stat.size > 4096) return null;
    const stamp: unknown = JSON.parse(readFile(path, "utf8"));
    if (!isPlainRecord(stamp) || stamp.schemaVersion !== 1 || stamp.ok !== true ||
        stamp.anchorName !== "com.commonswarm.engine" || typeof stamp.brokerUid !== "number") return null;
    return parsePositiveNonRootUid(stamp.brokerUid);
  } catch {
    return null;
  }
}

export interface ResolveSecureLocalBrokerSocketOptions {
  /**
   * Explicitly pinned non-root Host Broker UID for hardened 3-UID deployments (`_cs_broker`).
   * Omit to read `CS_HOST_BROKER_UID` / `COMMONSWARM_HOST_BROKER_UID`; pass `null` to require
   * strictly same-UID ownership.
   */
  readonly trustedBrokerUid?: number | null;
  /** Test seam for verifying cross-UID checks without root `chown`. */
  readonly currentUidOverride?: number | null;
  readonly existsFn?: (path: string) => boolean;
  readonly lstatFn?: (path: string) => {
    readonly uid: number;
    readonly mode: number;
    isSymbolicLink(): boolean;
    isDirectory(): boolean;
    isSocket(): boolean;
  };
  readonly readlinkFn?: (path: string) => string;
}

function isProtectedAncestorDirectory(
  mode: number,
  uid: number,
  currentUid: number | null,
  trustedBrokerUid: number | null,
): boolean {
  if (
    currentUid !== null &&
    uid !== currentUid &&
    uid !== 0 &&
    (trustedBrokerUid === null || uid !== trustedBrokerUid)
  ) {
    return false;
  }
  // Reject any group-writable or world-writable ancestor UNLESS it is a root-owned sticky
  // directory (e.g. `/tmp` or `/private/tmp`, mode `0o1777`), where only root or the child's
  // owner can unlink/rename entries inside it.
  if ((mode & 0o022) !== 0) {
    return uid === 0 && (mode & 0o1000) !== 0;
  }
  return true;
}

/**
 * Walk every path component from `/` down to `socketPath` and verify that neither the socket
 * nor its direct parent directory nor any ancestor directory can be replaced by another local
 * user or group member between verification and `createConnection`:
 * - Rejects relative paths, control characters, and `..` traversal segments.
 * - Direct parent directory MUST be a non-symlink directory owned by this user OR an explicitly
 *   pinned non-root `trustedBrokerUid` (`CS_HOST_BROKER_UID`), with NO world bits (`(mode & 0o007) === 0`)
 *   and NO group or world write bits (`(mode & 0o022) === 0`), even if sticky.
 * - Every higher ancestor directory MUST be owned by this user, root (`0`), or `trustedBrokerUid`
 *   with NO group or world write bits (`(mode & 0o022) === 0`), except root-owned sticky dirs.
 * - Symlinks are rejected on both the socket and its direct parent; on higher ancestors, only
 *   root-owned OS symlinks (e.g. macOS `/var -> private/var`) are followed, and every component
 *   of the resolved target is verified from `/`.
 * - The socket itself MUST be a non-symlink Unix domain socket owned by the SAME UID as its
 *   direct parent directory (`stats.uid === directParentUid`), matching either `currentUid` or
 *   `trustedBrokerUid`, with zero world access bits (`(mode & 0o007) === 0`).
 *
 * Returns the verified canonical path (symlink-free) on success, or `null` if unsafe.
 */
export function resolveSecureLocalBrokerSocketPath(
  socketPath: string,
  options?: ResolveSecureLocalBrokerSocketOptions,
): string | null {
  if (!socketPath || typeof socketPath !== "string" || /[\x00-\x1f\x7f]/u.test(socketPath)) {
    return null;
  }
  const exists = options?.existsFn ?? existsSync;
  const lstat = options?.lstatFn ?? lstatSync;
  const readlink = options?.readlinkFn ?? readlinkSync;
  if (!isAbsolute(socketPath) || !exists(socketPath)) {
    return null;
  }

  let trustedBrokerUid: number | null;
  if (options?.trustedBrokerUid !== undefined) {
    if (options.trustedBrokerUid === null) {
      trustedBrokerUid = null;
    } else {
      const parsed = parsePositiveNonRootUid(options.trustedBrokerUid);
      if (parsed === null) {
        return null;
      }
      trustedBrokerUid = parsed;
    }
  } else {
    trustedBrokerUid = resolveTrustedLocalBrokerUid(process.env) ??
      (process.platform === "darwin" && socketPath === HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH
        ? readInstalledBrokerUid()
        : null);
  }

  const rawSegments = socketPath.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (rawSegments.length < 2 || rawSegments.some((seg) => seg === "..")) {
    return null;
  }

  const currentUid =
    options?.currentUidOverride !== undefined
      ? options.currentUidOverride
      : typeof process.getuid === "function"
        ? process.getuid()
        : null;
  const hardenedPath = socketPath === HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH;
  const isAllowedBrokerOwnerUid = (uid: number): boolean => {
    if (hardenedPath) return trustedBrokerUid !== null && uid === trustedBrokerUid;
    return currentUid === null || uid === currentUid || uid === trustedBrokerUid;
  };

  try {
    let remaining = [...rawSegments];
    let currentPath = "/";
    let symlinkHops = 0;
    let directParentUid: number | null = null;

    // Verify filesystem root `/` itself before descending.
    const rootStats = lstat("/");
    if (
      rootStats.isSymbolicLink() ||
      !rootStats.isDirectory() ||
      !isProtectedAncestorDirectory(rootStats.mode, rootStats.uid, currentUid, trustedBrokerUid)
    ) {
      return null;
    }

    while (remaining.length > 0) {
      const segment = remaining.shift()!;
      const isFinal = remaining.length === 0;
      const isDirectParent = remaining.length === 1;
      const nextPath = currentPath === "/" ? `/${segment}` : join(currentPath, segment);
      const stats = lstat(nextPath);

      if (stats.isSymbolicLink()) {
        // Never permit a symlink for the socket itself or its direct parent directory.
        if (isFinal || isDirectParent) {
          return null;
        }
        // Only follow root-owned OS ancestor symlinks (e.g. macOS `/var -> private/var`,
        // `/tmp -> private/tmp`), then re-verify the entire resolved path from `/`.
        if (currentUid !== null && stats.uid !== 0) {
          return null;
        }
        symlinkHops += 1;
        if (symlinkHops > MAX_UDS_SYMLINK_HOPS) {
          return null;
        }
        const linkTarget = readlink(nextPath);
        if (!linkTarget || /[\x00-\x1f\x7f]/u.test(linkTarget)) {
          return null;
        }
        const resolvedAncestor = isAbsolute(linkTarget)
          ? resolve(linkTarget)
          : resolve(currentPath, linkTarget);
        const resolvedSegments = resolvedAncestor
          .split("/")
          .filter((seg) => seg.length > 0 && seg !== ".");
        if (resolvedSegments.some((seg) => seg === "..")) {
          return null;
        }
        remaining = [...resolvedSegments, ...remaining];
        currentPath = "/";
        directParentUid = null;
        continue;
      }

      if (isFinal) {
        if (!stats.isSocket()) return null;
        // Refuse world-accessible sockets (other r/w/x bits MUST be 0).
        if ((stats.mode & 0o007) !== 0) return null;
        if (!isAllowedBrokerOwnerUid(stats.uid)) {
          return null;
        }
        if (directParentUid !== null && stats.uid !== directParentUid) {
          return null;
        }
        return nextPath;
      }

      if (!stats.isDirectory()) {
        return null;
      }

      if (isDirectParent) {
        // Direct parent MUST be owned by this user or pinned Broker UID, with zero world bits
        // and NO group or world write bits (`0700` or `0750`).
        if ((stats.mode & 0o007) !== 0) return null;
        if ((stats.mode & 0o022) !== 0) return null;
        if (!isAllowedBrokerOwnerUid(stats.uid)) {
          return null;
        }
        directParentUid = stats.uid;
      } else if (!isProtectedAncestorDirectory(stats.mode, stats.uid, currentUid, trustedBrokerUid)) {
        return null;
      }

      currentPath = nextPath;
    }

    return null;
  } catch {
    return null;
  }
}

export function verifySecureLocalBrokerSocket(
  socketPath: string,
  options?: ResolveSecureLocalBrokerSocketOptions,
): boolean {
  return resolveSecureLocalBrokerSocketPath(socketPath, options) !== null;
}

/**
 * Resolve the default host-local Host Broker `owner.sock` path (never `bridge.sock`).
 */
export function defaultLocalBrokerSocketPath(
  env: Readonly<Record<string, string | undefined>> = process.env,
  homeDir: string = homedir(),
  existsFn: (path: string) => boolean = existsSync,
): string | null {
  const explicit =
    env.CS_HOST_OWNER_SOCKET?.trim() ||
    env.COMMONSWARM_HOST_OWNER_SOCKET?.trim() ||
    env.CS_HOST_BROKER_SOCKET?.trim();
  if (explicit) return explicit;
  const stateDir = env.CS_HOST_STATE_DIR?.trim();
  if (stateDir) return join(stateDir, "owner.sock");
  if (resolveTrustedLocalBrokerUid(env) !== null || existsFn(HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH)) {
    return HARDENED_LOCAL_BROKER_OWNER_SOCKET_PATH;
  }
  if (homeDir && isAbsolute(homeDir)) {
    return join(homeDir, ".commonswarm", "host", "owner.sock");
  }
  return null;
}

function matchDiscoveredLocalHost(
  status: unknown,
  userId: string,
  workspaceId: string,
  pins: readonly unknown[],
): DiscoveredLocalHost | null {
  if (!isPlainRecord(status)) return null;
  const { device_id, device_generation, owner_user_id, identity_pubkey_ed25519 } = status;
  if (owner_user_id !== userId || typeof device_id !== "string" || !UUID_RE.test(device_id) ||
      typeof device_generation !== "number" || !Number.isSafeInteger(device_generation) || device_generation < 1 ||
      typeof identity_pubkey_ed25519 !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(identity_pubkey_ed25519) ||
      !pins.some((pin) => isPlainRecord(pin) && pin.deviceId === device_id &&
        pin.deviceGeneration === device_generation && pin.identityPubEd25519 === identity_pubkey_ed25519)) return null;

  const activeIds = new Set(Array.isArray(status.active_binding_ids) ? status.active_binding_ids : []);
  const bindings = [];
  for (const binding of Array.isArray(status.bindings) ? status.bindings : []) {
    if (!isPlainRecord(binding) || binding.workspace_id !== workspaceId) continue;
    const { binding_id, binding_epoch, principal_id, engine_env_id, engine_project_id, engine_thread_id, inbound_policy } = binding;
    if (typeof binding_id !== "string" || !UUID_RE.test(binding_id) || !activeIds.has(binding_id) ||
        typeof binding_epoch !== "number" || !Number.isSafeInteger(binding_epoch) || binding_epoch < 1 ||
        typeof principal_id !== "string" || typeof engine_env_id !== "string" ||
        typeof engine_project_id !== "string" || !isInboundPolicy(inbound_policy) ||
        (engine_thread_id !== null && typeof engine_thread_id !== "string")) continue;
    bindings.push({ bindingId: binding_id, bindingEpoch: binding_epoch, principalId: principal_id,
      inboundPolicy: inbound_policy, engineEnvId: engine_env_id,
      engineProjectId: engine_project_id, engineThreadId: engine_thread_id });
  }
  const allowed = isPlainRecord(status.policy) ? status.policy.allowed_providers : null;
  return { deviceId: device_id, deviceGeneration: device_generation, identityPubEd25519: identity_pubkey_ed25519,
    ...(Array.isArray(allowed) ? { providers: allowed.filter((p): p is string => typeof p === "string") } : {}),
    bindings };
}

interface LocalBrokerHelloResult {
  readonly device_id: string;
  readonly device_generation: number;
  readonly broker_time_ms: number;
  readonly authorized_binding_ids?: readonly string[];
}

interface LocalBrokerPendingRpc {
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: { readonly code: string; readonly message: string; readonly httpStatus?: number }) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

interface ManagedSession {
  readonly sessionId: string;
  readonly lane: DesktopSessionLane;
  readonly pinned: PinnedAccountContext;
  readonly expectedWorkspaceId: string | null | undefined;
  readonly transportKind: DesktopSessionTransportKind;
  readonly targetDeviceId?: string;
  readonly targetDeviceGeneration?: number;
  targetBindingId?: string;
  targetBindingEpoch?: number;
  closed: boolean;
  sendFrame(validatedFrame: Record<string, unknown>, rawJson: string): Promise<void>;
  close(code: number, reason: string, emitCloseEvent: boolean): void;
}

class LocalBrokerUdsConnection {
  private readonly socket: Socket;
  private readonly pending = new Map<string, LocalBrokerPendingRpc>();
  private readonly onPushEvent: (event: Record<string, unknown>) => void;
  private readonly onClosed: (reason: string) => void;
  private buffer = "";
  private closed = false;

  constructor(
    socket: Socket,
    handlers: {
      readonly onPushEvent: (event: Record<string, unknown>) => void;
      readonly onClosed: (reason: string) => void;
    },
  ) {
    this.socket = socket;
    this.onPushEvent = handlers.onPushEvent;
    this.onClosed = handlers.onClosed;

    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      if (Buffer.byteLength(this.buffer, "utf8") + Buffer.byteLength(chunk, "utf8") > MAX_UDS_BUFFER_BYTES) {
        this.destroy();
        return;
      }
      this.buffer += chunk;
      let idx: number;
      while ((idx = this.buffer.indexOf("\n")) !== -1) {
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        this.handleLine(line);
      }
    });
    socket.on("error", () => {
      this.finishClose("uds_error");
    });
    socket.on("close", () => {
      this.finishClose("uds_closed");
    });
  }

  private handleLine(line: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return;
    }
    if (!isPlainRecord(parsed)) return;
    if (parsed.type === "event" && isPlainRecord(parsed.event)) {
      this.onPushEvent(parsed.event);
      return;
    }
    if (parsed.type === "response" && typeof parsed.id === "string") {
      const entry = this.pending.get(parsed.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      this.pending.delete(parsed.id);
      if (parsed.ok === true) {
        entry.resolve(parsed.result);
      } else {
        const errObj = isPlainRecord(parsed.error) ? parsed.error : null;
        entry.reject({
          code: typeof errObj?.code === "string" ? errObj.code : "broker_rejected",
          message: typeof errObj?.message === "string" ? errObj.message : "Local Host Broker rejected request.",
          httpStatus: typeof errObj?.httpStatus === "number" ? errObj.httpStatus : 403,
        });
      }
    }
  }

  call<T>(method: string, params: Record<string, unknown> = {}, timeoutMs = LOCAL_BROKER_RPC_TIMEOUT_MS): Promise<T> {
    if (this.closed) {
      return Promise.reject({ code: "uds_closed", message: "Local Host Broker socket is closed.", httpStatus: 503 });
    }
    const id = randomUUID();
    const wire = JSON.stringify({ id, method, params }) + "\n";
    if (Buffer.byteLength(wire, "utf8") > MAX_WS_FRAME_BYTES) {
      return Promise.reject({
        code: "ipc_frame_too_large",
        message: "Local Host Broker IPC payload exceeds 64 KiB cap.",
        httpStatus: 413,
      });
    }
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) {
          reject({ code: "command_timeout", message: `Local Host Broker RPC "${method}" timed out.`, httpStatus: 504 });
        }
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
        timer,
      });
      this.socket.write(wire, (err) => {
        if (err && this.pending.delete(id)) {
          clearTimeout(timer);
          reject({ code: "uds_write_failed", message: err.message, httpStatus: 503 });
        }
      });
    });
  }

  private finishClose(reason: string): void {
    if (this.closed) return;
    this.closed = true;
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject({ code: "uds_closed", message: `Local Host Broker disconnected (${reason}).`, httpStatus: 503 });
    }
    this.onClosed(reason);
  }

  destroy(): void {
    this.finishClose("client_close");
    try {
      this.socket.destroy();
    } catch {
      // ignore
    }
  }
}

export class DesktopSessionTransportManager {
  private readonly config: PublicShellConfig;
  private readonly allowInsecureLoopbackForTests: boolean;
  private readonly installationKeys: InstallationControlKeys | undefined;
  private readonly getEmbeddedOwnerToken: DesktopSessionTransportOptions["getEmbeddedOwnerToken"];
  private readonly localBrokerSocketPath: string | null;
  private readonly localBrokerSocketPathResolver: (() => string | null) | null;
  private readonly localBrokerTrustedUid: number | null | undefined;
  private readonly localBrokerConnectTimeoutMs: number;
  private readonly maxConcurrentSessions: number;
  private readonly remoteWebSocketFactory: DesktopRemoteWebSocketFactory;
  private readonly mintRelayTicket: DesktopRelayTicketMinter | null;
  private readonly useBearerAuthHeaderOnUpgrade: boolean;
  private readonly enableRelayE2eeV2: boolean;
  private readonly onSessionEvent: ((event: DesktopSessionEvent) => void) | null;
  private readonly nowMs: () => number;

  private readonly sessions = new Map<string, ManagedSession>();
  private readonly pendingOpenAborts = new Set<AbortController>();
  private pendingSessionOpens = 0;

  constructor(options: DesktopSessionTransportOptions) {
    this.config = options.config;
    this.installationKeys = options.installationKeys;
    this.getEmbeddedOwnerToken = options.getEmbeddedOwnerToken;
    this.allowInsecureLoopbackForTests = options.allowInsecureLoopbackForTests === true;
    this.localBrokerSocketPathResolver = options.localBrokerSocketPathResolver ?? null;
    this.localBrokerSocketPath =
      options.localBrokerSocketPath !== undefined
        ? options.localBrokerSocketPath
        : options.localBrokerSocketPathResolver
          ? null
          : defaultLocalBrokerSocketPath();
    this.localBrokerTrustedUid = options.localBrokerTrustedUid;
    this.localBrokerConnectTimeoutMs = options.localBrokerConnectTimeoutMs ?? DEFAULT_LOCAL_BROKER_TIMEOUT_MS;
    this.maxConcurrentSessions = Math.max(1, options.maxConcurrentSessions ?? DEFAULT_MAX_CONCURRENT_SESSIONS);
    this.remoteWebSocketFactory = options.remoteWebSocketFactory ?? defaultMainWebSocketFactory;
    this.mintRelayTicket = options.mintRelayTicket ?? null;
    this.useBearerAuthHeaderOnUpgrade = options.useBearerAuthHeaderOnUpgrade === true;
    this.enableRelayE2eeV2 = options.enableRelayE2eeV2 === true;
    this.onSessionEvent = options.onSessionEvent ?? null;
    this.nowMs = options.nowMs ?? (() => Date.now());
  }

  private getEffectiveLocalBrokerSocketPath(): string | null {
    if (this.localBrokerSocketPathResolver) {
      return this.localBrokerSocketPathResolver();
    }
    return this.localBrokerSocketPath;
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }

  private emit(event: DesktopSessionEvent): void {
    try {
      this.onSessionEvent?.(event);
    } catch {
      // Isolate event sink failures.
    }
  }

  private isSessionContextCurrent(session: ManagedSession): boolean {
    return !session.closed && session.pinned.isCurrent(session.expectedWorkspaceId);
  }

  /**
   * Open a guarded main-process session socket. Automatically selects the local Host Broker UDS
   * fast path whenever `lane === "owner"` and `deviceId` matches the local enrolled Host Broker
   * (`0600`/`0660`, OS peercred), otherwise opens a validated `wss://.../relay/v1` WebSocket
   * without the browser `app://commonswarm` Origin header.
   */
  async openSession(
    pinned: PinnedAccountContext,
    request: DesktopSessionOpenRequest,
  ): Promise<DesktopSessionOpenResult> {
    if (!pinned.isCurrent(request.workspaceId ?? pinned.workspaceId)) {
      throw new DesktopIpcSecurityError("stale_context", "Pinned account context is no longer current.");
    }
    if (this.sessions.size + this.pendingSessionOpens >= this.maxConcurrentSessions) {
      throw new DesktopIpcSecurityError(
        "session_limit_exceeded",
        `Refused to exceed ${this.maxConcurrentSessions} concurrent desktop session sockets.`,
      );
    }

    const expectedWorkspaceId =
      request.lane === "workspace_status" ? request.workspaceId : pinned.workspaceId;

    // Validate remote relay URL upfront even when local fast path may succeed, so malicious
    // renderer overrides targeting untrusted hosts are ALWAYS rejected immediately!
    const validatedRelayUrl = request.relayUrl
      ? assertSafeRelayUrlForApiOrigin(
          request.relayUrl,
          this.config.apiUrl,
          this.allowInsecureLoopbackForTests,
        ).toString()
      : deriveRelayUrlFromApiUrl(this.config.apiUrl, this.allowInsecureLoopbackForTests);

    const sessionId = randomUUID();
    this.pendingSessionOpens += 1;
    try {
      // 1. Local Host Broker UDS fast path for owner lane when deviceId matches local enrolled host.
      if (
        request.lane === "owner" && request.stockControlKeyEpoch === undefined &&
        request.deviceId &&
        UUID_RE.test(request.deviceId) &&
        this.getEffectiveLocalBrokerSocketPath()
      ) {
        const localSession = await this.tryOpenLocalBrokerSession(
          sessionId,
          pinned,
          expectedWorkspaceId,
          request,
        );
        if (localSession) {
          if (!pinned.isCurrent(expectedWorkspaceId)) {
            localSession.close(RELAY_CLOSE_NORMAL, "stale_context", false);
            throw new DesktopIpcSecurityError("stale_context", "Account context changed while connecting to local host.");
          }
          this.sessions.set(sessionId, localSession);
          queueMicrotask(() => {
            if (this.sessions.get(sessionId) === localSession && this.isSessionContextCurrent(localSession)) {
              this.emit({ sessionId, kind: "open", transportKind: "local_broker_uds" });
            }
          });
          return { sessionId, transportKind: "local_broker_uds" };
        }
      }

      if (request.localOnly === true) {
        throw new DesktopIpcSecurityError(
          "local_broker_unavailable",
          "Local Host Broker UDS is unavailable or does not match the requested device.",
        );
      }

      if (!pinned.isCurrent(expectedWorkspaceId)) {
        throw new DesktopIpcSecurityError("stale_context", "Pinned account context changed before opening relay socket.");
      }

      let initialMintedTicket: string | undefined;
      if (this.mintRelayTicket) {
        if (request.lane === "workspace_status") {
          if (
            typeof request.workspaceId !== "string" ||
            !UUID_RE.test(request.workspaceId) ||
            !pinned.workspaceId ||
            request.workspaceId.toLowerCase() !== pinned.workspaceId.toLowerCase()
          ) {
            throw new DesktopIpcSecurityError(
              "invalid_payload",
              "Workspace status relay session requires the active workspace.",
              400,
            );
          }
        } else {
          const hasValidBinding =
            typeof request.bindingId === "string" &&
            request.bindingId !== "-" &&
            UUID_RE.test(request.bindingId);
          const hasValidDevice = typeof request.deviceId === "string" && UUID_RE.test(request.deviceId);
          if (!hasValidBinding && !hasValidDevice) {
            throw new DesktopIpcSecurityError(
              "invalid_payload",
              "Owner relay session requires a valid bindingId or deviceId.",
              400,
            );
          }
        }
        const openAbort = new AbortController();
        this.pendingOpenAborts.add(openAbort);
        try {
          const minted = await this.mintRelayTicket(pinned, request, openAbort.signal);
          if (openAbort.signal.aborted || !pinned.isCurrent(expectedWorkspaceId)) {
            throw new DesktopIpcSecurityError(
              "stale_context",
              "Pinned account context changed while minting relay ticket.",
              409,
            );
          }
          if (
            typeof minted !== "string" ||
            minted.length === 0 ||
            minted === DESKTOP_MAIN_AUTH_SENTINEL ||
            Buffer.byteLength(minted, "utf8") > MAX_FIRST_AUTH_FRAME_BYTES - 128
          ) {
            throw new DesktopIpcSecurityError(
              "auth_failed",
              "Main process did not receive a valid relay ticket.",
              502,
            );
          }
          initialMintedTicket = minted;
        } finally {
          this.pendingOpenAborts.delete(openAbort);
        }
      }

      // 2. Remote Cloud Relay native main-process WebSocket (omits browser `app://` Origin!).
      const remoteSession = this.createRemoteRelaySession(
        sessionId,
        pinned,
        expectedWorkspaceId,
        request,
        validatedRelayUrl,
        initialMintedTicket,
      );
      this.sessions.set(sessionId, remoteSession);
      return { sessionId, transportKind: "relay" };
    } finally {
      this.pendingSessionOpens -= 1;
    }
  }

  async sendSessionFrame(
    pinned: PinnedAccountContext,
    sessionId: string,
    frameJson: string,
  ): Promise<void> {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed) {
      throw new DesktopIpcSecurityError("session_not_found", "Session socket is not open.");
    }
    if (
      session.pinned.loginId !== pinned.loginId ||
      session.pinned.viewGeneration !== pinned.viewGeneration ||
      !this.isSessionContextCurrent(session)
    ) {
      session.close(RELAY_CLOSE_NORMAL, "stale_context", true);
      throw new DesktopIpcSecurityError("stale_context", "Session socket context is stale.");
    }
    const validatedFrame = validateDesktopSessionFrame(frameJson, "outbound", session.lane, {
      enableRelayE2eeV2: this.enableRelayE2eeV2,
    });
    if (validatedFrame.type === "DesktopOwnerCommand" && session.transportKind !== "local_broker_uds") {
      throw new DesktopIpcSecurityError("forbidden_session_frame", "Installation commands require the local owner socket.");
    }
    await session.sendFrame(validatedFrame, frameJson);
  }

  closeSession(sessionId: string, code = RELAY_CLOSE_NORMAL, reason = "client_close"): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.close(code, reason, false);
    return true;
  }

  closeAll(reason = "context_reset"): void {
    const aborts = [...this.pendingOpenAborts];
    this.pendingOpenAborts.clear();
    for (const controller of aborts) {
      controller.abort();
    }
    const all = [...this.sessions.values()];
    this.sessions.clear();
    for (const session of all) {
      session.close(RELAY_CLOSE_NORMAL, reason, true);
    }
  }

  private async connectLocalBroker(): Promise<Socket | null> {
    const socketPath = this.getEffectiveLocalBrokerSocketPath();
    const verifiedSocketPath = socketPath
      ? resolveSecureLocalBrokerSocketPath(socketPath, {
          ...(this.localBrokerTrustedUid !== undefined
            ? { trustedBrokerUid: this.localBrokerTrustedUid }
            : {}),
        })
      : null;
    if (!verifiedSocketPath) {
      return null;
    }

    try {
      return await new Promise<Socket>((resolve, reject) => {
        const sock = createConnection(verifiedSocketPath);
        const timer = setTimeout(() => {
          sock.destroy();
          reject(new Error("local_broker_connect_timeout"));
        }, this.localBrokerConnectTimeoutMs);
        sock.once("connect", () => {
          clearTimeout(timer);
          resolve(sock);
        });
        sock.once("error", (err) => {
          clearTimeout(timer);
          sock.destroy();
          reject(err);
        });
      });
    } catch {
      return null;
    }

  }

  async discoverLocalHost(pinned: PinnedAccountContext, pins: readonly unknown[]) {
    if (!pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) return null;
    const socket = await this.connectLocalBroker();
    if (!socket) return null;
    const connection = new LocalBrokerUdsConnection(socket, {
      onPushEvent: () => {},
      onClosed: () => {},
    });
    try {
      const status = await connection.call<unknown>("status", {}, this.localBrokerConnectTimeoutMs);
      if (!pinned.isCurrent(pinned.workspaceId)) return null;
      return matchDiscoveredLocalHost(status, pinned.userId, pinned.workspaceId, pins);
    } catch {
      return null;
    } finally {
      connection.destroy();
    }
  }

  private async tryOpenLocalBrokerSession(
    sessionId: string,
    pinned: PinnedAccountContext,
    expectedWorkspaceId: string | null | undefined,
    request: DesktopSessionOpenRequest,
  ): Promise<ManagedSession | null> {
    const rawSocket = await this.connectLocalBroker();
    if (!rawSocket) return null;

    let sessionRef: ManagedSession | null = null;
    const udsConn = new LocalBrokerUdsConnection(rawSocket, {
      onPushEvent: (brokerEvent) => {
        if (!sessionRef || !this.isSessionContextCurrent(sessionRef)) return;
        this.forwardBrokerPushEventToRenderer(sessionRef, brokerEvent);
      },
      onClosed: (reason) => {
        if (!sessionRef || sessionRef.closed) return;
        sessionRef.closed = true;
        this.sessions.delete(sessionId);
        this.emit({ sessionId, kind: "close", code: 1006, reason });
      },
    });

    let hello: LocalBrokerHelloResult;
    try {
      hello = await udsConn.call<LocalBrokerHelloResult>("hello", {}, this.localBrokerConnectTimeoutMs);
    } catch {
      udsConn.destroy();
      return null;
    }

    const expectedDeviceId = request.deviceId!.toLowerCase();
    if (
      typeof hello?.device_id !== "string" ||
      hello.device_id.toLowerCase() !== expectedDeviceId ||
      (request.deviceGeneration !== undefined && hello.device_generation !== request.deviceGeneration)
    ) {
      udsConn.destroy();
      return null;
    }

    const brokerDeviceId = hello.device_id.toLowerCase();
    const brokerDeviceGen = hello.device_generation;
    const ownerToken = this.getEmbeddedOwnerToken?.(pinned.userId, brokerDeviceId, brokerDeviceGen);
    const bindingId = request.bindingId ? (request.bindingId === "-" ? "-" : request.bindingId.toLowerCase()) : "-";
    const bindingEpoch = request.bindingEpoch ?? (bindingId === "-" ? 0 : 1);

    const emitValidatedToRenderer = (frameObj: Record<string, unknown>) => {
      if (!sessionRef || !this.isSessionContextCurrent(sessionRef)) return;
      const serialized = JSON.stringify(frameObj);
      validateDesktopSessionFrame(serialized, "inbound", "owner", {
        enableRelayE2eeV2: this.enableRelayE2eeV2,
      });
      this.emit({ sessionId, kind: "message", data: serialized });
    };
    let udsV2SendChain: Promise<void> = Promise.resolve();
    const runUdsV2Serialized = (fn: () => Promise<void>): Promise<void> => {
      const task = udsV2SendChain.then(fn, fn);
      udsV2SendChain = task.then(
        () => undefined,
        () => undefined,
      );
      return task;
    };

    const managed: ManagedSession = {
      sessionId,
      lane: "owner",
      pinned,
      expectedWorkspaceId,
      transportKind: "local_broker_uds",
      targetDeviceId: brokerDeviceId,
      targetDeviceGeneration: brokerDeviceGen,
      targetBindingId: bindingId,
      targetBindingEpoch: bindingEpoch,
      closed: false,
      sendFrame: async (frame) => {
        if (!this.isSessionContextCurrent(managed)) {
          managed.close(RELAY_CLOSE_NORMAL, "stale_context", true);
          return;
        }
        const type = frame.type;
        if (type === "auth") {
          const now = this.nowMs();
          emitValidatedToRenderer({
            type: "auth_ok",
            protocol: RELAY_PROTOCOL,
            role: "viewer",
            lane: "owner",
            ...(this.enableRelayE2eeV2 ? { capabilities: ["relay_e2ee_v2"] } : {}),
            expires_at_ms: now + 60_000,
            server_time_ms: now,
          });
          return;
        }
        if (type === "RelayHelloV2") {
          await runUdsV2Serialized(async () => {
            try {
              const accepted = await udsConn.call<{
                readonly session_id: string;
                readonly server_hello: Record<string, unknown>;
                readonly server_finished: Record<string, unknown>;
              }>("relay_v2_hello", { frame }, this.localBrokerConnectTimeoutMs);
              emitValidatedToRenderer(accepted.server_hello);
              emitValidatedToRenderer(accepted.server_finished);
            } catch (err) {
              const code = (err as { code?: string })?.code ?? "relay_e2ee_v2_failed";
              emitValidatedToRenderer({ type: "error", code });
              managed.close(1008, code, true);
            }
          });
          return;
        }
        if (type === "RelayRecordV2") {
          await runUdsV2Serialized(async () => {
            try {
              await udsConn.call("relay_v2_record", {
                frame,
                ...(ownerToken ? { owner_auth_token: ownerToken } : {}),
              });
            } catch (err) {
              const code = (err as { code?: string })?.code ?? "relay_e2ee_v2_failed";
              emitValidatedToRenderer({ type: "error", code });
              managed.close(1008, code, true);
            }
          });
          return;
        }
        if (type === "reauth") {
          const now = this.nowMs();
          emitValidatedToRenderer({
            type: "reauth_ok",
            expires_at_ms: now + 60_000,
            server_time_ms: now,
          });
          return;
        }
        if (type === "ping") {
          emitValidatedToRenderer({ type: "pong" });
          return;
        }
        if (type === "hello") {
          const payloadObj = isPlainRecord(frame.payload) ? frame.payload : null;
          const targetBinding =
            typeof frame.binding_id === "string"
              ? frame.binding_id.toLowerCase()
              : typeof payloadObj?.binding_id === "string"
                ? payloadObj.binding_id.toLowerCase()
                : managed.targetBindingId ?? bindingId;
          const targetEpoch =
            typeof frame.binding_epoch === "number"
              ? frame.binding_epoch
              : typeof payloadObj?.binding_epoch === "number"
                ? payloadObj.binding_epoch
                : managed.targetBindingEpoch ?? bindingEpoch;
          const sinceSeq =
            typeof payloadObj?.since_seq === "number"
              ? payloadObj.since_seq
              : typeof payloadObj?.last_engine_seq === "number"
                ? payloadObj.last_engine_seq
                : typeof frame.seq === "number"
                  ? frame.seq
                  : undefined;
          const requestSnapshot = payloadObj?.request_snapshot === true;
          const helloId =
            typeof frame.hello_id === "string" && frame.hello_id.length > 0
              ? frame.hello_id
              : typeof payloadObj?.hello_id === "string" && payloadObj.hello_id.length > 0
                ? payloadObj.hello_id
                : typeof frame.request_id === "string" && frame.request_id.length > 0
                  ? frame.request_id
                  : typeof payloadObj?.request_id === "string" && payloadObj.request_id.length > 0
                    ? payloadObj.request_id
                    : undefined;
          const threadId =
            typeof payloadObj?.thread_id === "string" && payloadObj.thread_id.length > 0
              ? payloadObj.thread_id
              : undefined;
          managed.targetBindingId = targetBinding;
          managed.targetBindingEpoch = targetEpoch;
          try {
            const latest = await udsConn.call<Record<string, unknown>>(
              "hello",
              {
                binding_id: targetBinding,
                binding_epoch: targetEpoch,
                ...(sinceSeq !== undefined ? { since_seq: sinceSeq, last_engine_seq: sinceSeq } : {}),
                ...(requestSnapshot ? { request_snapshot: true } : {}),
                ...(helloId !== undefined ? { hello_id: helloId, request_id: helloId } : {}),
                ...(threadId !== undefined ? { thread_id: threadId } : {}),
              },
              this.localBrokerConnectTimeoutMs,
            );
            // Real BrokerIpcServer (`owner.sock`) pushes live `hello_ack` + `thread_snapshot`
            // events via `onPushEvent` and sets `hello_ack_emitted: true`. Only emit a fallback
            // `hello_ack` when talking to a minimal UDS responder that did not emit the event.
            if (latest?.hello_ack_emitted !== true) {
              const authIds = latest?.authorized_binding_ids;
              if (
                Array.isArray(authIds) &&
                targetBinding !== "-" &&
                !authIds.some((id) => typeof id === "string" && id.toLowerCase() === targetBinding)
              ) {
                emitValidatedToRenderer({
                  type: "delivery_error",
                  error: "binding_offline",
                  device_id: brokerDeviceId,
                  binding_id: targetBinding,
                });
                return;
              }
              const ackHelloId =
                typeof latest?.hello_id === "string" && latest.hello_id.length > 0 ? latest.hello_id : helloId;
              emitValidatedToRenderer({
                type: "hello_ack",
                lane: "owner",
                device_id: brokerDeviceId,
                device_generation: brokerDeviceGen,
                binding_id: targetBinding,
                binding_epoch: targetEpoch,
                ...(ackHelloId !== undefined ? { hello_id: ackHelloId, request_id: ackHelloId } : {}),
                payload: {
                  binding_id: targetBinding,
                  binding_epoch: targetEpoch,
                  ...(typeof latest?.engine_seq === "number" ? { engine_seq: latest.engine_seq } : {}),
                  broker_time_ms:
                    typeof latest?.broker_time_ms === "number" ? latest.broker_time_ms : this.nowMs(),
                  ...(typeof latest?.timestamp === "string" ? { timestamp: latest.timestamp } : {}),
                  ...(ackHelloId !== undefined ? { hello_id: ackHelloId, request_id: ackHelloId } : {}),
                  transport: "local_broker_uds",
                },
              });
            }
          } catch (err) {
            const brokerErr = err as { code?: string };
            const isBindingRejected =
              brokerErr?.code === "binding_not_authorized" || brokerErr?.code === "stale_binding_epoch";
            emitValidatedToRenderer({
              type: "delivery_error",
              error: isBindingRejected ? "binding_offline" : "host_offline",
              device_id: brokerDeviceId,
              binding_id: targetBinding,
            });
          }
          return;
        }
        if (type === "OwnerCommand" || type === "DesktopOwnerCommand") {
          const env = isPlainRecord(frame.payload) ? frame.payload : null;
          const commandId = typeof env?.command_id === "string" ? env.command_id : undefined;
          const cmdBindingId =
            typeof frame.binding_id === "string" ? frame.binding_id.toLowerCase() : bindingId;
          const cmdBindingEpoch =
            typeof frame.binding_epoch === "number" ? frame.binding_epoch : bindingEpoch;
          try {
            let envelope: unknown = env;
            if (type === "DesktopOwnerCommand") {
              if (!env || !ownerToken || !this.installationKeys ||
                  frame.device_id !== brokerDeviceId || frame.device_generation !== brokerDeviceGen ||
                  cmdBindingId !== bindingId || cmdBindingEpoch !== bindingEpoch) {
                throw new DesktopIpcSecurityError("forbidden", "Installation command does not match this local session.");
              }
              const status = await udsConn.call<BrokerOwnerStatusResult>("status", {});
              if (!this.isSessionContextCurrent(managed) || status.device_id !== brokerDeviceId ||
                  status.device_generation !== brokerDeviceGen ||
                  this.getEmbeddedOwnerToken?.(pinned.userId, brokerDeviceId, brokerDeviceGen) !== ownerToken) {
                throw new DesktopIpcSecurityError("stale_context", "The local owner session has changed.");
              }
              envelope = this.installationKeys.signForLocalDispatch(pinned, status, env, bindingId, bindingEpoch);
            }
            const ack = await udsConn.call<Record<string, unknown>>("dispatch_owner_command", {
              envelope,
              ...(type === "DesktopOwnerCommand" && ownerToken && (env?.command_kind === "thread.launch" || env?.command_kind === "binding.bind")
                ? { owner_auth_token: ownerToken } : {}),
            });
            const ackFrameObj = {
              type: "CommandAck",
              lane: "owner",
              device_id: brokerDeviceId,
              device_generation: brokerDeviceGen,
              binding_id: cmdBindingId,
              binding_epoch: cmdBindingEpoch,
              payload: {
                ok: true,
                ...(commandId ? { command_id: commandId } : {}),
                ack,
              },
            };
            const serializedAck = JSON.stringify(ackFrameObj);
            if (Buffer.byteLength(serializedAck, "utf8") <= MAX_WS_FRAME_BYTES) {
              emitValidatedToRenderer(ackFrameObj);
            } else {
              const rawBytes = new TextEncoder().encode(serializedAck);
              const totalChunks = Math.max(1, Math.ceil(rawBytes.byteLength / MAX_RAW_BYTES_PER_BASE64_CHUNK));
              const streamId = `uds-ack-${randomUUID()}`;
              for (let i = 0; i < totalChunks; i += 1) {
                const start = i * MAX_RAW_BYTES_PER_BASE64_CHUNK;
                const slice = rawBytes.subarray(
                  start,
                  Math.min(rawBytes.byteLength, start + MAX_RAW_BYTES_PER_BASE64_CHUNK),
                );
                emitValidatedToRenderer({
                  type: "ChunkFrame",
                  lane: "owner",
                  device_id: brokerDeviceId,
                  device_generation: brokerDeviceGen,
                  binding_id: cmdBindingId,
                  binding_epoch: cmdBindingEpoch,
                  stream_id: streamId,
                  chunk_index: i,
                  chunk_total: totalChunks,
                  encoding: "base64",
                  payload: encodeBase64(slice),
                });
              }
            }
          } catch (err) {
            const brokerErr = err as { code?: string; message?: string; httpStatus?: number };
            emitValidatedToRenderer({
              type: "CommandAck",
              lane: "owner",
              device_id: brokerDeviceId,
              device_generation: brokerDeviceGen,
              binding_id: cmdBindingId,
              binding_epoch: cmdBindingEpoch,
              payload: {
                ok: false,
                ...(commandId ? { command_id: commandId } : {}),
                error: {
                  code: brokerErr?.code ?? "broker_rejected",
                  httpStatus: brokerErr?.httpStatus ?? 403,
                  message: brokerErr?.message ?? "Local Host Broker rejected owner command.",
                },
              },
            });
          }
          return;
        }
        if (type === "ChunkFrame" && frame.encoding === "dm_image_chunk" && typeof frame.payload === "string") {
          const outerStreamId = typeof frame.stream_id === "string" ? frame.stream_id : "";
          const outerChunkIndex = typeof frame.chunk_index === "number" ? frame.chunk_index : -1;
          const outerChunkTotal = typeof frame.chunk_total === "number" ? frame.chunk_total : -1;
          const outerBindingId =
            typeof frame.binding_id === "string" ? frame.binding_id.toLowerCase() : managed.targetBindingId ?? bindingId;
          const outerBindingEpoch =
            typeof frame.binding_epoch === "number" ? frame.binding_epoch : managed.targetBindingEpoch ?? bindingEpoch;

          const rejectChunk = (code: string, message: string, httpStatus = 400) => {
            emitValidatedToRenderer({
              type: "CommandAck",
              lane: "owner",
              device_id: brokerDeviceId,
              device_generation: brokerDeviceGen,
              binding_id: outerBindingId,
              binding_epoch: outerBindingEpoch,
              payload: {
                ok: false,
                ...(outerStreamId ? { command_id: outerStreamId, upload_id: outerStreamId, stream_id: outerStreamId, request_id: outerStreamId } : {}),
                error: { code, httpStatus, message },
              },
            });
          };

          let inner: unknown;
          try {
            inner = JSON.parse(frame.payload);
          } catch {
            rejectChunk("invalid_dm_image_chunk", "Malformed dm_image_chunk JSON payload.");
            return;
          }
          if (!isPlainRecord(inner) || hasForbiddenPrototypeKeys(inner) || inner.type !== "dm_image_chunk") {
            rejectChunk("invalid_dm_image_chunk", "Expected dm_image_chunk inner payload.");
            return;
          }
          const uploadId = typeof inner.upload_id === "string" ? inner.upload_id : "";
          const chunkIndex = inner.chunk_index;
          const totalChunks = inner.total_chunks;
          const totalBytes = inner.total_bytes;
          const totalSha256 = inner.total_sha256;
          const payloadB64 = inner.payload_b64;
          if (
            !uploadId ||
            uploadId !== outerStreamId ||
            (inner.stream_id !== undefined && inner.stream_id !== outerStreamId) ||
            typeof inner.binding_id !== "string" ||
            inner.binding_id.toLowerCase() !== outerBindingId ||
            inner.binding_epoch !== outerBindingEpoch ||
            typeof chunkIndex !== "number" ||
            !Number.isSafeInteger(chunkIndex) ||
            chunkIndex !== outerChunkIndex ||
            typeof totalChunks !== "number" ||
            !Number.isSafeInteger(totalChunks) ||
            totalChunks !== outerChunkTotal ||
            chunkIndex < 0 ||
            chunkIndex >= totalChunks ||
            typeof totalBytes !== "number" ||
            !Number.isSafeInteger(totalBytes) ||
            totalBytes <= 0 ||
            typeof totalSha256 !== "string" ||
            !/^[0-9a-f]{64}$/.test(totalSha256) ||
            typeof payloadB64 !== "string" ||
            payloadB64.length === 0
          ) {
            rejectChunk("invalid_dm_image_chunk", "dm_image_chunk fields are invalid or mismatch outer ChunkFrame.");
            return;
          }
          const brokerChunk = {
            type: "chunk_frame",
            chunk_id: uploadId,
            binding_id: outerBindingId,
            binding_epoch: outerBindingEpoch,
            payload_kind: "dm_image_upload",
            chunk_index: chunkIndex,
            total_chunks: totalChunks,
            total_bytes: totalBytes,
            total_sha256: totalSha256,
            data_base64: payloadB64,
          };
          try {
            await udsConn.call("upload_dm_image_chunk", { chunk: brokerChunk });
            emitValidatedToRenderer({
              type: "ChunkAck",
              lane: "owner",
              device_id: brokerDeviceId,
              device_generation: brokerDeviceGen,
              binding_id: outerBindingId,
              binding_epoch: outerBindingEpoch,
              payload: {
                stream_id: uploadId,
                chunk_index: chunkIndex,
              },
            });
          } catch (err) {
            const brokerErr = err as { code?: string; message?: string; httpStatus?: number };
            rejectChunk(
              brokerErr?.code ?? "upload_rejected",
              brokerErr?.message ?? "Local Host Broker rejected dm_image_chunk.",
              brokerErr?.httpStatus ?? 400,
            );
          }
        }
      },
      close: (code, reason, emitCloseEvent) => {
        if (managed.closed) return;
        managed.closed = true;
        this.sessions.delete(sessionId);
        udsConn.destroy();
        if (emitCloseEvent) {
          this.emit({ sessionId, kind: "close", code, reason });
        }
      },
    };

    sessionRef = managed;
    return managed;
  }

  private forwardBrokerPushEventToRenderer(
    session: ManagedSession,
    brokerEvent: Record<string, unknown>,
  ): void {
    if (!isPlainRecord(brokerEvent.frame)) return;
    const frame = brokerEvent.frame;
    const frameBindingId = typeof frame.binding_id === "string" ? frame.binding_id.toLowerCase() : null;
    const frameBindingEpoch = typeof frame.binding_epoch === "number" ? frame.binding_epoch : null;

    if (
      (brokerEvent.lane === "control" || brokerEvent.lane === "owner") &&
      (frame.type === "fence_binding" || frame.type === "binding_fenced")
    ) {
      if (
        session.targetBindingId &&
        session.targetBindingId !== "-" &&
        frameBindingId === session.targetBindingId
      ) {
        const reason = typeof frame.reason === "string" && frame.reason.length > 0 ? frame.reason : "binding_fenced";
        session.close(RELAY_CLOSE_FENCED, reason, true);
      }
      return;
    }

    if (brokerEvent.lane === "control" && frame.type === "relay_v2_session_closed") {
      if (this.enableRelayE2eeV2) {
        const reason = typeof frame.reason === "string" && frame.reason.length > 0 ? frame.reason : "v2_session_closed";
        session.close(RELAY_CLOSE_FENCED, reason, true);
      }
      return;
    }

    if (brokerEvent.lane === "owner_v2" && frame.type === "relay_v2_wire_frame") {
      if (this.enableRelayE2eeV2 && isPlainRecord(frame.wire_frame)) {
        const serialized = JSON.stringify(frame.wire_frame);
        validateDesktopSessionFrame(serialized, "inbound", "owner", { enableRelayE2eeV2: true });
        this.emit({ sessionId: session.sessionId, kind: "message", data: serialized });
      }
      return;
    }

    if (brokerEvent.lane !== "owner") return;
    if (session.targetBindingId) {
      if (session.targetBindingId === "-") {
        if (frameBindingId !== "-" || frameBindingEpoch !== 0) {
          return;
        }
      } else if (frameBindingId !== session.targetBindingId || frameBindingEpoch !== session.targetBindingEpoch) {
        return;
      }
    }

    const emitValidated = (envelope: Record<string, unknown>): void => {
      const serialized = JSON.stringify(envelope);
      validateDesktopSessionFrame(serialized, "inbound", "owner");
      this.emit({ sessionId: session.sessionId, kind: "message", data: serialized });
    };

    if (frame.type === "hello_ack") {
      if (!frameBindingId || frameBindingEpoch === null) return;
      const helloId =
        typeof frame.hello_id === "string" && frame.hello_id.length > 0
          ? frame.hello_id
          : typeof frame.request_id === "string" && frame.request_id.length > 0
            ? frame.request_id
            : undefined;
      emitValidated({
        type: "hello_ack",
        lane: "owner",
        device_id: session.targetDeviceId,
        device_generation: session.targetDeviceGeneration,
        binding_id: frameBindingId,
        binding_epoch: frameBindingEpoch,
        ...(helloId !== undefined ? { hello_id: helloId, request_id: helloId } : {}),
        payload: {
          binding_id: frameBindingId,
          binding_epoch: frameBindingEpoch,
          ...(typeof frame.engine_seq === "number" ? { engine_seq: frame.engine_seq } : {}),
          ...(frame.native_thread_session === true ? { native_thread_session: true } : {}),
          ...(typeof frame.broker_time_ms === "number" ? { broker_time_ms: frame.broker_time_ms } : {}),
          ...(typeof frame.timestamp === "string" ? { timestamp: frame.timestamp } : {}),
          ...(helloId !== undefined ? { hello_id: helloId, request_id: helloId } : {}),
          transport: "local_broker_uds",
        },
      });
      return;
    }

    const itemObj =
      frame.item && typeof frame.item === "object" && !Array.isArray(frame.item)
        ? (frame.item as Record<string, unknown>)
        : null;
    const isNativeSnapshot =
      frame.type === "orchestration_v2_schedules_snapshot" ||
      ((frame.type === "orchestration_v2_shell_item" || frame.type === "orchestration_v2_thread_item") &&
        itemObj?.kind === "snapshot");
    const isNativeDelta =
      frame.type === "orchestration_v2_shell_item" ||
      frame.type === "orchestration_v2_thread_item" ||
      frame.type === "orchestration_v2_command_output";
    const wireType =
      frame.type === "thread_snapshot" || isNativeSnapshot
        ? "ThreadSnapshot"
        : frame.type === "thread_delta" || isNativeDelta
          ? "ThreadDelta"
          : frame.type === "pending_request_resolved"
            ? "PendingRequestResolved"
            : frame.type === "command_ack"
              ? "CommandAck"
              : frame.type === "chunk_ack"
                ? "ChunkAck"
                : null;
    if (!wireType || !frameBindingId || frameBindingEpoch === null) return;

    const envelope = {
      type: wireType,
      lane: "owner",
      device_id: session.targetDeviceId,
      device_generation: session.targetDeviceGeneration,
      binding_id: frameBindingId,
      binding_epoch: frameBindingEpoch,
      payload: frame,
    };
    const serialized = JSON.stringify(envelope);
    if (Buffer.byteLength(serialized, "utf8") <= MAX_WS_FRAME_BYTES) {
      validateDesktopSessionFrame(serialized, "inbound", "owner");
      this.emit({ sessionId: session.sessionId, kind: "message", data: serialized });
      return;
    }

    // Auto-chunk oversize ThreadSnapshot/ThreadDelta into <= 48 KiB base64 ChunkFrames!
    const rawBytes = new TextEncoder().encode(JSON.stringify(frame));
    const totalChunks = Math.max(1, Math.ceil(rawBytes.byteLength / MAX_RAW_BYTES_PER_BASE64_CHUNK));
    const streamId = `uds-${randomUUID()}`;
    for (let i = 0; i < totalChunks; i += 1) {
      const start = i * MAX_RAW_BYTES_PER_BASE64_CHUNK;
      const slice = rawBytes.subarray(start, Math.min(rawBytes.byteLength, start + MAX_RAW_BYTES_PER_BASE64_CHUNK));
      emitValidated({
        type: "ChunkFrame",
        lane: "owner",
        device_id: session.targetDeviceId,
        device_generation: session.targetDeviceGeneration,
        binding_id: frameBindingId,
        binding_epoch: frameBindingEpoch,
        stream_id: streamId,
        chunk_index: i,
        chunk_total: totalChunks,
        encoding: "base64",
        payload: encodeBase64(slice),
      });
    }
  }

  private createRemoteRelaySession(
    sessionId: string,
    pinned: PinnedAccountContext,
    expectedWorkspaceId: string | null | undefined,
    request: DesktopSessionOpenRequest,
    relayUrl: string,
    initialMintedTicket?: string,
  ): ManagedSession {
    let ws: RelayWebSocketLike | null = null;
    let deferredOpenEmitted = false;
    let pendingInitialTicket: string | null = initialMintedTicket ?? null;
    let reauthInFlight = false;
    const sessionAbort = new AbortController();
    const queuedBeforeOpen: string[] = [];

    const attachSocket = (socket: RelayWebSocketLike, sendInitialAuthFrame?: string) => {
      ws = socket;
      socket.addEventListener("open", () => {
        if (managed.closed || ws !== socket) {
          try {
            socket.close(RELAY_CLOSE_NORMAL, "superseded");
          } catch {
            // ignore
          }
          return;
        }
        if (!this.isSessionContextCurrent(managed)) {
          managed.close(RELAY_CLOSE_NORMAL, "stale_context", true);
          return;
        }
        if (sendInitialAuthFrame !== undefined) {
          socket.send(sendInitialAuthFrame);
        }
        while (queuedBeforeOpen.length > 0) {
          const next = queuedBeforeOpen.shift()!;
          socket.send(next);
        }
        if (!deferredOpenEmitted) {
          deferredOpenEmitted = true;
          this.emit({ sessionId, kind: "open", transportKind: "relay" });
        }
      });

      socket.addEventListener("message", (event) => {
        if (managed.closed || ws !== socket) return;
        if (!this.isSessionContextCurrent(managed)) {
          managed.close(RELAY_CLOSE_NORMAL, "stale_context", true);
          return;
        }
        const rawText =
          typeof event.data === "string"
            ? event.data
            : event.data instanceof Uint8Array
              ? Buffer.from(event.data).toString("utf8")
              : event.data instanceof ArrayBuffer
                ? Buffer.from(new Uint8Array(event.data)).toString("utf8")
                : null;
        if (rawText === null) return;
        try {
          validateDesktopSessionFrame(rawText, "inbound", request.lane, {
            enableRelayE2eeV2: this.enableRelayE2eeV2,
          });
        } catch (err) {
          this.emit({
            sessionId,
            kind: "error",
            message: err instanceof Error ? err.message : "Blocked invalid inbound relay frame.",
          });
          return;
        }
        this.emit({ sessionId, kind: "message", data: rawText });
      });

      socket.addEventListener("close", (event) => {
        if (ws !== socket) return;
        ws = null;
        if (managed.closed) return;
        managed.closed = true;
        this.sessions.delete(sessionId);
        this.emit({
          sessionId,
          kind: "close",
          code: typeof event.code === "number" ? event.code : 1006,
          reason: typeof event.reason === "string" ? event.reason : "",
        });
      });

      socket.addEventListener("error", () => {
        if (managed.closed || ws !== socket) return;
        this.emit({ sessionId, kind: "error", message: "Desktop main relay WebSocket error." });
      });
    };

    const managed: ManagedSession = {
      sessionId,
      lane: request.lane,
      pinned,
      expectedWorkspaceId,
      transportKind: "relay",
      targetDeviceId: request.deviceId?.toLowerCase(),
      targetDeviceGeneration: request.deviceGeneration,
      targetBindingId: request.bindingId?.toLowerCase(),
      targetBindingEpoch: request.bindingEpoch,
      closed: false,
      sendFrame: async (validatedFrame, rawJson) => {
        if (!this.isSessionContextCurrent(managed)) {
          managed.close(RELAY_CLOSE_NORMAL, "stale_context", true);
          return;
        }
        const sendOrQueue = (payload: string) => {
          if (!ws) {
            throw new DesktopIpcSecurityError("transport_closed", "Remote relay WebSocket is not open.");
          }
          if (ws.readyState === 0) {
            if (queuedBeforeOpen.length >= MAX_QUEUED_PRE_OPEN_FRAMES) {
              throw new DesktopIpcSecurityError(
                "backpressure_exceeded",
                "Too many frames queued before desktop relay socket opened.",
              );
            }
            queuedBeforeOpen.push(payload);
            return;
          }
          ws.send(payload);
        };

        if (this.mintRelayTicket) {
          if (validatedFrame.type === "auth") {
            if (validatedFrame.ticket !== DESKTOP_MAIN_AUTH_SENTINEL) {
              throw new DesktopIpcSecurityError(
                "forbidden_session_frame",
                "Desktop relay sessions must use main-process authentication.",
                403,
              );
            }
            const realTicket = pendingInitialTicket;
            pendingInitialTicket = null;
            if (!realTicket) {
              throw new DesktopIpcSecurityError(
                "auth_failed",
                "Relay ticket is unavailable or already consumed.",
                401,
              );
            }
            if (this.useBearerAuthHeaderOnUpgrade && ws === null) {
              const socket = this.remoteWebSocketFactory(relayUrl, {
                headers: Object.freeze({ Authorization: `Bearer ${realTicket}` }),
              });
              attachSocket(socket);
              return;
            }
            const authJson = JSON.stringify({
              type: "auth",
              protocol: RELAY_PROTOCOL,
              ticket: realTicket,
            });
            if (Buffer.byteLength(authJson, "utf8") > MAX_FIRST_AUTH_FRAME_BYTES) {
              throw new DesktopIpcSecurityError("frame_too_large", "First-frame auth exceeds 4 KiB ceiling.");
            }
            sendOrQueue(authJson);
            return;
          }

          if (validatedFrame.type === "reauth") {
            if (validatedFrame.ticket !== DESKTOP_MAIN_AUTH_SENTINEL) {
              throw new DesktopIpcSecurityError(
                "forbidden_session_frame",
                "Desktop relay sessions must use main-process authentication.",
                403,
              );
            }
            if (!ws) {
              throw new DesktopIpcSecurityError("transport_closed", "Remote relay WebSocket is not open.");
            }
            if (reauthInFlight) {
              throw new DesktopIpcSecurityError(
                "reauth_in_progress",
                "Relay re-authentication is already in progress.",
                409,
              );
            }
            reauthInFlight = true;
            try {
              const freshTicket = await this.mintRelayTicket(pinned, request, sessionAbort.signal);
              if (sessionAbort.signal.aborted || managed.closed) {
                return;
              }
              if (!this.isSessionContextCurrent(managed)) {
                managed.close(RELAY_CLOSE_NORMAL, "stale_context", true);
                return;
              }
              if (
                typeof freshTicket !== "string" ||
                freshTicket.length === 0 ||
                freshTicket === DESKTOP_MAIN_AUTH_SENTINEL
              ) {
                throw new DesktopIpcSecurityError(
                  "auth_failed",
                  "Main process did not receive a valid relay ticket.",
                  502,
                );
              }
              const reauthJson = JSON.stringify({
                type: "reauth",
                ticket: freshTicket,
              });
              if (Buffer.byteLength(reauthJson, "utf8") > MAX_WS_FRAME_BYTES) {
                throw new DesktopIpcSecurityError("frame_too_large", "Reauth frame exceeds 64 KiB cap.");
              }
              if (!ws) {
                throw new DesktopIpcSecurityError("transport_closed", "Remote relay WebSocket closed during reauth.");
              }
              sendOrQueue(reauthJson);
              return;
            } catch (err) {
              const status = (err as { status?: number } | null)?.status;
              const code = (err as { code?: string } | null)?.code;
              if (
                !managed.closed &&
                (status === 401 ||
                  status === 403 ||
                  status === 404 ||
                  code === "unauthenticated" ||
                  code === "forbidden" ||
                  code === "not_found")
              ) {
                managed.close(
                  status === 403 || code === "forbidden" ? RELAY_CLOSE_FORBIDDEN : RELAY_CLOSE_AUTH_FAILED,
                  code ?? "auth_failed",
                  true,
                );
              }
              throw err;
            } finally {
              reauthInFlight = false;
            }
          }
          if (pendingInitialTicket !== null) {
            throw new DesktopIpcSecurityError(
              "invalid_session_frame",
              "First frame must be cs-relay-v1 auth.",
              400,
            );
          }
        }

        if (this.useBearerAuthHeaderOnUpgrade && ws === null) {
          if (validatedFrame.type !== "auth" || typeof validatedFrame.ticket !== "string") {
            throw new DesktopIpcSecurityError("invalid_session_frame", "First frame must be cs-relay-v1 auth.");
          }
          const socket = this.remoteWebSocketFactory(relayUrl, {
            headers: Object.freeze({ Authorization: `Bearer ${validatedFrame.ticket}` }),
          });
          attachSocket(socket);
          return;
        }
        sendOrQueue(rawJson);
      },
      close: (code, reason, emitCloseEvent) => {
        if (managed.closed) return;
        managed.closed = true;
        pendingInitialTicket = null;
        sessionAbort.abort();
        this.sessions.delete(sessionId);
        const socket = ws;
        ws = null;
        if (socket) {
          try {
            socket.close(code, reason);
          } catch {
            // ignore
          }
        }
        if (emitCloseEvent) {
          this.emit({ sessionId, kind: "close", code, reason });
        }
      },
    };

    if (this.useBearerAuthHeaderOnUpgrade) {
      // Emit synthetic open so RelaySessionClient sends its first-frame auth carrying the ticket;
      // main then dials the remote relay with `Authorization: Bearer <ticket>` and NO `Origin` header.
      queueMicrotask(() => {
        if (!managed.closed && this.sessions.get(sessionId) === managed && this.isSessionContextCurrent(managed)) {
          deferredOpenEmitted = true;
          this.emit({ sessionId, kind: "open", transportKind: "relay" });
        }
      });
    } else {
      const socket = this.remoteWebSocketFactory(relayUrl, { headers: Object.freeze({}) });
      attachSocket(socket);
    }

    return managed;
  }
}
