/**
 * Separated Unix Domain Socket IPC for Host Broker:
 * - `bridge.sock` (`0660`, verified `peer_uid == bridge_uid`): exposes ONLY untrusted Bridge
 *   operations (`get_signed_ticket_request`, `submit_producer_ticket`, `dispatch_owner_command`,
 *   `dispatch_teammate_turn`, `upload_dm_image_chunk`) and streams Broker outbound events.
 *   NEVER exposes policy mutation, key approval, local binding add/remove, or engine credentials.
 * - `owner.sock` (`0660`, verified `peer_uid == owner_uid`): exposes local owner admin operations
 *   (`update_policy`, `approve_control_key`, `revoke_control_key_locally`, `add_local_binding`,
 *   `remove_local_binding`, `status`) plus narrow owner-session methods (`hello`,
 *   `dispatch_owner_command`, `upload_dm_image_chunk`) for host-local Desktop sessions, while
 *   strictly barring Bridge-only methods (`get_signed_ticket_request`, `submit_producer_ticket`,
 *   `dispatch_teammate_turn`) and never pushing workspace-lane beacons.
 *
 * Every IPC message is bounded to `<= 64 KiB` (`MAX_WS_FRAME_BYTES`) NDJSON.
 */
import type { ProjectProviderSnapshot } from "../engine-adapter/project-provider-types.js";
import { spawnSync } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, unlinkSync } from "node:fs";
import { type Server, type Socket, createConnection, createServer } from "node:net";
import { type DmImageChunkInput, MAX_WS_FRAME_BYTES } from "../bridge/framing.js";
import { isRuntimeMode } from "../engine-adapter/types.js";
import { EngineAdapterError } from "../engine-adapter/client.js";
import {
  type BrokerOutboundEvent,
  HostBroker,
  HostBrokerError,
  type TeammateTurnRequest,
  type WakeTurnRequest,
} from "./broker.js";
import { parseDelegatedRelaySession } from "./delegated-lead.js";
import { BrokerCryptoError } from "./crypto.js";
import {
  BrokerPolicyError,
  type HostPairingMode,
  type HostPolicy,
  type LocalBindingRecord,
  type TrustedControlKeyRecord,
} from "./policy.js";

export type BrokerIpcRole = "bridge" | "owner";

export interface BrokerIpcRequest {
  readonly id: string;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface BrokerIpcResponse {
  readonly type: "response";
  readonly id: string;
  readonly ok: boolean;
  readonly result?: unknown;
  readonly error?: { readonly code: string; readonly message: string; readonly httpStatus: number };
}

export interface BrokerIpcPushEvent {
  readonly type: "event";
  readonly event: BrokerOutboundEvent;
}

interface ProjectProviderUpdate { readonly type: "project_providers"; readonly snapshot: ProjectProviderSnapshot }
export type BrokerIpcWireMessage = BrokerIpcResponse | BrokerIpcPushEvent | ProjectProviderUpdate;

export interface PeerUidVerifier {
  (socket: Socket, expectedUid: number, role: BrokerIpcRole): boolean;
}

export const BRIDGE_ALLOWED_IPC_METHODS: ReadonlySet<string> = Object.freeze(
  new Set([
    "get_signed_ticket_request",
    "submit_producer_ticket",
    // Account pairing couriers. The bridge carries signed requests out and public bytes back.
    // It cannot change the pairing mode, approve a key or clear a tombstone: those methods are
    // on the owner socket only.
    "get_signed_control_keys_request",
    "submit_control_key_material",
    "get_signed_account_identity_publication",
    "dispatch_owner_command",
    "dispatch_teammate_turn",
    "verify_channel_wake_seat",
    "create_wake_attestation_request",
    "dispatch_wake_turn",
    "reconcile_wake_turn",
    "upload_dm_image_chunk",
    "open_delegated_lead_session",
    "close_delegated_lead_session",
    "subscribe_delegated_lead_thread",
    "dispatch_delegated_lead_command",
    "revalidate_delegated_lead_sessions",
    "hello",
    "relay_v2_hello",
    "relay_v2_record",
    "relay_v2_close",
  ]),
);

export const OWNER_ALLOWED_IPC_METHODS: ReadonlySet<string> = Object.freeze(
  new Set([
    "status",
    "host_versions",
    "begin_drain",
    "drain_status",
    "end_drain",
    "resolve_live_thread_binding",
    "resolve_stock_binding",
    "watch_stock_binding",
    "dispatch_stock_command",
    "list_stock_side_chats",
    "authorize_stock_settings",
    "dispatch_stock_schedule",
    "get_local_owner_engine_lease",
    "commit_channel_wake_policy",
    "mark_channel_exposed",
    "set_owner_wake",
    "set_channel_wake_ready",
    "resolve_channel_wake_thread",
    "subscribe_project_providers",
    "read_local_provider_usage",
    "update_policy",
    "set_pairing_mode",
    "approve_control_key",
    "start_stock_pairing",
    "complete_stock_pairing",
    "revoke_control_key_locally",
    "clear_control_key_tombstone",
    "approve_delegated_lead_key",
    "revoke_delegated_lead_key_locally",
    "add_local_binding",
    "remove_local_binding",
    "prepare_host_identity_rotation",
    "commit_host_identity_rotation",
    "hello",
    "dispatch_owner_command",
    "upload_dm_image_chunk",
    "relay_v2_hello",
    "relay_v2_record",
    "relay_v2_close",
  ]),
);

export const OWNER_PRIVILEGED_IPC_METHODS: ReadonlySet<string> = Object.freeze(
  new Set([
    "host_versions",
    "begin_drain",
    "drain_status",
    "end_drain",
    "resolve_live_thread_binding",
    "resolve_stock_binding",
    "watch_stock_binding",
    "dispatch_stock_command",
    "list_stock_side_chats",
    "authorize_stock_settings",
    "dispatch_stock_schedule",
    "get_local_owner_engine_lease",
    "commit_channel_wake_policy",
    "mark_channel_exposed",
    "set_owner_wake",
    "set_channel_wake_ready",
    "resolve_channel_wake_thread",
    "subscribe_project_providers",
    "read_local_provider_usage",
    "update_policy",
    "set_pairing_mode",
    "approve_control_key",
    "start_stock_pairing",
    "complete_stock_pairing",
    "revoke_control_key_locally",
    "clear_control_key_tombstone",
    "approve_delegated_lead_key",
    "revoke_delegated_lead_key_locally",
    "add_local_binding",
    "remove_local_binding",
    "prepare_host_identity_rotation",
    "commit_host_identity_rotation",
  ]),
);

function constantTimeAuthTokenEqual(expected: string, candidate: unknown): boolean {
  if (typeof candidate !== "string" || candidate.length === 0) return false;
  const expectedDigest = createHash("sha256").update(expected, "utf8").digest();
  const candidateDigest = createHash("sha256").update(candidate, "utf8").digest();
  return timingSafeEqual(expectedDigest, candidateDigest);
}

export interface LocalOwnerEngineAttachPayload {
  readonly cloudOrigin: string;
  readonly lease: {
    readonly port: number;
    readonly readinessSecret: string;
    readonly token: string;
    readonly expiresAt: number;
    readonly generation: number;
    readonly engineEnvironmentId: string;
  };
  readonly ownerEngineBoot: {
    readonly port: number;
    readonly readinessSecret: string;
    readonly bootstrapSecret: string;
  } | null;
  readonly wakeStateDir: string | null;
}

export interface BrokerIpcServerOptions {
  readonly broker: HostBroker;
  readonly bridgeSocketPath: string;
  readonly ownerSocketPath: string;
  readonly expectedBridgeUid?: number;
  readonly expectedOwnerUid?: number;
  /**
   * When true (installed/production profile), requires distinct numeric UIDs for both
   * `bridge.sock` and `owner.sock` and fails closed on every connection if OS peer
   * credentials cannot be verified.
   */
  readonly hardened?: boolean;
  /**
   * Optional per-boot protocol-level secret required on all `OWNER_PRIVILEGED_IPC_METHODS`
   * over `owner.sock`. Used in same-UID embedded desktop mode so unrelated processes under
   * the user's UID cannot mutate Broker policy, bindings, or approved control keys.
   */
  readonly ownerAuthToken?: string;
  /**
   * Optional per-boot protocol-level secret required on all `bridge.sock` requests before
   * dispatching RPCs or subscribing the socket to outbound Broker events.
   */
  readonly bridgeAuthToken?: string;
  /**
   * Non-hardened same-UID local-owner engine lease supplier served strictly over
   * `owner.sock` (`get_local_owner_engine_lease`) after peer-UID + `ownerAuthToken` verification.
   * Strictly forbidden in hardened mode.
   */
  readonly getLocalOwnerEngineAttach?: () => Promise<LocalOwnerEngineAttachPayload | null> | LocalOwnerEngineAttachPayload | null;
  /** Canonical cloud API origin this broker runtime is bound to (exposed on owner `status`). */
  readonly cloudOrigin?: string;
  readonly peerUidVerifier?: PeerUidVerifier;
  readonly socketMode?: number;
}

export interface OsPeerUidOptions {
  readonly pythonExecutable?: string;
  readonly timeoutMs?: number;
}

const OS_PEERCRED_SCRIPT = [
  "import os, socket, struct, sys",
  "try:",
  "    s = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM)",
  "    if sys.platform == 'darwin':",
  "        raw = s.getsockopt(0, 1, 76)",
  "        ver, uid = struct.unpack_from('=II', raw, 0)",
  "        if ver != 0:",
  "            sys.exit(3)",
  "        sys.stdout.write(str(uid))",
  "    elif sys.platform.startswith('linux'):",
  "        raw = s.getsockopt(socket.SOL_SOCKET, 17, 12)",
  "        _pid, uid, _gid = struct.unpack('=iII', raw)",
  "        sys.stdout.write(str(uid))",
  "    else:",
  "        sys.exit(2)",
  "finally:",
  "    # libuv clears O_NONBLOCK on inherited stdio fds before exec; restore it on the",
  "    # shared open file description so large (>8 KiB) UDS writes never deadlock Broker.",
  "    os.set_blocking(3, False)",
].join("\n");

/**
 * Inspect the kernel-authenticated peer UID of an accepted Unix domain socket using
 * OS `LOCAL_PEERCRED` (macOS) or `SO_PEERCRED` (Linux).
 *
 * Strictly fails closed (`null`) if the socket FD is missing, the platform is unsupported,
 * or kernel peer credential lookup fails for any reason. Never falls back to `process.getuid()`.
 */
export function readOsPeerUid(socket: Socket, options: OsPeerUidOptions = {}): number | null {
  if (process.platform !== "darwin" && process.platform !== "linux") {
    return null;
  }
  const fd = (socket as unknown as { _handle?: { fd?: unknown } })._handle?.fd;
  if (typeof fd !== "number" || !Number.isInteger(fd) || fd < 0) {
    return null;
  }
  const pythonExecutable =
    options.pythonExecutable ??
    (process.platform === "darwin" && existsSync("/usr/bin/python3") ? "/usr/bin/python3" : "python3");
  const result = spawnSync(pythonExecutable, ["-I", "-c", OS_PEERCRED_SCRIPT], {
    stdio: ["ignore", "pipe", "pipe", fd],
    encoding: "utf8",
    timeout: options.timeoutMs ?? 2_000,
    env: { PATH: "/usr/bin:/bin" },
  });
  if (result.error || result.status !== 0) {
    return null;
  }
  const trimmed = (result.stdout ?? "").trim();
  if (!/^\d+$/.test(trimmed)) {
    return null;
  }
  const uid = Number(trimmed);
  if (!Number.isSafeInteger(uid) || uid < 0) {
    return null;
  }
  return uid;
}

export function createOsPeerUidVerifier(options: OsPeerUidOptions = {}): PeerUidVerifier {
  return (socket: Socket, expectedUid: number): boolean => {
    if (!Number.isSafeInteger(expectedUid) || expectedUid < 0) {
      return false;
    }
    const peerUid = readOsPeerUid(socket, options);
    return peerUid !== null && peerUid === expectedUid;
  };
}

export const defaultPeerUidVerifier: PeerUidVerifier = createOsPeerUidVerifier();

export class BrokerIpcServer {
  private readonly broker: HostBroker;
  private readonly bridgeSocketPath: string;
  private readonly ownerSocketPath: string;
  private readonly expectedBridgeUid: number | undefined;
  private readonly expectedOwnerUid: number | undefined;
  private readonly hardened: boolean;
  private readonly ownerAuthToken: string | null;
  private readonly bridgeAuthToken: string | null;
  private readonly getLocalOwnerEngineAttach: BrokerIpcServerOptions["getLocalOwnerEngineAttach"];
  private readonly cloudOrigin: string | null;
  private readonly peerUidVerifier: PeerUidVerifier;
  private readonly socketMode: number;
  private bridgeServer: Server | null = null;
  private ownerServer: Server | null = null;
  private readonly bridgeSockets = new Set<Socket>();
  private readonly ownerSessionSockets = new Map<Socket, Map<string, string>>();
  private readonly ownerV2SessionSockets = new Map<Socket, Set<string>>();
  private readonly providerSockets = new Map<Socket, () => void>();
  private readonly activeSockets = new Set<Socket>();
  private unsubscribeOutbound: (() => void) | null = null;

  constructor(options: BrokerIpcServerOptions) {
    if (options.bridgeSocketPath === options.ownerSocketPath) {
      throw new HostBrokerError("ipc_socket_collision", "bridge.sock and owner.sock must be distinct sockets.", 400);
    }
    const hardened = options.hardened === true;
    if (hardened) {
      if (
        typeof options.expectedBridgeUid !== "number" ||
        !Number.isSafeInteger(options.expectedBridgeUid) ||
        options.expectedBridgeUid < 0 ||
        typeof options.expectedOwnerUid !== "number" ||
        !Number.isSafeInteger(options.expectedOwnerUid) ||
        options.expectedOwnerUid < 0
      ) {
        throw new HostBrokerError(
          "ipc_hardened_uid_required",
          "Hardened Broker IPC requires non-negative integer expectedBridgeUid and expectedOwnerUid.",
          400,
        );
      }
      if (options.expectedBridgeUid === options.expectedOwnerUid) {
        throw new HostBrokerError(
          "ipc_uid_collision",
          "Hardened Broker IPC requires distinct Bridge and Owner UIDs.",
          400,
        );
      }
    }
    const socketMode = options.socketMode ?? 0o600;
    if (hardened && (socketMode & 0o007) !== 0) {
      throw new HostBrokerError(
        "ipc_world_accessible_mode",
        "Hardened Broker IPC sockets must never grant world permissions.",
        400,
      );
    }
    if (options.ownerAuthToken !== undefined && (typeof options.ownerAuthToken !== "string" || options.ownerAuthToken.length < 32)) {
      throw new HostBrokerError(
        "invalid_owner_auth_token",
        "ownerAuthToken must be a high-entropy string of at least 32 characters.",
        400,
      );
    }
    if (options.bridgeAuthToken !== undefined && (typeof options.bridgeAuthToken !== "string" || options.bridgeAuthToken.length < 32)) {
      throw new HostBrokerError(
        "invalid_bridge_auth_token",
        "bridgeAuthToken must be a high-entropy string of at least 32 characters.",
        400,
      );
    }
    if (hardened && options.getLocalOwnerEngineAttach) {
      throw new HostBrokerError(
        "hardened_engine_lease_forbidden",
        "Hardened Broker IPC forbids local owner engine attach.",
        403,
      );
    }
    this.broker = options.broker;
    this.bridgeSocketPath = options.bridgeSocketPath;
    this.ownerSocketPath = options.ownerSocketPath;
    this.expectedBridgeUid = options.expectedBridgeUid;
    this.expectedOwnerUid = options.expectedOwnerUid;
    this.hardened = hardened;
    this.ownerAuthToken = options.ownerAuthToken ?? null;
    this.bridgeAuthToken = options.bridgeAuthToken ?? null;
    this.getLocalOwnerEngineAttach = options.getLocalOwnerEngineAttach;
    this.cloudOrigin = options.cloudOrigin ?? null;
    this.peerUidVerifier = options.peerUidVerifier ?? defaultPeerUidVerifier;
    this.socketMode = socketMode;
  }

  async start(): Promise<void> {
    this.bridgeServer = await this.listenUnixSocket(this.bridgeSocketPath, "bridge", this.expectedBridgeUid);
    this.ownerServer = await this.listenUnixSocket(this.ownerSocketPath, "owner", this.expectedOwnerUid);
    this.broker.setBridgeAttachmentProbe(() => this.bridgeSockets.size > 0);
    this.unsubscribeOutbound = this.broker.onOutbound((event) => {
      const msg: BrokerIpcPushEvent = { type: "event", event };
      const encoded = `${JSON.stringify(msg)}\n`;

      const allowBridge =
        event.lane === "control"
          ? true
          : event.lane === "workspace_status"
            ? true
            : event.lane === "delegated_lead"
              ? this.broker.isDelegatedSessionAuthorityFresh(event.frame.session_id, {
                  grantId: event.frame.grant_id,
                  grantEpoch: event.frame.grant_epoch,
                  workspaceId: event.frame.workspace_id,
                  leadPrincipalId: event.frame.lead_principal_id,
                })
              : event.lane === "owner_v2"
                ? event.frame.binding_id === "-"
                  ? this.broker.hasFreshProducerTicket()
                  : this.broker.isBindingCloudAuthorized(event.frame.binding_id)
                : event.frame.binding_id === "-"
                  ? this.broker.hasFreshProducerTicket()
                  : this.broker.isBindingCloudAuthorized(event.frame.binding_id);

      let deliveredToBridge = false;
      if (allowBridge) {
        for (const socket of this.bridgeSockets) {
          if (!socket.destroyed) {
            socket.write(encoded);
            deliveredToBridge = true;
          }
        }
      }

      // Forward owner-lane events (and matching binding fence / v2 notifications) ONLY to
      // authenticated owner.sock sockets subscribed to that binding_id or v2 session_id.
      if (event.lane === "owner_v2") {
        const sid = event.frame.session_id;
        for (const [socket, sessionIds] of this.ownerV2SessionSockets.entries()) {
          if (!socket.destroyed && sessionIds.has(sid)) {
            socket.write(encoded);
          }
        }
      } else if (event.lane === "owner") {
        const targetBindingKey = event.frame.binding_id.toLowerCase();
        for (const [socket, subscribedBindings] of this.ownerSessionSockets.entries()) {
          if (!socket.destroyed && subscribedBindings.has(targetBindingKey)) {
            socket.write(encoded);
          }
        }
      } else if (event.lane === "control" && event.frame.type === "fence_binding") {
        const fencedBindingKey = event.frame.binding_id.toLowerCase();
        for (const [socket, subscribedBindings] of this.ownerSessionSockets.entries()) {
          if (!socket.destroyed && subscribedBindings.has(fencedBindingKey)) {
            socket.write(encoded);
          }
        }
      } else if (event.lane === "control" && event.frame.type === "relay_v2_session_closed") {
        const sid = event.frame.session_id;
        for (const [socket, sessionIds] of this.ownerV2SessionSockets.entries()) {
          if (sessionIds.delete(sid) && !socket.destroyed) {
            socket.write(encoded);
          }
        }
      }
      if (event.lane === "control" && event.frame.type === "refresh_producer_ticket") {
        return deliveredToBridge;
      }
    });
  }

  private cleanupOwnerSessionSocket(socket: Socket): void {
    this.providerSockets.get(socket)?.();
    this.providerSockets.delete(socket);
    this.broker.disconnectDrainOwner(socket);
    const v2Sessions = this.ownerV2SessionSockets.get(socket);
    if (v2Sessions) {
      this.ownerV2SessionSockets.delete(socket);
      for (const sid of v2Sessions) {
        this.broker.closeRelayE2eeV2Session(sid, "owner_uds_closed");
      }
    }
    const subs = this.ownerSessionSockets.get(socket);
    if (!subs) return;
    this.ownerSessionSockets.delete(socket);
    for (const rawBindingId of subs.values()) {
      this.broker.releaseLocalOwnerBinding(rawBindingId);
    }
  }

  private async listenUnixSocket(socketPath: string, role: BrokerIpcRole, expectedUid?: number): Promise<Server> {
    if (existsSync(socketPath)) {
      unlinkSync(socketPath);
    }
    const server = createServer((socket) => {
      socket.on("error", () => {
        socket.destroy();
      });
      if (this.hardened || expectedUid !== undefined) {
        if (expectedUid === undefined || !this.peerUidVerifier(socket, expectedUid, role)) {
          socket.destroy();
          return;
        }
      }
      this.activeSockets.add(socket);
      socket.on("close", () => this.activeSockets.delete(socket));
      if (role === "bridge") {
        if (this.bridgeAuthToken === null) {
          this.bridgeSockets.add(socket);
        }
        socket.on("close", () => this.bridgeSockets.delete(socket));
      } else {
        socket.on("close", () => this.cleanupOwnerSessionSocket(socket));
      }
      this.attachNdjsonHandler(socket, role);
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(socketPath, () => {
        server.off("error", rejectListen);
        if (process.platform !== "win32") {
          chmodSync(socketPath, this.socketMode);
        }
        resolveListen();
      });
    });
    return server;
  }

  private attachNdjsonHandler(socket: Socket, role: BrokerIpcRole): void {
    let buffer = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      buffer += chunk;
      if (Buffer.byteLength(buffer, "utf8") > MAX_WS_FRAME_BYTES * 2) {
        socket.destroy();
        return;
      }
      let newlineIdx = buffer.indexOf("\n");
      while (newlineIdx !== -1) {
        const line = buffer.slice(0, newlineIdx);
        buffer = buffer.slice(newlineIdx + 1);
        newlineIdx = buffer.indexOf("\n");
        if (line.trim().length === 0) continue;
        if (Buffer.byteLength(line, "utf8") > MAX_WS_FRAME_BYTES) {
          this.writeResponse(socket, {
            type: "response",
            id: "unknown",
            ok: false,
            error: { code: "ipc_frame_too_large", message: "IPC frame exceeds 64 KiB cap.", httpStatus: 413 },
          });
          socket.destroy();
          return;
        }
        void this.dispatchLine(socket, role, line);
      }
    });
  }

  private async dispatchLine(socket: Socket, role: BrokerIpcRole, line: string): Promise<void> {
    let req: BrokerIpcRequest;
    try {
      req = JSON.parse(line) as BrokerIpcRequest;
    } catch {
      this.writeResponse(socket, {
        type: "response",
        id: "unknown",
        ok: false,
        error: { code: "invalid_json", message: "Malformed IPC JSON.", httpStatus: 400 },
      });
      return;
    }

    const reqId = typeof req?.id === "string" ? req.id : "unknown";
    const method = typeof req?.method === "string" ? req.method : "";
    const params = req?.params && typeof req.params === "object" ? req.params : {};

    const allowed = role === "bridge" ? BRIDGE_ALLOWED_IPC_METHODS : OWNER_ALLOWED_IPC_METHODS;
    if (!allowed.has(method)) {
      this.writeResponse(socket, {
        type: "response",
        id: reqId,
        ok: false,
        error: {
          code: "ipc_method_forbidden",
          message: `Method "${method}" is forbidden on ${role}.sock.`,
          httpStatus: 403,
        },
      });
      return;
    }

    if (role === "bridge" && this.bridgeAuthToken !== null) {
      if (!constantTimeAuthTokenEqual(this.bridgeAuthToken, params.bridge_auth_token)) {
        this.writeResponse(socket, {
          type: "response",
          id: reqId,
          ok: false,
          error: {
            code: "bridge_auth_required",
            message: "Bridge IPC request requires valid protocol-level bridge authorization.",
            httpStatus: 403,
          },
        });
        return;
      }
      if (!socket.destroyed) {
        this.bridgeSockets.add(socket);
      }
    }

    if (role === "owner" && this.ownerAuthToken !== null && OWNER_PRIVILEGED_IPC_METHODS.has(method)) {
      if (!constantTimeAuthTokenEqual(this.ownerAuthToken, params.owner_auth_token)) {
        this.writeResponse(socket, {
          type: "response",
          id: reqId,
          ok: false,
          error: {
            code: "owner_auth_required",
            message: `Privileged owner IPC method "${method}" requires protocol-level owner authorization.`,
            httpStatus: 403,
          },
        });
        return;
      }
    }

    try {
      let result: unknown;
      if (role === "bridge") {
        switch (method) {
          case "hello":
            if (typeof params.binding_id === "string" && params.binding_id.length > 0) {
              if (this.broker.isRelayE2eeV2Required()) {
                throw new HostBrokerError(
                  "relay_e2ee_v2_required",
                  "Plaintext v1 owner hello is refused while requireRelayE2eeV2 is enabled.",
                  403,
                );
              }
              const bindingEpoch =
                typeof params.binding_epoch === "number"
                  ? params.binding_epoch
                  : params.binding_id === "-"
                    ? 0
                    : 1;
              const sinceSeq =
                typeof params.since_seq === "number"
                  ? params.since_seq
                  : typeof params.last_engine_seq === "number"
                    ? params.last_engine_seq
                    : undefined;
              const helloId =
                typeof params.hello_id === "string" && params.hello_id.length > 0
                  ? params.hello_id
                  : typeof params.request_id === "string" && params.request_id.length > 0
                    ? params.request_id
                    : undefined;
              const threadId =
                typeof params.thread_id === "string" && params.thread_id.length > 0
                  ? params.thread_id
                  : undefined;
              result = await this.broker.handleViewerHello({
                binding_id: params.binding_id,
                binding_epoch: bindingEpoch,
                ...(sinceSeq !== undefined ? { since_seq: sinceSeq } : {}),
                ...(typeof params.request_snapshot === "boolean"
                  ? { request_snapshot: params.request_snapshot }
                  : {}),
                ...(helloId !== undefined ? { hello_id: helloId } : {}),
                ...(threadId !== undefined ? { thread_id: threadId } : {}),
              });
            } else {
              result = {
                device_id: this.broker.identity.deviceId,
                device_generation: this.broker.identity.deviceGeneration,
                broker_time_ms: this.broker.getBrokerTimeMs(),
                authorized_binding_ids: this.broker.getActiveAuthorizedBindingIds(),
              };
            }
            break;
          case "get_signed_ticket_request":
            result = this.broker.createSignedHostTicketRequest(
              typeof params.ttl_sec === "number" ? params.ttl_sec : 10,
            );
            break;
          case "submit_producer_ticket":
            result = await this.broker.acceptProducerTicket(String(params.ticket ?? ""));
            break;
          case "get_signed_control_keys_request":
            result = {
              request: this.broker.createSignedControlKeysRequest(
                typeof params.ttl_sec === "number" ? params.ttl_sec : 10,
              ),
            };
            break;
          case "submit_control_key_material":
            result = await this.broker.submitControlKeyMaterial(params.keys);
            break;
          case "get_signed_account_identity_publication":
            result = await this.broker.createSignedAccountIdentityPublication(
              typeof params.ttl_sec === "number" ? params.ttl_sec : 10,
            );
            break;
          case "dispatch_owner_command":
            if (this.broker.isRelayE2eeV2Required()) {
              throw new HostBrokerError(
                "relay_e2ee_v2_required",
                "Plaintext v1 owner command is refused while requireRelayE2eeV2 is enabled.",
                403,
              );
            }
            result = await this.broker.handleRemoteOwnerCommand(params.envelope);
            break;
          case "dispatch_teammate_turn":
            result = await this.broker.handleTeammateTurn(params.turn as TeammateTurnRequest);
            break;
          case "verify_channel_wake_seat":
            this.broker.verifyChannelWakeSeat(params);
            result = { ok: true };
            break;
          case "create_wake_attestation_request":
            result = this.broker.createSignedWakeAttestationRequest({
              ...(params.channel_wake === true ? { channel_wake: true } : {}),
              binding_id: String(params.binding_id ?? ""),
              binding_epoch: Number(params.binding_epoch),
              signal_id: String(params.signal_id ?? ""),
              ...(typeof params.ttl_sec === "number" ? { ttl_sec: params.ttl_sec } : {}),
            });
            break;
          case "dispatch_wake_turn":
            result = await this.broker.handleWakeTurn(params.wake as WakeTurnRequest);
            break;
          case "reconcile_wake_turn":
            result = this.broker.reconcileWakeTurn({
              binding_id: String(params.binding_id ?? ""),
              wake_id: String(params.wake_id ?? ""),
            });
            break;
          case "upload_dm_image_chunk":
            if (this.broker.isRelayE2eeV2Required()) {
              throw new HostBrokerError(
                "relay_e2ee_v2_required",
                "Plaintext v1 DM image upload chunk is refused while requireRelayE2eeV2 is enabled.",
                403,
              );
            }
            result = await this.broker.handleDmImageChunk(params.chunk as DmImageChunkInput);
            break;
          case "open_delegated_lead_session": {
            const relay = parseDelegatedRelaySession(params.relay);
            if (params.relay !== undefined && !relay) {
              throw new HostBrokerError("delegated_tuple_mismatch", "Invalid delegated relay session.", 403);
            }
            result = await this.broker.openDelegatedLeadSession({
              session_id: relay?.session_id ?? String(params.session_id ?? ""),
              grant_id: relay?.grant_id ?? String(params.grant_id ?? ""),
              key_id: String(params.key_id ?? ""),
              lead_principal_id: relay?.lead_principal_id ?? String(params.lead_principal_id ?? ""),
              workspace_id: relay?.workspace_id ?? String(params.workspace_id ?? ""),
              ...(relay ? { remote: {
                relay, fingerprint: String(params.key_fingerprint_sha256 ?? ""), deadlineMs: Number(params.deadline_ms),
              } } : {}),
            });
            break;
          }
          case "close_delegated_lead_session": {
            const relay = parseDelegatedRelaySession(params.relay);
            if (params.relay !== undefined && !relay) {
              throw new HostBrokerError("delegated_tuple_mismatch", "Invalid delegated relay session.", 403);
            }
            result = { closed: await this.broker.closeDelegatedLeadSession(relay?.session_id ?? String(params.session_id ?? ""), relay) };
            break;
          }
          case "subscribe_delegated_lead_thread":
            result = await this.broker.subscribeDelegatedLeadThread({
              session_id: String(params.session_id ?? ""),
              ...(typeof params.binding_id === "string" && params.binding_id.length > 0
                ? { binding_id: params.binding_id }
                : {}),
              ...(typeof params.thread_id === "string" && params.thread_id.length > 0
                ? { thread_id: params.thread_id }
                : {}),
              ...(typeof params.after_sequence === "number" ? { after_sequence: params.after_sequence } : {}),
            });
            break;
          case "dispatch_delegated_lead_command": {
            const relay = parseDelegatedRelaySession(params.relay);
            if (params.relay !== undefined && !relay) {
              throw new HostBrokerError("delegated_tuple_mismatch", "Invalid delegated relay session.", 403);
            }
            result = await this.broker.handleDelegatedLeadCommand(
              params.envelope, relay ? { relay, deadlineMs: Number(params.deadline_ms) } : undefined,
            );
            break;
          }
          case "revalidate_delegated_lead_sessions":
            result = await this.broker.revalidateActiveDelegatedSessions();
            break;
          case "relay_v2_hello":
            result = await this.broker.handleRelayHelloV2(params.frame, { trustSource: "bridge" });
            break;
          case "relay_v2_record":
            result = await this.broker.handleRelayRecordV2(params.frame, {
              trustSource: "bridge", stockRelayNegotiated: params.stock_relay === true,
            });
            break;
          case "relay_v2_close":
            result = {
              closed: this.broker.closeRelayE2eeV2Session(
                String(params.session_id ?? ""),
                typeof params.reason === "string" ? params.reason : "bridge_closed",
              ),
            };
            break;
        }
      } else {
        switch (method) {
          case "hello":
            if (typeof params.binding_id === "string" && params.binding_id.length > 0) {
              if (this.broker.isRelayE2eeV2Required()) {
                throw new HostBrokerError(
                  "relay_e2ee_v2_required",
                  "Plaintext v1 owner hello is refused while requireRelayE2eeV2 is enabled.",
                  403,
                );
              }
              const bindingId = params.binding_id;
              const bindingEpoch =
                typeof params.binding_epoch === "number"
                  ? params.binding_epoch
                  : bindingId === "-"
                    ? 0
                    : 1;
              const sinceSeq =
                typeof params.since_seq === "number"
                  ? params.since_seq
                  : typeof params.last_engine_seq === "number"
                    ? params.last_engine_seq
                    : undefined;
              const helloId =
                typeof params.hello_id === "string" && params.hello_id.length > 0
                  ? params.hello_id
                  : typeof params.request_id === "string" && params.request_id.length > 0
                    ? params.request_id
                    : undefined;
              const threadId =
                typeof params.thread_id === "string" && params.thread_id.length > 0
                  ? params.thread_id
                  : undefined;
              const canSubscribe =
                bindingId === "-" ? bindingEpoch === 0 : this.broker.hasLocalActiveBinding(bindingId, bindingEpoch);
              let addedSubscriptionKey: string | null = null;
              if (canSubscribe) {
                let subs = this.ownerSessionSockets.get(socket);
                if (!subs) {
                  subs = new Map<string, string>();
                  this.ownerSessionSockets.set(socket, subs);
                }
                const key = bindingId.toLowerCase();
                if (!subs.has(key)) {
                  subs.set(key, bindingId);
                  this.broker.retainLocalOwnerBinding(bindingId);
                  addedSubscriptionKey = key;
                }
              }
              try {
                result = await this.broker.handleViewerHello(
                  {
                    binding_id: bindingId,
                    binding_epoch: bindingEpoch,
                    ...(sinceSeq !== undefined ? { since_seq: sinceSeq } : {}),
                    ...(typeof params.request_snapshot === "boolean"
                      ? { request_snapshot: params.request_snapshot }
                      : {}),
                    ...(helloId !== undefined ? { hello_id: helloId } : {}),
                    ...(threadId !== undefined ? { thread_id: threadId } : {}),
                  },
                  { trustSource: "local_owner_ipc" },
                );
              } catch (err) {
                if (addedSubscriptionKey !== null) {
                  const subs = this.ownerSessionSockets.get(socket);
                  if (subs) {
                    const removed = subs.get(addedSubscriptionKey);
                    subs.delete(addedSubscriptionKey);
                    if (subs.size === 0) {
                      this.ownerSessionSockets.delete(socket);
                    }
                    if (removed) {
                      this.broker.releaseLocalOwnerBinding(removed);
                    }
                  }
                }
                throw err;
              }
            } else {
              result = {
                device_id: this.broker.identity.deviceId,
                device_generation: this.broker.identity.deviceGeneration,
                broker_time_ms: this.broker.getBrokerTimeMs(),
                authorized_binding_ids: this.broker.getLocalActiveBindingIds(),
              };
            }
            break;
          case "dispatch_owner_command":
            result = await this.broker.handleRemoteOwnerCommand(params.envelope, {
              trustSource: "local_owner_ipc",
              desktopAuthorized: this.ownerAuthToken !== null && constantTimeAuthTokenEqual(this.ownerAuthToken, params.owner_auth_token),
            });
            break;
          case "upload_dm_image_chunk":
            result = await this.broker.handleDmImageChunk(params.chunk as DmImageChunkInput, {
              trustSource: "local_owner_ipc",
            });
            break;
          case "relay_v2_hello": {
            const accepted = await this.broker.handleRelayHelloV2(params.frame, { trustSource: "local_owner_ipc" });
            let v2Set = this.ownerV2SessionSockets.get(socket);
            if (!v2Set) {
              v2Set = new Set<string>();
              this.ownerV2SessionSockets.set(socket, v2Set);
            }
            v2Set.add(accepted.session_id);
            const bindingKey = accepted.binding_id.toLowerCase();
            let subs = this.ownerSessionSockets.get(socket);
            if (!subs) {
              subs = new Map<string, string>();
              this.ownerSessionSockets.set(socket, subs);
            }
            if (!subs.has(bindingKey)) {
              subs.set(bindingKey, accepted.binding_id);
              this.broker.retainLocalOwnerBinding(accepted.binding_id);
            }
            result = accepted;
            break;
          }
          case "relay_v2_record":
            result = await this.broker.handleRelayRecordV2(params.frame, {
              trustSource: "local_owner_ipc",
              desktopAuthorized:
                this.ownerAuthToken !== null && constantTimeAuthTokenEqual(this.ownerAuthToken, params.owner_auth_token),
            });
            break;
          case "relay_v2_close":
            this.ownerV2SessionSockets.get(socket)?.delete(String(params.session_id ?? ""));
            result = {
              closed: this.broker.closeRelayE2eeV2Session(
                String(params.session_id ?? ""),
                typeof params.reason === "string" ? params.reason : "owner_closed",
              ),
            };
            break;
          case "read_local_provider_usage":
            if (!this.ownerAuthToken) throw new HostBrokerError("local_owner_required", "Desktop pairing is required.", 403);
            result = await this.broker.readLocalProviderUsage(params);
            break;
          case "subscribe_project_providers": {
            if (!this.ownerAuthToken || this.providerSockets.has(socket)) {
              throw new HostBrokerError("provider_session_denied", "A separate authorized Desktop owner socket is required.", 403);
            }
            this.providerSockets.set(socket, () => {});
            try {
              const stop = await this.broker.subscribeLocalProjectProviders(params, snapshot => {
                if (socket.destroyed) return;
                const message = JSON.stringify({ type: "project_providers", snapshot }) + "\n";
                if (Buffer.byteLength(message) > MAX_WS_FRAME_BYTES || socket.writableLength > MAX_WS_FRAME_BYTES) {
                  socket.destroy();
                  return;
                }
                socket.write(message);
              }, () => socket.destroy());
              if (socket.destroyed) await stop();
              else this.providerSockets.set(socket, () => { void stop(); });
            } catch (error) {
              this.providerSockets.delete(socket);
              throw error;
            }
            result = { subscribed: true };
            break;
          }
          case "host_versions":
            if (!this.ownerAuthToken) throw new HostBrokerError("owner_auth_required", "Host versions require owner authorization.", 403);
            result = this.broker.versions;
            break;
          case "begin_drain":
            result = this.broker.beginDrain(socket);
            break;
          case "drain_status":
            result = await this.broker.drainStatus();
            break;
          case "end_drain":
            result = this.broker.endDrain(socket);
            break;
          case "status": {
            const engineHealth = params.probe_engine === true ? await this.broker.probeEngineHealth() : undefined;
            result = {
              device_id: this.broker.identity.deviceId,
              device_generation: this.broker.identity.deviceGeneration,
              owner_user_id: this.broker.ownerUserId,
              ...(this.cloudOrigin ? { cloud_origin: this.cloudOrigin } : {}),
              identity_pubkey_ed25519: this.broker.identity.identityPubEd25519,
              identity_fingerprint_sha256: this.broker.identity.identityFingerprintSha256,
              identity_sas: this.broker.identity.identitySasFingerprint,
              ...(engineHealth !== undefined ? { engine: engineHealth } : {}),
              policy: this.broker.getPolicy(),
              pairing_mode: this.broker.getEffectivePairingMode(),
              pairing_mode_explicit: this.broker.getPolicy().pairing_mode !== undefined,
              denied_control_keys: this.broker.getDeniedControlKeys(),
              bindings: this.broker.getLocalBindings(),
              active_binding_ids: this.broker.getLocalActiveBindingIds(),
              verified_channel_wake_providers: [...this.broker.verifiedChannelWakeProviders],
              trusted_control_keys: this.broker.getTrustedControlKeys(),
              delegated_lead_keys: this.broker.getDelegatedLeadKeys(),
              active_delegated_session_ids: this.broker.getActiveDelegatedSessionIds(),
            };
            break;
          }
          case "watch_stock_binding": {
            if (!this.ownerAuthToken || typeof params.thread_id !== "string" || typeof params.binding_id !== "string" ||
                typeof params.binding_epoch !== "number" || !Number.isSafeInteger(params.binding_epoch)) {
              throw new HostBrokerError("stock_binding_unavailable", "Stock binding authority is unavailable.", 403);
            }
            const stop = this.broker.watchStockBinding(
              params.thread_id, params.binding_id, params.binding_epoch, () => socket.destroy(), "local-owner",
            );
            socket.once("close", stop);
            result = { watching: true };
            break;
          }
          case "list_stock_side_chats": {
            if (!this.ownerAuthToken) {
              throw new HostBrokerError("stock_binding_unavailable", "Stock binding authority is unavailable.", 403);
            }
            result = this.broker.listStockSideChats(params);
            break;
          }
          case "dispatch_stock_schedule":
          case "authorize_stock_settings":
          case "dispatch_stock_command": {
            if (!this.ownerAuthToken) {
              throw new HostBrokerError("stock_binding_unavailable", "Stock binding authority is unavailable.", 403);
            }
            const stop = new AbortController();
            const abort = () => stop.abort();
            socket.once("close", abort);
            try {
              if (socket.destroyed) stop.abort();
              result = method === "authorize_stock_settings"
                ? await this.broker.authorizeStockSettings(params, stop.signal)
                : method === "dispatch_stock_schedule"
                  ? await this.broker.dispatchStockSchedule(params, stop.signal, "local-owner")
                  : await this.broker.dispatchStockCommand(params, stop.signal, undefined, "local-owner");
            } finally {
              socket.off("close", abort);
            }
            break;
          }
          case "resolve_stock_binding": {
            if (!this.ownerAuthToken) {
              throw new HostBrokerError("stock_binding_unavailable", "Stock binding authority is unavailable.", 403);
            }
            result = await this.broker.resolveStockBindingWithRefresh(
              typeof params.thread_id === "string" ? params.thread_id : "",
              "local-owner",
            );
            break;
          }
          case "get_local_owner_engine_lease": {
            if (this.hardened) {
              throw new HostBrokerError("hardened_engine_lease_forbidden", "Engine lease attach is forbidden on hardened hosts.", 403);
            }
            if (!this.ownerAuthToken || !this.getLocalOwnerEngineAttach) {
              throw new HostBrokerError("local_owner_engine_unavailable", "Local owner engine attach is unavailable.", 503);
            }
            const attach = await this.getLocalOwnerEngineAttach();
            if (!attach) {
              throw new HostBrokerError("local_owner_engine_unavailable", "Local owner engine lease is unavailable.", 503);
            }
            result = attach;
            break;
          }
          case "resolve_live_thread_binding": {
            const threadId = typeof params.thread_id === "string" ? params.thread_id : "";
            result = this.broker.resolveCommittedLiveThreadBinding(threadId);
            break;
          }
          case "resolve_channel_wake_thread":
            result = { job: this.broker.resolveChannelWakeThread(String(params.thread_id ?? "")) };
            break;
          case "mark_channel_exposed":
            result = await this.broker.markChannelExposed(params);
            break;
          case "commit_channel_wake_policy":
            result = await this.broker.commitChannelWakePolicy(params);
            break;
          case "set_owner_wake":
            result = await this.broker.setOwnerWake(params);
            break;
          case "set_channel_wake_ready":
            this.broker.setChannelWakeReady(params);
            result = { ok: true };
            break;
          case "update_policy":
            if (params.max_runtime_mode !== undefined) {
              const policy = this.broker.getPolicy();
              if (!isRuntimeMode(params.max_runtime_mode) || params.expected_max_runtime_mode !== policy.max_runtime_mode) {
                throw new HostBrokerError("policy_changed", "The host runtime limit changed. Open the setting again.", 409);
              }
              result = this.broker.updateLocalPolicy({ ...policy, max_runtime_mode: params.max_runtime_mode });
            } else {
              result = this.broker.updateLocalPolicy(params.policy as HostPolicy);
            }
            break;
          case "start_stock_pairing":
            result = await this.broker.startStockPairing();
            break;
          case "complete_stock_pairing":
            result = await this.broker.completeStockPairing(
              String(params.key_id ?? ""), String(params.sas ?? ""), String(params.proof ?? ""),
            );
            break;
          case "approve_control_key":
            result = this.broker.approveControlKey(params.key as Omit<TrustedControlKeyRecord, "approved_at" | "revoked_at">);
            break;
          case "revoke_control_key_locally":
            result = { revoked: this.broker.revokeControlKeyLocally(String(params.key_id ?? "")) };
            break;
          case "set_pairing_mode":
            // `null` returns the host to its profile default. Anything else must be a known mode.
            result = this.broker.setLocalPairingMode(
              params.pairing_mode === null ? null : (params.pairing_mode as HostPairingMode),
            );
            break;
          case "clear_control_key_tombstone":
            result = { cleared: this.broker.clearControlKeyTombstone(String(params.key_id ?? "")) };
            break;
          case "approve_delegated_lead_key":
            result = this.broker.approveDelegatedLeadKey(params.key);
            break;
          case "revoke_delegated_lead_key_locally":
            result = { revoked: this.broker.revokeDelegatedLeadKeyLocally(String(params.key_id ?? "")) };
            break;
          case "add_local_binding":
            result = await this.broker.addOrUpdateLocalBinding(params.binding as LocalBindingRecord);
            break;
          case "remove_local_binding":
            result = await this.broker.removeLocalBindingWithReceipt(
              String(params.binding_id ?? ""),
              (params.reason as "local_unbind" | "policy_change" | "epoch_bump") ?? "local_unbind",
              { force: params.force === true },
            );
            break;
          case "prepare_host_identity_rotation":
            result = this.broker.prepareHostIdentityRotation();
            break;
          case "commit_host_identity_rotation":
            result = this.broker.commitHostIdentityRotation(
              Number(params.device_generation),
              typeof params.identity_fingerprint_sha256 === "string" ? params.identity_fingerprint_sha256 : "",
            );
            break;
        }
      }

      this.writeResponse(socket, { type: "response", id: reqId, ok: true, result });
    } catch (err) {
      const typedErr =
        err instanceof HostBrokerError ||
        err instanceof EngineAdapterError ||
        err instanceof BrokerPolicyError ||
        err instanceof BrokerCryptoError
          ? err
          : null;
      const code = typedErr ? typedErr.code : "broker_error";
      const httpStatus = typedErr ? typedErr.httpStatus : 500;
      const message = err instanceof Error ? err.message : String(err);
      this.writeResponse(socket, {
        type: "response",
        id: reqId,
        ok: false,
        error: { code, message, httpStatus },
      });
    }
  }

  private writeResponse(socket: Socket, response: BrokerIpcResponse): void {
    if (!socket.destroyed && !socket.writableEnded && socket.writable) {
      socket.write(`${JSON.stringify(response)}\n`);
    }
  }

  async close(): Promise<void> {
    this.unsubscribeOutbound?.();
    this.unsubscribeOutbound = null;
    this.broker.setBridgeAttachmentProbe(null);
    for (const sock of [...this.ownerSessionSockets.keys()]) {
      this.cleanupOwnerSessionSocket(sock);
    }
    this.ownerSessionSockets.clear();
    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();
    this.bridgeSockets.clear();
    await Promise.all([
      this.bridgeServer
        ? new Promise<void>((r) => this.bridgeServer!.close(() => r()))
        : Promise.resolve(),
      this.ownerServer
        ? new Promise<void>((r) => this.ownerServer!.close(() => r()))
        : Promise.resolve(),
    ]);
    this.bridgeServer = null;
    this.ownerServer = null;
    if (existsSync(this.bridgeSocketPath)) unlinkSync(this.bridgeSocketPath);
    if (existsSync(this.ownerSocketPath)) unlinkSync(this.ownerSocketPath);
  }
}

export interface BrokerIpcClientOptions {
  readonly onProjectProviders?: (snapshot: ProjectProviderSnapshot) => void;
  readonly onDisconnect?: () => void;
  readonly authField?: "owner_auth_token" | "bridge_auth_token";
  readonly authToken?: string;
}

export class BrokerIpcClient {
  private readonly socketPath: string;
  private readonly onProjectProviders: BrokerIpcClientOptions["onProjectProviders"];
  private readonly onDisconnect: BrokerIpcClientOptions["onDisconnect"];
  private readonly authField: "owner_auth_token" | "bridge_auth_token" | null;
  private readonly authToken: string | null;
  private socket: Socket | null = null;
  private seq = 0;
  private buffer = "";
  private readonly pending = new Map<
    string,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly eventListeners = new Set<(event: BrokerOutboundEvent) => void>();

  constructor(socketPath: string, options: BrokerIpcClientOptions = {}) {
    this.socketPath = socketPath;
    this.onProjectProviders = options?.onProjectProviders;
    this.onDisconnect = options?.onDisconnect;
    this.authField = options.authField ?? null;
    this.authToken = options.authToken ?? null;
  }

  onEvent(listener: (event: BrokerOutboundEvent) => void): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  isConnected(): boolean {
    return Boolean(this.socket && !this.socket.destroyed && !this.socket.writableEnded && this.socket.writable);
  }

  async connect(): Promise<void> {
    if (this.isConnected()) return;
    if (this.socket) {
      this.close();
    }
    await new Promise<void>((resolveConnect, rejectConnect) => {
      const sock = createConnection(this.socketPath);
      sock.setEncoding("utf8");
      sock.once("error", rejectConnect);
      sock.once("connect", () => {
        sock.off("error", rejectConnect);
        this.socket = sock;
        this.buffer = "";
        sock.on("data", (chunk: string) => {
          if (this.socket !== sock) return;
          this.onData(chunk);
        });
        const rejectAllPending = () => {
          if (this.socket !== sock) return;
          for (const entry of this.pending.values()) {
            entry.reject(new HostBrokerError("ipc_closed", "Broker IPC connection closed.", 503));
          }
          this.pending.clear();
          this.socket = null;
          if (!sock.destroyed) sock.destroy();
          this.onDisconnect?.();
        };
        sock.on("end", rejectAllPending);
        sock.on("error", rejectAllPending);
        sock.on("close", rejectAllPending);
        resolveConnect();
      });
    });
  }

  private onData(chunk: string): void {
    this.buffer += chunk;
    let idx = this.buffer.indexOf("\n");
    while (idx !== -1) {
      const line = this.buffer.slice(0, idx);
      this.buffer = this.buffer.slice(idx + 1);
      idx = this.buffer.indexOf("\n");
      if (line.trim().length === 0) continue;
      let msg: BrokerIpcWireMessage;
      try {
        msg = JSON.parse(line) as BrokerIpcWireMessage;
      } catch {
        continue;
      }
      if (msg.type === "project_providers") {
        this.onProjectProviders?.(msg.snapshot);
      } else if (msg.type === "event") {
        for (const listener of this.eventListeners) {
          listener(msg.event);
        }
      } else if (msg.type === "response") {
        const waiter = this.pending.get(msg.id);
        if (!waiter) continue;
        this.pending.delete(msg.id);
        if (msg.ok) {
          waiter.resolve(msg.result);
        } else {
          waiter.reject(
            new HostBrokerError(
              msg.error?.code ?? "ipc_error",
              msg.error?.message ?? "IPC request failed.",
              msg.error?.httpStatus ?? 500,
            ),
          );
        }
      }
    }
  }

  async call<TResult = unknown>(method: string, params: Record<string, unknown> = {}): Promise<TResult> {
    if (!this.isConnected()) {
      throw new HostBrokerError("ipc_not_connected", "Broker IPC client is not connected.", 503);
    }
    const id = `req-${++this.seq}`;
    const wireParams =
      this.authField && this.authToken && !(this.authField in params)
        ? { ...params, [this.authField]: this.authToken }
        : params;
    const payload = `${JSON.stringify({ id, method, params: wireParams })}\n`;
    if (Buffer.byteLength(payload, "utf8") > MAX_WS_FRAME_BYTES) {
      throw new HostBrokerError("ipc_frame_too_large", "IPC request exceeds 64 KiB cap.", 413);
    }
    return new Promise<TResult>((resolveCall, rejectCall) => {
      this.pending.set(id, {
        resolve: (value) => resolveCall(value as TResult),
        reject: rejectCall,
      });
      this.socket!.write(payload, (err) => {
        if (err) {
          const waiter = this.pending.get(id);
          if (waiter) {
            this.pending.delete(id);
            waiter.reject(new HostBrokerError("ipc_closed", "Broker IPC connection closed.", 503));
          }
        }
      });
    });
  }

  close(): void {
    const sock = this.socket;
    this.socket = null;
    this.buffer = "";
    for (const entry of this.pending.values()) {
      entry.reject(new HostBrokerError("ipc_closed", "Broker IPC connection closed.", 503));
    }
    this.pending.clear();
    if (sock) {
      sock.destroy();
    }
  }
}
