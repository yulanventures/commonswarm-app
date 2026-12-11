/**
 * CommonSwarm Session Envelope v1, Cloud Relay (`cs-relay-v1`) wire constants,
 * and cross-platform client descriptors (Web, Desktop, Expo React Native).
 *
 * Mirrors `src/host/engine-adapter/types.ts`, `src/host/bridge/framing.ts`,
 * and `services/host-relay/src/protocol.ts` with zero Node-only dependencies.
 */

export const SESSION_ENVELOPE_VERSION = 1 as const;
export const ORCHESTRATION_V2_ENVELOPE_VERSION = 2 as const;

/**
 * Non-secret marker used by packaged Desktop renderer clients when Electron main owns
 * `relay-auth` ticket minting and substitutes the real short-lived ticket strictly inside main.
 */
export const DESKTOP_MAIN_AUTH_SENTINEL = "desktop_main_auth" as const;

/** Exact 5-value coarse status enum permitted on the Workspace status lane. */
export const WORKSPACE_RUN_STATES = ["working", "waiting", "error", "ready", "offline"] as const;
export type RunState = (typeof WORKSPACE_RUN_STATES)[number];

/** Ordered runtime mode lattice: approval-required < auto-accept-edits < auto < full-access. */
export const RUNTIME_MODES = ["approval-required", "auto-accept-edits", "auto", "full-access"] as const;
export type RuntimeMode = (typeof RUNTIME_MODES)[number];

export const RUNTIME_MODE_RANK: Readonly<Record<RuntimeMode, number>> = Object.freeze({
  "approval-required": 0,
  "auto-accept-edits": 1,
  auto: 2,
  "full-access": 3,
});

export const RUNTIME_MODE_LABELS: Readonly<Record<RuntimeMode, string>> = Object.freeze({
  "approval-required": "Ask permission",
  "auto-accept-edits": "Auto-accept edits",
  auto: "Auto",
  "full-access": "Full access",
});

export function formatRuntimeModeLabel(mode: RuntimeMode): string {
  return RUNTIME_MODE_LABELS[mode];
}

export function isRuntimeModeAboveLimit(requested: RuntimeMode, limit: RuntimeMode): boolean {
  return RUNTIME_MODE_RANK[requested] > RUNTIME_MODE_RANK[limit];
}

export function isRuntimeMode(value: unknown): value is RuntimeMode {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(RUNTIME_MODE_RANK, value);
}

export function isRunState(value: unknown): value is RunState {
  return typeof value === "string" && (WORKSPACE_RUN_STATES as readonly string[]).includes(value);
}

export function minRuntimeMode(...modes: readonly RuntimeMode[]): RuntimeMode {
  if (modes.length === 0) return "approval-required";
  let best = modes[0]!;
  for (let i = 1; i < modes.length; i += 1) {
    const candidate = modes[i]!;
    if (RUNTIME_MODE_RANK[candidate] < RUNTIME_MODE_RANK[best]) {
      best = candidate;
    }
  }
  return best;
}

export type InboundPolicy = "owner_only" | "workspace_untrusted";

export function isInboundPolicy(value: unknown): value is InboundPolicy {
  return value === "owner_only" || value === "workspace_untrusted";
}

export const OWNER_COMMAND_KINDS = [
  "turn.start",
  "turn.steer",
  "turn.interrupt",
  "turn.queue.cancel",
  "subagent.stop",
  "runtimeRequest.respond",
  "secretRequest.respond",
  "provider.switch",
  "thread.launch",
  "thread.handoff.pack",
  "thread.handoff.apply",
  "thread.handoff.status",
  "binding.bind",
  "binding.channel_wake",
  "worktree.create",
  "schedule.upsert",
  "schedule.toggle",
  "schedule.delete",
  "schedule.run_now",
  "host.update",
  "attachment.upload.init",
  "orchestration.dispatchCommand",
  "orchestration.subscribeThread",
  "orchestration.unsubscribeThread",
  "orchestration.read",
] as const;

export type OwnerCommandKind = (typeof OWNER_COMMAND_KINDS)[number];

export function isOwnerCommandKind(value: unknown): value is OwnerCommandKind {
  return typeof value === "string" && (OWNER_COMMAND_KINDS as readonly string[]).includes(value);
}

/** Command kinds that strictly require device-scoped framing (`binding_id="-"`, `binding_epoch=0`). */
export const DEVICE_SCOPED_COMMAND_KINDS: ReadonlySet<OwnerCommandKind> = Object.freeze(
  new Set<OwnerCommandKind>([
    "thread.launch",
    "thread.handoff.pack",
    "thread.handoff.apply",
    "thread.handoff.status",
    "binding.bind",
    "binding.channel_wake",
    "worktree.create",
    "orchestration.subscribeThread",
    "orchestration.unsubscribeThread",
    "schedule.upsert",
    "schedule.toggle",
    "schedule.delete",
    "schedule.run_now",
    "host.update",
  ]),
);

/**
 * Command kinds that accept EITHER device-scoped (`binding_id="-"`, `binding_epoch=0`)
 * OR binding-scoped (`binding_id="<uuid>"`, `binding_epoch >= 1`) framing.
 */
export const DUAL_SCOPED_COMMAND_KINDS: ReadonlySet<OwnerCommandKind> = Object.freeze(
  new Set<OwnerCommandKind>([
    "turn.start",
    "turn.steer",
    "turn.interrupt",
    "turn.queue.cancel",
    "subagent.stop",
    "runtimeRequest.respond",
    "secretRequest.respond",
    "provider.switch",
    "attachment.upload.init",
    "orchestration.dispatchCommand",
    "orchestration.read",
  ]),
);

/* ---------------- Relay & Framing Constants ---------------- */

export const RELAY_PROTOCOL = "cs-relay-v1" as const;
export const MAX_WS_FRAME_BYTES = 65_536;
export const MAX_LOGICAL_CHUNK_BYTES = 49_152;
export const MAX_RAW_BYTES_PER_BASE64_CHUNK = 36_864;
/**
 * Max raw image bytes per `dm_image_chunk` JSON envelope so that
 * `JSON.stringify({ type: "dm_image_chunk", ..., payload_b64 })` fits strictly
 * within `MAX_LOGICAL_CHUNK_BYTES` (48 KiB) and the wrapping `ChunkFrame` fits
 * strictly within `MAX_WS_FRAME_BYTES` (64 KiB).
 */
export const MAX_RAW_BYTES_PER_DM_IMAGE_CHUNK = 36_000;
export const MAX_UNACKED_CHUNKS = 4;
export const MAX_DM_IMAGE_BYTES = 10_485_760;
export const MAX_INBOUND_REASSEMBLY_BYTES = 4_194_304;
export const MAX_FIRST_AUTH_FRAME_BYTES = 4_096;
export const UNAUTH_HANDSHAKE_TIMEOUT_MS = 5_000;
export const DEFAULT_REAUTH_INTERVAL_MS = 45_000;
export const DEFAULT_RECONNECT_BASE_MS = 500;
export const DEFAULT_RECONNECT_MAX_MS = 30_000;
export const WORKSPACE_BEACON_TTL_MS = 60_000;
export const OWNER_COMMAND_MAX_WINDOW_MS = 60_000;

export type DmImageMime = "image/png" | "image/jpeg" | "image/webp" | "image/gif";

export const ALLOWED_DM_IMAGE_MIMES: ReadonlySet<DmImageMime> = Object.freeze(
  new Set<DmImageMime>(["image/png", "image/jpeg", "image/webp", "image/gif"]),
);

export const WORKSPACE_BEACON_ALLOWED_KEYS = Object.freeze([
  "type",
  "workspace_id",
  "principal_id",
  "binding_epoch",
  "state",
  "updated_at",
] as const);

export const RELAY_CLOSE_NORMAL = 1000;
export const RELAY_CLOSE_GOING_AWAY = 1001;
export const RELAY_CLOSE_POLICY_VIOLATION = 1008;
export const RELAY_CLOSE_MESSAGE_TOO_BIG = 1009;
export const RELAY_CLOSE_AUTH_FAILED = 4401;
export const RELAY_CLOSE_FORBIDDEN = 4403;
export const RELAY_CLOSE_FENCED = 4409;

/* ---------------- Session Envelope v1 Wire Types ---------------- */

export interface ModelOptionSelection {
  readonly id: string;
  readonly value: string | boolean;
}

export interface ModelSelection {
  readonly provider: string;
  readonly model: string;
  readonly runtimeMode: RuntimeMode;
  readonly interactionMode?: string;
  readonly options?: Readonly<Record<string, unknown>>;
  /** Canonical upstream `ProviderOptionSelection[]` array form (preserves `thought_level`, `reasoningEffort`, etc.). */
  readonly optionsList?: readonly ModelOptionSelection[];
}

export interface TurnItem {
  readonly itemId: string;
  readonly role: "owner" | "teammate" | "agent" | "system";
  readonly text: string;
  readonly createdAt: string;
}

export interface ToolActivity {
  readonly activityId: string;
  readonly toolKind: string;
  readonly status: "running" | "completed" | "failed" | "denied";
  readonly summary?: string;
  readonly command?: string;
  readonly output?: string;
  readonly exitCode?: number | null;
  readonly detail?: string;
  readonly bodyTruncated?: boolean;
}

export interface DiffHunk {
  readonly filePath: string;
  readonly patch: string;
}

export interface PendingApproval {
  readonly requestId: string;
  readonly toolKind: string;
  readonly description: string;
  readonly allowAcceptAlways: boolean;
  readonly recipientUserId: string;
  readonly createdAt: string;
}

export interface PendingUserInputQuestionOption {
  readonly label: string;
  readonly description?: string;
  readonly value?: string;
}

export interface PendingUserInputQuestion {
  readonly id: string;
  readonly header?: string;
  readonly question: string;
  readonly options?: readonly PendingUserInputQuestionOption[];
  readonly multiSelect?: boolean;
  readonly allowCustomAnswer?: boolean;
  readonly initialAnswer?: string;
  readonly required?: boolean;
}

export interface PendingUserInput {
  readonly requestId: string;
  readonly prompt: string;
  readonly options?: readonly string[];
  readonly questions?: readonly PendingUserInputQuestion[];
  readonly recipientUserId: string;
  readonly createdAt: string;
}

export interface PendingSecretField {
  readonly name: string;
  readonly label: string;
  readonly secret?: boolean;
}

export interface PendingSecret {
  readonly requestId: string;
  readonly label: string;
  readonly reason: string;
  readonly delivery: "secretRef" | "file";
  readonly fields: readonly PendingSecretField[];
  readonly recipientUserId: string;
  readonly createdAt: string;
  /** Optional dark PQC Slice A single-use attested X-Wing recipient key for per-request forward secrecy. */
  readonly pqRecipientV2?: import("./secret-reply-v2.ts").PendingSecretSingleUseRecipientV2;
}

export interface QueuedTurn {
  readonly queueId: string;
  readonly text: string;
  readonly createdAt: string;
}

export interface SubagentSummary {
  readonly subagentId: string;
  readonly runId?: string;
  readonly childThreadId?: string;
  readonly title?: string;
  readonly role: string;
  readonly state: RunState;
}

export interface LinkedPr {
  readonly host?: string;
  readonly repository: string;
  readonly number: number;
  readonly url: string;
  readonly state: "open" | "closed" | "merged";
  readonly title?: string;
  readonly isDraft?: boolean;
  readonly checksState?: string | null;
  readonly reviewDecision?: string | null;
  readonly watching?: boolean;
  readonly watchUntil?: "checks" | "merged";
  readonly failedChecks?: readonly string[];
}

export interface ThreadSnapshot {
  readonly version: typeof SESSION_ENVELOPE_VERSION;
  readonly type: "thread_snapshot";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly engine_seq: number;
  readonly active_run_id?: string | null;
  readonly run_id?: string | null;
  readonly run_state: RunState;
  readonly model_selection: ModelSelection;
  readonly items: readonly TurnItem[];
  readonly tool_activities: readonly ToolActivity[];
  readonly diff_hunks: readonly DiffHunk[];
  readonly pending_approvals: readonly PendingApproval[];
  readonly pending_user_inputs: readonly PendingUserInput[];
  readonly pending_secrets: readonly PendingSecret[];
  readonly queued_turns: readonly QueuedTurn[];
  readonly subagents: readonly SubagentSummary[];
  readonly linked_prs: readonly LinkedPr[];
  readonly has_more_on_host: boolean;
}

export interface StreamingTextChunk {
  readonly itemId: string;
  readonly delta: string;
  readonly role?: TurnItem["role"];
  readonly createdAt?: string;
}

export interface ThreadDelta {
  readonly version: typeof SESSION_ENVELOPE_VERSION;
  readonly type: "thread_delta";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly engine_seq: number;
  readonly active_run_id?: string | null;
  readonly run_id?: string | null;
  readonly run_state?: RunState;
  readonly model_selection?: ModelSelection;
  readonly item?: TurnItem;
  readonly text_chunk?: StreamingTextChunk;
  readonly tool_activity?: ToolActivity;
  readonly diff_hunk?: DiffHunk;
  readonly pending_approval?: PendingApproval;
  readonly pending_user_input?: PendingUserInput;
  readonly pending_secret?: PendingSecret;
  readonly queued_turn?: QueuedTurn;
  readonly removed_queue_id?: string;
  readonly queued_turns?: readonly QueuedTurn[];
  readonly subagent?: SubagentSummary;
  readonly subagents?: readonly SubagentSummary[];
  readonly linked_pr?: LinkedPr;
  readonly linked_prs?: readonly LinkedPr[];
  readonly resolved_request_id?: string;
}

export interface PendingRequestResolved {
  readonly version: typeof SESSION_ENVELOPE_VERSION | typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "pending_request_resolved";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id?: string;
  readonly request_id: string;
  readonly kind: "approval" | "user_input" | "secret";
  readonly resolved_at: string;
}

/* ---------------- Native OrchestrationV2 Pass-Through Wire Frames ---------------- */

export interface OrchestrationV2ShellWireFrame {
  readonly version?: typeof ORCHESTRATION_V2_ENVELOPE_VERSION | number;
  readonly envelope_version?: number;
  readonly type: "orchestration_v2_shell_item";
  readonly binding_id: "-";
  readonly binding_epoch: 0;
  readonly item: Record<string, unknown>;
}

export interface OrchestrationV2ThreadWireFrame {
  readonly version?: typeof ORCHESTRATION_V2_ENVELOPE_VERSION | number;
  readonly envelope_version?: number;
  readonly type: "orchestration_v2_thread_item";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id: string;
  readonly item: {
    readonly kind: "snapshot" | "event" | "synchronized";
    readonly snapshotSequence?: number;
    readonly projection?: unknown;
    readonly sequence?: number;
    readonly event?: unknown;
  };
}

export interface OrchestrationV2CommandOutputWireFrame {
  readonly version?: typeof ORCHESTRATION_V2_ENVELOPE_VERSION | number;
  readonly envelope_version?: number;
  readonly type: "orchestration_v2_command_output";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id: string;
  readonly item_id: string;
  readonly frame: Record<string, unknown>;
}

export interface OrchestrationV2SchedulesWireFrame {
  readonly version?: typeof ORCHESTRATION_V2_ENVELOPE_VERSION | number;
  readonly envelope_version?: number;
  readonly type: "orchestration_v2_schedules_snapshot";
  readonly binding_id: "-";
  readonly binding_epoch: 0;
  readonly snapshot: Record<string, unknown>;
}

export type HostScheduledTaskRunStatus = "never" | "running" | "succeeded" | "failed";

export type HostScheduledTaskThreadMode = "new_thread" | "continue" | "fresh_session";

export type HostScheduledTaskUpsertSchedule =
  | { readonly type: "interval"; readonly everyMs: number }
  | {
      readonly type: "fixed_time";
      readonly cadence: "daily" | "weekdays";
      readonly hour: number;
      readonly minute: number;
    }
  | {
      readonly type: "fixed_time";
      readonly cadence: "weekly";
      readonly weekdays: readonly number[];
      readonly hour: number;
      readonly minute: number;
    }
  | {
      readonly type: "fixed_time";
      readonly cadence: "monthly";
      readonly dayOfMonth: number;
      readonly hour: number;
      readonly minute: number;
    }
  | { readonly type: "once"; readonly runAt: string };

export type HostScheduledTaskSchedule =
  | HostScheduledTaskUpsertSchedule
  | { readonly type: "webhook"; readonly hasSecret: boolean };

export interface HostScheduledTaskWorkspaceStrategy {
  readonly type: "root" | "existing_worktree" | "worktree";
  readonly branch?: string;
  readonly baseRef?: string;
  readonly startFromOrigin?: boolean;
  readonly worktreePath?: string;
}

export interface HostScheduledTask {
  readonly id: string;
  readonly title: string;
  readonly prompt: string;
  readonly enabled: boolean;
  readonly schedule: HostScheduledTaskSchedule;
  readonly projectId: string;
  readonly threadId: string | null;
  readonly threadMode: HostScheduledTaskThreadMode;
  readonly workspaceStrategy: HostScheduledTaskWorkspaceStrategy;
  readonly modelSelection: ModelSelection | null;
  readonly runtimeMode: RuntimeMode;
  readonly interactionMode: "default" | "plan";
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly nextRunAt: string | null;
  readonly lastRunAt: string | null;
  readonly lastRunStatus: HostScheduledTaskRunStatus;
  readonly lastRunError: string | null;
  readonly runCount: number;
  readonly blockedByPolicy: string | null;
  readonly isReadOnlyWebhook: boolean;
}

export interface HostScheduledTaskUpsertInput {
  readonly id?: string;
  readonly requireExisting?: boolean;
  readonly title: string;
  readonly prompt: string;
  readonly enabled: boolean;
  readonly schedule: HostScheduledTaskUpsertSchedule;
  readonly projectId: string;
  readonly threadId?: string | null;
  readonly unbindThread?: boolean;
  readonly threadMode?: HostScheduledTaskThreadMode;
  readonly workspaceStrategy: HostScheduledTaskWorkspaceStrategy;
  readonly modelSelection: {
    readonly provider: string;
    readonly model: string;
    readonly options?: Readonly<Record<string, unknown>>;
    readonly instanceId?: string;
  };
  readonly runtimeMode?: RuntimeMode;
  readonly interactionMode?: "default" | "plan";
}

export type HostBindingWakeThreadMode = "inbox" | "new_thread";

export type HostThreadKind = "inbox" | "worktree" | "fork" | "subagent" | "scheduled" | "thread";

export interface HostTrackedFolder {
  readonly name: string;
  readonly path: string;
}

export interface HostProjectSummary {
  readonly projectId: string;
  readonly title: string;
  readonly workspaceRoot: string | null;
  readonly defaultBranch: string | null;
  readonly trackedFolders?: readonly HostTrackedFolder[];
  readonly defaultModelSelection?: ModelSelection | null;
}

export interface HostPendingRuntimeRequestSummary {
  readonly id: string;
  readonly kind: string;
  readonly createdAt: string;
  readonly blocking?: boolean;
  readonly userOnly?: boolean;
}

export interface HostVcsRef {
  readonly name: string;
  readonly kind: "local" | "remote";
  readonly isCurrent?: boolean;
  readonly worktreePath?: string | null;
}

export interface HostThreadSummary {
  readonly threadId: string;
  readonly projectId: string;
  readonly title: string;
  readonly kind: HostThreadKind;
  readonly runState: RunState;
  readonly activeRunId: string | null;
  readonly branch: string | null;
  readonly worktreePath: string | null;
  readonly parentThreadId: string | null;
  readonly rootThreadId: string | null;
  readonly hasPendingRequest: boolean;
  readonly pendingRuntimeRequest?: HostPendingRuntimeRequestSummary | null;
  readonly pinned: boolean;
  readonly settled?: boolean;
  readonly updatedAt: string;
  readonly createdAt: string;
  readonly isInbox: boolean;
  readonly boundBindingId: string | null;
  readonly boundPrincipalId: string | null;
  readonly modelSelection: ModelSelection | null;
  /** The engine's reason for the latest failed run, as the thread shell carries it. */
  readonly lastError?: string | null;
  readonly lastErrorClass?: string | null;
  readonly lastErrorCode?: string | null;
}

/**
 * Exact closed Workspace-lane beacon schema (6 keys only).
 */
export interface AgentStatusBeacon {
  readonly type: "agent_status_beacon";
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly binding_epoch: number;
  readonly state: RunState;
  readonly updated_at: string;
}

/* ---------------- Client Descriptors & Envelopes ---------------- */

export type HostPairingMode = "account_auto" | "manual_sas";

export interface HostAccountIdentityDescriptor {
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identityPubMlDsa65: string;
  readonly hybridFingerprintSha384: string;
  readonly identityKeyId: string;
  readonly attestation: Readonly<Record<string, unknown>>;
  readonly pairingMode: HostPairingMode;
  readonly publishedAt: string | null;
}

export interface HostDevicePqV2Descriptor {
  readonly v: 2;
  readonly suite: "ed25519+ml-dsa-65";
  readonly identityKeyId: string;
  readonly identityMlDsa65Pk: string;
  readonly kemKeyId: string;
  readonly xwingPk: string;
  readonly hybridFingerprintSha384: string;
  readonly attestationCarrier?: Readonly<Record<string, unknown>> | null;
  readonly devicePublicBundleV2?: Readonly<Record<string, unknown>> | null;
}

export interface HostDeviceDescriptor {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly label: string;
  readonly identityPubEd25519: string;
  readonly secretBoxPubX25519: string;
  readonly secretBoxPubSig: string;
  readonly controlKeyEpoch: number;
  readonly lastSeenAt: string | null;
  /** Enrollment time from the cloud directory; drives duplicate-label order and row meta. */
  readonly createdAt?: string | null;
  readonly revokedAt?: string | null;
  readonly capabilities?: Readonly<Record<string, unknown>>;
  readonly pqProtocolFloor?: 1 | 2;
  readonly pqV2?: HostDevicePqV2Descriptor | null;
  /** Host-signed hybrid identity published into `swarm.host_account_identities`. */
  readonly accountIdentity?: HostAccountIdentityDescriptor | null;
}

export interface AgentThreadBindingDescriptor {
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly principalId: string;
  readonly primaryWorkspaceId: string;
  readonly ownerUserId: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly inboundPolicy: InboundPolicy;
  readonly engineEnvId?: string | null;
  readonly engineProjectId?: string | null;
  readonly engineThreadId?: string | null;
  readonly inboxThreadId?: string | null;
  readonly wakeThreadMode?: HostBindingWakeThreadMode;
  readonly channelWakeOnly?: boolean;
  readonly lastSeenAt?: string | null;
  readonly revokedAt?: string | null;
}

export interface PinnedHostIdentityPqV2 {
  readonly v: 2;
  readonly suite: "ed25519+ml-dsa-65";
  readonly identityKeyId: string;
  readonly identityClassicalPk: string;
  readonly identityMlDsa65Pk: string;
  readonly kemKeyId: string;
  readonly xwingPk: string;
  readonly hybridFingerprintSha384: string;
  readonly hybridSasFingerprint: string;
  readonly controlKeyEpoch: number;
  readonly attestedExpiresAtMs: number;
}

export type PinnedHostTrustSource = "account" | "sas";

export interface PinnedHostIdentity {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identityFingerprintSha256: string;
  readonly identitySasFingerprint: string;
  readonly pinnedAt: string;
  /** How this host pin was established: explicit out-of-band SAS confirmation or verified directory publication. */
  readonly trustSource?: PinnedHostTrustSource;
  /** Monotonic protocol floor: 1 = explicit legacy v1 pin, 2 = verified hybrid-PQ v2 pin. */
  readonly protocolFloor?: 1 | 2;
  /** Explicitly marks legacy v1 pins until owner-approved v2 pairing/reprovisioning upgrades them. */
  readonly legacyPin?: boolean;
  /** Verified hybrid-PQ v2 host identity tuple (present whenever `protocolFloor === 2`). */
  readonly pqV2?: PinnedHostIdentityPqV2;
}

export interface SignedOwnerCommandEnvelope {
  readonly device_id: string;
  readonly device_generation: number;
  readonly binding_id: string; // UUID or "-" for device-scoped commands
  readonly binding_epoch: number; // >= 1 or 0 for device-scoped commands
  readonly key_id: string;
  readonly client_seq: number;
  readonly command_id: string;
  readonly command_kind: OwnerCommandKind;
  readonly issued_at_ms: number;
  readonly expires_at_ms: number;
  readonly canonical_payload_utf8: string;
  readonly signature: string; // 64-byte IEEE P1363 base64url
}

export type OutgoingOwnerCommand = SignedOwnerCommandEnvelope |
  (UnsignedOwnerCommandEnvelope & { readonly signInDesktop: true });

export type UnsignedOwnerCommandEnvelope = Omit<SignedOwnerCommandEnvelope, "signature">;

export interface SealedSecretBox {
  readonly request_id: string;
  readonly eph_pub: string; // 32-byte X25519 pubkey, base64url
  readonly salt: string; // 32-byte random salt, base64url
  readonly nonce: string; // 12-byte random GCM nonce, base64url
  readonly ciphertext_with_tag: string; // ciphertext || 16-byte GCM tag, base64url
}

export type OwnerControlKeyClientKind = "web" | "desktop" | "mobile" | "cli";

export interface OwnerControlKeyPqV2Metadata {
  readonly v: 2;
  readonly suite: "ecdsa-p256+ml-dsa-65" | "ed25519+ml-dsa-65";
  readonly publicKeyMlDsa65: string; // canonical unpadded base64url of 1952B ML-DSA-65 pubkey
  readonly hybridFingerprintSha384: string; // 96 lowercase hex chars
  readonly hybridSasFingerprint: string; // 8 colon-separated 2-byte hex groups
}

export interface OwnerControlKeyMetadata {
  readonly keyId: string;
  readonly algorithm: "ecdsa-p256";
  readonly publicKeyP256: string; // 65-byte uncompressed SEC1 (0x04 || X || Y) base64url
  readonly fingerprintSha256: string; // 64 lowercase hex chars
  readonly sasFingerprint: string; // 8 colon-separated 2-byte hex groups (16 bytes)
  readonly label?: string;
  readonly clientKind?: OwnerControlKeyClientKind;
  readonly createdAt: string;
  readonly protocolFloor?: 1 | 2;
  readonly pqV2?: OwnerControlKeyPqV2Metadata;
}

export interface OwnerRelayTicketResponse {
  readonly ticket: string;
  readonly role: "viewer";
  readonly lane: "owner";
  readonly device_id: string;
  readonly device_generation: number;
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly control_key_epoch: number;
  readonly expires_at: string;
  readonly ttl_seconds: number;
}

export interface WorkspaceStatusRelayTicketResponse {
  readonly ticket: string;
  readonly role: "viewer";
  readonly lane: "workspace_status";
  readonly workspace_id: string;
  readonly expires_at: string;
  readonly ttl_seconds: number;
}

export type RelayTicketResponse = OwnerRelayTicketResponse | WorkspaceStatusRelayTicketResponse;

export type OwnerWaitingMirrorKind = "approval" | "user_input" | "secret";

export interface OwnerWaitingMirrorItem {
  readonly key: string; // `${bindingId}:${requestId}`
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly deviceId: string;
  readonly principalId: string | null;
  readonly workspaceId: string | null;
  /** Non-null when discovered via `HostDeviceShellStore` (including unopened sibling/scheduled threads). */
  readonly threadId?: string | null;
  readonly threadTitle?: string | null;
  readonly projectId?: string | null;
  readonly requestId: string;
  readonly kind: OwnerWaitingMirrorKind;
  readonly createdAt: string;
  readonly recipientUserId: string;
  readonly approval?: PendingApproval;
  readonly userInput?: PendingUserInput;
  readonly secret?: PendingSecret;
}

/* ---------------- Typed Error Hierarchy ---------------- */

export type SessionClientErrorCode =
  | "stale_context"
  | "disposed"
  | "unauthenticated"
  | "forbidden"
  | "not_found"
  | "unavailable"
  | "invalid_request"
  | "invalid_relay_url"
  | "auth_timeout"
  | "auth_failed"
  | "fenced"
  | "host_offline"
  | "binding_offline"
  | "frame_too_large"
  | "chunk_limit_exceeded"
  | "invalid_chunk"
  | "command_timeout"
  | "command_rejected"
  | "invalid_command_window"
  | "invalid_command_kind"
  | "x25519_attestation_failed"
  | "pq_attestation_failed"
  | "pq_pop_failed"
  | "pq_authority_failed"
  | "protocol_downgrade_refused"
  | "sas_mismatch"
  | "invalid_crypto_key"
  | "missing_control_key"
  | "missing_pinned_host"
  | "dm_image_too_large"
  | "invalid_dm_image_mime"
  | "transport_closed"
  | "protocol_diagnostic"
  | "storage_unavailable"
  | "network_error";

export class SessionClientError extends Error {
  readonly code: SessionClientErrorCode;
  readonly httpStatus?: number;
  readonly serverCode?: string;

  constructor(code: SessionClientErrorCode, message: string, httpStatus?: number, serverCode?: string) {
    super(message);
    this.name = "SessionClientError";
    this.code = code;
    if (httpStatus !== undefined) {
      this.httpStatus = httpStatus;
    }
    if (serverCode !== undefined) {
      this.serverCode = serverCode;
    }
  }
}
