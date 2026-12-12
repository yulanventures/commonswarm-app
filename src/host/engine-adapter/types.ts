/**
 * CommonSwarm Host Engine Adapter & Native `OrchestrationV2` Pass-Through Types.
 *
 * Keeps CommonSwarm's hardened two-lane security boundaries (closed 6-key Workspace
 * `AgentStatusBeacon`, signed `OwnerControlKey` command kinds, fail-closed `OrchestrationV2Command`
 * allowlist, and E2EE secret-request tracking) while passing native pinned `31d0c2fb`
 * `OrchestrationV2` frames through `HostBroker` intact without lossy v1 translation.
 */

export const SESSION_ENVELOPE_VERSION = 1 as const;
export const ORCHESTRATION_V2_ENVELOPE_VERSION = 2 as const;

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

export function isRuntimeMode(value: unknown): value is RuntimeMode {
  return typeof value === "string" && Object.hasOwn(RUNTIME_MODE_RANK, value);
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

export type EngineScope =
  | "orchestration:read"
  | "orchestration:operate"
  | "providers:manage"
  | "source-control:write"
  | "filesystem:read"
  | "terminal:read"
  | "terminal:operate";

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
 * Command kinds that accept EITHER device-scoped (`binding_id="-"`, `binding_epoch=0`, targeting
 * an explicit `thread_id` / host-scoped resource) OR legacy seat-binding-scoped framing.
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

/**
 * Explicit fail-closed allowlist of pinned `31d0c2fb` `OrchestrationV2Command["type"]` variants
 * permitted through `HostBroker`'s `orchestration.dispatchCommand` owner gate.
 *
 * Unconditionally excludes guest-share commands, server-internal commands (`run.output.submit`,
 * `thread.project.adopt-folder`, `thread.guest-share.*`, `thread.guest-message.*`), tool-override
 * escalation (`thread.tool-overrides.set`), and synthetic delegation/notification internals.
 */
export const BROKER_ALLOWED_ORCHESTRATION_V2_COMMANDS: ReadonlySet<string> = Object.freeze(
  new Set([
    // Execution & queueing
    "message.dispatch",
    "thread.stop",
    "run.interrupt",
    "subagent.stop",
    "queued-message.promote-to-steer",
    "queue.resume",
    "queued-run.start",
    "queued-run.reorder",
    "queued-run.cancel",
    "queued-run.edit",
    "prepared-run.release",
    "prepared-run.retry",
    // Approvals, user input & checkpoints
    "runtime-request.respond",
    "thread.user-input.dismiss",
    "checkpoint.rollback",
    // Thread lifecycle & organization (policy-checked where creating/forking)
    "thread.create",
    "thread.fork",
    "thread.merge_back",
    "thread.archive",
    "thread.unarchive",
    "thread.delete",
    "thread.settle",
    "thread.unsettle",
    "thread.auto-settle.set",
    "thread.snooze",
    "thread.unsnooze",
    "thread.pin",
    "thread.unpin",
    "thread.pin.reorder",
    "thread.active.reorder",
    "thread.tag.set",
    "thread.group.set",
    "thread.visit",
    "thread.mark-unread",
    "thread.metadata.update",
    "thread.pull-request.link",
    "thread.pull-request.unlink",
    "thread.pull-request.watch",
    "thread.pull-request.sync",
    "thread.issue.link",
    "thread.issue.unlink",
    // Mode, model & provider switches (runtimeMode & allowed_providers policy-clamped)
    "thread.runtime-mode.set",
    "thread.interaction-mode.set",
    "thread.model-selection.set",
    "provider.switch",
    "provider-session.detach",
  ]),
);

/** Narrow allowlist of read-only Engine RPCs exposed via signed Owner `orchestration.read`. */
export const BROKER_ALLOWED_ORCHESTRATION_READ_METHODS: ReadonlySet<string> = Object.freeze(
  new Set([
    "orchestration.getThreadProjection",
    "orchestration.getThreadHistoryPage",
    "orchestration.getTurnDiff",
    "orchestration.getFullThreadDiff",
    "orchestration.getTurnItem",
    "orchestration.getArchivedShellSnapshot",
    "orchestration.getThreadFamily",
    "orchestration.getWorktreeThreadIds",
    "orchestration.getOlderSettledThreads",
    "orchestration.searchThreads",
    "orchestration.searchThread",
    "server.probe",
    "scheduledTasks.list",
    "vcs.listRefs",
  ]),
);

/** Host-wide and lineage-wide read RPCs that strictly require device scope (`binding_id="-"`, `binding_epoch=0`). */
export const DEVICE_ONLY_ORCHESTRATION_READ_METHODS: ReadonlySet<string> = Object.freeze(
  new Set([
    "orchestration.getArchivedShellSnapshot",
    "orchestration.getOlderSettledThreads",
    "orchestration.searchThreads",
    "orchestration.getThreadFamily",
    "orchestration.getWorktreeThreadIds",
    "server.probe",
    "scheduledTasks.list",
    "vcs.listRefs",
  ]),
);

export interface ChatAttachmentRef {
  readonly type: "image" | "file";
  readonly id: string;
  readonly name: string;
  readonly mimeType: string;
  readonly sizeBytes: number;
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
  readonly pqRecipientV2?: import("../broker/secret-reply-v2.js").PendingSecretSingleUseRecipientV2;
}

export interface HelloAck {
  readonly native_thread_session?: true;
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "hello_ack";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly engine_seq: number;
  readonly broker_time_ms: number;
  readonly timestamp: string;
  readonly hello_id?: string;
  readonly thread_id?: string;
}

export interface PendingRequestResolved {
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "pending_request_resolved";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id?: string;
  readonly request_id: string;
  readonly kind: "approval" | "user_input" | "secret";
  readonly resolved_at: string;
}

/** Native redacted upstream `OrchestrationV2ShellStreamItem` forwarded on the device-scoped Owner lane. */
export interface OrchestrationV2ShellFrame {
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "orchestration_v2_shell_item";
  readonly binding_id: "-";
  readonly binding_epoch: 0;
  readonly item: Record<string, unknown>;
}

/** Native redacted upstream `OrchestrationV2ThreadStreamItem` forwarded on the Owner lane. */
export interface OrchestrationV2ThreadFrame {
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "orchestration_v2_thread_item";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id: string;
  readonly item: Record<string, unknown>;
}

/** Native redacted upstream `OrchestrationV2CommandOutputFrame` forwarded on the Owner lane. */
export interface OrchestrationV2CommandOutputFrame {
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "orchestration_v2_command_output";
  readonly binding_id: string;
  readonly binding_epoch: number;
  readonly thread_id: string;
  readonly item_id: string;
  readonly frame: Record<string, unknown>;
}

/** Native redacted upstream `ScheduledTaskListResult` snapshot forwarded on the device-scoped Owner lane. */
export interface OrchestrationV2SchedulesFrame {
  readonly version: typeof ORCHESTRATION_V2_ENVELOPE_VERSION;
  readonly type: "orchestration_v2_schedules_snapshot";
  readonly binding_id: "-";
  readonly binding_epoch: 0;
  readonly snapshot: Record<string, unknown>;
}

export type BrokerOwnerFrame =
  | OrchestrationV2ShellFrame
  | OrchestrationV2ThreadFrame
  | OrchestrationV2CommandOutputFrame
  | OrchestrationV2SchedulesFrame
  | PendingRequestResolved
  | HelloAck;

/**
 * Exact closed Workspace-lane beacon schema (6 keys only).
 * Validated independently at Host Broker, Bridge, and Cloud Relay.
 */
export interface AgentStatusBeacon {
  readonly type: "agent_status_beacon";
  readonly workspace_id: string;
  readonly principal_id: string;
  readonly binding_epoch: number;
  readonly state: RunState;
  readonly updated_at: string;
}

export interface EngineSessionRestartResult {
  readonly sessionId: string | null;
  readonly forceStopOutcome: "killed" | "released" | "releasing" | "shared" | "unknown";
  readonly terminalTeardownVerified: boolean;
  readonly priorSessionIds: readonly string[];
  readonly remainingActiveSessionIds: readonly string[];
  readonly effectiveRuntimeMode: RuntimeMode;
  readonly priorApprovalsCleared: boolean;
}
