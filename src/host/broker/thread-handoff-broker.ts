/**
 * Dedicated HostBroker handlers for owner-signed device-scoped `thread.handoff.pack`
 * (Source Host) and `thread.handoff.apply` (Target Host).
 *
 * Security boundaries:
 * - Source Host ONLY uses its own Ed25519 private key to sign the complete canonical
 *   E2EE envelope and NEVER receives or accesses Target Host's private X25519 key.
 * - Target Host ONLY uses its own X25519 private key (which never leaves Target Host)
 *   and verifies the source Ed25519 signature against Target Host's own authoritative
 *   live `authorizedHandoffPeerHosts` pins (deviceId, deviceGeneration, ownerUserId,
 *   workspaceIds, non-revoked) BEFORE decrypting or mutating git/worktree/Engine state.
 * - Relay & client transport observe ONLY the opaque signed E2EE ciphertext envelope.
 */
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { EngineAdapter } from "../engine-adapter/client.js";
import {
  DEFAULT_HANDOFF_CONTINUATION_PROMPT,
  ThreadHandoffError,
  packAndSealThreadHandoffOnSource,
  verifyAndApplyThreadHandoffOnTarget,
  verifyHandoffDeviceX25519Attestation,
  verifyThreadHandoffSourceSignature,
  type HandoffAuthorizedSourcePin,
  type HandoffConversationMessage,
  type HandoffDevicePublicIdentity,
  type SealedThreadHandoffEnvelope,
  type ThreadHandoffPayload,
} from "../engine-adapter/thread-handoff.js";
import { isRuntimeMode, minRuntimeMode, type RuntimeMode } from "../engine-adapter/types.js";
import type { HostDeviceIdentity } from "./crypto.js";
import type { HostPolicy } from "./policy.js";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

export class ThreadHandoffBrokerError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 403) {
    super(message);
    this.name = "ThreadHandoffBrokerError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function mapHandoffErrorToHttpStatus(err: ThreadHandoffError): number {
  switch (err.code) {
    case "unauthorized_host":
    case "invalid_attestation":
    case "invalid_source_signature":
    case "envelope_expired":
    case "integrity_mismatch":
      return 403;
    case "too_large":
      return 413;
    case "branch_checked_out":
    case "branch_diverged":
    case "worktree_exists":
    case "dirty_tracked_repo":
    case "dirty_submodule":
      return 409;
    case "rollback_incomplete":
      return 500;
    default:
      return 400;
  }
}

export function cloneAuthorizedHandoffPeerHosts(
  pins: readonly HandoffAuthorizedSourcePin[] | null | undefined,
): readonly HandoffAuthorizedSourcePin[] {
  if (!Array.isArray(pins) || pins.length === 0) {
    return Object.freeze([]);
  }
  return Object.freeze(
    pins.map((pin) =>
      Object.freeze({
        deviceId: String(pin.deviceId ?? "").trim(),
        deviceGeneration: pin.deviceGeneration,
        ownerUserId: String(pin.ownerUserId ?? "").trim(),
        workspaceIds: Object.freeze([...(pin.workspaceIds ?? [])].map((id) => String(id).trim())),
        identityPubEd25519: String(pin.identityPubEd25519 ?? "").trim(),
        ...(pin.revokedAt !== undefined ? { revokedAt: pin.revokedAt } : {}),
      }),
    ),
  );
}

export interface BrokerThreadHandoffContext {
  readonly commandId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly stateDir: string;
  readonly identity: HostDeviceIdentity;
  readonly policy: HostPolicy;
  readonly localWorkspace?: string;
  readonly engineAdapter: EngineAdapter;
  readonly shellSnapshot: Record<string, unknown> | null;
  readonly nowMs: () => number;
  readonly resolveLaunchPath: (candidatePath: string, projectId?: unknown) => string;
  readonly resolveProjectWorkspaceRoot: (projectId: string) => string | null;
  readonly assertEmbeddedWorktreeDestination?: (repoRoot: string) => void;
  readonly getAuthorizedPeerHosts: () => readonly HandoffAuthorizedSourcePin[];
  readonly assertLiveAuthority?: () => void;
}

export interface BrokerHandoffAuthorityContext {
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly identity: Pick<HostDeviceIdentity, "deviceId" | "deviceGeneration">;
  readonly getAuthorizedPeerHosts: () => readonly HandoffAuthorizedSourcePin[];
  readonly assertLiveAuthority?: () => void;
}

export interface VerifiedHandoffPeerTuple {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly ownerUserId: string;
  readonly workspaceId: string;
  readonly identityPubEd25519: string;
}

function assertExactLivePeerPin(
  ctx: BrokerHandoffAuthorityContext,
  expected: VerifiedHandoffPeerTuple,
  role: "source" | "target",
): HandoffAuthorizedSourcePin {
  ctx.assertLiveAuthority?.();
  const selfDeviceKey = ctx.identity.deviceId.trim().toLowerCase();
  const peerDeviceKey = expected.deviceId.trim().toLowerCase();
  const expectedOwnerKey = ctx.ownerUserId.trim().toLowerCase();
  const expectedWorkspaceKey = ctx.workspaceId.trim().toLowerCase();
  if (!peerDeviceKey || peerDeviceKey === selfDeviceKey) {
    throw new ThreadHandoffBrokerError(
      role === "target" ? "invalid_handoff_request" : "unauthorized_host",
      "Source and destination hosts must be distinct.",
      role === "target" ? 400 : 403,
    );
  }
  const authorizedPeers = ctx.getAuthorizedPeerHosts();
  if (authorizedPeers.length === 0) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target"
        ? "Destination host is not in Source Host's live trusted peer host pins."
        : "No authorized source host pins are available to authenticate this handoff.",
      403,
    );
  }
  const trustedPin =
    authorizedPeers.find((pin) => pin.deviceId.trim().toLowerCase() === peerDeviceKey) ?? null;
  if (!trustedPin) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target"
        ? "Destination host is not in Source Host's live trusted peer host pins."
        : "Source host is not in Target Host's live trusted peer host pins.",
      403,
    );
  }
  if (trustedPin.revokedAt) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target" ? "Destination host pin has been revoked." : "Source host pin has been revoked.",
      403,
    );
  }
  if (
    trustedPin.ownerUserId.trim().toLowerCase() !== expectedOwnerKey ||
    expected.ownerUserId.trim().toLowerCase() !== expectedOwnerKey
  ) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target"
        ? "Destination host owner does not match the current owner."
        : "Source host owner does not match the current owner.",
      403,
    );
  }
  if (trustedPin.deviceGeneration !== expected.deviceGeneration) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target"
        ? "Destination host generation does not match the trusted peer pin."
        : "Source host generation does not match the trusted peer pin.",
      403,
    );
  }
  if (!trustedPin.workspaceIds.some((ws) => ws.trim().toLowerCase() === expectedWorkspaceKey)) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      role === "target"
        ? "Destination host is not authorized for this workspace."
        : "Source host is not authorized for this workspace.",
      403,
    );
  }
  if (!trustedPin.identityPubEd25519 || trustedPin.identityPubEd25519 !== expected.identityPubEd25519) {
    throw new ThreadHandoffBrokerError(
      role === "target" ? "invalid_attestation" : "invalid_source_signature",
      role === "target"
        ? "Destination host Ed25519 identity key does not match the trusted peer pin."
        : "Source host Ed25519 identity key does not match the trusted peer pin.",
      403,
    );
  }
  return trustedPin;
}

/**
 * Revalidate exact recipient peer pin, attestation, and live authority for a `thread.handoff.pack`
 * payload. Used at admission, right before returning a fresh packed envelope, and before disclosing
 * any cached idempotent replay ack.
 */
export function assertBrokerThreadHandoffPackAuthority(
  ctx: BrokerHandoffAuthorityContext,
  payload: Record<string, unknown>,
): {
  readonly expectedTargetTuple: VerifiedHandoffPeerTuple;
  readonly verifiedTargetDevicePublic: HandoffDevicePublicIdentity;
} {
  const targetDevicePublic = parseTargetDevicePublic(payload.target_device, ctx.ownerUserId, ctx.workspaceId);
  const expectedTargetTuple: VerifiedHandoffPeerTuple = {
    deviceId: targetDevicePublic.deviceId,
    deviceGeneration: targetDevicePublic.deviceGeneration,
    ownerUserId: targetDevicePublic.ownerUserId,
    workspaceId: ctx.workspaceId,
    identityPubEd25519: targetDevicePublic.identityPubEd25519,
  };
  const trustedTargetPin = assertExactLivePeerPin(ctx, expectedTargetTuple, "target");
  const verifiedTargetDevicePublic: HandoffDevicePublicIdentity = {
    deviceId: trustedTargetPin.deviceId,
    deviceGeneration: trustedTargetPin.deviceGeneration,
    ownerUserId: trustedTargetPin.ownerUserId,
    workspaceIds: trustedTargetPin.workspaceIds,
    identityPubEd25519: trustedTargetPin.identityPubEd25519,
    secretBoxPubX25519: targetDevicePublic.secretBoxPubX25519,
    secretBoxPubSig: targetDevicePublic.secretBoxPubSig,
  };
  if (!verifyHandoffDeviceX25519Attestation(verifiedTargetDevicePublic)) {
    throw new ThreadHandoffBrokerError(
      "invalid_attestation",
      "Destination host X25519 key attestation failed verification against the trusted peer pin.",
      403,
    );
  }
  return { expectedTargetTuple, verifiedTargetDevicePublic };
}

/**
 * Revalidate exact source peer pin, source Ed25519 signature, and live authority for a
 * `thread.handoff.apply` payload. Used at admission, right before target Engine import, and
 * before disclosing any cached idempotent replay ack.
 */
export function assertBrokerThreadHandoffApplyAuthority(
  ctx: BrokerHandoffAuthorityContext,
  payload: Record<string, unknown>,
): {
  readonly expectedSourceTuple: VerifiedHandoffPeerTuple;
  readonly authorizedSourceDevices: readonly HandoffAuthorizedSourcePin[];
} {
  ctx.assertLiveAuthority?.();
  const rawEnvelope = asRecord(payload.envelope);
  if (!rawEnvelope) {
    throw new ThreadHandoffBrokerError("invalid_handoff_request", "thread.handoff.apply requires envelope.", 400);
  }
  const envelope = rawEnvelope as unknown as SealedThreadHandoffEnvelope;
  const sourceDeviceId = typeof rawEnvelope.sourceDeviceId === "string" ? rawEnvelope.sourceDeviceId.trim() : "";
  const sourceDeviceGeneration =
    typeof rawEnvelope.sourceDeviceGeneration === "number" ? rawEnvelope.sourceDeviceGeneration : NaN;
  const envelopeOwner = typeof rawEnvelope.ownerUserId === "string" ? rawEnvelope.ownerUserId.trim() : "";
  const envelopeWorkspace = typeof rawEnvelope.workspaceId === "string" ? rawEnvelope.workspaceId.trim() : "";
  if (
    !sourceDeviceId ||
    !Number.isSafeInteger(sourceDeviceGeneration) ||
    sourceDeviceGeneration < 1 ||
    !envelopeOwner ||
    !envelopeWorkspace
  ) {
    throw new ThreadHandoffBrokerError("invalid_envelope", "Sealed handoff envelope is missing required source headers.", 400);
  }
  if (
    envelopeOwner.toLowerCase() !== ctx.ownerUserId.trim().toLowerCase() ||
    envelopeWorkspace.toLowerCase() !== ctx.workspaceId.trim().toLowerCase()
  ) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "Sealed handoff envelope owner or workspace does not match target context.",
      403,
    );
  }
  const authorizedSourceDevices = ctx.getAuthorizedPeerHosts();
  if (authorizedSourceDevices.length === 0) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "No authorized source host pins are available to authenticate this handoff.",
      403,
    );
  }
  const matchedPin =
    authorizedSourceDevices.find((pin) => pin.deviceId.trim().toLowerCase() === sourceDeviceId.toLowerCase()) ?? null;
  if (!matchedPin) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "Source host is not in Target Host's live trusted peer host pins.",
      403,
    );
  }
  const expectedSourceTuple: VerifiedHandoffPeerTuple = {
    deviceId: sourceDeviceId,
    deviceGeneration: sourceDeviceGeneration,
    ownerUserId: envelopeOwner,
    workspaceId: envelopeWorkspace,
    identityPubEd25519: matchedPin.identityPubEd25519,
  };
  const verifiedPin = assertExactLivePeerPin(ctx, expectedSourceTuple, "source");
  try {
    verifyThreadHandoffSourceSignature({
      envelope,
      authorizedSourceDevices: [verifiedPin],
      expectedWorkspaceId: ctx.workspaceId,
      expectedOwnerUserId: ctx.ownerUserId,
    });
  } catch (err) {
    if (err instanceof ThreadHandoffError) {
      throw new ThreadHandoffBrokerError(err.code, err.message, mapHandoffErrorToHttpStatus(err));
    }
    throw err;
  }
  return { expectedSourceTuple, authorizedSourceDevices };
}

/**
 * Revalidate persisted `verified_source_provenance` from a completed `thread.handoff.apply`
 * receipt against live authorized peer pins and the caller's requested context before disclosing
 * any `launch_auth_token` or local `worktree_path` (on both fresh and cached `thread.handoff.status`).
 *
 * Fails closed on missing provenance, peer substitution, source revocation, source Ed25519 key
 * rotation, or workspace mismatch.
 */
export function assertBrokerThreadHandoffApplyReceiptAuthorized(
  ctx: BrokerHandoffAuthorityContext,
  applyReceiptAck: Record<string, unknown>,
  requested: {
    readonly workspaceId: string;
    readonly sourceDeviceId: string;
    readonly sourceDeviceGeneration: number;
  },
): VerifiedHandoffPeerTuple {
  ctx.assertLiveAuthority?.();
  const prov = asRecord(applyReceiptAck.verified_source_provenance);
  if (!prov) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "Completed handoff apply receipt is missing verified source provenance.",
      403,
    );
  }
  const provDeviceId = typeof prov.source_device_id === "string" ? prov.source_device_id.trim() : "";
  const provDeviceGeneration =
    typeof prov.source_device_generation === "number" ? prov.source_device_generation : NaN;
  const provPubEd25519 =
    typeof prov.source_identity_pubkey_ed25519 === "string"
      ? prov.source_identity_pubkey_ed25519.trim()
      : "";
  const provOwnerUserId = typeof prov.owner_user_id === "string" ? prov.owner_user_id.trim() : "";
  const provWorkspaceId = typeof prov.workspace_id === "string" ? prov.workspace_id.trim() : "";

  if (
    !provDeviceId ||
    !Number.isSafeInteger(provDeviceGeneration) ||
    provDeviceGeneration < 1 ||
    !provPubEd25519 ||
    !provOwnerUserId ||
    !provWorkspaceId
  ) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "Completed handoff apply receipt has incomplete verified source provenance.",
      403,
    );
  }

  if (
    provWorkspaceId.toLowerCase() !== requested.workspaceId.trim().toLowerCase() ||
    provWorkspaceId.toLowerCase() !== ctx.workspaceId.trim().toLowerCase() ||
    provOwnerUserId.toLowerCase() !== ctx.ownerUserId.trim().toLowerCase() ||
    provDeviceId.toLowerCase() !== requested.sourceDeviceId.trim().toLowerCase() ||
    provDeviceGeneration !== requested.sourceDeviceGeneration
  ) {
    throw new ThreadHandoffBrokerError(
      "unauthorized_host",
      "Handoff status request does not match the original apply source host or workspace.",
      403,
    );
  }

  const persistedTuple: VerifiedHandoffPeerTuple = {
    deviceId: provDeviceId,
    deviceGeneration: provDeviceGeneration,
    ownerUserId: provOwnerUserId,
    workspaceId: provWorkspaceId,
    identityPubEd25519: provPubEd25519,
  };
  assertExactLivePeerPin(ctx, persistedTuple, "source");
  return persistedTuple;
}

function extractConversationFromProjection(projection: Record<string, unknown> | null): readonly HandoffConversationMessage[] {
  if (!projection) return [];
  const rawMessages = Array.isArray(projection.messages)
    ? projection.messages
    : Array.isArray(asRecord(projection.thread)?.messages)
      ? (asRecord(projection.thread)!.messages as unknown[])
      : [];
  const messages: HandoffConversationMessage[] = [];
  for (const raw of rawMessages) {
    const rec = asRecord(raw);
    if (!rec) continue;
    if (rec.streaming === true || rec.notification !== undefined || rec.delegatedCompletion !== undefined) continue;
    const roleRaw = rec.role;
    const role =
      roleRaw === "user" || roleRaw === "owner"
        ? "user"
        : roleRaw === "assistant" || roleRaw === "agent"
          ? "assistant"
          : null;
    if (!role) continue;
    const text = typeof rec.text === "string" ? rec.text : "";
    if (text.trim().length === 0) continue;
    const createdAt =
      typeof rec.createdAt === "string"
        ? rec.createdAt
        : typeof rec.created_at === "string"
          ? rec.created_at
          : new Date().toISOString();
    messages.push({ role, text, createdAt });
  }
  return messages;
}

function extractThreadMetadata(
  projection: Record<string, unknown> | null,
  shellSnapshot: Record<string, unknown> | null,
  threadId: string,
): {
  readonly title: string;
  readonly cwd: string | null;
  readonly projectId: string | null;
  readonly trackedFolders: readonly { readonly path: string; readonly name: string }[];
} {
  const threadRec = asRecord(projection?.thread) ?? projection;
  const shellThreads = Array.isArray(shellSnapshot?.threads) ? shellSnapshot.threads : [];
  const shellThread =
    shellThreads.map(asRecord).find((entry) => entry && (entry.id === threadId || entry.threadId === threadId)) ?? null;

  const title =
    (typeof threadRec?.title === "string" && threadRec.title.trim()) ||
    (typeof shellThread?.title === "string" && shellThread.title.trim()) ||
    "Continued thread";
  const projectId =
    (typeof threadRec?.projectId === "string" && threadRec.projectId.trim()) ||
    (typeof shellThread?.projectId === "string" && shellThread.projectId.trim()) ||
    null;

  const projects = Array.isArray(shellSnapshot?.projects) ? shellSnapshot.projects : [];
  const projectRec =
    projectId
      ? (projects.map(asRecord).find((p) => p && (p.id === projectId || p.projectId === projectId)) ?? null)
      : null;

  const worktreePath =
    (typeof threadRec?.worktreePath === "string" && threadRec.worktreePath.trim()) ||
    (typeof shellThread?.worktreePath === "string" && shellThread.worktreePath.trim()) ||
    null;
  const projectRoot =
    (typeof projectRec?.workspaceRoot === "string" && projectRec.workspaceRoot.trim()) || null;
  const cwd = worktreePath ?? projectRoot;

  const trackedFolders: Array<{ readonly path: string; readonly name: string }> = [];
  if (Array.isArray(projectRec?.trackedFolders)) {
    for (const rawFolder of projectRec.trackedFolders) {
      const folder = asRecord(rawFolder);
      if (folder && typeof folder.path === "string" && folder.path.trim().length > 0) {
        trackedFolders.push({
          path: folder.path.trim(),
          name: typeof folder.name === "string" && folder.name.trim().length > 0 ? folder.name.trim() : folder.path.trim(),
        });
      }
    }
  }
  return { title, cwd, projectId, trackedFolders };
}

function parseTargetDevicePublic(raw: unknown, expectedOwnerUserId: string, workspaceId: string): HandoffDevicePublicIdentity {
  const rec = asRecord(raw);
  if (!rec) {
    throw new ThreadHandoffBrokerError("invalid_handoff_request", "target_device is required for thread.handoff.pack.", 400);
  }
  const deviceId = typeof rec.device_id === "string" ? rec.device_id.trim() : typeof rec.deviceId === "string" ? rec.deviceId.trim() : "";
  const deviceGeneration =
    typeof rec.device_generation === "number"
      ? rec.device_generation
      : typeof rec.deviceGeneration === "number"
        ? rec.deviceGeneration
        : NaN;
  const ownerUserId =
    typeof rec.owner_user_id === "string"
      ? rec.owner_user_id.trim()
      : typeof rec.ownerUserId === "string"
        ? rec.ownerUserId.trim()
        : expectedOwnerUserId;
  const identityPubEd25519 =
    typeof rec.identity_pubkey_ed25519 === "string"
      ? rec.identity_pubkey_ed25519.trim()
      : typeof rec.identityPubEd25519 === "string"
        ? rec.identityPubEd25519.trim()
        : "";
  const secretBoxPubX25519 =
    typeof rec.secret_box_pubkey_x25519 === "string"
      ? rec.secret_box_pubkey_x25519.trim()
      : typeof rec.secretBoxPubX25519 === "string"
        ? rec.secretBoxPubX25519.trim()
        : "";
  const secretBoxPubSig =
    typeof rec.secret_box_pubkey_sig === "string"
      ? rec.secret_box_pubkey_sig.trim()
      : typeof rec.secretBoxPubSig === "string"
        ? rec.secretBoxPubSig.trim()
        : "";
  if (!deviceId || !Number.isSafeInteger(deviceGeneration) || deviceGeneration < 1) {
    throw new ThreadHandoffBrokerError("invalid_handoff_request", "target_device must include valid device_id and device_generation.", 400);
  }
  return {
    deviceId,
    deviceGeneration,
    ownerUserId,
    workspaceIds: [workspaceId],
    identityPubEd25519,
    secretBoxPubX25519,
    secretBoxPubSig,
  };
}

function buildHandoffImportPrompt(payload: ThreadHandoffPayload): string {
  const lines: string[] = [payload.continuationPrompt || DEFAULT_HANDOFF_CONTINUATION_PROMPT];
  if (payload.conversation.length > 0) {
    lines.push("", "Imported conversation context:");
    for (const msg of payload.conversation.slice(-50)) {
      const label = msg.role === "user" ? "User" : "Assistant";
      lines.push(`[${label} @ ${msg.createdAt}] ${msg.text}`);
    }
  }
  return lines.join("\n").slice(0, 64_000);
}

/**
 * Source Host handler for owner-signed `thread.handoff.pack`.
 * Signs the complete canonical E2EE envelope with Source Host's Ed25519 private key.
 * Never receives or accesses Target Host's private key.
 */
export async function handleBrokerThreadHandoffPack(
  ctx: BrokerThreadHandoffContext,
  payload: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const handoffId = typeof payload.handoff_id === "string" ? payload.handoff_id.trim() : "";
  const threadId = typeof payload.thread_id === "string" ? payload.thread_id.trim() : "";
  if (!handoffId || !threadId) {
    throw new ThreadHandoffBrokerError("invalid_handoff_request", "thread.handoff.pack requires handoff_id and thread_id.", 400);
  }

  // Verify the recipient host against Source Host's own authoritative live peer pins
  // (exact Ed25519 identity key, owner, workspace, generation, revocation state, and ticket freshness)
  // BEFORE touching the Engine, conversation history, or Git repository.
  const { expectedTargetTuple, verifiedTargetDevicePublic } = assertBrokerThreadHandoffPackAuthority(ctx, payload);

  const projection = asRecord(await ctx.engineAdapter.getThreadProjection(threadId));
  const meta = extractThreadMetadata(projection, ctx.shellSnapshot, threadId);
  const explicitCwd = typeof payload.cwd === "string" && payload.cwd.trim().length > 0 ? payload.cwd.trim() : null;
  const candidateCwd = meta.cwd ?? explicitCwd;
  if (!candidateCwd) {
    throw new ThreadHandoffBrokerError(
      "invalid_handoff_request",
      `Cannot determine git checkout directory for thread "${threadId}".`,
      400,
    );
  }
  const canonicalCwd = ctx.resolveLaunchPath(candidateCwd, meta.projectId ?? undefined);
  for (const folder of meta.trackedFolders) {
    ctx.resolveLaunchPath(folder.path, meta.projectId ?? undefined);
  }

  const conversation = extractConversationFromProjection(projection);
  const continuationPrompt =
    typeof payload.continuation_prompt === "string" && payload.continuation_prompt.trim().length > 0
      ? payload.continuation_prompt.trim()
      : undefined;

  try {
    const { envelope } = await packAndSealThreadHandoffOnSource({
      handoffId,
      workspaceId: ctx.workspaceId,
      ownerUserId: ctx.ownerUserId,
      sourceThreadId: threadId,
      title: meta.title,
      ...(continuationPrompt !== undefined ? { continuationPrompt } : {}),
      conversation,
      sourceCwd: canonicalCwd,
      sourceTrackedFolders: meta.trackedFolders,
      sourceDevice: {
        deviceId: ctx.identity.deviceId,
        deviceGeneration: ctx.identity.deviceGeneration,
        ownerUserId: ctx.ownerUserId,
        workspaceIds: [ctx.workspaceId],
        identityPrivEd25519Jwk: ctx.identity.identityPrivEd25519Jwk,
      },
      targetDevicePublic: verifiedTargetDevicePublic,
      nowMs: ctx.nowMs(),
    });
    // Recheck exact recipient peer tuple and live ticket/authority freshness AFTER async
    // projection and Git packing so a peer removal, key rotation, or ticket expiry during
    // transfer discloses ZERO envelope.
    assertExactLivePeerPin(ctx, expectedTargetTuple, "target");
    return {
      ok: true,
      command_id: ctx.commandId,
      handoff_id: handoffId,
      envelope,
    };
  } catch (err) {
    if (err instanceof ThreadHandoffError) {
      throw new ThreadHandoffBrokerError(err.code, err.message, mapHandoffErrorToHttpStatus(err));
    }
    throw err;
  }
}

/**
 * Target Host handler for owner-signed `thread.handoff.apply`.
 * Verifies Source Host's Ed25519 signature against Target Host's authoritative live
 * `authorizedHandoffPeerHosts` pins BEFORE decrypting with Target Host's own X25519
 * private key or mutating git/Engine state.
 */
export async function handleBrokerThreadHandoffApply(
  ctx: BrokerThreadHandoffContext,
  payload: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  if (!ctx.localWorkspace && !ctx.policy.allow_remote_launch) {
    throw new ThreadHandoffBrokerError(
      "remote_launch_denied",
      "Remote thread.handoff.apply is disabled by host policy.json.",
      403,
    );
  }
  const rawEnvelope = asRecord(payload.envelope);
  if (!rawEnvelope) {
    throw new ThreadHandoffBrokerError("invalid_handoff_request", "thread.handoff.apply requires envelope.", 400);
  }
  const projectId = typeof payload.project_id === "string" && payload.project_id.trim().length > 0 ? payload.project_id.trim() : "";
  const shellProjectRoot = projectId ? ctx.resolveProjectWorkspaceRoot(projectId) : null;
  const candidateRepoRoot =
    shellProjectRoot ?? (typeof payload.cwd === "string" && payload.cwd.trim().length > 0 ? payload.cwd.trim() : "");
  if (!candidateRepoRoot) {
    throw new ThreadHandoffBrokerError(
      "project_required",
      "Target project_id or allowed repository cwd is required for thread.handoff.apply.",
      400,
    );
  }
  const canonicalRepoRoot = ctx.resolveLaunchPath(candidateRepoRoot, projectId || undefined);
  ctx.assertEmbeddedWorktreeDestination?.(canonicalRepoRoot);

  const requestedProvider = typeof payload.provider === "string" && payload.provider.trim().length > 0
    ? payload.provider.trim()
    : (ctx.policy.allowed_providers[0] ?? "");
  if (!requestedProvider || !ctx.policy.allowed_providers.includes(requestedProvider)) {
    throw new ThreadHandoffBrokerError(
      "provider_not_allowed",
      `Provider "${requestedProvider}" is not in allowed_providers.`,
      403,
    );
  }
  const requestedMode: RuntimeMode = isRuntimeMode(payload.runtime_mode)
    ? payload.runtime_mode
    : "approval-required";
  const effectiveMode = minRuntimeMode(requestedMode, ctx.policy.max_runtime_mode);

  const worktreesRoot = join(ctx.stateDir, "handoff-worktrees");
  await mkdir(worktreesRoot, { recursive: true, mode: 0o700 });

  const { expectedSourceTuple, authorizedSourceDevices } = assertBrokerThreadHandoffApplyAuthority(ctx, payload);

  try {
    const applied = await verifyAndApplyThreadHandoffOnTarget({
      envelope: rawEnvelope as unknown as SealedThreadHandoffEnvelope,
      workspaceId: ctx.workspaceId,
      ownerUserId: ctx.ownerUserId,
      targetDevicePrivate: {
        deviceId: ctx.identity.deviceId,
        deviceGeneration: ctx.identity.deviceGeneration,
        ownerUserId: ctx.ownerUserId,
        secretBoxPrivX25519Jwk: ctx.identity.secretBoxPrivX25519Jwk,
      },
      authorizedSourceDevices,
      targetRepoRoot: canonicalRepoRoot,
      targetWorktreesRoot: worktreesRoot,
      nowMs: ctx.nowMs(),
      importThread: async ({ payload: importedPayload, worktreePath, branch }) => {
        // Recheck exact source peer tuple and live ticket/authority freshness AFTER async
        // Git unpack/worktree staging and BEFORE Engine thread import. Throwing here triggers
        // verifyAndApplyThreadHandoffOnTarget's atomic rollback of staged Git worktree/branch/refs.
        assertExactLivePeerPin(ctx, expectedSourceTuple, "source");
        const engineResult = await ctx.engineAdapter.launchThread({
          commandId: ctx.commandId,
          cwd: worktreePath,
          provider: requestedProvider,
          ...(projectId ? { projectId } : {}),
          title: importedPayload.title,
          prompt: buildHandoffImportPrompt(importedPayload),
          runtimeMode: effectiveMode,
          workspaceStrategy: {
            type: "existing_worktree",
            worktreePath,
            ...(branch !== null ? { branch } : {}),
          },
        });
        const rec = asRecord(engineResult);
        const threadRec = asRecord(rec?.thread);
        const createdId =
          (typeof rec?.threadId === "string" && rec.threadId.trim()) ||
          (typeof rec?.thread_id === "string" && rec.thread_id.trim()) ||
          (typeof threadRec?.id === "string" && threadRec.id.trim()) ||
          (typeof rec?.id === "string" && rec.id.trim()) ||
          "";
        if (!createdId) {
          throw new ThreadHandoffBrokerError("engine_launch_failed", "Target engine returned no threadId.", 502);
        }
        return { threadId: createdId };
      },
    });
    return {
      ok: true,
      command_id: ctx.commandId,
      handoff_id: applied.handoffId,
      thread_id: applied.targetThreadId,
      ...(projectId ? { project_id: projectId } : {}),
      provider: requestedProvider,
      canonical_cwd: applied.worktreePath ?? canonicalRepoRoot,
      effective_runtime_mode: effectiveMode,
      worktree_path: applied.worktreePath,
      branch: applied.branch,
      tip: applied.tip,
      verified_source_provenance: {
        source_device_id: expectedSourceTuple.deviceId,
        source_device_generation: expectedSourceTuple.deviceGeneration,
        source_identity_pubkey_ed25519: expectedSourceTuple.identityPubEd25519,
        owner_user_id: expectedSourceTuple.ownerUserId,
        workspace_id: expectedSourceTuple.workspaceId,
      },
    };
  } catch (err) {
    if (err instanceof ThreadHandoffError) {
      throw new ThreadHandoffBrokerError(err.code, err.message, mapHandoffErrorToHttpStatus(err));
    }
    throw err;
  }
}
