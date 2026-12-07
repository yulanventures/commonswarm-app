/**
 * Pure CommonSwarm Mobile Slice 5 orchestration UX model backed by verbatim mirrored
 * upstream `apps/mobile/src/` and `@commonswarm/upstream-orchestration` client-runtime modules.
 *
 * Security invariants:
 * - Zero `react-native`, zero `node:*`, zero `Buffer`, zero credential persistence.
 * - Thread handoff strictly requires same-owner, non-revoked, locally pinned, attested peer
 *   hosts matching exact `(deviceId, deviceGeneration)` and a permitted target `projectId`,
 *   fails closed when no handler or target project is available (never entering `departing`
 *   or locking the composer), and drops stale results on `contextFenceKey` changes.
 * - MCP connector Sign-In primitives are fail-closed and deferred/hidden in production
 *   until the authenticated host-relay MCP connector RPC ships: every launch requires a
 *   scoped `(noticeId, connectorId)` resolved against authenticated host state, verifies
 *   the exact host-issued `authorizationUrl` against the configured connector's authorized
 *   HTTPS origin and current `(loginId, userId, workspaceId, viewGeneration)` scope, checks
 *   expiry, and surfaces the verified destination host/origin to the owner.
 */
import type {
  HostDeviceDescriptor,
  PinnedHostIdentity,
} from "../../../../packages/session-client/src/index.ts";
import {
  IDLE_THREAD_HANDOFF_STATE,
  MCP_CONNECTOR_PRESETS,
  THREAD_FEED_MAINTAIN_SCROLL_AT_END,
  THREAD_FEED_MAINTAIN_SCROLL_AT_END_THRESHOLD,
  beginForegroundHandoff,
  defaultHandoffTarget,
  derivePendingUserInputMaxHeight,
  formatMcpToolDisplay,
  isForegroundHandoffActive,
  mcpAppInlineHeight,
  orderDiffFilesForReview,
  pastedTextDisposition,
  reduceThreadHandoffClientState,
  resolveThreadTitleRename,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  validateMcpConnectorDraft,
  validateStrictRemoteHttpsOrigin,
  type McpConnectorView,
  type McpSignInNoticeView,
  type ThreadHandoffAction,
  type ThreadHandoffClientState,
  type ThreadHandoffStage,
  type ThreadHandoffTargetOptionLike,
} from "../kit/upstream-mobile.ts";

export {
  IDLE_THREAD_HANDOFF_STATE,
  MCP_CONNECTOR_PRESETS,
  THREAD_FEED_MAINTAIN_SCROLL_AT_END,
  THREAD_FEED_MAINTAIN_SCROLL_AT_END_THRESHOLD,
  formatMcpToolDisplay,
  isForegroundHandoffActive,
  mcpAppInlineHeight,
  pastedTextDisposition,
  reduceThreadHandoffClientState,
  resolveThreadTitleRename,
  threadCanStartHandoff,
  threadHandoffClosesComposer,
  threadHandoffSendBlockReason,
  validateMcpConnectorDraft,
  type McpConnectorView,
  type McpSignInNoticeView,
  type ThreadHandoffAction,
  type ThreadHandoffClientState,
  type ThreadHandoffStage,
};

export interface MobileHandoffTargetOption extends ThreadHandoffTargetOptionLike {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly label: string;
  readonly online: boolean;
  readonly pinned: boolean;
  readonly attested: boolean;
  readonly platformLabel: string | null;
  readonly reason: string | null;
  readonly projectSelectionRequired: boolean;
}

export interface MobileHandoffTargetProject {
  readonly projectId: string;
  readonly title: string;
  readonly workspaceRoot: string | null;
  readonly defaultBranch: string | null;
}

export type MobileThreadHandoffTargetProjectsLoader = (opts: {
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
}) => Promise<readonly MobileHandoffTargetProject[]>;

export interface MobileThreadHandoffRequest {
  readonly handoffId: string;
  readonly targetDeviceId: string;
  readonly targetDeviceGeneration: number;
  readonly targetProjectId: string;
  readonly targetLabel: string;
  readonly onStage?: (stage: ThreadHandoffStage) => void;
}

export type MobileThreadHandoffOutcome =
  | {
      readonly ok: true;
      readonly handoffId: string;
      readonly targetDeviceId: string;
      readonly targetDeviceGeneration: number;
      readonly targetThreadId: string;
      readonly worktreePath?: string | null;
      readonly branch?: string | null;
    }
  | {
      readonly ok: false;
      readonly error: string;
    };

export type MobileThreadHandoffHandler = (
  request: MobileThreadHandoffRequest,
) => Promise<MobileThreadHandoffOutcome>;

export interface ContextFencedHandoffState {
  readonly contextFenceKey: string;
  readonly handoff: ThreadHandoffClientState;
  readonly sheetOpen: boolean;
  readonly selectedDeviceId: string | null;
}

export function createContextFencedHandoffState(
  contextFenceKey: string,
): ContextFencedHandoffState {
  return Object.freeze({
    contextFenceKey,
    handoff: IDLE_THREAD_HANDOFF_STATE,
    sheetOpen: false,
    selectedDeviceId: null,
  });
}

export function reconcileContextFencedHandoffState(
  state: ContextFencedHandoffState,
  nextContextFenceKey: string,
): ContextFencedHandoffState {
  if (state.contextFenceKey === nextContextFenceKey) return state;
  return createContextFencedHandoffState(nextContextFenceKey);
}

export function applyContextFencedHandoffAction(
  state: ContextFencedHandoffState,
  expectedFenceKey: string,
  action: ThreadHandoffAction,
): ContextFencedHandoffState {
  if (state.contextFenceKey !== expectedFenceKey) {
    return state;
  }
  const nextHandoff = reduceThreadHandoffClientState(state.handoff, action);
  if (nextHandoff === state.handoff) return state;
  return Object.freeze({
    ...state,
    handoff: nextHandoff,
    sheetOpen: nextHandoff.state === "departing" ? false : state.sheetOpen,
  });
}

const HANDOFF_HOST_ONLINE_WINDOW_MS = 5 * 60 * 1000;

function isDeviceKeyAttested(device: HostDeviceDescriptor): boolean {
  return (
    device.identityPubEd25519.trim().length > 0 &&
    device.secretBoxPubX25519.trim().length > 0 &&
    device.secretBoxPubSig.trim().length > 0
  );
}

export interface BuildMobileHandoffTargetsInput {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly currentDeviceId: string | null | undefined;
  readonly ownerUserId: string | null | undefined;
  readonly pinnedHosts: readonly PinnedHostIdentity[];
  readonly nowMs?: number;
}

/**
 * Derive eligible "Continue on another machine" handoff targets from paired workspace hosts.
 * Strictly excludes:
 * - Current host (`currentDeviceId`)
 * - Revoked hosts (`revokedAt`)
 * - Cross-owner hosts (`device.ownerUserId !== ownerUserId`; fails closed if `ownerUserId` is empty)
 * Marks unpinned, key-drifted, generation-downgraded, unattested, or offline hosts ineligible.
 */
export function buildMobileHandoffTargets(
  input: BuildMobileHandoffTargetsInput,
): readonly MobileHandoffTargetOption[] {
  const owner = input.ownerUserId?.trim() || "";
  if (!owner) return Object.freeze([]);
  const currentId = input.currentDeviceId?.trim() || null;
  const nowMs = input.nowMs ?? Date.now();
  const pinByDeviceId = new Map<string, PinnedHostIdentity>();
  for (const pin of input.pinnedHosts) {
    if (pin.deviceId?.trim()) {
      pinByDeviceId.set(pin.deviceId.trim(), pin);
    }
  }

  const out: MobileHandoffTargetOption[] = [];
  for (const device of input.devices) {
    const id = device.deviceId?.trim();
    if (!id || id === currentId) continue;
    if (device.revokedAt) continue;
    if (device.ownerUserId?.trim() !== owner) continue;

    const pin = pinByDeviceId.get(id) ?? null;
    const keyMatchesPin = pin !== null && pin.identityPubEd25519 === device.identityPubEd25519;
    const generationMatchesPin = pin !== null && device.deviceGeneration === pin.deviceGeneration;
    const pinned = keyMatchesPin && generationMatchesPin;
    const attested = isDeviceKeyAttested(device);
    const seenMs = device.lastSeenAt ? Date.parse(device.lastSeenAt) : Number.NaN;
    const online = Number.isFinite(seenMs) && nowMs - seenMs <= HANDOFF_HOST_ONLINE_WINDOW_MS;
    const label = device.label?.trim() || id;
    const capPlatform = device.capabilities?.platform;
    const platformLabel =
      typeof capPlatform === "string" && capPlatform.trim() ? capPlatform.trim() : null;

    let reason: string | null = null;
    if (!pin) reason = "Host not pinned";
    else if (!keyMatchesPin) reason = "Host key changed; re-pin required";
    else if (!generationMatchesPin) reason = "Host generation changed; re-pin required";
    else if (!attested) reason = "Host E2EE key unattested";
    else if (!online) reason = "Host offline";

    out.push(
      Object.freeze({
        deviceId: id,
        deviceGeneration: device.deviceGeneration,
        label,
        online,
        pinned,
        attested,
        platformLabel,
        reason,
        projectSelectionRequired: reason === null,
      }),
    );
  }
  out.sort((a, b) => {
    const aReady = a.reason === null ? 0 : 1;
    const bReady = b.reason === null ? 0 : 1;
    if (aReady !== bReady) return aReady - bReady;
    return a.label.localeCompare(b.label);
  });
  return Object.freeze(out);
}

export function hasEligibleMobileHandoffAction(input: {
  readonly targets: readonly MobileHandoffTargetOption[];
  readonly handoff: ThreadHandoffClientState;
  readonly onRequestThreadHandoff?: MobileThreadHandoffHandler | null;
  readonly onLoadTargetProjects?: MobileThreadHandoffTargetProjectsLoader | null;
}): boolean {
  if (typeof input.onRequestThreadHandoff !== "function") return false;
  if (input.onLoadTargetProjects !== undefined && typeof input.onLoadTargetProjects !== "function") {
    return false;
  }
  if (!threadCanStartHandoff(input.handoff)) return false;
  return input.targets.some((t) => t.reason === null);
}

export function pickDefaultMobileHandoffTarget(
  options: readonly MobileHandoffTargetOption[],
  preferredDeviceId?: string | null,
): MobileHandoffTargetOption | undefined {
  return defaultHandoffTarget(options, preferredDeviceId);
}

/**
 * Execute a context-fenced mobile thread handoff cleanly.
 * - Fails closed immediately without mutating state or locking the composer if no handler is
 *   provided, targetProjectId is missing, or the target is ineligible.
 * - Drops stale stage updates, completions, and errors if `contextFenceKey` changes mid-flight.
 * - Always transitions `departing -> departed` on success or `departing -> failed` on failure
 *   so the composer is never trapped in `departing`.
 */
export async function executeMobileThreadHandoff(input: {
  readonly target: MobileHandoffTargetOption;
  readonly targetProjectId: string;
  readonly handoffId: string;
  readonly fenceAtStart: string;
  readonly getCurrentFenceKey: () => string;
  readonly getCurrentState: () => ContextFencedHandoffState;
  readonly updateState: (
    updater: (prev: ContextFencedHandoffState) => ContextFencedHandoffState,
  ) => void;
  readonly onRequestThreadHandoff?: MobileThreadHandoffHandler | null;
}): Promise<MobileThreadHandoffOutcome> {
  if (typeof input.onRequestThreadHandoff !== "function") {
    return Object.freeze({ ok: false as const, error: "Thread handoff handler is unavailable." });
  }
  if (input.target.reason !== null) {
    return Object.freeze({ ok: false as const, error: input.target.reason });
  }
  const targetProjectId = input.targetProjectId?.trim() || "";
  if (!targetProjectId) {
    return Object.freeze({
      ok: false as const,
      error: "Select a permitted destination project on the target host.",
    });
  }
  const current = input.getCurrentState();
  if (current.contextFenceKey !== input.fenceAtStart || input.getCurrentFenceKey() !== input.fenceAtStart) {
    return Object.freeze({ ok: false as const, error: "Context changed before handoff started." });
  }
  if (!threadCanStartHandoff(current.handoff)) {
    return Object.freeze({ ok: false as const, error: "Handoff already in progress." });
  }

  input.updateState((prev) =>
    applyContextFencedHandoffAction(prev, input.fenceAtStart, {
      type: "start",
      handoffId: input.handoffId,
      targetDeviceId: input.target.deviceId,
      targetLabel: input.target.label,
    }),
  );

  try {
    const outcome = await input.onRequestThreadHandoff({
      handoffId: input.handoffId,
      targetDeviceId: input.target.deviceId,
      targetDeviceGeneration: input.target.deviceGeneration,
      targetProjectId,
      targetLabel: input.target.label,
      onStage: (stage) => {
        if (input.getCurrentFenceKey() !== input.fenceAtStart) return;
        input.updateState((prev) =>
          applyContextFencedHandoffAction(prev, input.fenceAtStart, {
            type: "stage",
            handoffId: input.handoffId,
            stage,
          }),
        );
      },
    });
    if (input.getCurrentFenceKey() !== input.fenceAtStart) {
      return Object.freeze({ ok: false as const, error: "Context switched during handoff." });
    }
    if (outcome.ok) {
      input.updateState((prev) =>
        applyContextFencedHandoffAction(prev, input.fenceAtStart, {
          type: "succeed",
          handoffId: input.handoffId,
          targetThreadId: outcome.targetThreadId,
          ...(outcome.worktreePath !== undefined ? { worktreePath: outcome.worktreePath } : {}),
          ...(outcome.branch !== undefined ? { branch: outcome.branch } : {}),
        }),
      );
      return outcome;
    }
    const errMsg = outcome.error?.trim() || "Thread handoff failed.";
    input.updateState((prev) =>
      applyContextFencedHandoffAction(prev, input.fenceAtStart, {
        type: "fail",
        handoffId: input.handoffId,
        lastError: errMsg,
      }),
    );
    return Object.freeze({ ok: false as const, error: errMsg });
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : "Thread handoff failed.";
    if (input.getCurrentFenceKey() !== input.fenceAtStart) {
      return Object.freeze({ ok: false as const, error: "Context switched during handoff." });
    }
    input.updateState((prev) =>
      applyContextFencedHandoffAction(prev, input.fenceAtStart, {
        type: "fail",
        handoffId: input.handoffId,
        lastError: errMsg,
      }),
    );
    return Object.freeze({ ok: false as const, error: errMsg });
  }
}

/* ---------------- Host-Authenticated MCP Connector & Sign-In Verification ---------------- */

export interface MobileMcpScopeIdentity {
  readonly loginId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly viewGeneration: number;
}

export interface MobileMcpHostTransaction {
  readonly noticeId: string;
  readonly connectorId: string;
  readonly loginId: string;
  readonly userId: string;
  readonly workspaceId: string;
  readonly viewGeneration: number;
  readonly authorizationUrl: string;
  readonly issuer: string;
  readonly stateExpiresAtMs: number;
}

export interface MobileMcpHostSnapshot {
  readonly scope: MobileMcpScopeIdentity;
  readonly contextFenceKey: string;
  readonly connectors: readonly McpConnectorView[];
  readonly signInNotices: readonly McpSignInNoticeView[];
}

export interface VerifiedMobileMcpSignIn {
  readonly ok: true;
  readonly noticeId: string;
  readonly connectorId: string;
  readonly connectorLabel: string;
  readonly verifiedAuthorizationUrl: string;
  readonly verifiedDestinationOrigin: string;
  readonly verifiedDestinationHost: string;
  readonly issuerOrigin: string;
  readonly contextFenceKey: string;
}

export interface RejectedMobileMcpSignIn {
  readonly ok: false;
  readonly reason: string;
}

export type MobileMcpSignInVerificationResult = VerifiedMobileMcpSignIn | RejectedMobileMcpSignIn;

export interface SafeMobileMcpConnectorItem {
  readonly connector: McpConnectorView;
  readonly safeEndpointUrl: string | null;
  readonly verifiedSignIn: VerifiedMobileMcpSignIn | null;
  readonly requiresSignIn: boolean;
  readonly statusLabel: string;
  readonly grantSummary: string;
}

export interface MobileMcpStatusSummary {
  readonly total: number;
  readonly connected: number;
  readonly needsSignIn: number;
  readonly pendingApprovalTools: number;
  readonly disabled: number;
}

const MAX_EXTERNAL_URL_LENGTH = 2048;

/**
 * Syntactic strict public HTTPS URL validation (used as one layer inside host-bound verification).
 * Permits ONLY public `https://` URLs with no embedded credentials, rejecting `http:`,
 * `javascript:`, `file:`, `data:`, custom schemes, and loopback/private/link-local hosts.
 */
export function resolveSafeMobileMcpSignInUrl(rawUrl: string | null | undefined): string | null {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_EXTERNAL_URL_LENGTH) return null;
  const validated = validateStrictRemoteHttpsOrigin(trimmed);
  return validated ? validated.toString() : null;
}

export interface ResolveAuthenticatedMobileMcpSignInInput {
  readonly noticeId: string;
  readonly connectorId: string;
  readonly expectedScope: MobileMcpScopeIdentity | null;
  readonly currentScope: MobileMcpScopeIdentity | null;
  readonly connectors: readonly McpConnectorView[];
  readonly resolveHostIssuedTransaction: (
    noticeId: string,
    connectorId: string,
    scope: MobileMcpScopeIdentity,
  ) => MobileMcpHostTransaction | null;
  readonly callerAuthorizationUrl?: string | null;
  readonly nowMs?: number;
}

function formatScopeFenceKey(scope: MobileMcpScopeIdentity): string {
  return `${scope.loginId}:${scope.workspaceId}:${scope.viewGeneration}`;
}

function scopesMatch(a: MobileMcpScopeIdentity | null, b: MobileMcpScopeIdentity | null): boolean {
  if (!a || !b) return false;
  return (
    a.loginId.length > 0 &&
    a.userId.length > 0 &&
    a.workspaceId.length > 0 &&
    a.loginId === b.loginId &&
    a.userId === b.userId &&
    a.workspaceId === b.workspaceId &&
    a.viewGeneration === b.viewGeneration
  );
}

/**
 * Resolve and verify a scoped MCP connector Sign-In notice strictly against authenticated
 * host state before exposing or activating any external browser launch.
 *
 * Refuses (returning `{ ok: false }`) on:
 * - Missing or mismatched `(loginId, userId, workspaceId, viewGeneration)` scope
 * - Unknown, disabled, stdio, or already-authenticated connector
 * - Missing, non-HTTPS, private, or credential-bearing configured connector endpoint/issuer
 * - Missing, expired, or scope-mismatched host-issued OAuth transaction
 * - Host-issued `authorizationUrl` whose origin does not match the configured connector's
 *   authorized HTTPS origin
 * - Caller-supplied `authorizationUrl` that differs byte-for-byte from the host-issued URL
 */
export function resolveAuthenticatedMobileMcpSignIn(
  input: ResolveAuthenticatedMobileMcpSignInInput,
): MobileMcpSignInVerificationResult {
  if (!scopesMatch(input.expectedScope, input.currentScope) || !input.currentScope) {
    return Object.freeze({ ok: false as const, reason: "Sign-in notice does not match active account/workspace." });
  }
  const scope = input.currentScope;
  const cleanNoticeId = input.noticeId?.trim() ?? "";
  const cleanConnectorId = input.connectorId?.trim() ?? "";
  if (!cleanNoticeId || !cleanConnectorId) {
    return Object.freeze({ ok: false as const, reason: "Missing scoped sign-in notice or connector ID." });
  }

  const connector = input.connectors.find((c) => c.connectorId === cleanConnectorId) ?? null;
  if (!connector) {
    return Object.freeze({ ok: false as const, reason: "Connector is not registered in authenticated host state." });
  }
  if (!connector.enabled || connector.transport !== "https" || connector.authenticated) {
    return Object.freeze({ ok: false as const, reason: "Connector does not require remote HTTPS sign-in." });
  }

  const validatedEndpoint = connector.endpointUrl
    ? validateStrictRemoteHttpsOrigin(connector.endpointUrl)
    : null;
  if (!validatedEndpoint) {
    return Object.freeze({ ok: false as const, reason: "Connector endpoint is not a verified public HTTPS origin." });
  }
  const authorizedIssuer = validateStrictRemoteHttpsOrigin(connector.issuer ?? connector.endpointUrl ?? "");
  if (!authorizedIssuer) {
    return Object.freeze({ ok: false as const, reason: "Connector issuer is not a verified public HTTPS origin." });
  }

  const tx = input.resolveHostIssuedTransaction(cleanNoticeId, cleanConnectorId, scope);
  if (!tx) {
    return Object.freeze({ ok: false as const, reason: "No active host-issued OAuth transaction for this notice." });
  }
  if (tx.noticeId !== cleanNoticeId || tx.connectorId !== cleanConnectorId) {
    return Object.freeze({ ok: false as const, reason: "Host transaction identity mismatch." });
  }
  if (
    tx.loginId !== scope.loginId ||
    tx.userId !== scope.userId ||
    tx.workspaceId !== scope.workspaceId ||
    tx.viewGeneration !== scope.viewGeneration
  ) {
    return Object.freeze({ ok: false as const, reason: "Host transaction belongs to a different account or workspace." });
  }

  const nowMs = input.nowMs ?? Date.now();
  if (!Number.isFinite(tx.stateExpiresAtMs) || tx.stateExpiresAtMs <= nowMs) {
    return Object.freeze({ ok: false as const, reason: "Sign-in transaction has expired." });
  }

  const validatedTxIssuer = validateStrictRemoteHttpsOrigin(tx.issuer);
  if (!validatedTxIssuer || validatedTxIssuer.origin !== authorizedIssuer.origin) {
    return Object.freeze({ ok: false as const, reason: "Transaction issuer does not match configured connector." });
  }
  const validatedTxAuth = validateStrictRemoteHttpsOrigin(tx.authorizationUrl);
  if (!validatedTxAuth) {
    return Object.freeze({ ok: false as const, reason: "Blocked non-HTTPS or private sign-in authorization URL." });
  }
  if (
    validatedTxAuth.origin !== authorizedIssuer.origin &&
    validatedTxAuth.origin !== validatedEndpoint.origin
  ) {
    return Object.freeze({
      ok: false as const,
      reason: "Authorization URL origin does not match configured connector destination.",
    });
  }

  if (typeof input.callerAuthorizationUrl === "string" && input.callerAuthorizationUrl.trim().length > 0) {
    if (input.callerAuthorizationUrl.trim() !== validatedTxAuth.toString()) {
      return Object.freeze({
        ok: false as const,
        reason: "Authorization URL does not match host-issued OAuth transaction.",
      });
    }
  }

  return Object.freeze({
    ok: true as const,
    noticeId: cleanNoticeId,
    connectorId: cleanConnectorId,
    connectorLabel: connector.label,
    verifiedAuthorizationUrl: validatedTxAuth.toString(),
    verifiedDestinationOrigin: validatedTxAuth.origin,
    verifiedDestinationHost: validatedTxAuth.host,
    issuerOrigin: authorizedIssuer.origin,
    contextFenceKey: formatScopeFenceKey(scope),
  });
}

export async function openAuthenticatedMobileMcpSignIn(
  input: ResolveAuthenticatedMobileMcpSignInInput & {
    readonly getCurrentScope: () => MobileMcpScopeIdentity | null;
  },
  openExternal: (safeUrl: string) => Promise<void> | void,
): Promise<VerifiedMobileMcpSignIn | RejectedMobileMcpSignIn> {
  const verified = resolveAuthenticatedMobileMcpSignIn({
    ...input,
    currentScope: input.getCurrentScope(),
  });
  if (!verified.ok) {
    return verified;
  }
  if (!scopesMatch(input.expectedScope, input.getCurrentScope())) {
    return Object.freeze({ ok: false as const, reason: "Account or workspace changed before sign-in launch." });
  }
  const endHandoff = beginForegroundHandoff();
  try {
    await openExternal(verified.verifiedAuthorizationUrl);
    return verified;
  } catch (err) {
    return Object.freeze({
      ok: false as const,
      reason: err instanceof Error ? err.message : "Unable to open sign-in URL.",
    });
  } finally {
    endHandoff();
  }
}

export function buildSafeMobileMcpConnectors(
  connectors: readonly McpConnectorView[],
  verifiedSignInByConnectorId?: Readonly<Record<string, VerifiedMobileMcpSignIn | null | undefined>>,
): readonly SafeMobileMcpConnectorItem[] {
  return Object.freeze(
    connectors.map((connector) => {
      const safeEndpointUrl = resolveSafeMobileMcpSignInUrl(connector.endpointUrl);
      const verifiedSignIn = verifiedSignInByConnectorId?.[connector.connectorId] ?? null;
      const allowedCount = connector.tools.filter((t) => t.grant === "allowed").length;
      const askCount = connector.tools.filter((t) => t.grant === "ask").length;
      const deniedCount = connector.tools.filter((t) => t.grant === "denied").length;
      const requiresSignIn =
        connector.enabled && connector.transport === "https" && !connector.authenticated;
      const statusLabel = !connector.enabled
        ? "Disabled"
        : connector.authenticated
          ? "Connected"
          : connector.transport === "https"
            ? "Sign in required"
            : "Local";
      const grantParts: string[] = [];
      if (allowedCount > 0) grantParts.push(`${allowedCount} allowed`);
      if (askCount > 0) grantParts.push(`${askCount} ask`);
      if (deniedCount > 0) grantParts.push(`${deniedCount} denied`);
      const grantSummary = grantParts.length > 0 ? grantParts.join(" · ") : `${connector.tools.length} tools`;
      return Object.freeze({
        connector,
        safeEndpointUrl,
        verifiedSignIn: requiresSignIn ? verifiedSignIn : null,
        requiresSignIn,
        statusLabel,
        grantSummary,
      });
    }),
  );
}

export function summarizeMobileMcpConnectors(
  connectors: readonly McpConnectorView[],
): MobileMcpStatusSummary {
  let connected = 0;
  let needsSignIn = 0;
  let pendingApprovalTools = 0;
  let disabled = 0;
  for (const connector of connectors) {
    if (!connector.enabled) {
      disabled += 1;
      continue;
    }
    if (connector.authenticated) connected += 1;
    else if (connector.transport === "https") {
      needsSignIn += 1;
    }
    for (const tool of connector.tools) {
      if (tool.grant === "ask") pendingApprovalTools += 1;
    }
  }
  return Object.freeze({
    total: connectors.length,
    connected,
    needsSignIn,
    pendingApprovalTools,
    disabled,
  });
}

export function deriveMobilePendingPromptHeight(input: {
  readonly windowHeight: number;
  readonly keyboardHeight: number;
  readonly navigationHeaderHeight: number;
  readonly composerOverlapHeight: number;
}): number {
  return derivePendingUserInputMaxHeight(input);
}

export function orderMobileDiffFiles<
  T extends {
    readonly filePath: string;
    readonly additionLines?: readonly string[];
    readonly deletionLines?: readonly string[];
  },
>(files: readonly T[]): readonly T[] {
  if (files.length <= 1) return files;
  const wrapped = files.map((file) => ({
    file,
    additionLines: file.additionLines ?? [],
    deletionLines: file.deletionLines ?? [],
  }));
  return Object.freeze(
    orderDiffFilesForReview(wrapped, (item) => item.file.filePath).map((item) => item.file),
  );
}
