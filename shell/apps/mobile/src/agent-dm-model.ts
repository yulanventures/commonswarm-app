/**
 * Pure state, routing, URL sanitization, model-picker, diff/work-log summary, and E2EE
 * secret submission helpers for CommonSwarm Mobile Native Agent DM (`<MobileAgentThreadView>`).
 *
 * Zero `react-native`, zero `node:*`, and zero `Buffer` imports so every invariant runs
 * identically on Expo iOS/Android and under Node verification suites.
 */
import type {
  AgentSeatRecord,
  ConversationRecord,
} from "../../../packages/contracts/src/index.ts";
import {
  RUNTIME_MODES,
  RUNTIME_MODE_RANK,
  SessionClientError,
  isRuntimeMode,
  type AgentThreadBindingDescriptor,
  type AgentThreadFallbackReason,
  type AgentThreadMode,
  type AgentThreadStore,
  type AgentThreadStoreState,
  type CommandAckResult,
  type DiffHunk,
  type HostDeviceDescriptor,
  type HostThreadKind,
  type HostThreadSummary,
  type LinkedPr,
  type ModelSelection,
  type OfflineQueuedOwnerTurn,
  type PendingSecret,
  type PinnedHostIdentity,
  type RunState,
  type RuntimeMode,
  type ToolActivity,
} from "../../../packages/session-client/src/index.ts";

export type MobileDmFallbackReason = AgentThreadFallbackReason | "teammate_or_group_dm" | "unidentified_peer";

export type MobileComposerState = Omit<AgentThreadStoreState, "fallbackReason"> & {
  readonly fallbackReason: MobileDmFallbackReason;
};

export interface MobileDmRouteResolution {
  readonly routeKind: AgentThreadMode;
  readonly fallbackReason: MobileDmFallbackReason;
  readonly showOwnerControls: boolean;
  readonly shouldConnectRelay: boolean;
  readonly hostLabel: string | null;
}

export type MobileAgentThreadPresentationKind = "live_owner" | "placement_switcher" | "async_fallback";

export interface MobileAgentThreadPresentation {
  readonly kind: MobileAgentThreadPresentationKind;
  readonly showLiveOwnerLane: boolean;
  readonly showHostThreadSwitcher: boolean;
  readonly isNewThreadPlacement: boolean;
}

/**
 * Determine truthful mobile presentation for `<MobileAgentThreadView>`:
 * - Bound inbox seats: `live_owner` (live transcript, drawer tabs, owner composer, switcher).
 * - Owner-bound `new_thread_placement` seats with a host shell store:
 *   - Before picking a host thread: `placement_switcher` (`Threads ▾` picker above clean async DM).
 *   - After picking/launching a host thread: transitions to `live_owner` backed by `hostShellStore`.
 * - Non-owner / unbound / revoked / unauthenticated: `async_fallback` with zero owner controls.
 */
export function resolveMobileAgentThreadPresentation(input: {
  readonly route: MobileDmRouteResolution;
  readonly hasStore: boolean;
  readonly bindingState: AgentThreadStoreState;
  readonly hasHostShellStore: boolean;
  readonly viewingExternalHostThread: boolean;
}): MobileAgentThreadPresentation {
  const { route, hasStore, bindingState, hasHostShellStore, viewingExternalHostThread } = input;
  if (!route.showOwnerControls || !hasStore) {
    return Object.freeze({
      kind: "async_fallback",
      showLiveOwnerLane: false,
      showHostThreadSwitcher: false,
      isNewThreadPlacement: false,
    });
  }
  if (bindingState.mode !== "async_fallback") {
    return Object.freeze({
      kind: "live_owner",
      showLiveOwnerLane: true,
      showHostThreadSwitcher: hasHostShellStore,
      isNewThreadPlacement: false,
    });
  }
  const deniedFallbackReasons = new Set<string>(["revoked", "not_owner", "unauthenticated", "unbound"]);
  const explicitlyDenied =
    (bindingState.fallbackReason !== null && deniedFallbackReasons.has(bindingState.fallbackReason)) ||
    (route.fallbackReason !== null && deniedFallbackReasons.has(route.fallbackReason));
  const isNewThreadPlacement =
    !explicitlyDenied &&
    (bindingState.fallbackReason === "new_thread_placement" ||
      route.fallbackReason === "new_thread_placement") &&
    bindingState.binding !== null &&
    !bindingState.binding.revokedAt;
  if (isNewThreadPlacement && hasHostShellStore) {
    if (viewingExternalHostThread) {
      return Object.freeze({
        kind: "live_owner",
        showLiveOwnerLane: true,
        showHostThreadSwitcher: true,
        isNewThreadPlacement: true,
      });
    }
    return Object.freeze({
      kind: "placement_switcher",
      showLiveOwnerLane: false,
      showHostThreadSwitcher: true,
      isNewThreadPlacement: true,
    });
  }
  return Object.freeze({
    kind: "async_fallback",
    showLiveOwnerLane: false,
    showHostThreadSwitcher: false,
    isNewThreadPlacement: false,
  });
}

/**
 * Determine truthful DM routing for a mobile conversation:
 * - `live_owner` / `offline_bound` / `connecting`: ONLY for a 1:1 DM with an active bound agent
 *   owned by `activeUserId`.
 * - `async_fallback`: human DMs, group DMs, unbound agents, another owner's agent, revoked
 *   bindings, or unauthenticated contexts — NEVER emits relay traffic or shows owner controls.
 */
export function resolveMobileDmRoute(input: {
  readonly conversation: ConversationRecord;
  readonly activeUserId: string | null;
  readonly roster?: readonly AgentSeatRecord[];
  readonly binding: AgentThreadBindingDescriptor | null;
  readonly device: HostDeviceDescriptor | null;
  readonly storeState?: AgentThreadStoreState | null;
}): MobileDmRouteResolution {
  const { conversation, activeUserId, roster, binding, device, storeState } = input;

  if (conversation.kind !== "dm" || !conversation.peerAgentId?.trim()) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason:
        conversation.kind === "dm" && !conversation.peerUserId?.trim()
          ? "unidentified_peer"
          : "teammate_or_group_dm",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  const normalizedUserId = activeUserId?.trim().toLowerCase() ?? "";
  if (!normalizedUserId) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "unauthenticated",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  const peerAgentLower = conversation.peerAgentId.trim().toLowerCase();
  if (roster) {
    const seat = roster.find((a) => a.principalId.trim().toLowerCase() === peerAgentLower);
    if (seat && seat.ownerUserId.trim().toLowerCase() !== normalizedUserId) {
      return Object.freeze({
        routeKind: "async_fallback",
        fallbackReason: "not_owner",
        showOwnerControls: false,
        shouldConnectRelay: false,
        hostLabel: null,
      });
    }
  }

  if (!binding) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "unbound",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  if (binding.revokedAt) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "revoked",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  if (binding.principalId.trim().toLowerCase() !== peerAgentLower) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "unbound",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  if (binding.ownerUserId.trim().toLowerCase() !== normalizedUserId) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "not_owner",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  if (device && device.ownerUserId.trim().toLowerCase() !== normalizedUserId) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "not_owner",
      showOwnerControls: false,
      shouldConnectRelay: false,
      hostLabel: null,
    });
  }

  const isNewThreadPlacement =
    binding.wakeThreadMode === "new_thread" ||
    (binding.inboxThreadId === null && (binding.engineThreadId ?? null) === null);

  if (storeState) {
    if (storeState.mode === "async_fallback") {
      const explicitAuthDenial =
        storeState.fallbackReason === "revoked" ||
        storeState.fallbackReason === "not_owner" ||
        storeState.fallbackReason === "unauthenticated" ||
        storeState.fallbackReason === "unbound";
      if (!explicitAuthDenial && (storeState.fallbackReason === "new_thread_placement" || isNewThreadPlacement)) {
        return Object.freeze({
          routeKind: "async_fallback",
          fallbackReason: "new_thread_placement",
          showOwnerControls: true,
          shouldConnectRelay: false,
          hostLabel: storeState.device?.label ?? device?.label ?? null,
        });
      }
      return Object.freeze({
        routeKind: "async_fallback",
        fallbackReason: storeState.fallbackReason ?? "not_owner",
        showOwnerControls: false,
        shouldConnectRelay: false,
        hostLabel: null,
      });
    }
    return Object.freeze({
      routeKind: storeState.mode,
      fallbackReason: null,
      showOwnerControls: true,
      shouldConnectRelay: true,
      hostLabel: storeState.device?.label ?? device?.label ?? null,
    });
  }

  if (isNewThreadPlacement) {
    return Object.freeze({
      routeKind: "async_fallback",
      fallbackReason: "new_thread_placement",
      showOwnerControls: true,
      shouldConnectRelay: false,
      hostLabel: device?.label ?? null,
    });
  }

  return Object.freeze({
    routeKind: "connecting",
    fallbackReason: null,
    showOwnerControls: true,
    shouldConnectRelay: true,
    hostLabel: device?.label ?? null,
  });
}

/* ---------------- Strict https://-only Linked PR Guard ---------------- */

export interface SafeMobileLinkedPr extends LinkedPr {
  readonly safeUrl: string;
}

/**
 * Strictly allow `https://` URLs with a non-empty hostname and zero embedded credentials.
 * Rejects `http://`, `javascript:`, `data:`, `file:`, custom schemes, and malformed URLs.
 */
export function sanitizeMobilePrUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return null;
    if (!parsed.hostname) return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

export function filterSafeLinkedPrs(prs: readonly LinkedPr[]): readonly SafeMobileLinkedPr[] {
  const out: SafeMobileLinkedPr[] = [];
  for (const pr of prs) {
    const safeUrl = sanitizeMobilePrUrl(pr.url);
    if (!safeUrl) continue;
    out.push(Object.freeze({ ...pr, safeUrl }));
  }
  return Object.freeze(out);
}

export async function openSafeLinkedPrUrl(
  rawUrl: string,
  openUrl: (url: string) => Promise<unknown>,
): Promise<string> {
  const safeUrl = sanitizeMobilePrUrl(rawUrl);
  if (!safeUrl) {
    throw new Error("Refused non-HTTPS or unsafe linked PR URL.");
  }
  await openUrl(safeUrl);
  return safeUrl;
}

/* ---------------- Provider / Model / Runtime Mode Picker Extraction ---------------- */

export interface MobileProviderModelOption {
  readonly provider: string;
  readonly models: readonly string[];
}

export interface MobileModelPickerChoices {
  readonly providers: readonly MobileProviderModelOption[];
  readonly runtimeModes: readonly RuntimeMode[];
  readonly hasSwitchableChoices: boolean;
}

function addProviderModel(map: Map<string, Set<string>>, providerRaw: unknown, modelRaw?: unknown): void {
  if (typeof providerRaw !== "string") return;
  const provider = providerRaw.trim();
  if (!provider) return;
  let models = map.get(provider);
  if (!models) {
    models = new Set<string>();
    map.set(provider, models);
  }
  if (typeof modelRaw === "string" && modelRaw.trim().length > 0) {
    models.add(modelRaw.trim());
  }
}

function collectProviderChoicesFromRecord(
  source: Readonly<Record<string, unknown>> | null | undefined,
  providerMap: Map<string, Set<string>>,
  runtimeModeSet: Set<RuntimeMode>,
  maxRuntimeModeRef: { value: RuntimeMode | null },
): void {
  if (!source || typeof source !== "object") return;

  const maybeProviders = source.providers ?? source.availableProviders ?? source.allowed_providers ?? source.allowedProviders;
  if (Array.isArray(maybeProviders)) {
    for (const entry of maybeProviders) {
      if (typeof entry === "string") {
        addProviderModel(providerMap, entry);
      } else if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const obj = entry as Record<string, unknown>;
        const prov = obj.provider ?? obj.id ?? obj.name;
        addProviderModel(providerMap, prov);
        if (Array.isArray(obj.models)) {
          for (const m of obj.models) {
            addProviderModel(providerMap, prov, m);
          }
        }
      }
    }
  } else if (maybeProviders && typeof maybeProviders === "object" && !Array.isArray(maybeProviders)) {
    for (const [prov, val] of Object.entries(maybeProviders as Record<string, unknown>)) {
      addProviderModel(providerMap, prov);
      if (Array.isArray(val)) {
        for (const m of val) {
          addProviderModel(providerMap, prov, m);
        }
      }
    }
  }

  const modelsByProvider = source.modelsByProvider ?? source.models_by_provider;
  if (modelsByProvider && typeof modelsByProvider === "object" && !Array.isArray(modelsByProvider)) {
    for (const [prov, list] of Object.entries(modelsByProvider as Record<string, unknown>)) {
      addProviderModel(providerMap, prov);
      if (Array.isArray(list)) {
        for (const m of list) {
          addProviderModel(providerMap, prov, m);
        }
      }
    }
  }

  const flatModels = source.models ?? source.availableModels;
  if (Array.isArray(flatModels)) {
    for (const entry of flatModels) {
      if (entry && typeof entry === "object" && !Array.isArray(entry)) {
        const obj = entry as Record<string, unknown>;
        addProviderModel(providerMap, obj.provider, obj.model ?? obj.id);
      }
    }
  }

  const rawModes = source.runtimeModes ?? source.runtime_modes ?? source.allowedRuntimeModes ?? source.allowed_runtime_modes;
  if (Array.isArray(rawModes)) {
    for (const mode of rawModes) {
      if (isRuntimeMode(mode)) {
        runtimeModeSet.add(mode);
      }
    }
  }

  const rawMax = source.maxRuntimeMode ?? source.max_runtime_mode;
  if (isRuntimeMode(rawMax)) {
    if (!maxRuntimeModeRef.value || RUNTIME_MODE_RANK[rawMax] < RUNTIME_MODE_RANK[maxRuntimeModeRef.value]) {
      maxRuntimeModeRef.value = rawMax;
    }
  }
}

/**
 * Extract switchable provider/model/runtimeMode choices from the live owner snapshot and
 * host device capabilities, respecting any declared `max_runtime_mode` ceiling.
 */
export function extractOwnerModelChoices(state: AgentThreadStoreState): MobileModelPickerChoices {
  const providerMap = new Map<string, Set<string>>();
  const runtimeModeSet = new Set<RuntimeMode>();
  const maxRuntimeModeRef: { value: RuntimeMode | null } = { value: null };

  collectProviderChoicesFromRecord(state.device?.capabilities, providerMap, runtimeModeSet, maxRuntimeModeRef);
  collectProviderChoicesFromRecord(state.modelSelection?.options, providerMap, runtimeModeSet, maxRuntimeModeRef);

  if (state.modelSelection) {
    addProviderModel(providerMap, state.modelSelection.provider, state.modelSelection.model);
    if (isRuntimeMode(state.modelSelection.runtimeMode)) {
      runtimeModeSet.add(state.modelSelection.runtimeMode);
    }
  }

  const providers: MobileProviderModelOption[] = [];
  let totalModelOptions = 0;
  for (const [provider, modelSet] of providerMap.entries()) {
    const models = Object.freeze([...modelSet]);
    providers.push(Object.freeze({ provider, models }));
    totalModelOptions += Math.max(1, models.length);
  }

  const maxRank = maxRuntimeModeRef.value ? RUNTIME_MODE_RANK[maxRuntimeModeRef.value] : RUNTIME_MODE_RANK["full-access"];
  const candidateModes =
    runtimeModeSet.size > 0
      ? RUNTIME_MODES.filter((mode) => runtimeModeSet.has(mode) && RUNTIME_MODE_RANK[mode] <= maxRank)
      : state.modelSelection
        ? [state.modelSelection.runtimeMode]
        : [];

  const runtimeModes = Object.freeze(candidateModes);
  const hasSwitchableChoices = totalModelOptions > 1 || providers.length > 1 || runtimeModes.length > 1;

  return Object.freeze({
    providers: Object.freeze(providers),
    runtimeModes,
    hasSwitchableChoices,
  });
}

export function buildNextModelSelection(
  current: ModelSelection | null,
  patch: {
    readonly provider?: string;
    readonly model?: string;
    readonly runtimeMode?: RuntimeMode;
    readonly interactionMode?: string;
  },
  choices: MobileModelPickerChoices,
): ModelSelection | null {
  const provider = patch.provider ?? current?.provider ?? choices.providers[0]?.provider ?? "";
  if (!provider) return null;

  const providerEntry = choices.providers.find((p) => p.provider === provider);
  const model =
    patch.model ??
    (patch.provider && patch.provider !== current?.provider
      ? providerEntry?.models[0] ?? current?.model ?? ""
      : current?.model ?? providerEntry?.models[0] ?? "");
  if (!model) return null;

  const runtimeMode = patch.runtimeMode ?? current?.runtimeMode ?? choices.runtimeModes[0] ?? "approval-required";
  const interactionMode = patch.interactionMode ?? current?.interactionMode;
  return Object.freeze({
    provider,
    model,
    runtimeMode,
    ...(interactionMode ? { interactionMode } : {}),
    ...(current?.options ? { options: current.options } : {}),
  });
}

/* ---------------- E2EE request_secret Helpers & Immediate Clear ---------------- */

export interface ResolvedMobileSecretField {
  readonly name: string;
  readonly label: string;
  readonly secureTextEntry: boolean;
}

export interface HostSasVerificationBadge {
  readonly verified: boolean;
  readonly sasFingerprint: string | null;
  readonly badgeText: string;
}

export function resolveSecretFields(secret: PendingSecret): readonly ResolvedMobileSecretField[] {
  if (!secret.fields || secret.fields.length === 0) {
    return Object.freeze([
      Object.freeze({
        name: "value",
        label: secret.label || "Secret",
        secureTextEntry: true,
      }),
    ]);
  }
  return Object.freeze(
    secret.fields.map((field) =>
      Object.freeze({
        name: field.name,
        label: field.label || field.name,
        // Default to secureTextEntry=true unless explicitly set to false (e.g. an email field).
        secureTextEntry: field.secret !== false,
      }),
    ),
  );
}

export function createEmptySecretDraft(secret: PendingSecret): Record<string, string> {
  const out: Record<string, string> = {};
  for (const field of resolveSecretFields(secret)) {
    out[field.name] = "";
  }
  return out;
}

export function clearSecretDraft(secret: PendingSecret): Record<string, string> {
  return createEmptySecretDraft(secret);
}

export function formatHostSasBadge(
  pinnedHost: PinnedHostIdentity | null,
  device: HostDeviceDescriptor | null,
): HostSasVerificationBadge {
  if (
    !pinnedHost ||
    !device ||
    pinnedHost.deviceId.trim().toLowerCase() !== device.deviceId.trim().toLowerCase() ||
    pinnedHost.deviceGeneration !== device.deviceGeneration ||
    pinnedHost.identityPubEd25519 !== device.identityPubEd25519 ||
    !pinnedHost.identitySasFingerprint.trim()
  ) {
    return Object.freeze({
      verified: false,
      sasFingerprint: null,
      badgeText: "Host unverified",
    });
  }

  const sas = pinnedHost.identitySasFingerprint.trim();
  return Object.freeze({
    verified: true,
    sasFingerprint: sas,
    badgeText: `SAS ${sas}`,
  });
}

/**
 * Submit an E2EE `request_secret` response:
 * 1. Verifies pinned host SAS badge match BEFORE sealing.
 * 2. Copies entered values into an ephemeral object and IMMEDIATELY clears caller input state
 *    (`clearDraft()`) before awaiting the network send.
 * 3. Seals client-side via `store.respondSecretRequest(...)` (X25519 + HKDF-SHA256 + AES-256-GCM)
 *    and wipes every key on the ephemeral object in `finally`.
 */
export async function submitMobileSecretRequest(input: {
  readonly store: Pick<AgentThreadStore, "respondSecretRequest">;
  readonly secret: PendingSecret;
  readonly draftValues: Readonly<Record<string, string>>;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly device: HostDeviceDescriptor | null;
  readonly clearDraft: () => void;
}): Promise<CommandAckResult> {
  const fields = resolveSecretFields(input.secret);
  const ephemeralValues: Record<string, string> = {};
  let hasAnyValue = false;

  for (const field of fields) {
    const raw = input.draftValues[field.name] ?? "";
    if (raw.length > 0) {
      ephemeralValues[field.name] = raw;
      hasAnyValue = true;
    }
  }

  if (!hasAnyValue) {
    throw new SessionClientError("invalid_request", "Enter a value before submitting.");
  }

  // Always clear draft state immediately on submit so plaintext never lingers in component state.
  input.clearDraft();

  try {
    const sas = formatHostSasBadge(input.pinnedHost, input.device);
    if (!sas.verified) {
      throw new SessionClientError(
        "missing_pinned_host",
        "Host Ed25519 identity is not pinned for this device generation.",
        403,
      );
    }
    return await input.store.respondSecretRequest(input.secret.requestId, ephemeralValues);
  } finally {
    for (const key of Object.keys(ephemeralValues)) {
      ephemeralValues[key] = "";
      delete ephemeralValues[key];
    }
  }
}

/* ---------------- Offline Queue, Work Log, Diffs, & Composer Helpers ---------------- */

export interface MobileOfflineQueueEntry extends OfflineQueuedOwnerTurn {
  readonly cancellableLocally: boolean;
}

export function mergeOfflineQueuedTurns(
  localQueue: readonly OfflineQueuedOwnerTurn[],
  storeQueue: readonly OfflineQueuedOwnerTurn[],
): readonly MobileOfflineQueueEntry[] {
  const seen = new Set<string>();
  const out: MobileOfflineQueueEntry[] = [];

  for (const item of storeQueue) {
    if (seen.has(item.commandId)) continue;
    seen.add(item.commandId);
    out.push(Object.freeze({ ...item, cancellableLocally: false }));
  }

  for (const item of localQueue) {
    if (seen.has(item.commandId)) continue;
    seen.add(item.commandId);
    out.push(Object.freeze({ ...item, cancellableLocally: true }));
  }

  return Object.freeze(out);
}

export interface ToolActivitySummary {
  readonly total: number;
  readonly running: number;
  readonly completed: number;
  readonly failed: number;
  readonly denied: number;
}

export function summarizeToolActivities(activities: readonly ToolActivity[]): ToolActivitySummary {
  let running = 0;
  let completed = 0;
  let failed = 0;
  let denied = 0;
  for (const act of activities) {
    if (act.status === "running") running += 1;
    else if (act.status === "completed") completed += 1;
    else if (act.status === "failed") failed += 1;
    else if (act.status === "denied") denied += 1;
  }
  return Object.freeze({
    total: activities.length,
    running,
    completed,
    failed,
    denied,
  });
}

export interface MobileDiffFileSummary {
  readonly filePath: string;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly lines: readonly string[];
  readonly truncated: boolean;
}

export interface MobileDiffSummary {
  readonly fileCount: number;
  readonly totalAdded: number;
  readonly totalRemoved: number;
  readonly files: readonly MobileDiffFileSummary[];
}

export function summarizeDiffHunks(diffHunks: readonly DiffHunk[], maxPreviewLines = 60): MobileDiffSummary {
  let totalAdded = 0;
  let totalRemoved = 0;
  const files: MobileDiffFileSummary[] = [];

  for (const hunk of diffHunks) {
    const rawLines = hunk.patch ? hunk.patch.split("\n") : [];
    let addedLines = 0;
    let removedLines = 0;
    for (const line of rawLines) {
      if (line.startsWith("+") && !line.startsWith("+++")) addedLines += 1;
      else if (line.startsWith("-") && !line.startsWith("---")) removedLines += 1;
    }
    totalAdded += addedLines;
    totalRemoved += removedLines;
    const truncated = rawLines.length > maxPreviewLines;
    files.push(
      Object.freeze({
        filePath: hunk.filePath,
        addedLines,
        removedLines,
        lines: Object.freeze(truncated ? rawLines.slice(0, maxPreviewLines) : rawLines),
        truncated,
      }),
    );
  }

  return Object.freeze({
    fileCount: files.length,
    totalAdded,
    totalRemoved,
    files: Object.freeze(files),
  });
}

export interface MobileComposerCapabilities {
  readonly mode: AgentThreadMode;
  readonly canSend: boolean;
  readonly canQueueOffline: boolean;
  readonly canSteer: boolean;
  readonly canInterrupt: boolean;
  readonly canCancelHostQueue: boolean;
  readonly canSwitchModel: boolean;
  readonly primaryActionLabel: "Send" | "Queue";
}

export function getMobileComposerCapabilities(state: MobileComposerState): MobileComposerCapabilities {
  if (state.mode === "async_fallback") {
    return Object.freeze({
      mode: "async_fallback",
      canSend: state.fallbackReason !== "not_owner" && state.fallbackReason !== "unidentified_peer",
      canQueueOffline: false,
      canSteer: false,
      canInterrupt: false,
      canCancelHostQueue: false,
      canSwitchModel: false,
      primaryActionLabel: "Send",
    });
  }

  if (state.mode === "live_owner" && state.connected && state.hostOnline) {
    const working = state.runState === "working";
    return Object.freeze({
      mode: "live_owner",
      canSend: true,
      canQueueOffline: false,
      canSteer: working,
      canInterrupt: working,
      canCancelHostQueue: true,
      canSwitchModel: true,
      primaryActionLabel: working ? "Queue" : "Send",
    });
  }

  return Object.freeze({
    mode: state.mode,
    canSend: false,
    canQueueOffline: true,
    canSteer: false,
    canInterrupt: false,
    canCancelHostQueue: false,
    canSwitchModel: false,
    primaryActionLabel: "Queue",
  });
}

export function formatRunStateLabel(
  mode: AgentThreadMode,
  runState: RunState,
  fallbackReason?: string | null,
): string {
  if (mode === "offline_bound") return "Offline";
  if (mode === "connecting") return "Connecting";
  if (mode === "async_fallback") return fallbackReason === "not_owner" ? "Owner only" : "Direct";
  switch (runState) {
    case "working":
      return "Working";
    case "waiting":
      return "Waiting";
    case "error":
      return "Error";
    case "offline":
      return "Offline";
    default:
      return "Live";
  }
}

export function formatCompactLastSeen(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${hh}:${mm} UTC`;
}

export function formatMobileHostThreadKindBadge(kind: HostThreadKind): string | null {
  switch (kind) {
    case "inbox":
      return "Inbox";
    case "worktree":
      return "Worktree";
    case "fork":
      return "Fork";
    case "subagent":
      return "Subagent";
    case "scheduled":
      return "Scheduled";
    default:
      return null;
  }
}

export function selectMobileHostSwitcherThreads(
  threads: readonly HostThreadSummary[],
  inboxThreadId: string | null,
): readonly HostThreadSummary[] {
  if (threads.length === 0) return Object.freeze([]);
  const ordered = [...threads].sort((a, b) => {
    const aIsCurrentInbox = inboxThreadId !== null && a.threadId === inboxThreadId;
    const bIsCurrentInbox = inboxThreadId !== null && b.threadId === inboxThreadId;
    if (aIsCurrentInbox !== bIsCurrentInbox) return aIsCurrentInbox ? -1 : 1;
    if (a.isInbox !== b.isInbox) return a.isInbox ? -1 : 1;
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    if (a.hasPendingRequest !== b.hasPendingRequest) return a.hasPendingRequest ? -1 : 1;
    return b.updatedAt.localeCompare(a.updatedAt) || a.threadId.localeCompare(b.threadId);
  });
  return Object.freeze(ordered);
}
