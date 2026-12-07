/**
 * Pure, unit-testable view-models for CommonSwarm Mobile Slice 3:
 * - Host Fleet health, pinning status, and fingerprint formatting
 * - Bounded provider usage / quota meter normalization (zero fabricated numbers)
 * - Host scheduled tasks filtering, status tones, and fail-closed action gating
 * - Linked pull requests & thread changed-file quick summaries
 *
 * Pure JS/TS: zero `node:*`, zero `Buffer`, zero React Native imports.
 */
import {
  formatHostScheduleSummary,
  type DiffHunk,
  type HostDeviceDescriptor,
  type HostDevicePqV2Descriptor,
  type HostDeviceShellStoreState,
  type HostScheduledTask,
  type HostThreadSummary,
  type LinkedPr,
  type OwnerControlKeyMetadata,
  type PinnedHostIdentity,
  type PinnedHostIdentityPqV2,
} from "../../../../packages/session-client/src/index.ts";
import {
  createThreadListEnvironmentsAtom,
  UpstreamAtom,
  UpstreamAtomRegistry,
} from "../kit/upstream-mobile.ts";
import { sanitizeMobilePrUrl } from "../agent-dm-model.ts";
import { parseUnifiedDiffHunks, type DiffLanguage } from "./diff-parser.ts";
import { formatCompactTimestamp } from "./mobile-format.ts";

/* ---------------- Host Fleet & Pairing Inspector ---------------- */

export const HOST_PROVIDER_LABELS: Readonly<Record<string, string>> = Object.freeze({
  codex: "Codex",
  claudeAgent: "Claude Code",
  antigravity: "Antigravity",
  grok: "Grok",
  muse: "Muse",
  cursor: "Cursor",
  opencode: "OpenCode",
  kiro: "Kiro",
  pi: "Pi",
  fx: "Fx",
  gemini: "Gemini",
  hermes: "Hermes",
  openclaw: "OpenClaw",
});

export type HostFleetHealth = "online" | "degraded" | "offline" | "revoked";
export type HostPinStatus = "pinned" | "key_rotated" | "unpinned";

export interface HostFleetItemViewModel {
  readonly device: HostDeviceDescriptor;
  readonly pinnedHost: PinnedHostIdentity | null;
  readonly health: HostFleetHealth;
  readonly healthLabel: string;
  readonly pinStatus: HostPinStatus;
  readonly fingerprintDisplay: string;
  readonly activeThreadCount: number;
  readonly pendingRequestCount: number;
  readonly projectCount: number;
  readonly providerLabels: readonly string[];
  readonly lastSeenLabel: string;
  readonly canLaunchAgent: boolean;
}

export interface HostFleetSummary {
  readonly items: readonly HostFleetItemViewModel[];
  readonly total: number;
  readonly onlineCount: number;
  readonly pinnedCount: number;
  readonly degradedCount: number;
}

const HOST_ONLINE_RECENCY_MS = 3 * 60_000;
const HOST_DEGRADED_RECENCY_MS = 20 * 60_000;

function extractDeviceProviderLabels(capabilities: Readonly<Record<string, unknown>> | undefined): readonly string[] {
  if (!capabilities) return [];
  const seen = new Set<string>();
  const labels: string[] = [];
  const rawProviders = capabilities.providers;
  if (Array.isArray(rawProviders)) {
    for (const item of rawProviders) {
      if (typeof item === "string" && item.trim().length > 0) {
        const key = item.trim();
        const label = HOST_PROVIDER_LABELS[key] ?? key;
        if (!seen.has(label)) {
          seen.add(label);
          labels.push(label);
        }
      }
    }
  }
  const rawUsage = capabilities.providerUsage;
  if (Array.isArray(rawUsage)) {
    for (const entry of rawUsage) {
      if (entry && typeof entry === "object" && "driver" in entry && typeof entry.driver === "string") {
        const label = HOST_PROVIDER_LABELS[entry.driver];
        if (label && !seen.has(label)) {
          seen.add(label);
          labels.push(label);
        }
      }
    }
  }
  return labels.slice(0, 8);
}

export function deriveHostPinStatus(
  device: HostDeviceDescriptor,
  pinnedHost: PinnedHostIdentity | null,
): HostPinStatus {
  if (!pinnedHost) return "unpinned";
  const matches =
    pinnedHost.deviceGeneration === device.deviceGeneration &&
    pinnedHost.identityPubEd25519 === device.identityPubEd25519;
  return matches ? "pinned" : "key_rotated";
}

export function deriveHostFleetHealth(input: {
  readonly device: HostDeviceDescriptor;
  readonly pinStatus: HostPinStatus;
  readonly shellState?: HostDeviceShellStoreState | null;
  readonly nowMs?: number;
}): HostFleetHealth {
  const { device, pinStatus, shellState, nowMs = Date.now() } = input;
  if (device.revokedAt) return "revoked";
  if (pinStatus === "key_rotated") return "degraded";
  if (shellState) {
    if (shellState.connected && shellState.hostOnline) return "online";
    if (shellState.mode === "connecting" || shellState.lastError) return "degraded";
  }
  if (device.lastSeenAt) {
    const seenMs = Date.parse(device.lastSeenAt);
    if (Number.isFinite(seenMs)) {
      const ageMs = Math.max(0, nowMs - seenMs);
      if (ageMs <= HOST_ONLINE_RECENCY_MS) return "online";
      if (ageMs <= HOST_DEGRADED_RECENCY_MS) return "degraded";
    }
  }
  return "offline";
}

function hostHealthLabel(health: HostFleetHealth, pinStatus: HostPinStatus): string {
  if (health === "revoked") return "Revoked";
  if (pinStatus === "key_rotated") return "Re-pin required";
  if (health === "online") return "Online";
  if (health === "degraded") return "Degraded";
  return "Offline";
}

const HEALTH_SORT_RANK: Readonly<Record<HostFleetHealth, number>> = {
  online: 0,
  degraded: 1,
  offline: 2,
  revoked: 3,
};

export function buildHostFleetViewModel(input: {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedByDevice: Readonly<Record<string, PinnedHostIdentity>>;
  readonly shellStatesByDevice?: Readonly<Record<string, HostDeviceShellStoreState | null>>;
  readonly nowMs?: number;
}): HostFleetSummary {
  const nowMs = input.nowMs ?? Date.now();
  const items: HostFleetItemViewModel[] = input.devices.map((device) => {
    const idLower = device.deviceId.toLowerCase();
    const pinnedHost = input.pinnedByDevice[idLower] ?? null;
    const shellState = input.shellStatesByDevice?.[idLower] ?? null;
    const pinStatus = deriveHostPinStatus(device, pinnedHost);
    const health = deriveHostFleetHealth({ device, pinStatus, shellState, nowMs });
    const activeThreadCount = shellState
      ? shellState.threads.filter((t) => !t.settled).length
      : 0;
    const pendingRequestCount = shellState
      ? shellState.threads.reduce((acc, t) => acc + (t.hasPendingRequest ? 1 : 0), 0)
      : 0;
    const projectCount = shellState ? shellState.projects.length : 0;
    const lastSeenSource = shellState?.lastSeenAt ?? device.lastSeenAt;
    const lastSeenLabel = lastSeenSource ? formatCompactTimestamp(lastSeenSource, nowMs) : "Never";
    const fingerprintDisplay =
      pinStatus === "pinned" && pinnedHost
        ? pinnedHost.identitySasFingerprint
        : device.deviceId;
    return {
      device,
      pinnedHost,
      health,
      healthLabel: hostHealthLabel(health, pinStatus),
      pinStatus,
      fingerprintDisplay,
      activeThreadCount,
      pendingRequestCount,
      projectCount,
      providerLabels: extractDeviceProviderLabels(device.capabilities),
      lastSeenLabel,
      canLaunchAgent: pinStatus === "pinned" && health !== "revoked",
    };
  });

  items.sort((a, b) => {
    const pinDiff = (a.pinStatus === "pinned" ? 0 : 1) - (b.pinStatus === "pinned" ? 0 : 1);
    if (pinDiff !== 0) return pinDiff;
    const healthDiff = HEALTH_SORT_RANK[a.health] - HEALTH_SORT_RANK[b.health];
    if (healthDiff !== 0) return healthDiff;
    return a.device.label.localeCompare(b.device.label);
  });

  let onlineCount = 0;
  let pinnedCount = 0;
  let degradedCount = 0;
  for (const item of items) {
    if (item.health === "online") onlineCount += 1;
    if (item.pinStatus === "pinned") pinnedCount += 1;
    if (item.health === "degraded") degradedCount += 1;
  }

  return {
    items,
    total: items.length,
    onlineCount,
    pinnedCount,
    degradedCount,
  };
}

/* ---------------- Provider Usage & Quotas ---------------- */

export type ProviderQuotaWindowKind = "session" | "weekly" | "monthly" | "other";
export type ProviderUsageMeterTone = "working" | "needsYou" | "danger";
export type ProviderMeterStatus = "access_required" | "zero_spend_cap" | null;
export type ProviderAdvisoryStatus = "current" | "behind_latest" | "checks_off" | "unknown";

export interface ProviderUsageWindowModel {
  readonly kind: ProviderQuotaWindowKind;
  readonly label: string;
  readonly usedPercent: number;
  readonly remainingPercent: number;
  readonly tone: ProviderUsageMeterTone;
  readonly resetsAt: string | null;
  readonly resetLabel: string | null;
}

export interface ProviderUsageCardModel {
  readonly id: string;
  readonly driver: string;
  readonly displayName: string;
  readonly installed: boolean;
  readonly enabled: boolean;
  readonly version: string | null;
  readonly latestVersion: string | null;
  readonly advisory: ProviderAdvisoryStatus;
  readonly updateStatus: "queued" | "running" | "failed" | null;
  readonly meterStatus: ProviderMeterStatus;
  readonly statusMessage: string | null;
  readonly windows: readonly ProviderUsageWindowModel[];
  readonly activeThreadsCount: number;
}

export interface HostProviderUsageSection {
  readonly deviceId: string;
  readonly hostLabel: string;
  readonly hostHealth: HostFleetHealth;
  readonly providers: readonly ProviderUsageCardModel[];
  readonly hasMeters: boolean;
  readonly serverTime: string | null;
}

const VERSION_PATTERN = /^v?\d{1,8}\.\d{1,8}\.\d{1,8}(?:-(?:alpha|beta|rc)(?:\.\d{1,8})?)?$/;

function boundVersion(value: unknown): string | null {
  return typeof value === "string" && VERSION_PATTERN.test(value) ? value : null;
}

function windowKindLabel(kind: ProviderQuotaWindowKind): string {
  if (kind === "session") return "Session";
  if (kind === "weekly") return "Weekly";
  if (kind === "monthly") return "Monthly";
  return "Usage window";
}

export function deriveQuotaMeterTone(remainingPercent: number): ProviderUsageMeterTone {
  if (remainingPercent <= 15) return "danger";
  if (remainingPercent <= 35) return "needsYou";
  return "working";
}

export function formatQuotaResetLabel(resetsAt: string | null, nowMs = Date.now()): string | null {
  if (!resetsAt) return null;
  const targetMs = Date.parse(resetsAt);
  if (!Number.isFinite(targetMs)) return null;
  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) return "Resets soon";
  const mins = Math.ceil(diffMs / 60_000);
  if (mins < 60) return `Resets in ${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  if (hours < 24) {
    return remMins > 0 ? `Resets in ${hours}h ${remMins}m` : `Resets in ${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `Resets in ${days}d ${remHours}h` : `Resets in ${days}d`;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function normalizeProviderUsageEntries(
  raw: unknown,
  options: {
    readonly activeThreadsByProvider?: Readonly<Record<string, number>>;
    readonly nowMs?: number;
  } = {},
): readonly ProviderUsageCardModel[] {
  if (!Array.isArray(raw)) return [];
  const nowMs = options.nowMs ?? Date.now();
  const threadCounts = options.activeThreadsByProvider ?? {};
  const out: ProviderUsageCardModel[] = [];

  for (const item of raw.slice(0, 32)) {
    const rec = asRecord(item);
    if (!rec) continue;
    const driver = typeof rec.driver === "string" ? rec.driver.trim() : "";
    if (!driver || !Object.hasOwn(HOST_PROVIDER_LABELS, driver)) continue;
    const displayName = HOST_PROVIDER_LABELS[driver] ?? driver;
    const instanceId =
      typeof rec.instanceId === "string" && rec.instanceId.trim().length > 0
        ? rec.instanceId.trim()
        : driver;
    const installed = typeof rec.installed === "boolean" ? rec.installed : true;
    const enabled = rec.enabled !== false;
    const version = boundVersion(
      Object.hasOwn(rec, "installedVersion") ? rec.installedVersion : rec.version,
    );
    const advisoryRec = asRecord(rec.versionAdvisory);
    const latestVersion = boundVersion(rec.latestVersion ?? advisoryRec?.latestVersion);
    const rawAdvisory = rec.advisory ?? advisoryRec?.status;
    const advisory: ProviderAdvisoryStatus =
      rawAdvisory === "current" ||
      rawAdvisory === "behind_latest" ||
      rawAdvisory === "checks_off"
        ? rawAdvisory
        : "unknown";
    const updateRec = asRecord(rec.updateState);
    const rawUpdate = rec.updateStatus ?? updateRec?.status;
    const updateStatus =
      rawUpdate === "queued" || rawUpdate === "running" || rawUpdate === "failed"
        ? rawUpdate
        : null;

    const limitsRec = asRecord(rec.usageLimits);
    const rawMeterStatus = rec.meterStatus;
    const meterStatus: ProviderMeterStatus =
      rawMeterStatus === "access_required" || limitsRec?.needsUsageAccess === true
        ? "access_required"
        : rawMeterStatus === "zero_spend_cap" || limitsRec?.zeroSpendCap === true
          ? "zero_spend_cap"
          : null;

    const rawWindows = Array.isArray(rec.windows)
      ? rec.windows
      : Array.isArray(limitsRec?.windows)
        ? limitsRec.windows
        : [];

    const windows: ProviderUsageWindowModel[] = [];
    for (const rawWindow of rawWindows.slice(0, 12)) {
      const w = asRecord(rawWindow);
      if (!w) continue;
      if (
        typeof w.usedPercent !== "number" ||
        !Number.isFinite(w.usedPercent) ||
        w.usedPercent < 0 ||
        w.usedPercent > 100
      ) {
        continue;
      }
      const kind: ProviderQuotaWindowKind =
        w.kind === "session" || w.kind === "weekly" || w.kind === "monthly" ? w.kind : "other";
      const remainingPercent = Math.max(
        0,
        Math.min(100, Math.round((100 - w.usedPercent) * 10) / 10),
      );
      const resetsAt =
        typeof w.resetsAt === "string" &&
        /^\d{4}-\d{2}-\d{2}T/.test(w.resetsAt) &&
        Number.isFinite(Date.parse(w.resetsAt))
          ? new Date(Date.parse(w.resetsAt)).toISOString()
          : null;
      windows.push({
        kind,
        label: windowKindLabel(kind),
        usedPercent: Math.round(w.usedPercent * 10) / 10,
        remainingPercent,
        tone: deriveQuotaMeterTone(remainingPercent),
        resetsAt,
        resetLabel: formatQuotaResetLabel(resetsAt, nowMs),
      });
    }

    const statusMessage =
      windows.length > 0
        ? null
        : meterStatus === "access_required"
          ? "Usage access is off"
          : meterStatus === "zero_spend_cap"
            ? "Monthly spend limit is zero"
            : !installed
              ? enabled
                ? "Not installed"
                : "Disabled"
              : "No usage meters available";

    out.push({
      id: `${driver}:${instanceId}`,
      driver,
      displayName,
      installed,
      enabled,
      version,
      latestVersion,
      advisory,
      updateStatus,
      meterStatus,
      statusMessage,
      windows,
      activeThreadsCount: threadCounts[driver] ?? 0,
    });
  }

  return out;
}

export function extractHostProviderUsage(input: {
  readonly device: HostDeviceDescriptor;
  readonly hostHealth: HostFleetHealth;
  readonly shellState?: HostDeviceShellStoreState | null;
  readonly probeResult?: Record<string, unknown> | null;
  readonly nowMs?: number;
}): HostProviderUsageSection {
  const activeThreadsByProvider: Record<string, number> = {};
  if (input.shellState) {
    for (const thread of input.shellState.threads) {
      if (thread.settled) continue;
      const provider = thread.modelSelection?.provider?.trim();
      if (provider) {
        activeThreadsByProvider[provider] = (activeThreadsByProvider[provider] ?? 0) + 1;
      }
    }
  }

  const probeProviders = input.probeResult?.providers;
  const capUsage = input.device.capabilities?.providerUsage;
  let providers = normalizeProviderUsageEntries(
    Array.isArray(probeProviders) ? probeProviders : capUsage,
    { activeThreadsByProvider, nowMs: input.nowMs },
  );

  // If no detailed usage objects were published, surface configured provider names honestly
  // with zero fabricated percentages.
  if (providers.length === 0) {
    const rawNames = input.device.capabilities?.providers;
    const seen = new Set<string>();
    const fallback: ProviderUsageCardModel[] = [];
    const candidateDrivers: string[] = [];
    if (Array.isArray(rawNames)) {
      for (const n of rawNames) {
        if (typeof n === "string" && n.trim().length > 0) candidateDrivers.push(n.trim());
      }
    }
    for (const driver of Object.keys(activeThreadsByProvider)) {
      candidateDrivers.push(driver);
    }
    for (const driver of candidateDrivers) {
      if (!Object.hasOwn(HOST_PROVIDER_LABELS, driver) || seen.has(driver)) continue;
      seen.add(driver);
      fallback.push({
        id: `${driver}:default`,
        driver,
        displayName: HOST_PROVIDER_LABELS[driver] ?? driver,
        installed: true,
        enabled: true,
        version: null,
        latestVersion: null,
        advisory: "unknown",
        updateStatus: null,
        meterStatus: null,
        statusMessage: "No usage meters available",
        windows: [],
        activeThreadsCount: activeThreadsByProvider[driver] ?? 0,
      });
    }
    providers = fallback;
  }

  const serverTime =
    typeof input.probeResult?.serverTime === "string" ? input.probeResult.serverTime : null;

  return {
    deviceId: input.device.deviceId,
    hostLabel: input.device.label,
    hostHealth: input.hostHealth,
    providers,
    hasMeters: providers.some((p) => p.windows.length > 0),
    serverTime,
  };
}

/* ---------------- Schedules View-Model ---------------- */

export type ScheduleFilter = "all" | "active" | "paused";
export type ScheduleStatusTone = "working" | "needsYou" | "danger" | "neutral";

export interface ScheduleCardViewModel {
  readonly task: HostScheduledTask;
  readonly cadenceLabel: string;
  readonly statusLabel: string;
  readonly statusTone: ScheduleStatusTone;
  readonly nextRunLabel: string | null;
  readonly lastRunLabel: string | null;
  readonly canToggle: boolean;
  readonly canRunNow: boolean;
  readonly canEdit: boolean;
  readonly canDelete: boolean;
}

export interface ScheduleListViewModel {
  readonly items: readonly ScheduleCardViewModel[];
  readonly totalCount: number;
  readonly activeCount: number;
  readonly pausedCount: number;
}

export function deriveScheduleStatusBadge(task: HostScheduledTask): {
  readonly label: string;
  readonly tone: ScheduleStatusTone;
} {
  if (task.blockedByPolicy) return { label: "Blocked", tone: "danger" };
  if (task.lastRunStatus === "running") return { label: "Running", tone: "working" };
  if (task.lastRunStatus === "failed") return { label: "Failed", tone: "danger" };
  if (!task.enabled) return { label: "Paused", tone: "neutral" };
  return { label: "Active", tone: "working" };
}

export function formatFutureRelativeLabel(iso: string | null, nowMs = Date.now()): string | null {
  if (!iso) return null;
  const targetMs = Date.parse(iso);
  if (!Number.isFinite(targetMs)) return null;
  const diffMs = targetMs - nowMs;
  if (diffMs <= 0) return "soon";
  const mins = Math.ceil(diffMs / 60_000);
  if (mins < 60) return `in ${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `in ${hours}h`;
  const days = Math.floor(hours / 24);
  return `in ${days}d`;
}

export function buildScheduleListViewModel(input: {
  readonly tasks: readonly HostScheduledTask[];
  readonly filter: ScheduleFilter;
  readonly timeZone: string | null;
  readonly isLive: boolean;
  readonly nowMs?: number;
}): ScheduleListViewModel {
  const nowMs = input.nowMs ?? Date.now();
  let activeCount = 0;
  let pausedCount = 0;
  for (const t of input.tasks) {
    if (t.enabled) activeCount += 1;
    else pausedCount += 1;
  }

  const filtered = input.tasks.filter((task) => {
    if (input.filter === "active") return task.enabled;
    if (input.filter === "paused") return !task.enabled;
    return true;
  });

  const items: ScheduleCardViewModel[] = filtered.map((task) => {
    const badge = deriveScheduleStatusBadge(task);
    return {
      task,
      cadenceLabel: formatHostScheduleSummary(task.schedule, input.timeZone),
      statusLabel: badge.label,
      statusTone: badge.tone,
      nextRunLabel: task.enabled && task.nextRunAt ? formatFutureRelativeLabel(task.nextRunAt, nowMs) : null,
      lastRunLabel: task.lastRunAt ? formatCompactTimestamp(task.lastRunAt, nowMs) : null,
      canToggle: input.isLive && (task.enabled || !task.isReadOnlyWebhook),
      canRunNow: input.isLive && !task.blockedByPolicy && task.lastRunStatus !== "running",
      canEdit: input.isLive && !task.isReadOnlyWebhook && Boolean(task.modelSelection),
      canDelete: input.isLive,
    };
  });

  return {
    items,
    totalCount: input.tasks.length,
    activeCount,
    pausedCount,
  };
}

/* ---------------- PRs & Thread Files Inspector ---------------- */

export type PrCheckTone = "working" | "needsYou" | "danger" | "neutral";
export type PrStateTone = "working" | "accent" | "neutral";

export interface LinkedPrViewModel {
  readonly pr: LinkedPr;
  readonly safeUrl: string;
  readonly displayRef: string;
  readonly stateLabel: string;
  readonly stateTone: PrStateTone;
  readonly checksLabel: string | null;
  readonly checksTone: PrCheckTone;
  readonly isOpen: boolean;
}

export interface ThreadFileQuickSummary {
  readonly filePath: string;
  readonly fileName: string;
  readonly directory: string;
  readonly language: DiffLanguage;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly isBinary: boolean;
}

export function classifyPrChecksTone(checksState: string | null | undefined): PrCheckTone {
  const normalized = (checksState ?? "").trim().toLowerCase();
  if (!normalized) return "neutral";
  if (normalized.includes("pass") || normalized.includes("succ") || normalized === "green") {
    return "working";
  }
  if (
    normalized.includes("fail") ||
    normalized.includes("err") ||
    normalized.includes("cancel") ||
    normalized.includes("timeout")
  ) {
    return "danger";
  }
  if (
    normalized.includes("pend") ||
    normalized.includes("run") ||
    normalized.includes("queue") ||
    normalized.includes("progress")
  ) {
    return "needsYou";
  }
  return "neutral";
}

export function buildLinkedPrViewModels(prs: readonly LinkedPr[]): readonly LinkedPrViewModel[] {
  const out: LinkedPrViewModel[] = [];
  for (const pr of prs) {
    const safeUrl = sanitizeMobilePrUrl(pr.url);
    if (!safeUrl) continue;
    const stateTone: PrStateTone =
      pr.state === "open" ? "working" : pr.state === "merged" ? "accent" : "neutral";
    const stateLabel =
      pr.state === "open" ? "Open" : pr.state === "merged" ? "Merged" : "Closed";
    const checksText = pr.checksState?.trim() || null;
    out.push({
      pr,
      safeUrl,
      displayRef: `${pr.repository}#${pr.number}`,
      stateLabel,
      stateTone,
      checksLabel: checksText ? `CI: ${checksText}` : null,
      checksTone: classifyPrChecksTone(checksText),
      isOpen: pr.state === "open",
    });
  }
  return out;
}

export function buildThreadFileQuickSummaries(
  diffHunks: readonly DiffHunk[],
): readonly ThreadFileQuickSummary[] {
  const doc = parseUnifiedDiffHunks(diffHunks);
  return doc.files.map((file) => ({
    filePath: file.filePath,
    fileName: file.fileName,
    directory: file.directory,
    language: file.language,
    addedLines: file.addedLines,
    removedLines: file.removedLines,
    isBinary: file.isBinary,
  }));
}

/* ---------------- Target-Bound Destructive Confirmations ---------------- */

export interface RevokeControlKeyConfirmationTarget {
  readonly contextFenceKey: string;
  readonly keyId: string;
  readonly sasFingerprint: string;
}

export interface UnpinHostConfirmationTarget {
  readonly contextFenceKey: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
}

export interface DeleteScheduleConfirmationTarget {
  readonly contextFenceKey: string;
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly scheduleId: string;
  readonly updatedAt: string;
}

export function armRevokeControlKeyConfirmation(
  contextFenceKey: string,
  key: Pick<OwnerControlKeyMetadata, "keyId" | "sasFingerprint"> | null | undefined,
): RevokeControlKeyConfirmationTarget | null {
  if (!contextFenceKey || !key || !key.keyId || !key.sasFingerprint) return null;
  return Object.freeze({
    contextFenceKey,
    keyId: key.keyId,
    sasFingerprint: key.sasFingerprint,
  });
}

export function matchesRevokeControlKeyConfirmation(
  armed: RevokeControlKeyConfirmationTarget | null | undefined,
  contextFenceKey: string,
  currentKey: Pick<OwnerControlKeyMetadata, "keyId" | "sasFingerprint"> | null | undefined,
): boolean {
  if (!armed || !currentKey) return false;
  return (
    armed.contextFenceKey === contextFenceKey &&
    armed.keyId === currentKey.keyId &&
    armed.sasFingerprint === currentKey.sasFingerprint
  );
}

export function armUnpinHostConfirmation(
  contextFenceKey: string,
  device: HostDeviceDescriptor | null | undefined,
  pinnedHost: PinnedHostIdentity | null | undefined,
): UnpinHostConfirmationTarget | null {
  if (!contextFenceKey || !device || !pinnedHost) return null;
  if (deriveHostPinStatus(device, pinnedHost) !== "pinned") return null;
  return Object.freeze({
    contextFenceKey,
    deviceId: device.deviceId.toLowerCase(),
    deviceGeneration: device.deviceGeneration,
    identityPubEd25519: pinnedHost.identityPubEd25519,
    identitySasFingerprint: pinnedHost.identitySasFingerprint,
  });
}

export function matchesUnpinHostConfirmation(
  armed: UnpinHostConfirmationTarget | null | undefined,
  contextFenceKey: string,
  device: HostDeviceDescriptor | null | undefined,
  currentPinned: PinnedHostIdentity | null | undefined,
): boolean {
  if (!armed || !device || !currentPinned) return false;
  if (armed.contextFenceKey !== contextFenceKey) return false;
  if (armed.deviceId !== device.deviceId.toLowerCase()) return false;
  if (armed.deviceId !== currentPinned.deviceId.toLowerCase()) return false;
  if (armed.deviceGeneration !== device.deviceGeneration) return false;
  if (armed.deviceGeneration !== currentPinned.deviceGeneration) return false;
  if (armed.identityPubEd25519 !== device.identityPubEd25519) return false;
  if (armed.identityPubEd25519 !== currentPinned.identityPubEd25519) return false;
  if (armed.identitySasFingerprint !== currentPinned.identitySasFingerprint) return false;
  return true;
}

export function armDeleteScheduleConfirmation(
  contextFenceKey: string,
  device: Pick<HostDeviceDescriptor, "deviceId" | "deviceGeneration"> | null | undefined,
  task: Pick<HostScheduledTask, "id" | "updatedAt"> | null | undefined,
): DeleteScheduleConfirmationTarget | null {
  if (!contextFenceKey || !device || !task || !task.id) return null;
  return Object.freeze({
    contextFenceKey,
    deviceId: device.deviceId.toLowerCase(),
    deviceGeneration: device.deviceGeneration,
    scheduleId: task.id,
    updatedAt: task.updatedAt,
  });
}

export function matchesDeleteScheduleConfirmation(
  armed: DeleteScheduleConfirmationTarget | null | undefined,
  contextFenceKey: string,
  device: Pick<HostDeviceDescriptor, "deviceId" | "deviceGeneration"> | null | undefined,
  currentTask: Pick<HostScheduledTask, "id" | "updatedAt"> | null | undefined,
): boolean {
  if (!armed || !device || !currentTask) return false;
  return (
    armed.contextFenceKey === contextFenceKey &&
    armed.deviceId === device.deviceId.toLowerCase() &&
    armed.deviceGeneration === device.deviceGeneration &&
    armed.scheduleId === currentTask.id &&
    armed.updatedAt === currentTask.updatedAt
  );
}

export type ConfirmedMutationOutcome<T> =
  | { readonly status: "executed"; readonly value: T }
  | { readonly status: "target_changed" };

/**
 * Fail-closed guard for two-step destructive confirmations: re-verifies BOTH live context
 * currency (`isStillCurrent`) and target identity (`isTargetCurrent`) before AND immediately
 * after async readback right before invoking `mutate`.
 */
export async function executeTargetBoundConfirmation<T>(options: {
  readonly isStillCurrent: () => boolean;
  readonly isTargetCurrent: () => boolean | Promise<boolean>;
  readonly onTargetChanged: () => void;
  readonly mutate: () => Promise<T>;
}): Promise<ConfirmedMutationOutcome<T>> {
  if (!options.isStillCurrent()) {
    options.onTargetChanged();
    return Object.freeze({ status: "target_changed" });
  }
  const stillMatches = await options.isTargetCurrent();
  if (!options.isStillCurrent() || !stillMatches) {
    options.onTargetChanged();
    return Object.freeze({ status: "target_changed" });
  }
  const value = await options.mutate();
  return Object.freeze({ status: "executed", value });
}

/* ---------------- Mobile 2.5 Fast Warm-Resume & Row Stabilization ---------------- */

function hostThreadSummaryEqual(a: HostThreadSummary, b: HostThreadSummary): boolean {
  if (a === b) return true;
  return (
    a.threadId === b.threadId &&
    a.title === b.title &&
    a.kind === b.kind &&
    a.runState === b.runState &&
    a.projectId === b.projectId &&
    a.branch === b.branch &&
    a.settled === b.settled &&
    a.pinned === b.pinned &&
    a.hasPendingRequest === b.hasPendingRequest &&
    a.updatedAt === b.updatedAt &&
    a.modelSelection?.provider === b.modelSelection?.provider &&
    a.modelSelection?.model === b.modelSelection?.model &&
    a.modelSelection?.runtimeMode === b.modelSelection?.runtimeMode
  );
}

export interface HostThreadListReconcileResult {
  readonly threads: readonly HostThreadSummary[];
  readonly rebuilt: boolean;
  readonly wokenRowIds: readonly string[];
}

/**
 * Shallow-equality thread-list reconciler for fast warm resume:
 * - When an idle host reconnects with unchanged thread summaries, returns the EXACT previous
 *   array reference (`rebuilt: false`, `wokenRowIds: []`) so zero rows re-render or wake.
 * - When only a subset of threads changed, preserves exact object references for unchanged rows
 *   and reports only the changed or newly added row IDs in `wokenRowIds`.
 */
export function reconcileHostThreadListSnapshot(
  previous: readonly HostThreadSummary[],
  next: readonly HostThreadSummary[],
): HostThreadListReconcileResult {
  if (previous === next) {
    return Object.freeze({ threads: previous, rebuilt: false, wokenRowIds: Object.freeze([]) });
  }
  if (
    previous.length === next.length &&
    previous.every((row, idx) => hostThreadSummaryEqual(row, next[idx]!))
  ) {
    return Object.freeze({ threads: previous, rebuilt: false, wokenRowIds: Object.freeze([]) });
  }

  const prevById = new Map<string, HostThreadSummary>();
  for (const row of previous) {
    prevById.set(row.threadId, row);
  }

  const stabilized: HostThreadSummary[] = [];
  const woken: string[] = [];
  for (const row of next) {
    const prior = prevById.get(row.threadId);
    if (prior && hostThreadSummaryEqual(prior, row)) {
      stabilized.push(prior);
    } else {
      stabilized.push(row);
      woken.push(row.threadId);
    }
  }

  return Object.freeze({
    threads: Object.freeze(stabilized),
    rebuilt: true,
    wokenRowIds: Object.freeze(woken),
  });
}

function stableDeepEqual(a: unknown, b: unknown, depth = 0): boolean {
  if (Object.is(a, b)) return true;
  if (depth > 12) return false;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!stableDeepEqual(a[i], b[i], depth + 1)) return false;
    }
    return true;
  }
  const recA = a as Record<string, unknown>;
  const recB = b as Record<string, unknown>;
  const keysA = Object.keys(recA);
  const keysB = Object.keys(recB);
  if (keysA.length !== keysB.length) return false;
  for (const key of keysA) {
    if (!Object.prototype.hasOwnProperty.call(recB, key)) return false;
    if (!stableDeepEqual(recA[key], recB[key], depth + 1)) return false;
  }
  return true;
}

function hostDevicePqV2Equal(
  a: HostDevicePqV2Descriptor | null | undefined,
  b: HostDevicePqV2Descriptor | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return (a ?? null) === (b ?? null);
  return (
    a.v === b.v &&
    a.suite === b.suite &&
    a.identityKeyId === b.identityKeyId &&
    a.identityMlDsa65Pk === b.identityMlDsa65Pk &&
    a.kemKeyId === b.kemKeyId &&
    a.xwingPk === b.xwingPk &&
    a.hybridFingerprintSha384 === b.hybridFingerprintSha384 &&
    stableDeepEqual(a.attestationCarrier ?? null, b.attestationCarrier ?? null) &&
    stableDeepEqual(a.devicePublicBundleV2 ?? null, b.devicePublicBundleV2 ?? null)
  );
}

function hostDeviceDescriptorEqual(a: HostDeviceDescriptor, b: HostDeviceDescriptor): boolean {
  if (a === b) return true;
  return (
    a.deviceId === b.deviceId &&
    a.deviceGeneration === b.deviceGeneration &&
    a.ownerUserId === b.ownerUserId &&
    a.label === b.label &&
    a.identityPubEd25519 === b.identityPubEd25519 &&
    a.secretBoxPubX25519 === b.secretBoxPubX25519 &&
    a.secretBoxPubSig === b.secretBoxPubSig &&
    a.controlKeyEpoch === b.controlKeyEpoch &&
    (a.revokedAt ?? null) === (b.revokedAt ?? null) &&
    a.lastSeenAt === b.lastSeenAt &&
    (a.pqProtocolFloor ?? null) === (b.pqProtocolFloor ?? null) &&
    hostDevicePqV2Equal(a.pqV2, b.pqV2) &&
    stableDeepEqual(a.capabilities ?? null, b.capabilities ?? null)
  );
}

export interface HostDirectoryReconcileResult {
  readonly devices: readonly HostDeviceDescriptor[];
  readonly rebuilt: boolean;
}

export function reconcileHostDirectorySnapshot(
  previous: readonly HostDeviceDescriptor[],
  next: readonly HostDeviceDescriptor[],
): HostDirectoryReconcileResult {
  if (previous === next) {
    return Object.freeze({ devices: previous, rebuilt: false });
  }
  if (
    previous.length === next.length &&
    previous.every((dev, idx) => hostDeviceDescriptorEqual(dev, next[idx]!))
  ) {
    return Object.freeze({ devices: previous, rebuilt: false });
  }
  const prevById = new Map<string, HostDeviceDescriptor>();
  for (const dev of previous) {
    prevById.set(dev.deviceId.toLowerCase(), dev);
  }
  const merged = next.map((dev) => {
    const prior = prevById.get(dev.deviceId.toLowerCase());
    return prior && hostDeviceDescriptorEqual(prior, dev) ? prior : dev;
  });
  return Object.freeze({ devices: Object.freeze(merged), rebuilt: true });
}

function pinnedHostPqV2Equal(
  a: PinnedHostIdentityPqV2 | null | undefined,
  b: PinnedHostIdentityPqV2 | null | undefined,
): boolean {
  if (a === b) return true;
  if (!a || !b) return (a ?? null) === (b ?? null);
  return (
    a.suite === b.suite &&
    a.identityKeyId === b.identityKeyId &&
    a.identityClassicalPk === b.identityClassicalPk &&
    a.identityMlDsa65Pk === b.identityMlDsa65Pk &&
    a.kemKeyId === b.kemKeyId &&
    a.xwingPk === b.xwingPk &&
    a.hybridFingerprintSha384 === b.hybridFingerprintSha384 &&
    a.hybridSasFingerprint === b.hybridSasFingerprint &&
    a.controlKeyEpoch === b.controlKeyEpoch &&
    a.attestedExpiresAtMs === b.attestedExpiresAtMs
  );
}

function pinnedHostIdentityEqual(a: PinnedHostIdentity, b: PinnedHostIdentity): boolean {
  if (a === b) return true;
  return (
    a.deviceId === b.deviceId &&
    a.deviceGeneration === b.deviceGeneration &&
    a.identityPubEd25519 === b.identityPubEd25519 &&
    a.identityFingerprintSha256 === b.identityFingerprintSha256 &&
    a.identitySasFingerprint === b.identitySasFingerprint &&
    a.pinnedAt === b.pinnedAt &&
    (a.protocolFloor ?? null) === (b.protocolFloor ?? null) &&
    (a.legacyPin ?? false) === (b.legacyPin ?? false) &&
    pinnedHostPqV2Equal(a.pqV2, b.pqV2)
  );
}

export interface ContextFencedWarmResumeState<T> {
  readonly contextFenceKey: string;
  readonly summary: T | null;
}

export function createContextFencedWarmResumeState<T>(
  contextFenceKey: string,
  summary: T | null = null,
): ContextFencedWarmResumeState<T> {
  return Object.freeze({ contextFenceKey, summary });
}

export function writeContextFencedWarmResume<
  T extends { readonly contextFenceKey?: string | null },
>(
  currentFenceKey: string,
  summary: T | null,
): ContextFencedWarmResumeState<T> {
  if (!currentFenceKey || !summary) {
    return Object.freeze({ contextFenceKey: currentFenceKey, summary: null });
  }
  if (summary.contextFenceKey !== undefined && summary.contextFenceKey !== currentFenceKey) {
    return Object.freeze({ contextFenceKey: currentFenceKey, summary: null });
  }
  return Object.freeze({ contextFenceKey: currentFenceKey, summary });
}

export function readContextFencedWarmResume<
  T extends { readonly contextFenceKey?: string | null },
>(
  state: ContextFencedWarmResumeState<T>,
  currentFenceKey: string,
): T | null {
  if (!currentFenceKey || !state.summary) return null;
  if (state.contextFenceKey !== currentFenceKey) return null;
  if (
    state.summary.contextFenceKey !== undefined &&
    state.summary.contextFenceKey !== currentFenceKey
  ) {
    return null;
  }
  return state.summary;
}

export function reconcilePinnedHostSnapshot(
  previous: readonly PinnedHostIdentity[],
  next: readonly PinnedHostIdentity[],
): { readonly pinnedHosts: readonly PinnedHostIdentity[]; readonly rebuilt: boolean } {
  if (previous === next) {
    return Object.freeze({ pinnedHosts: previous, rebuilt: false });
  }
  if (
    previous.length === next.length &&
    previous.every((pin, idx) => pinnedHostIdentityEqual(pin, next[idx]!))
  ) {
    return Object.freeze({ pinnedHosts: previous, rebuilt: false });
  }
  return Object.freeze({ pinnedHosts: next, rebuilt: true });
}

export interface HostEnvironmentStabilitySnapshot {
  readonly deviceId: string;
  readonly providers: readonly string[];
  readonly connected: boolean;
}

export interface HostEnvironmentStabilityResult {
  readonly rebuilt: boolean;
  readonly snapshotRef: unknown;
}

/**
 * Drives the verbatim mirrored upstream `createThreadListEnvironmentsAtom` (`threadListEnvironments.ts`)
 * so idle host reconnects with unchanged provider/capability configs return the exact same
 * environment reference (`rebuilt: false`) and avoid invalidating thread-list rows.
 */
export function createHostEnvironmentStabilityTracker() {
  const registry = UpstreamAtomRegistry.make();
  const configsAtom = UpstreamAtom.make<ReadonlyMap<string, unknown>>(new Map());
  const connectedIdsAtom = UpstreamAtom.make<readonly string[]>([]);
  const environmentsAtom = createThreadListEnvironmentsAtom(
    configsAtom as never,
    connectedIdsAtom as never,
  );
  let lastResult: unknown = null;

  return {
    reconcile(
      hosts: readonly HostEnvironmentStabilitySnapshot[],
    ): HostEnvironmentStabilityResult {
      const nextConfigs = new Map<string, unknown>();
      const connectedIds: string[] = [];

      for (const host of hosts) {
        const providers = host.providers.map((driver) => ({
          instanceId: driver,
          driver,
          enabled: true,
          displayName: HOST_PROVIDER_LABELS[driver] ?? driver,
          accentColor: undefined,
          iconUrl: undefined,
        }));
        nextConfigs.set(host.deviceId, {
          environment: {
            kind: "remote",
            platform: {
              machine: "server",
            },
            capabilities: {
              threadAutoSettleOptOut: false,
            },
          },
          settings: {
            snoozePresets: undefined,
          },
          providers,
        });
        if (host.connected) {
          connectedIds.push(host.deviceId);
        }
      }

      registry.set(configsAtom, nextConfigs);
      registry.set(connectedIdsAtom, connectedIds);
      const nextResult = registry.get(environmentsAtom);
      const rebuilt = lastResult !== null && nextResult !== lastResult;
      lastResult = nextResult;
      return Object.freeze({ rebuilt, snapshotRef: nextResult });
    },
    dispose(): void {
      registry.dispose();
    },
  };
}

export interface BoundedHostReconnectEntryResult {
  readonly deviceId: string;
  readonly status: "reconnected" | "timed_out" | "failed";
  readonly elapsedMs: number;
  readonly error?: string;
}

export interface BoundedHostReconnectBatchResult {
  readonly results: readonly BoundedHostReconnectEntryResult[];
  readonly reconnectedIds: readonly string[];
  readonly timedOutIds: readonly string[];
  readonly failedIds: readonly string[];
}

/**
 * Reconnect a set of hosts concurrently with strict per-host bounded timeouts so an offline
 * or hanging host NEVER blocks warm resume of healthy hosts. Cleans up every timer cleanly.
 */
export async function runBoundedHostReconnectBatch(input: {
  readonly deviceIds: readonly string[];
  readonly reconnectHost: (deviceId: string) => Promise<void>;
  readonly timeoutMs: number;
  readonly nowMs?: () => number;
}): Promise<BoundedHostReconnectBatchResult> {
  const now = input.nowMs ?? (() => Date.now());
  const timeoutMs = Math.max(10, Math.floor(input.timeoutMs));

  const entries = await Promise.all(
    input.deviceIds.map(async (deviceId): Promise<BoundedHostReconnectEntryResult> => {
      const started = now();
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        const outcome = await Promise.race<"ok" | "timeout">([
          input.reconnectHost(deviceId).then(() => "ok" as const),
          new Promise<"timeout">((resolve) => {
            timer = setTimeout(() => resolve("timeout"), timeoutMs);
          }),
        ]);
        if (outcome === "timeout") {
          return {
            deviceId,
            status: "timed_out",
            elapsedMs: Math.max(0, now() - started),
          };
        }
        return {
          deviceId,
          status: "reconnected",
          elapsedMs: Math.max(0, now() - started),
        };
      } catch (err) {
        return {
          deviceId,
          status: "failed",
          elapsedMs: Math.max(0, now() - started),
          error: err instanceof Error ? err.message : "Reconnect failed",
        };
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    }),
  );

  const reconnectedIds: string[] = [];
  const timedOutIds: string[] = [];
  const failedIds: string[] = [];
  for (const entry of entries) {
    if (entry.status === "reconnected") reconnectedIds.push(entry.deviceId);
    else if (entry.status === "timed_out") timedOutIds.push(entry.deviceId);
    else failedIds.push(entry.deviceId);
  }

  return Object.freeze({
    results: Object.freeze(entries),
    reconnectedIds: Object.freeze(reconnectedIds),
    timedOutIds: Object.freeze(timedOutIds),
    failedIds: Object.freeze(failedIds),
  });
}
