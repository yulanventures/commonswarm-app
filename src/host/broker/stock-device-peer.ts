/**
 * Result projections for Item 10B (local device simulators) and Item 8 (peer links and thread
 * moves). Every projection is affirmative: it rebuilds the contract field by field and discloses
 * only what the local device host, the bound thread or the owner's own links positively own.
 * Identities are checked as raw text before cleaning, and a row whose identity cleaning removes or
 * changes is dropped whole.
 */
import {
  isHostScopedStockBinding, safeStockEnvironmentId, scopedThreadHandoffState, stockRecord,
  STOCK_LOCAL_DEVICE_HOST, STOCK_THREAD_ID,
  type StockBinding, type StockClean, type StockRecord,
} from "./stock-scope.js";

/** The fixed device hub path the client builds hub URLs from; the engine's own path never leaves. */
export const STOCK_DEVICE_HUB_BASE_PATH = "/api/device-hub";

const MAX_DEVICES = 256;
const MAX_SESSIONS = 256;
const MAX_PEER_LINKS = 128;
const MAX_HANDOFF_OPTIONS = 64;
const MAX_PROJECT_CHOICES = 256;
const MAX_PEER_URLS = 8;
const DEVICE_PLATFORMS = new Set(["ios", "android"]);
const DEVICE_HOST_STATUSES = new Set(["disabled", "idle", "installing", "starting", "ready", "failed"]);
const PEER_LINK_ACCESS = new Set(["read-only", "approval-required", "auto-accept-edits", "auto", "full-access"]);
const PEER_LINK_STATUSES = new Set(["reachable", "unreachable", "expired"]);
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

function text(raw: unknown, clean: StockClean, max: number, allowEmpty = false): string | null {
  if (typeof raw !== "string" || raw.length > max || (!allowEmpty && raw.trim().length === 0)) return null;
  const value = clean(raw);
  return typeof value === "string" ? value : null;
}

function identity(raw: unknown, valid: (value: string) => boolean, clean: StockClean): string | null {
  return typeof raw === "string" && valid(raw) && clean(raw) === raw ? raw : null;
}

const deviceIdValid = (value: string) => value.length > 0 && value.length <= 256 && value.trim() === value &&
  !/[\x00-\x1f\x7f]/.test(value);

function dateTime(raw: unknown): string | null {
  return typeof raw === "string" && raw.length <= 40 && DATE_TIME.test(raw) && Number.isFinite(Date.parse(raw)) ? raw : null;
}

function bool(raw: unknown): boolean | null {
  return typeof raw === "boolean" ? raw : null;
}

/** Observed device and session identities, kept per registration for membership checks. */
export interface StockDeviceObservation {
  readonly devices: ReadonlySet<string>;
  readonly sessions: ReadonlySet<string>;
}

function deviceSummary(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || row.hostId !== STOCK_LOCAL_DEVICE_HOST || !DEVICE_PLATFORMS.has(row.platform as string)) return null;
  const id = identity(row.id, deviceIdValid, clean);
  const name = text(row.name, clean, 256);
  const version = text(row.version, clean, 128, true);
  const booted = bool(row.booted);
  const physical = bool(row.physical);
  if (!id || !name || version === null || booted === null || physical === null) return null;
  return { hostId: STOCK_LOCAL_DEVICE_HOST, id, platform: row.platform, name, version, booted, physical };
}

function toolVersion(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.installedVersions)) return null;
  const requiredVersion = text(row.requiredVersion, clean, 128, true);
  const installedVersions = row.installedVersions.slice(0, 16).map((entry) => text(entry, clean, 128, true));
  const runningVersion = row.runningVersion === null ? null : text(row.runningVersion, clean, 128, true);
  if (requiredVersion === null || installedVersions.some((entry) => entry === null) ||
      (row.runningVersion !== null && runningVersion === null)) return null;
  return { requiredVersion, installedVersions, runningVersion };
}

/** The local device host's own summary. SSH, Expo and Simlock hosts never project. */
function localHostSummary(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || row.kind !== "local" || row.id !== STOCK_LOCAL_DEVICE_HOST || !Array.isArray(row.platforms)) return null;
  const label = text(row.label, clean, 256);
  const hubInstalled = bool(row.hubInstalled);
  const agentDeviceInstalled = bool(row.agentDeviceInstalled);
  if (!label || hubInstalled === null || agentDeviceInstalled === null) return null;
  const platforms: StockRecord[] = [];
  for (const entry of row.platforms.slice(0, 4)) {
    const platform = stockRecord(entry);
    if (!platform || !DEVICE_PLATFORMS.has(platform.platform as string) || typeof platform.available !== "boolean") return null;
    const reason = platform.reason === undefined ? undefined : text(platform.reason, clean, 1_024, true);
    if (reason === null) return null;
    platforms.push({
      platform: platform.platform, available: platform.available, ...(reason !== undefined ? { reason } : {}),
    });
  }
  const out: StockRecord = {
    id: STOCK_LOCAL_DEVICE_HOST, kind: "local", label, platforms, hubInstalled, agentDeviceInstalled,
  };
  const tools = stockRecord(row.tools);
  if (tools) {
    const hub = toolVersion(tools.hub, clean);
    const agent = toolVersion(tools.agent, clean);
    if (hub && agent) out.tools = { hub, agent };
  }
  const inspectionError = row.toolInspectionError === undefined ? undefined : text(row.toolInspectionError, clean, 2_048, true);
  if (inspectionError) out.toolInspectionError = inspectionError;
  return out;
}

function hostStatusEntry(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !DEVICE_HOST_STATUSES.has(row.status as string)) return null;
  const out: StockRecord = { status: row.status };
  const detail = row.detail === undefined ? undefined : text(row.detail, clean, 2_048, true);
  if (detail) out.detail = detail;
  if (typeof row.androidDiscoveryIncomplete === "boolean") out.androidDiscoveryIncomplete = row.androidDiscoveryIncomplete;
  if (Array.isArray(row.incompletePlatforms)) {
    out.incompletePlatforms = row.incompletePlatforms.filter((platform) => DEVICE_PLATFORMS.has(platform as string)).slice(0, 2);
  }
  return out;
}

/** A device session of the bound thread on the local host; any other thread's session is dropped. */
export function scopedDeviceSession(raw: unknown, scope: StockBinding, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || isHostScopedStockBinding(scope) || row.threadId !== scope.threadId || row.hostId !== STOCK_LOCAL_DEVICE_HOST ||
      !DEVICE_PLATFORMS.has(row.platform as string) || !STOCK_THREAD_ID.test(scope.threadId)) return null;
  const deviceId = identity(row.deviceId, deviceIdValid, clean);
  const openedAt = text(row.openedAt, clean, 64);
  if (!deviceId || !openedAt) return null;
  const out: StockRecord = {
    threadId: scope.threadId, hostId: STOCK_LOCAL_DEVICE_HOST, deviceId, platform: row.platform, openedAt,
  };
  if (row.openedAs !== undefined) {
    const openedAs = identity(row.openedAs, deviceIdValid, clean);
    if (!openedAs) return null;
    out.openedAs = openedAs;
  }
  return out;
}

/**
 * `device.list`, `device.configure` and `subscribeDeviceState`. Only the local host, its devices
 * and the bound thread's sessions project; a host-scoped Settings page sees no session. Tool
 * updates and host retries stay closed, so their support flags are never set, and the hub path is
 * the fixed proxied one.
 */
export function scopedDeviceServiceState(
  raw: unknown, scope: StockBinding, clean: StockClean,
): { readonly value: StockRecord; readonly observed: StockDeviceObservation } | null {
  const row = stockRecord(raw);
  if (!row || !DEVICE_HOST_STATUSES.has(row.hostStatus as string) || !Array.isArray(row.hosts) ||
      !Array.isArray(row.devices) || !Array.isArray(row.sessions)) return null;
  const onboardingCompleted = bool(row.onboardingCompleted);
  const agentAccessEnabled = bool(row.agentAccessEnabled);
  const revision = typeof row.revision === "number" && Number.isSafeInteger(row.revision) ? row.revision : null;
  if (onboardingCompleted === null || agentAccessEnabled === null || revision === null) return null;
  const hosts = row.hosts.flatMap((entry) => {
    const host = localHostSummary(entry, clean);
    return host ? [host] : [];
  }).slice(0, 1);
  const devices = row.devices.slice(0, MAX_DEVICES).flatMap((entry) => {
    const device = deviceSummary(entry, clean);
    return device ? [device] : [];
  });
  const sessions = row.sessions.slice(0, MAX_SESSIONS).flatMap((entry) => {
    const session = scopedDeviceSession(entry, scope, clean);
    return session ? [session] : [];
  });
  const bootingDevices = Array.isArray(row.bootingDevices)
    ? row.bootingDevices.slice(0, MAX_DEVICES).flatMap((entry) => {
        const booting = stockRecord(entry);
        if (!booting || isHostScopedStockBinding(scope) || booting.threadId !== scope.threadId) return [];
        const device = deviceSummary(booting, clean);
        return device ? [{ ...device, threadId: scope.threadId }] : [];
      })
    : undefined;
  const rawStatuses = stockRecord(row.hostStatuses);
  const localStatus = rawStatuses && Object.hasOwn(rawStatuses, STOCK_LOCAL_DEVICE_HOST)
    ? hostStatusEntry(rawStatuses[STOCK_LOCAL_DEVICE_HOST], clean) : null;
  const value: StockRecord = {
    hostStatus: row.hostStatus,
    hostStatuses: localStatus ? { [STOCK_LOCAL_DEVICE_HOST]: localStatus } : {},
    hosts,
    devices,
    sessions,
    onboardingCompleted,
    agentAccessEnabled,
    hubBasePath: STOCK_DEVICE_HUB_BASE_PATH,
    revision,
  };
  const statusDetail = row.hostStatusDetail === undefined ? undefined : text(row.hostStatusDetail, clean, 2_048, true);
  if (statusDetail) value.hostStatusDetail = statusDetail;
  if (row.supportsToolInspection === true) value.supportsToolInspection = true;
  if (bootingDevices) value.bootingDevices = bootingDevices;
  return {
    value,
    observed: {
      devices: new Set(devices.map((device) => device.id as string)),
      sessions: new Set(sessions.map((session) => session.deviceId as string)),
    },
  };
}

const DEVICE_SETTING_ENUMS: Readonly<Record<string, ReadonlySet<string>>> = {
  appearance: new Set(["light", "dark"]),
  textSize: new Set(["small", "default", "large", "extra-large"]),
  liquidGlass: new Set(["clear", "tinted"]),
  colorFilter: new Set(["none", "grayscale", "red-green", "green-red", "blue-yellow"]),
};
const DEVICE_SETTING_FLAGS = [
  "reduceMotion", "increaseContrast", "reduceTransparency", "showBorders", "voiceOver", "networkEnabled",
] as const;

/** `device.detail` and `device.action`: the requested local device's settings and foreground app. */
export function scopedDeviceDetail(raw: unknown, deviceId: string, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  const settings = stockRecord(row?.settings);
  if (!row || !settings || row.hostId !== STOCK_LOCAL_DEVICE_HOST || row.deviceId !== deviceId ||
      clean(deviceId) !== deviceId) return null;
  const readAt = text(row.readAt, clean, 64);
  if (!readAt) return null;
  const safeSettings: StockRecord = {};
  for (const [key, allowed] of Object.entries(DEVICE_SETTING_ENUMS)) {
    if (typeof settings[key] === "string" && allowed.has(settings[key] as string)) safeSettings[key] = settings[key];
  }
  for (const key of DEVICE_SETTING_FLAGS) {
    if (typeof settings[key] === "boolean") safeSettings[key] = settings[key];
  }
  const location = settings.location === null ? null : stockRecord(settings.location);
  if (settings.location === null) {
    safeSettings.location = null;
  } else if (location && typeof location.latitude === "number" && Number.isFinite(location.latitude) &&
      typeof location.longitude === "number" && Number.isFinite(location.longitude)) {
    safeSettings.location = { latitude: location.latitude, longitude: location.longitude };
  }
  let foregroundApp: StockRecord | null = null;
  if (row.foregroundApp !== null) {
    const app = stockRecord(row.foregroundApp);
    const id = app ? text(app.id, clean, 256) : null;
    if (!app || !id) return null;
    const name = app.name === undefined ? undefined : text(app.name, clean, 256, true);
    const version = app.version === undefined ? undefined : text(app.version, clean, 128, true);
    foregroundApp = {
      id, ...(name ? { name } : {}), ...(version ? { version } : {}),
    };
  }
  return { hostId: STOCK_LOCAL_DEVICE_HOST, deviceId, settings: safeSettings, foregroundApp, readAt };
}

function peerUrl(raw: unknown, clean: StockClean): string | null {
  return text(raw, clean, 2_048);
}

/** One of the owner's peer links. `withStatus` adds the listing's health field. */
function peerLinkRow(raw: unknown, clean: StockClean, withStatus: boolean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.urls) || !PEER_LINK_ACCESS.has(row.access as string)) return null;
  const environmentId = identity(row.environmentId, (value) => safeStockEnvironmentId(value) !== null, clean);
  const label = text(row.label, clean, 256, true);
  const linkedAt = dateTime(row.linkedAt);
  const expiresAt = dateTime(row.expiresAt);
  const lastReachedAt = row.lastReachedAt === null ? null : dateTime(row.lastReachedAt);
  const lastError = row.lastError === null ? null : text(row.lastError, clean, 2_048, true);
  if (!environmentId || label === null || !linkedAt || !expiresAt ||
      (row.lastReachedAt !== null && !lastReachedAt) || (row.lastError !== null && lastError === null)) return null;
  // An address the cleaner refuses (a loopback engine address, a credential) is left out.
  const urls = row.urls.slice(0, MAX_PEER_URLS).flatMap((entry) => {
    const url = peerUrl(entry, clean);
    return url ? [url] : [];
  });
  const out: StockRecord = { environmentId, label, urls, access: row.access, linkedAt, expiresAt, lastReachedAt, lastError };
  if (withStatus) {
    if (!PEER_LINK_STATUSES.has(row.status as string)) return null;
    out.status = row.status;
  }
  return out;
}

/** `peerLinks.list`: the owner's links with their health. */
export function scopedPeerLinkList(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.links)) return null;
  return {
    links: row.links.slice(0, MAX_PEER_LINKS).flatMap((entry) => {
      const link = peerLinkRow(entry, clean, true);
      return link ? [link] : [];
    }),
  };
}

/** `peerLinks.link`: the new link, or null when it does not project. */
export function scopedPeerLink(raw: unknown, clean: StockClean): StockRecord | null {
  return peerLinkRow(raw, clean, false);
}

/** `peerLinks.names`: names only, never addresses, access or health. */
export function scopedPeerLinkNames(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.links)) return null;
  return {
    links: row.links.slice(0, MAX_PEER_LINKS).flatMap((entry) => {
      const link = stockRecord(entry);
      const environmentId = link ? identity(link.environmentId, (value) => safeStockEnvironmentId(value) !== null, clean) : null;
      const label = link ? text(link.label, clean, 256, true) : null;
      return environmentId && label !== null ? [{ environmentId, label }] : [];
    }),
  };
}

export function scopedPeerLinkRemoveResult(raw: unknown): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || typeof row.removed !== "boolean" ||
      (row.endedThere !== undefined && typeof row.endedThere !== "boolean")) return null;
  return { removed: row.removed, ...(typeof row.endedThere === "boolean" ? { endedThere: row.endedThere } : {}) };
}

/** `threadHandoff.options` for the bound thread: where it may move, by the owner's own links. */
export function scopedThreadHandoffOptions(raw: unknown, clean: StockClean): StockRecord | null {
  const row = stockRecord(raw);
  if (!row || !Array.isArray(row.options)) return null;
  const projectId = (value: string) => /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(value);
  const options = row.options.slice(0, MAX_HANDOFF_OPTIONS).flatMap((entry) => {
    const option = stockRecord(entry);
    if (!option) return [];
    const environmentId = identity(option.environmentId, (value) => safeStockEnvironmentId(value) !== null, clean);
    const label = text(option.label, clean, 256, true);
    const project = option.projectId === null ? null : identity(option.projectId, projectId, clean);
    const reason = option.reason === null ? null : text(option.reason, clean, 1_024, true);
    if (!environmentId || label === null || (option.projectId !== null && !project) ||
        (option.reason !== null && reason === null)) return [];
    const out: StockRecord = { environmentId, label, projectId: project, reason };
    if (typeof option.projectSelectionRequired === "boolean") out.projectSelectionRequired = option.projectSelectionRequired;
    if (Array.isArray(option.projectChoices)) {
      out.projectChoices = option.projectChoices.slice(0, MAX_PROJECT_CHOICES).flatMap((rawChoice) => {
        const choice = stockRecord(rawChoice);
        const id = choice ? identity(choice.id, projectId, clean) : null;
        const title = choice ? text(choice.title, clean, 256, true) : null;
        const workspaceRoot = choice ? text(choice.workspaceRoot, clean, 4_096) : null;
        return id && title !== null && workspaceRoot ? [{ id, title, workspaceRoot }] : [];
      });
    }
    return [out];
  });
  return { options };
}

/** `threadHandoff.start`: the bound thread's move as the engine recorded it. */
export function scopedThreadHandoffResult(raw: unknown, clean: StockClean): StockRecord | null {
  return scopedThreadHandoffState(raw, clean);
}
