/**
 * One shared formatter for host rows in Settings, Agents, the Move dialog and the sidebar:
 * duplicate-label suffix by creation order, non-secret row meta, ordering, and the
 * `Inactive` split for hosts not seen for 30 days.
 */
import type {
  AgentThreadBindingDescriptor,
  HostDeviceDescriptor,
} from "../../../../packages/session-client/src/index.ts";
import {
  formatAgoShort,
  isHostPresenceLive,
  parseHostCapabilities,
  sanitizeDisplayText,
  type HostDevicePresence,
} from "./model.ts";

export const HOST_INACTIVE_AFTER_MS = 30 * 24 * 60 * 60 * 1000;

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function labelKey(label: string): string {
  return sanitizeDisplayText(label).trim().toLowerCase();
}

function timeOf(iso: string | null | undefined): number {
  const value = iso ? Date.parse(iso) : Number.NaN;
  return Number.isFinite(value) ? value : Number.POSITIVE_INFINITY;
}

/**
 * Display label per active device (keyed by lowercase device ID). When two or more active hosts
 * share a label, the oldest keeps it and later ones read `MBP (2)`, `MBP (3)` by creation order,
 * with the device ID as a stable tiebreak.
 */
export function resolveHostDisplayLabels(
  devices: readonly HostDeviceDescriptor[],
): Readonly<Record<string, string>> {
  const groups = new Map<string, HostDeviceDescriptor[]>();
  for (const device of devices) {
    if (device.revokedAt) continue;
    const key = labelKey(device.label);
    const bucket = groups.get(key) ?? [];
    bucket.push(device);
    groups.set(key, bucket);
  }
  const out: Record<string, string> = {};
  for (const bucket of groups.values()) {
    bucket.sort(
      (a, b) =>
        timeOf(a.createdAt) - timeOf(b.createdAt) ||
        a.deviceId.toLowerCase().localeCompare(b.deviceId.toLowerCase()),
    );
    bucket.forEach((device, index) => {
      const base = sanitizeDisplayText(device.label).trim() || "Host";
      out[device.deviceId.toLowerCase()] = index === 0 ? base : `${base} (${index + 1})`;
    });
  }
  return Object.freeze(out);
}

export function hostDisplayLabel(
  device: HostDeviceDescriptor,
  labels: Readonly<Record<string, string>>,
): string {
  return labels[device.deviceId.toLowerCase()] ?? (sanitizeDisplayText(device.label).trim() || "Host");
}

export function formatHostPlatform(capabilities: HostDeviceDescriptor["capabilities"]): string | null {
  const raw = parseHostCapabilities(capabilities).platform;
  if (!raw) return null;
  const normalized = raw.toLowerCase();
  if (normalized === "darwin" || normalized === "macos" || normalized === "mac") return "macOS";
  if (normalized === "linux") return "Linux";
  if (normalized === "win32" || normalized === "windows") return "Windows";
  return raw;
}

/** `added 12 Nov`, with the year when it differs from the current one. */
export function formatHostAddedDate(createdAt: string | null | undefined, nowMs: number): string | null {
  if (!createdAt) return null;
  const at = new Date(createdAt);
  if (!Number.isFinite(at.getTime())) return null;
  const now = new Date(nowMs);
  const base = `added ${at.getDate()} ${MONTHS[at.getMonth()]}`;
  return Number.isFinite(now.getTime()) && now.getFullYear() !== at.getFullYear()
    ? `${base} ${at.getFullYear()}`
    : base;
}

/** Active agent bindings per device across the whole account (keyed by lowercase device ID). */
export function countAgentsByDevice(
  bindings: readonly AgentThreadBindingDescriptor[],
): Readonly<Record<string, number>> {
  const seen = new Map<string, Set<string>>();
  for (const binding of bindings) {
    if (binding.revokedAt) continue;
    const key = binding.deviceId.toLowerCase();
    const set = seen.get(key) ?? new Set<string>();
    set.add(binding.principalId.toLowerCase());
    seen.set(key, set);
  }
  const out: Record<string, number> = {};
  for (const [key, set] of seen) out[key] = set.size;
  return Object.freeze(out);
}

export function formatAgentCount(count: number): string {
  return count === 1 ? "1 agent" : `${count} agents`;
}

/** Non-secret row meta: `macOS, 3 agents, added 2 Dec`, plus `last seen 6 d ago` when offline. */
export function formatHostRowMeta(input: {
  readonly device: HostDeviceDescriptor;
  readonly agentCount?: number | null;
  readonly presence?: Pick<HostDevicePresence, "kind"> | null;
  readonly nowMs: number;
}): string {
  const parts: string[] = [];
  const platform = formatHostPlatform(input.device.capabilities);
  if (platform) parts.push(platform);
  if (typeof input.agentCount === "number") parts.push(formatAgentCount(input.agentCount));
  const added = formatHostAddedDate(input.device.createdAt, input.nowMs);
  if (added) parts.push(added);
  if (input.presence && !isHostPresenceLive(input.presence.kind)) {
    const ago = formatAgoShort(input.device.lastSeenAt, input.nowMs);
    if (ago) parts.push(`last seen ${ago}`);
  }
  return parts.join(", ");
}

function lastSeenMs(device: HostDeviceDescriptor): number {
  const seen = device.lastSeenAt ? Date.parse(device.lastSeenAt) : Number.NaN;
  if (Number.isFinite(seen)) return seen;
  const created = device.createdAt ? Date.parse(device.createdAt) : Number.NaN;
  return Number.isFinite(created) ? created : Number.NEGATIVE_INFINITY;
}

export interface HostRowOrderInput {
  readonly device: HostDeviceDescriptor;
  readonly presence: Pick<HostDevicePresence, "kind" | "reachable">;
  readonly isLocalHost: boolean;
}

/**
 * Order rows This Mac, then live (online or connecting), then the rest by last seen. Rows that are
 * not This Mac, not live, and not seen for 30 days move to `inactive`.
 */
export function orderHostRows<T extends HostRowOrderInput>(
  rows: readonly T[],
  nowMs: number,
): { readonly visible: readonly T[]; readonly inactive: readonly T[] } {
  const rank = (row: T) => (row.isLocalHost ? 0 : isHostPresenceLive(row.presence.kind) ? 1 : 2);
  const sorted = [...rows].sort(
    (a, b) =>
      rank(a) - rank(b) ||
      lastSeenMs(b.device) - lastSeenMs(a.device) ||
      a.device.deviceId.toLowerCase().localeCompare(b.device.deviceId.toLowerCase()),
  );
  const visible: T[] = [];
  const inactive: T[] = [];
  for (const row of sorted) {
    if (rank(row) === 2 && nowMs - lastSeenMs(row.device) > HOST_INACTIVE_AFTER_MS) inactive.push(row);
    else visible.push(row);
  }
  return Object.freeze({ visible: Object.freeze(visible), inactive: Object.freeze(inactive) });
}
