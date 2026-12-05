// server.getConfig contains device paths, credentials, command output and arbitrary
// provider labels. Build the owner socket response from bounded values only.
import { LOCAL_PROVIDER_NAMES, type LocalProviderUsage, type BrokerProviderUsageSnapshot } from "./provider-usage-types.js";

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function version(value: unknown) {
  return typeof value === "string" && /^v?\d{1,8}\.\d{1,8}\.\d{1,8}(?:-(?:alpha|beta|rc)(?:\.\d{1,8})?)?$/.test(value) ? value : null;
}

export function projectProviderUsage(raw: unknown, allowed: readonly string[], checksEnabled: boolean): BrokerProviderUsageSnapshot["providers"] {
  if (!Array.isArray(raw)) throw new Error("Provider information is unavailable.");
  return raw.flatMap((entry): BrokerProviderUsageSnapshot["providers"] => {
    const p = record(entry);
    if (typeof p.driver !== "string" || !Object.hasOwn(LOCAL_PROVIDER_NAMES, p.driver) ||
        !allowed.includes(p.driver) || typeof p.instanceId !== "string" || !allowed.includes(p.instanceId) ||
        typeof p.installed !== "boolean") return [];
    const advisory = record(p.versionAdvisory);
    const limits = record(p.usageLimits);
    const windows = Array.isArray(limits.windows) ? limits.windows.slice(0, 32) : [];
    const update = record(p.updateState).status;
    return [{
      instanceId: p.instanceId, enabled: p.enabled === true,
      updateStatus: update === "queued" || update === "running" || update === "failed" ? update : null,
      driver: p.driver as LocalProviderUsage["driver"], installed: p.installed,
      version: version(Object.hasOwn(p, "installedVersion") ? p.installedVersion : p.version),
      latestVersion: version(advisory.latestVersion),
      advisory: advisory.status === "current" || advisory.status === "behind_latest" ? advisory.status : checksEnabled ? "unknown" : "checks_off",
      meterStatus: limits.needsUsageAccess === true ? "access_required" : limits.zeroSpendCap === true ? "zero_spend_cap" : null,
      windows: windows.flatMap(rawWindow => {
        const w = record(rawWindow);
        if (typeof w.usedPercent !== "number" || !Number.isFinite(w.usedPercent) || w.usedPercent < 0 || w.usedPercent > 100) return [];
        const timestamp = typeof w.resetsAt === "string" && /^\d{4}-\d{2}-\d{2}T/.test(w.resetsAt) ? Date.parse(w.resetsAt) : NaN;
        return [{ kind: w.kind === "session" || w.kind === "weekly" || w.kind === "monthly" ? w.kind : "other",
          usedPercent: w.usedPercent, resetsAt: Number.isFinite(timestamp) ? new Date(timestamp).toISOString() : null }];
      }),
    }];
  });
}
