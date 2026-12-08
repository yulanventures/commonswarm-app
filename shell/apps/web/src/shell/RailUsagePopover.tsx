import { GaugeIcon } from "lucide-react";
import { useState } from "react";
import { LOCAL_PROVIDER_NAMES, type LocalProviderUsage } from "../../../../../src/host/engine-adapter/provider-usage-types.ts";
import {
  formatPercent,
  formatResetsIn,
} from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
import { Popover, PopoverPopup, PopoverTrigger, Tooltip, TooltipPopup, TooltipTrigger } from "../kit/index.ts";
import { useAppUpdates, useLocalProviderUsage } from "./AppUpdatesContext.tsx";

function emptyMessage(rows: ReturnType<typeof useLocalProviderUsage>) {
  if (rows === undefined) return "Reading local providers…";
  if (rows === null) return "Paired local host unavailable.";
  return "No providers available.";
}

function updateLabel(provider: LocalProviderUsage) {
  if (provider.updateStatus === "running") return "Updating";
  if (provider.updateStatus === "queued") return "Update queued";
  if (provider.updateStatus === "failed") return "Update failed";
  switch (provider.advisory) {
    case "behind_latest": return provider.latestVersion ? `${provider.latestVersion} available` : "Update available";
    case "current": return "Up to date";
    case "checks_off": return "Automatic checks off";
    default: return "Update status unknown";
  }
}

export function LocalProviderVersions() {
  const rows = useLocalProviderUsage();
  return <section aria-label="Local provider CLIs" className="grid gap-2">
    <h4 data-slot="updates-popover-title">Local provider CLIs</h4>
    {rows?.length ? <dl data-slot="updates-meta-list">
      {rows.map((p, i) => <div key={i} data-slot="updates-meta-row">
        <dt data-slot="updates-meta-label">{LOCAL_PROVIDER_NAMES[p.driver]}</dt>
        <dd className="text-right text-xs text-ink">
          <span className="font-mono">{p.installed ? p.version ?? "Version unknown" : p.enabled ? "Not installed" : "Disabled"}</span>
          {p.installed && <small className="block text-ink-muted">{updateLabel(p)}</small>}
        </dd>
      </div>)}
    </dl> : <p role="status" className="text-xs text-ink-muted">{emptyMessage(rows)}</p>}
  </section>;
}

function UsageMeters() {
  const rows = useLocalProviderUsage();
  const installed = rows?.filter(p => p.installed || p.windows.length);
  return <div data-slot="updates-popover-body" className="min-w-[min(15rem,calc(100vw-32px))]">
    <h3 data-slot="updates-popover-title">Provider usage</h3>
    {installed?.length ? installed.map((p, i) => <section key={i} className="grid gap-2 border-t border-hairline pt-2">
      <h4 className="text-xs font-semibold text-ink">{LOCAL_PROVIDER_NAMES[p.driver]}</h4>
      {p.windows.length ? p.windows.map((w, j) => {
        const clampedUsed = Math.max(0, Math.min(100, w.usedPercent));
        const remaining = Math.round((100 - clampedUsed) * 10) / 10;
        const label = { session: "Session", weekly: "Weekly", monthly: "Monthly", other: "Usage window" }[w.kind];
        const resetCountdownText = w.resetsAt
          ? formatResetsIn(
              {
                id: `${p.driver}:${w.kind}:${j}`,
                label,
                kind: w.kind,
                usedPercent: clampedUsed,
                resetsAt: w.resetsAt,
              },
              Date.now(),
            )
          : null;
        return <div key={j} className="grid gap-1 text-xs">
          <div className="flex justify-between">
            <span>{label}</span>
            <span>{formatPercent(remaining / 100)} left</span>
          </div>
          <meter className="w-full" min={0} max={100} value={remaining} aria-label={`${LOCAL_PROVIDER_NAMES[p.driver]} ${label} remaining`} />
          {w.resetsAt && (
            <time className="text-ink-muted" dateTime={w.resetsAt}>
              {resetCountdownText ?? `Resets ${new Date(w.resetsAt).toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" })}`}
            </time>
          )}
        </div>;
      }) : <p className="text-xs text-ink-muted">{p.meterStatus === "access_required" ? "Usage access is off."
        : p.meterStatus === "zero_spend_cap" ? "Monthly spend limit is zero." : "No usage meter available."}</p>}
    </section>) : <p role="status" className="text-xs text-ink-muted">{rows?.length ? "No usage meters available." : emptyMessage(rows)}</p>}
  </div>;
}

export function RailUsagePopover() {
  const { state } = useAppUpdates();
  const [open, setOpen] = useState(false);
  if (state.runtime !== "desktop") return null;
  return <Popover open={open} onOpenChange={setOpen}>
    <Tooltip disabled={open}>
      <TooltipTrigger render={<PopoverTrigger render={<button type="button" aria-label="Provider usage"
        className="flex size-8 shrink-0 items-center justify-center rounded-md text-ink-muted hover:bg-subtle hover:text-ink data-popup-open:bg-subtle pointer-coarse:size-touch" />} />}>
        <GaugeIcon className="size-4" aria-hidden="true" />
      </TooltipTrigger>
      <TooltipPopup side="right" sideOffset={10}>Provider usage</TooltipPopup>
    </Tooltip>
    <PopoverPopup side="right" align="end" sideOffset={10} padding="compact" data-usage-popover="" aria-label="Provider usage" touchBackdrop>
      {open && <UsageMeters />}
    </PopoverPopup>
  </Popover>;
}
