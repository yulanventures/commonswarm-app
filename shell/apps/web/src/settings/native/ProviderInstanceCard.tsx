import { cn, SharedTooltipTrigger, Switch } from "../../kit/index.ts";
// Project-scoped list branch of the pinned ProviderInstanceCard.
import type { ReactElement } from "react";
import type { ServerProvider } from "../../../../../packages/upstream-orchestration/src/generated/contracts/server.ts";
import { useGT } from "gt-react";
import { ProjectOverrideInheritance, SettingResetButton } from "./ProjectOverride.tsx";
import { getProviderSummary, getProviderStatusKey, PROVIDER_STATUS_STYLES } from "./providerStatus.ts";

function ProviderStatusDiagnostic({
  detail,
  children,
}: {
  detail: string | null;
  children: ReactElement;
}) {
  if (!detail) return children;
  return <SharedTooltipTrigger render={children} label={detail} />;
}

export function ProviderInstanceCard({
  provider, displayName, projectEnabled, selected, busy, onSelect, write,
}: {
  provider: ServerProvider;
  displayName: string;
  projectEnabled: boolean | undefined;
  selected: boolean;
  busy: boolean;
  onSelect(): void;
  write(value: boolean | null): void;
}) {
  const gt = useGT();
  const enabled = projectEnabled ?? provider.enabled;
  const summary = getProviderSummary(provider);
  const statusDiagnostic = summary.detail;
  const dot = PROVIDER_STATUS_STYLES[getProviderStatusKey(provider)].dot;
  return (
    <div
      data-slot="settings-row"
      className={cn(
        "group relative flex min-h-18 items-center gap-3 px-3 py-3 transition-colors sm:px-4",
        selected ? "bg-foreground/[0.06]" : "hover:bg-muted/25",
      )}
    >
      <div
        className={cn(
          "pointer-events-none flex min-w-0 flex-1 items-start gap-3 rounded-md text-left transition-opacity",
          !enabled && !selected && "opacity-60 group-hover:opacity-100",
        )}
      >
        <button
          type="button"
          className="pointer-events-auto absolute inset-0 cursor-pointer rounded-md outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
          onClick={onSelect}
          aria-label={gt`Select ${{ provider: displayName }}`}
          aria-pressed={selected}
        />

        <span className="min-w-0 flex-1">
          <span className="flex min-w-0 items-center gap-2">
            <span className="truncate text-sm font-medium text-foreground">{displayName}</span>

          </span>
          <span className="mt-0.5 flex items-start gap-1.5 text-xs leading-normal text-muted-foreground/80">
            <span aria-hidden className={cn("mt-1.5 size-1.5 shrink-0 rounded-full", dot)} />
            <ProviderStatusDiagnostic detail={statusDiagnostic}>
              <span
                tabIndex={statusDiagnostic ? 0 : undefined}
                aria-live="polite"
                className="pointer-events-auto line-clamp-2 [overflow-wrap:anywhere]"
              >
                {summary.headline}
              </span>
            </ProviderStatusDiagnostic>
          </span>
        </span>
      </div>
      <span className="pointer-events-none relative flex h-5 shrink-0 items-center gap-1 *:pointer-events-auto">
        {projectEnabled !== undefined ? (
          <span className="flex items-center">
            <ProjectOverrideInheritance
              projectEnabled={projectEnabled}
              deviceEnabled={provider.enabled}
            />
            <SettingResetButton
              ariaLabel={gt`Reset ${{ provider: displayName }} enablement to default`}
              tooltip={gt`Reset to the device setting`}
              disabled={busy}
              onClick={() => write(null)}
            />
          </span>
        ) : null}
        <Switch
          checked={enabled}
          disabled={busy || provider.driver === "grok"}
          onCheckedChange={(checked) => write(Boolean(checked))}
          aria-label={gt`Enable ${{ provider: displayName }}`}
        />
      </span>
    </div>
  );
}
