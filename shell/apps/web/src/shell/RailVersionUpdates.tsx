import { LocalProviderVersions } from "./RailUsagePopover.tsx";
import { DownloadIcon, RefreshCwIcon } from "lucide-react";
import { Button, Popover, PopoverPopup, PopoverTrigger, Tooltip, TooltipPopup, TooltipTrigger } from "../kit/index.ts";
import {
  EXTERNAL_LINK_REL,
  EXTERNAL_LINK_TARGET,
} from "./external-link.ts";
import {
  formatArchLabel,
  formatCompactVersion,
  handleUpdateExternalLinkClick,
  isAllowedUpdateExternalUrl,
} from "./app-version-updates.ts";
import { useAppUpdates } from "./AppUpdatesContext.tsx";

function statusLabel(status: ReturnType<typeof useAppUpdates>["state"]["status"], latestVersion: string | null): string | null {
  switch (status) {
    case "checking":
      return "Checking…";
    case "up_to_date":
      return "Up to date";
    case "update_available":
      return latestVersion ? `v${latestVersion} available` : "Update available";
    case "error":
      return "Check failed";
    default:
      return null;
  }
}

/**
 * Quiet bottom-left rail footer stacked vertically above the user avatar:
 * - Icon-only "Check for updates" button (with hover tooltip and subtle accent dot when an update is available)
 * - Compact version indicator (`v0.3.5`)
 * Both share one calm popover that also responds to the macOS App Menu "Check for Updates…" command.
 */
export function RailVersionUpdates() {
  const { state, popoverOpen, setPopoverOpen, checkForUpdates, reloadWebApp } = useAppUpdates();
  const compactVersion = formatCompactVersion(state.appVersion);
  const archLabel = formatArchLabel(state.arch);
  const checking = state.status === "checking";
  const updateAvailable = state.status === "update_available";
  const safeDownloadUrl =
    state.downloadUrl && isAllowedUpdateExternalUrl(state.downloadUrl) ? state.downloadUrl : null;
  const badge = statusLabel(state.status, state.latestVersion);

  const checkTooltip = updateAvailable && state.latestVersion
    ? `Update available (v${state.latestVersion})`
    : updateAvailable
      ? "Update available"
      : "Check for updates";

  const versionTooltip =
    state.runtime === "desktop" && state.engineCommit
      ? `CommonSwarm ${compactVersion} · Engine ${state.engineCommit}`
      : state.runtime === "desktop"
        ? `CommonSwarm ${compactVersion}`
        : `CommonSwarm Web ${compactVersion}`;

  const handleOpenChange = (nextOpen: boolean) => {
    setPopoverOpen(nextOpen);
  };

  const triggerButton = (
    <button
      type="button"
      data-slot="rail-update-button"
      data-update-status={state.status}
      aria-label={checkTooltip}
      onClick={() => {
        if (!popoverOpen && (state.status === "idle" || state.status === "error")) {
          void checkForUpdates();
        }
      }}
      className="relative flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-subtle hover:text-ink data-popup-open:bg-subtle data-popup-open:text-ink pointer-coarse:size-touch"
    >
      <RefreshCwIcon
        className={checking ? "size-3.5 animate-spin motion-reduce:animate-none" : "size-3.5"}
        aria-hidden="true"
      />
      {updateAvailable ? <span data-slot="rail-update-dot" aria-hidden="true" /> : null}
    </button>
  );

  return (
    <div data-slot="rail-updates" className="mb-2 flex w-full shrink-0 flex-col items-center gap-1">
      <Popover open={popoverOpen} onOpenChange={handleOpenChange}>
        <Tooltip disabled={popoverOpen}>
          <TooltipTrigger render={<PopoverTrigger render={triggerButton} />} />
          <TooltipPopup side="right" sideOffset={10}>
            {checkTooltip}
          </TooltipPopup>
        </Tooltip>

        <PopoverPopup
          side="right"
          align="end"
          sideOffset={10}
          padding="compact"
          className="max-h-[75dvh] overflow-y-auto"
          data-slot="updates-popover"
          aria-label="Version and updates"
          touchBackdrop
        >
          <div data-slot="updates-popover-body">
            <div data-slot="updates-popover-head">
              <span data-slot="updates-popover-title">CommonSwarm</span>
              {badge ? (
                <span
                  data-slot="updates-status-pill"
                  data-tone={
                    updateAvailable
                      ? "accent"
                      : state.status === "up_to_date"
                        ? "working"
                        : state.status === "error"
                          ? "danger"
                          : "neutral"
                  }
                >
                  {badge}
                </span>
              ) : null}
            </div>

            <dl data-slot="updates-meta-list">
              <div data-slot="updates-meta-row">
                <dt data-slot="updates-meta-label">{state.runtime === "desktop" ? "Desktop" : "Web"}</dt>
                <dd data-slot="updates-meta-value">
                  <span>{compactVersion}</span>
                  {state.runtime === "desktop" && archLabel ? (
                    <span data-slot="updates-meta-arch">{archLabel}</span>
                  ) : null}
                </dd>
              </div>
              {state.runtime === "desktop" ? (
                <div data-slot="updates-meta-row">
                  <dt data-slot="updates-meta-label">Engine</dt>
                  <dd data-slot="updates-meta-value">
                    {state.engineCommit ? state.engineCommit : state.engineBundled ? "Bundled" : "Not bundled"}
                  </dd>
                </div>
              ) : null}
            </dl>

            {popoverOpen && state.runtime === "desktop" && <LocalProviderVersions />}

            {state.status === "error" && state.errorMessage ? (
              <p role="alert" data-slot="updates-error">
                {state.errorMessage}
              </p>
            ) : null}

            <div data-slot="updates-actions">
              {state.runtime === "desktop" && updateAvailable && safeDownloadUrl ? (
                <a
                  href={safeDownloadUrl}
                  target={EXTERNAL_LINK_TARGET}
                  rel={EXTERNAL_LINK_REL}
                  data-slot="updates-download-link"
                  onClick={(event) => {
                    handleUpdateExternalLinkClick(event, safeDownloadUrl);
                  }}
                >
                  <DownloadIcon className="size-3.5" aria-hidden="true" />
                  <span>
                    {state.latestVersion ? `Download v${state.latestVersion}` : "Download update"}
                  </span>
                </a>
              ) : null}
              {state.runtime === "web" && updateAvailable ? (
                <Button tone="primary" size="xs" onClick={reloadWebApp}>
                  Reload
                </Button>
              ) : null}
              <Button
                tone={updateAvailable ? "quiet" : "secondary"}
                size="xs"
                disabled={checking}
                data-updates-check-now=""
                onClick={() => void checkForUpdates()}
              >
                {checking ? "Checking…" : state.status === "idle" ? "Check for updates" : "Check again"}
              </Button>
            </div>
          </div>
        </PopoverPopup>
      </Popover>

      <Tooltip>
        <TooltipTrigger
          render={
            <button
              type="button"
              data-slot="rail-version"
              aria-label={versionTooltip}
              onClick={() => setPopoverOpen(!popoverOpen)}
              className="inline-flex cursor-pointer items-center justify-center rounded-sm px-1 py-0.5 font-mono text-3xs leading-none text-ink-muted tabular-nums transition-colors hover:text-ink pointer-coarse:min-h-touch pointer-coarse:min-w-touch"
            />
          }
        >
          {compactVersion}
        </TooltipTrigger>
        <TooltipPopup side="right" sideOffset={10}>
          {versionTooltip}
        </TooltipPopup>
      </Tooltip>
    </div>
  );
}
