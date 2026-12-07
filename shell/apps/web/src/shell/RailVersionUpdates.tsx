import { LocalProviderVersions } from "./RailUsagePopover.tsx";
import { DownloadIcon, RefreshCwIcon } from "lucide-react";
import { Button, Popover, PopoverPopup, PopoverTrigger, Tooltip, TooltipPopup, TooltipTrigger } from "../kit/index.ts";
import {
  EXTERNAL_LINK_REL,
  EXTERNAL_LINK_TARGET,
} from "./external-link.ts";
import {
  canCheckAppUpdates,
  formatArchLabel,
  formatCompactVersion,
  handleUpdateExternalLinkClick,
  isAllowedUpdateExternalUrl,
  resolveDesktopUpdateAction,
  type AppUpdatesViewState,
} from "./app-version-updates.ts";
import { useAppUpdates } from "./AppUpdatesContext.tsx";

function statusLabel(state: AppUpdatesViewState): string | null {
  switch (state.status) {
    case "checking":
      return "Checking…";
    case "up_to_date":
      return "Up to date";
    case "update_available":
      if (state.latestVersion && state.notAppliedVersion === state.latestVersion) {
        return `v${state.latestVersion} did not apply`;
      }
      return state.latestVersion ? `v${state.latestVersion} available` : "Update available";
    case "downloading":
      return state.downloadPercent !== null
        ? `Downloading ${state.downloadPercent}%`
        : "Downloading…";
    case "downloaded":
      return state.downloadedVersion ? `v${state.downloadedVersion} ready` : "Ready to restart";
    case "error":
      return state.errorContext === "download"
        ? "Download failed"
        : state.errorContext === "install"
          ? "Restart failed"
          : "Check failed";
    default:
      return null;
  }
}

/**
 * Quiet bottom-left rail footer stacked vertically above the user avatar:
 * - Icon-only "Check for updates" button (with hover tooltip and subtle accent dot when an update is available/ready)
 * - Compact version indicator (`v0.3.12`)
 * Both share one calm popover that also responds to the macOS App Menu "Check for Updates…" command.
 */
export function RailVersionUpdates() {
  const {
    state,
    popoverOpen,
    setPopoverOpen,
    checkForUpdates,
    downloadDesktopUpdate,
    installDesktopUpdate,
    reloadWebApp,
  } = useAppUpdates();
  const compactVersion = formatCompactVersion(state.appVersion);
  const archLabel = formatArchLabel(state.arch);
  const checking = state.status === "checking";
  const downloading = state.status === "downloading";
  const updateAction = resolveDesktopUpdateAction(state);
  const updateAvailable =
    state.status === "update_available" ||
    state.status === "downloading" ||
    state.status === "downloaded";
  const safeDownloadUrl =
    state.downloadUrl && isAllowedUpdateExternalUrl(state.downloadUrl) ? state.downloadUrl : null;
  const badge = statusLabel(state);

  const checkTooltip =
    state.status === "downloaded" && state.downloadedVersion
      ? `Restart to update (v${state.downloadedVersion})`
      : state.status === "downloading"
        ? state.downloadPercent !== null
          ? `Downloading update (${state.downloadPercent}%)`
          : "Downloading update"
        : state.status === "update_available" && state.latestVersion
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
        if (!popoverOpen && (state.status === "idle" || (state.status === "error" && state.errorContext === "check"))) {
          void checkForUpdates();
        }
      }}
      className="relative flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-ink-muted transition-colors hover:bg-subtle hover:text-ink data-popup-open:bg-subtle data-popup-open:text-ink pointer-coarse:size-touch"
    >
      <RefreshCwIcon
        className={checking || downloading ? "size-3.5 animate-spin motion-reduce:animate-none" : "size-3.5"}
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
                    state.status === "error" || state.errorContext !== null
                      ? "danger"
                      : updateAvailable
                        ? "accent"
                        : state.status === "up_to_date"
                          ? "working"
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
                    <span data-slot="updates-meta-arch">
                      {state.runningUnderArm64Translation ? `${archLabel} (Rosetta)` : archLabel}
                    </span>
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

            {state.errorMessage ? (
              <p role="alert" data-slot="updates-error">
                {state.errorMessage}
              </p>
            ) : null}

            <div data-slot="updates-actions">
              {state.runtime === "desktop" && updateAction === "install" ? (
                <Button
                  tone="primary"
                  size="xs"
                  data-updates-install-now=""
                  onClick={() => void installDesktopUpdate()}
                >
                  {state.errorContext === "install" ? "Retry restart" : "Restart to update"}
                </Button>
              ) : null}
              {state.runtime === "desktop" && updateAction === "download" ? (
                <Button
                  tone="primary"
                  size="xs"
                  data-updates-download-now=""
                  onClick={() => void downloadDesktopUpdate()}
                >
                  {state.errorContext === "download"
                    ? "Retry download"
                    : state.latestVersion
                      ? `Update to v${state.latestVersion}`
                      : "Download update"}
                </Button>
              ) : null}
              {state.runtime === "desktop" && downloading ? (
                <Button tone="primary" size="xs" disabled>
                  {state.downloadPercent !== null ? `Downloading ${state.downloadPercent}%` : "Downloading…"}
                </Button>
              ) : null}
              {state.runtime === "desktop" && updateAction === "external" && safeDownloadUrl ? (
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
              {state.runtime === "web" && state.status === "update_available" ? (
                <Button tone="primary" size="xs" onClick={reloadWebApp}>
                  Reload
                </Button>
              ) : null}
              <Button
                tone={updateAvailable ? "quiet" : "secondary"}
                size="xs"
                disabled={!canCheckAppUpdates(state)}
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
