import { LocalProviderVersions } from "../shell/RailUsagePopover.tsx";
import { DownloadIcon } from "lucide-react";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import {
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  type ShellAccountRecord,
  type ShellAuthProvider,
} from "../../../../packages/contracts/src/index.ts";
import { formatRuntimeModeLabel } from "../../../../packages/session-client/src/index.ts";
import {
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
  Avatar,
  Button,
  Collapsible,
  CollapsiblePanel,
  CollapsibleTrigger,
  SettingsGroup,
} from "../kit/index.ts";
import {
  EXTERNAL_LINK_REL,
  EXTERNAL_LINK_TARGET,
} from "../shell/external-link.ts";
import {
  canCheckAppUpdates,
  formatArchLabel,
  formatCompactVersion,
  handleUpdateExternalLinkClick,
  isAllowedUpdateExternalUrl,
  resolveDesktopUpdateAction,
} from "../shell/app-version-updates.ts";
import { useAppUpdates } from "../shell/AppUpdatesContext.tsx";
import { GitHubMark, GoogleMark } from "../shell/marks.tsx";
import { useAppTheme } from "../theme/appearance.ts";
import { copySanitizedDebugLog } from "../lib/debug-log.ts";
import { ConnectorsSection, type ConnectorsSectionProps } from "./ConnectorsSection.tsx";
import { DesktopPermissionsSection } from "./DesktopPermissionsSection.tsx";
import { HostPairingSection, type HostPairingControls } from "./HostPairingSection.tsx";

import type { ProjectProviderSectionProps } from "./ProjectProviderSection.tsx";

const ProjectProviderSection = lazy(() => import("./ProjectProviderSection.tsx"));

export interface SettingsViewProps {
  readonly accounts: readonly ShellAccountRecord[];
  readonly activeAccount: ShellAccountRecord | null;
  readonly onSwitchAccount?: (loginId: string) => Promise<void>;
  readonly onSignOutAccount?: (loginId: string) => Promise<void>;
  readonly onSignOutAll: () => Promise<void>;
  readonly onAddAccount?: (provider: ShellAuthProvider) => void;
  /** Owner control-key enrollment and host Ed25519 SAS pinning controls. */
  readonly providerSettings?: ProjectProviderSectionProps;
  readonly hostPairing?: HostPairingControls | null;
  readonly connectors?: ConnectorsSectionProps | null;
}

type SignOutConfirm =
  | { readonly kind: "account"; readonly loginId: string; readonly label: string }
  | { readonly kind: "all" };

/**
 * Settings surface built on style.md tokens and kit primitives.
 * Manages signed-in accounts (switch, add, and calm inline-confirmed sign-out)
 * and renders upstream open source notices.
 */
export function SettingsView({
  accounts,
  activeAccount,
  onSwitchAccount,
  onSignOutAccount,
  onSignOutAll,
  onAddAccount,
  hostPairing = null,
  connectors = null,
  providerSettings,
}: SettingsViewProps) {
  const [confirm, setConfirm] = useState<SignOutConfirm | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const signOutAllTriggerRef = useRef<HTMLButtonElement>(null);
  const accountSignOutRefs = useRef<Map<string, HTMLButtonElement>>(new Map());

  // Drop confirmation if the targeted account leaves the list.
  useEffect(() => {
    if (confirm?.kind === "account" && !accounts.some((account) => account.loginId === confirm.loginId)) {
      setConfirm(null);
    }
    if (confirm?.kind === "all" && accounts.length <= 1) {
      setConfirm(null);
    }
  }, [confirm, accounts]);

  const cancelConfirm = (target: SignOutConfirm) => {
    if (busyKey !== null) return;
    setConfirm(null);
    requestAnimationFrame(() => {
      if (target.kind === "all") signOutAllTriggerRef.current?.focus();
      else accountSignOutRefs.current.get(target.loginId)?.focus();
    });
  };

  const handleSwitch = async (loginId: string) => {
    if (!onSwitchAccount || busyKey !== null) return;
    setBusyKey(`switch:${loginId}`);
    setError(null);
    try {
      await onSwitchAccount(loginId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not switch account.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleSignOutOne = async (loginId: string) => {
    if (!onSignOutAccount || busyKey !== null) return;
    setBusyKey(`signout:${loginId}`);
    setError(null);
    try {
      await onSignOutAccount(loginId);
      setConfirm(null);
    } catch (err) {
      setConfirm(null);
      setError(err instanceof Error ? err.message : "Could not sign out.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleSignOutAll = async () => {
    if (busyKey !== null) return;
    setBusyKey("signout:all");
    setError(null);
    try {
      await onSignOutAll();
      setConfirm(null);
    } catch (err) {
      setConfirm(null);
      setError(err instanceof Error ? err.message : "Could not sign out all accounts.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleConfigureLocalHostRuntimeLimit = async () => {
    const configure = hostPairing?.localHostPairing?.onConfigureRuntimeLimit;
    if (!configure || busyKey !== null) return;
    setBusyKey("host:runtime-limit");
    setError(null);
    try {
      await configure();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the local host limit.");
    } finally {
      setBusyKey(null);
    }
  };

  const [theme, setTheme] = useAppTheme();
  const { state: updates, checkForUpdates, downloadDesktopUpdate, installDesktopUpdate, reloadWebApp } = useAppUpdates();
  const [debugLogCopied, setDebugLogCopied] = useState(false);
  const debugLogTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    return () => {
      if (debugLogTimerRef.current) clearTimeout(debugLogTimerRef.current);
    };
  }, []);
  const handleCopyDebugLog = async () => {
    const res = await copySanitizedDebugLog({ appVersion: updates.appVersion });
    if (!res.copied) return;
    setDebugLogCopied(true);
    if (debugLogTimerRef.current) clearTimeout(debugLogTimerRef.current);
    debugLogTimerRef.current = setTimeout(() => {
      setDebugLogCopied(false);
      debugLogTimerRef.current = null;
    }, 2_000);
  };
  const busy = busyKey !== null;
  const canCheckUpdates = canCheckAppUpdates(updates);
  const checkingUpdates = updates.status === "checking";
  const downloadingUpdates = updates.status === "downloading";
  const updateAction = resolveDesktopUpdateAction(updates);
  const updateAvailable =
    updates.status === "update_available" ||
    updates.status === "downloading" ||
    updates.status === "downloaded";
  const compactVersion = formatCompactVersion(updates.appVersion);
  const archLabel = formatArchLabel(updates.arch);
  const safeDownloadUrl =
    updates.downloadUrl && isAllowedUpdateExternalUrl(updates.downloadUrl) ? updates.downloadUrl : null;

  return (
    <div data-slot="settings" className="outline-none">
      <div data-slot="settings-inner">
        <section data-slot="settings-section" aria-label="Appearance">
          <div data-slot="settings-section-head">
            <h3 data-slot="settings-heading">Appearance</h3>
          </div>
          <SettingsGroup>
            <div data-slot="settings-row" className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
              <span className="text-sm font-medium text-foreground">Theme</span>
              <div className="app-seg" role="group" aria-label="Theme" data-settings-theme="">
                <button
                  type="button"
                  aria-pressed={theme === "dark"}
                  data-theme-choice="dark"
                  onClick={() => setTheme("dark")}
                >
                  Dark
                </button>
                <button
                  type="button"
                  aria-pressed={theme === "light"}
                  data-theme-choice="light"
                  onClick={() => setTheme("light")}
                >
                  Light
                </button>
              </div>
            </div>
          </SettingsGroup>
        </section>

        <section data-slot="settings-section" aria-label="Accounts">
          <div data-slot="settings-section-head">
            <h3 data-slot="settings-heading">
              Accounts
              <span data-slot="settings-count">{accounts.length}</span>
            </h3>
            {accounts.length > 1 ? (
              <Button
                ref={signOutAllTriggerRef}
                tone="secondary"
                size="xs"
                disabled={busy}
                aria-expanded={confirm?.kind === "all"}
                data-settings-signout-all=""
                onClick={() => {
                  setError(null);
                  setConfirm((current) => (current?.kind === "all" ? null : { kind: "all" }));
                }}
              >
                Sign out all
              </Button>
            ) : null}
          </div>

          {error ? (
            <p role="alert" data-slot="settings-error">
              {error}
            </p>
          ) : null}

          <ul data-slot="account-rows" aria-label="Signed-in accounts">
            {accounts.map((account) => {
              const isActive = account.loginId === activeAccount?.loginId;
              const isConfirming = confirm?.kind === "account" && confirm.loginId === account.loginId;
              const secondary = account.email ?? account.userId.slice(0, 8);
              const canSignOut = Boolean(onSignOutAccount) || accounts.length === 1;

              return (
                <li
                  key={account.loginId}
                  data-slot="account-row"
                  data-login-id={account.loginId}
                  data-confirming={isConfirming ? "" : undefined}
                >
                  <div data-slot="account-main">
                    <Avatar id={account.userId} name={account.label} size="sm" />
                    <div data-slot="account-body">
                      <div data-slot="account-head">
                        <span data-slot="account-label">{account.label}</span>
                        {isActive ? <span data-slot="account-active">Active</span> : null}
                      </div>
                      <span data-slot="account-meta">{secondary}</span>
                    </div>
                  </div>

                  <div data-slot="account-actions">
                    {!isActive && onSwitchAccount ? (
                      <Button
                        tone="secondary"
                        size="xs"
                        disabled={busy}
                        data-account-switch=""
                        onClick={() => void handleSwitch(account.loginId)}
                      >
                        {busyKey === `switch:${account.loginId}` ? "Switching…" : "Switch"}
                      </Button>
                    ) : null}
                    {canSignOut ? (
                      <Button
                        ref={(node) => {
                          if (node) accountSignOutRefs.current.set(account.loginId, node);
                          else accountSignOutRefs.current.delete(account.loginId);
                        }}
                        tone="quiet"
                        size="xs"
                        disabled={busy}
                        aria-label={`Sign out ${account.label}`}
                        aria-expanded={isConfirming}
                        data-account-signout=""
                        onClick={() => {
                          setError(null);
                          setConfirm((current) =>
                            current?.kind === "account" && current.loginId === account.loginId
                              ? null
                              : { kind: "account", loginId: account.loginId, label: account.label },
                          );
                        }}
                      >
                        Sign out
                      </Button>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>

          <AlertDialog
            open={confirm !== null}
            onOpenChange={(nextOpen) => {
              if (!nextOpen && confirm && !busy) {
                cancelConfirm(confirm);
              }
            }}
          >
            <AlertDialogPopup
              aria-label={
                confirm?.kind === "all"
                  ? "Confirm signing out all accounts"
                  : confirm
                    ? `Confirm signing out ${confirm.label}`
                    : "Confirm sign out"
              }
            >
              <AlertDialogHeader>
                <AlertDialogTitle>
                  {confirm?.kind === "all"
                    ? `Sign out all ${accounts.length} accounts?`
                    : confirm
                      ? `Sign out ${confirm.label}?`
                      : "Sign out?"}
                </AlertDialogTitle>
                <AlertDialogDescription>
                  {confirm?.kind === "all"
                    ? "Saved drafts for every account will be cleared."
                    : "Saved drafts for this account will be cleared."}
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogClose
                  render={
                    <Button
                      tone="secondary"
                      size="sm"
                      disabled={busy}
                      onClick={() => {
                        if (confirm) cancelConfirm(confirm);
                      }}
                    />
                  }
                >
                  Keep
                </AlertDialogClose>
                {confirm?.kind === "all" ? (
                  <Button
                    tone="danger"
                    size="sm"
                    disabled={busy}
                    data-settings-confirm-signout-all=""
                    onClick={() => void handleSignOutAll()}
                  >
                    {busyKey === "signout:all" ? "Signing out…" : "Sign out all"}
                  </Button>
                ) : confirm ? (
                  <Button
                    tone="danger"
                    size="sm"
                    disabled={busy}
                    data-account-confirm-signout=""
                    onClick={() => {
                      if (onSignOutAccount) {
                        void handleSignOutOne(confirm.loginId);
                      } else if (accounts.length === 1 && accounts[0]?.loginId === confirm.loginId) {
                        void handleSignOutAll();
                      }
                    }}
                  >
                    {busyKey === `signout:${confirm.loginId}` || busyKey === "signout:all"
                      ? "Signing out…"
                      : "Sign out"}
                  </Button>
                ) : null}
              </AlertDialogFooter>
            </AlertDialogPopup>
          </AlertDialog>

          {onAddAccount ? (
            <div data-slot="settings-add-account">
              <Button
                tone="secondary"
                size="sm"
                disabled={busy}
                onClick={() => onAddAccount("github")}
              >
                <GitHubMark />
                Add GitHub account
              </Button>
              <Button
                tone="secondary"
                size="sm"
                disabled={busy}
                onClick={() => onAddAccount("google")}
              >
                <GoogleMark />
                Add Google account
              </Button>
            </div>
          ) : null}
        </section>

        {hostPairing ? <HostPairingSection pairing={hostPairing} /> : null}
        {connectors ? <ConnectorsSection {...connectors} /> : null}

        <section data-slot="settings-section" aria-label="Version and updates">
          <div data-slot="settings-section-head">
            <h3 data-slot="settings-heading">Version</h3>
            <Button
              tone="secondary"
              size="xs"
              disabled={!canCheckUpdates}
              data-settings-check-updates=""
              onClick={() => void checkForUpdates()}
            >
              {checkingUpdates ? "Checking…" : "Check for updates"}
            </Button>
          </div>
          <div data-slot="settings-version-card">
            <dl data-slot="updates-meta-list">
              <div data-slot="updates-meta-row">
                <dt data-slot="updates-meta-label">
                  {updates.runtime === "desktop" ? "Desktop" : "Web"}
                </dt>
                <dd data-slot="updates-meta-value">
                  <span>{compactVersion}</span>
                  {updates.runtime === "desktop" && archLabel ? (
                    <span data-slot="updates-meta-arch">
                      {updates.runningUnderArm64Translation ? `${archLabel} (Rosetta)` : archLabel}
                    </span>
                  ) : null}
                </dd>
              </div>
              {updates.runtime === "desktop" ? (
                <div data-slot="updates-meta-row">
                  <dt data-slot="updates-meta-label">Engine</dt>
                  <dd data-slot="updates-meta-value">
                    {updates.engineCommit
                      ? updates.engineCommit
                      : updates.engineBundled
                        ? "Bundled"
                        : "Not bundled"}
                  </dd>
                </div>
              ) : null}
            </dl>
            {updates.runtime === "desktop" && <LocalProviderVersions />}

            {updates.status !== "idle" ? (
              <div data-slot="settings-version-status">
                <span
                  data-slot="updates-status-pill"
                  data-tone={
                    updates.status === "error" || updates.errorContext !== null
                      ? "danger"
                      : updateAvailable
                        ? "accent"
                        : updates.status === "up_to_date"
                          ? "working"
                          : "neutral"
                  }
                >
                  {updates.status === "checking"
                    ? "Checking…"
                    : updates.status === "up_to_date"
                      ? "Up to date"
                      : updates.status === "downloading"
                        ? updates.downloadPercent !== null
                          ? `Downloading ${updates.downloadPercent}%`
                          : "Downloading…"
                        : updates.status === "downloaded"
                          ? updates.downloadedVersion
                            ? `v${updates.downloadedVersion} ready`
                            : "Ready to restart"
                          : updates.status === "update_available"
                            ? updates.latestVersion && updates.notAppliedVersion === updates.latestVersion
                              ? `v${updates.latestVersion} did not apply`
                              : updates.latestVersion
                                ? `v${updates.latestVersion} available`
                                : "Update available"
                            : updates.errorMessage || "Could not check for updates."}
                </span>
                {updates.runtime === "desktop" && updateAction === "install" ? (
                  <Button
                    tone="primary"
                    size="xs"
                    data-settings-install-update=""
                    onClick={() => void installDesktopUpdate()}
                  >
                    {updates.errorContext === "install" ? "Retry restart" : "Restart to update"}
                  </Button>
                ) : null}
                {updates.runtime === "desktop" && updateAction === "download" ? (
                  <Button
                    tone="primary"
                    size="xs"
                    data-settings-download-update=""
                    onClick={() => void downloadDesktopUpdate()}
                  >
                    {updates.errorContext === "download"
                      ? "Retry download"
                      : updates.latestVersion
                        ? `Update to v${updates.latestVersion}`
                        : "Download update"}
                  </Button>
                ) : null}
                {updates.runtime === "desktop" && downloadingUpdates ? (
                  <Button tone="primary" size="xs" disabled>
                    {updates.downloadPercent !== null ? `Downloading ${updates.downloadPercent}%` : "Downloading…"}
                  </Button>
                ) : null}
                {updates.runtime === "desktop" && updateAction === "external" && safeDownloadUrl ? (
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
                      {updates.latestVersion
                        ? `Download v${updates.latestVersion}${updates.assetName ? " (.dmg)" : ""}`
                        : "Download update"}
                    </span>
                  </a>
                ) : null}
                {updates.runtime === "web" && updates.status === "update_available" ? (
                  <Button tone="primary" size="xs" onClick={reloadWebApp}>
                    Reload
                  </Button>
                ) : null}
              </div>
            ) : null}
            {updates.errorMessage && updates.status !== "error" ? (
              <p role="alert" data-slot="updates-error">
                {updates.errorMessage}
              </p>
            ) : null}
          </div>
        </section>

        <section data-slot="settings-section" aria-label="Advanced settings">
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen} data-settings-advanced="">
            <CollapsibleTrigger data-opens="advanced" data-settings-advanced-trigger="">
              Advanced
            </CollapsibleTrigger>
            <CollapsiblePanel data-settings-advanced-panel="">
              <div className="flex flex-col gap-6 pt-3">
                {hostPairing?.localHostPairing?.onConfigureRuntimeLimit ? (
                  <section data-slot="settings-section" aria-label="Local host">
                    <div data-slot="settings-section-head">
                      <h3 data-slot="settings-heading">Local host</h3>
                    </div>
                    <SettingsGroup>
                      <div
                        data-slot="settings-row"
                        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                      >
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="text-sm font-medium text-foreground">Runtime limit</div>
                          <div
                            className="text-xs text-muted-foreground"
                            data-settings-host-runtime-limit=""
                          >
                            {hostPairing.localHostPairing.maxRuntimeMode
                              ? `Allows up to ${formatRuntimeModeLabel(hostPairing.localHostPairing.maxRuntimeMode)}`
                              : "Unavailable"}
                          </div>
                        </div>
                        <Button
                          tone="secondary"
                          size="xs"
                          type="button"
                          disabled={busy}
                          data-settings-change-host-limit=""
                          onClick={() => void handleConfigureLocalHostRuntimeLimit()}
                        >
                          {busyKey === "host:runtime-limit" ? "Opening…" : "Change host limit…"}
                        </Button>
                      </div>
                    </SettingsGroup>
                  </section>
                ) : null}

                {providerSettings && (
                  <Suspense fallback={<p role="status">Loading providers…</p>}>
                    <ProjectProviderSection {...providerSettings} />
                  </Suspense>
                )}

                <DesktopPermissionsSection />

                <section data-slot="settings-section" aria-label="Diagnostics">
                  <div data-slot="settings-section-head">
                    <h3 data-slot="settings-heading">Diagnostics</h3>
                  </div>
                  <SettingsGroup>
                    <div
                      data-slot="settings-row"
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="text-sm font-medium text-foreground">Debug log</div>
                      </div>
                      <Button
                        tone="secondary"
                        size="xs"
                        type="button"
                        data-settings-copy-debug-log=""
                        onClick={() => void handleCopyDebugLog()}
                      >
                        {debugLogCopied ? "Copied" : "Copy debug log"}
                      </Button>
                    </div>
                  </SettingsGroup>
                </section>

                <section data-slot="settings-section" aria-label="Open source notices">
                  <div data-slot="settings-section-head">
                    <h3 data-slot="settings-heading">Open Source Notices</h3>
                  </div>
                  <div data-slot="settings-notice-card">
                    <p data-slot="settings-notice-body">{SHELL_OPEN_SOURCE_ATTRIBUTION.statement}</p>
                    <p data-slot="settings-notice-meta">{SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamCopyright}</p>
                    <p data-slot="settings-notice-mono">
                      {SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamLicense} ·{" "}
                      {SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamPinnedCommit.slice(0, 12)}
                    </p>
                  </div>
                </section>
              </div>
            </CollapsiblePanel>
          </Collapsible>
        </section>
      </div>
    </div>
  );
}
