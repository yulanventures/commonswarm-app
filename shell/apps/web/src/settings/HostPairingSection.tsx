import { CheckIcon, CopyIcon, KeyRoundIcon, RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import { useEffect, useRef, useState } from "react";
import {
  formatHardenedHostPairCommand,
  formatHostPairCommand,
  formatRuntimeModeLabel,
  HARDENED_HOST_STATUS_COMMAND,
  type CloudOwnerControlKeyDescriptor,
  type HostDeviceDescriptor,
  type OwnerControlKeyClientKind,
  type OwnerControlKeyMetadata,
  type OwnerControlKeysFetchResult,
  type PinnedHostIdentity,
  type RegisterClientControlKeyResult,
  type RevokeClientControlKeyResult,
  type RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import {
  hostPairedFact,
  isHostPresenceLive,
  resolveHostDevicePresence,
  sanitizeDisplayText,
  type HostDevicePresence,
  type HostShellPresenceInput,
  type LocalHostRuntimePresence,
} from "../agent-dm/model.ts";
import {
  formatAgentCount,
  formatHostRowMeta,
  hostDisplayLabel,
  orderHostRows,
  resolveHostDisplayLabels,
} from "../agent-dm/host-row-format.ts";
import { Button, Input, StatusPill } from "../kit/index.ts";

export interface LocalHostPairingControls {
  readonly deviceId: string;
  readonly deviceGeneration: number;
  readonly identityPubEd25519: string;
  readonly identitySasFingerprint: string;
  readonly approvedControlKeyIds: readonly string[];
  readonly maxRuntimeMode?: RuntimeMode | null;
  readonly localRuntime?: LocalHostRuntimePresence | null;
  readonly onApproveKeyOnLocalHost: (key: CloudOwnerControlKeyDescriptor) => Promise<void>;
  readonly onConfigureRuntimeLimit?: () => Promise<RuntimeMode | null>;
}

export interface HostPairingControls {
  readonly clientKind: OwnerControlKeyClientKind;
  readonly defaultLabel: string;
  readonly localControlKey: OwnerControlKeyMetadata | null;
  readonly localControlKeyLoaded: boolean;
  readonly devices: readonly HostDeviceDescriptor[];
  readonly pinnedHostFingerprints: Readonly<Record<string, string>>;
  readonly localHostPairing?: LocalHostPairingControls | null;
  readonly onLoadCloudKeys: () => Promise<OwnerControlKeysFetchResult>;
  readonly onSetupEmbeddedHost?: () => void;
  readonly onEnrollControlKey: (opts: {
    readonly label: string;
    readonly rotate?: boolean;
    readonly revokePrevious?: boolean;
  }) => Promise<RegisterClientControlKeyResult>;
  readonly onRevokeControlKey: (keyId: string) => Promise<RevokeClientControlKeyResult>;
  readonly onPinHost: (deviceId: string, expectedSasFingerprint: string) => Promise<PinnedHostIdentity>;
  readonly onUnpinHost: (deviceId: string) => Promise<void>;
  /**
   * Desktop only: the key this app signs remote-host commands with, distinct from this Mac's
   * installation key. `undefined` hides the remote client card (Web shows one key for both).
   */
  readonly remoteControlKey?: OwnerControlKeyMetadata | null;
  readonly onEnrollRemoteClient?: () => Promise<RegisterClientControlKeyResult>;
  readonly hostShellStatesByDeviceId?: Readonly<Record<string, HostShellPresenceInput>>;
  readonly directoryLoaded?: boolean;
  readonly directoryStale?: boolean;
  readonly agentCountsByDeviceId?: Readonly<Record<string, number>>;
  readonly onRemoveHost?: (deviceId: string) => Promise<void>;
  readonly onRenameLocalHost?: (label: string) => Promise<void>;
  /** True only after the server explicitly reported this Mac's host as removed. */
  readonly localHostRemoved?: boolean;
  /** Opens the Verify form on this host row (from a Move dialog or badge); the nonce reopens it. */
  readonly verifyFocus?: { readonly deviceId: string; readonly nonce: number } | null;
  /** Whether this client holds a registered key for remote hosts; `null` while unknown. */
  readonly hasRemoteClientKey?: boolean | null;
}

interface HostRowModel {
  readonly device: HostDeviceDescriptor;
  readonly idLower: string;
  readonly isLocalHost: boolean;
  readonly presence: HostDevicePresence;
  /** Presence without the verification gate; Remove is blocked while this is live. */
  readonly reachability: HostDevicePresence;
}

type KeyConfirmAction =
  | { readonly kind: "rotate" }
  | { readonly kind: "revoke"; readonly keyId: string; readonly label: string };

export function HostPairingSection({
  pairing,
  section = "all",
}: {
  readonly pairing: HostPairingControls;
  readonly section?: "all" | "hosts" | "control-keys";
}) {
  const {
    defaultLabel,
    localControlKey,
    localControlKeyLoaded,
    devices,
    pinnedHostFingerprints,
    localHostPairing = null,
    onLoadCloudKeys,
    onEnrollControlKey,
    onRevokeControlKey,
    onPinHost,
    onUnpinHost,
  } = pairing;

  const [label, setLabel] = useState(defaultLabel);
  const [cloudKeys, setCloudKeys] = useState<readonly CloudOwnerControlKeyDescriptor[]>([]);
  const [cloudKeysLoaded, setCloudKeysLoaded] = useState(false);
  const [cloudKeysError, setCloudKeysError] = useState<string | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKeyId, setCopiedKeyId] = useState<string | null>(null);
  const [confirmAction, setConfirmAction] = useState<KeyConfirmAction | null>(null);
  const [pinningDeviceId, setPinningDeviceId] = useState<string | null>(null);
  const [pinSasInput, setPinSasInput] = useState("");
  const [renaming, setRenaming] = useState(false);
  const [renameInput, setRenameInput] = useState("");
  const [removingDeviceId, setRemovingDeviceId] = useState<string | null>(null);
  const hostRowsRef = useRef<HTMLUListElement | null>(null);

  const verifyFocusDeviceId = pairing.verifyFocus?.deviceId.toLowerCase() ?? null;
  const verifyFocusNonce = pairing.verifyFocus?.nonce ?? 0;
  useEffect(() => {
    if (!verifyFocusDeviceId) return;
    setPinSasInput("");
    setPinningDeviceId(verifyFocusDeviceId);
    const row = hostRowsRef.current?.querySelector(`[data-host-device-id="${verifyFocusDeviceId}"]`);
    if (row && "scrollIntoView" in row) (row as HTMLElement).scrollIntoView({ block: "center" });
  }, [verifyFocusDeviceId, verifyFocusNonce]);

  useEffect(() => {
    let active = true;
    setCloudKeysError(null);
    void onLoadCloudKeys()
      .then((res) => {
        if (!active) return;
        if (res.kind === "ok") {
          setCloudKeys(res.keys);
          setCloudKeysLoaded(true);
        } else if (res.kind === "unsupported") {
          setCloudKeys([]);
          setCloudKeysLoaded(true);
        } else if (res.kind === "transient_error" || res.kind === "unauthenticated") {
          setCloudKeysError(res.message ?? "Could not load control keys.");
          setCloudKeysLoaded(true);
        }
      })
      .catch((err) => {
        if (!active) return;
        setCloudKeysError(err instanceof Error ? err.message : "Could not load control keys.");
        setCloudKeysLoaded(true);
      });
    return () => {
      active = false;
    };
  }, [onLoadCloudKeys]);

  const reloadCloudKeys = async () => {
    try {
      const res = await onLoadCloudKeys();
      if (res.kind === "ok") {
        setCloudKeys(res.keys);
        setCloudKeysError(null);
      } else if (res.kind === "transient_error" || res.kind === "unauthenticated") {
        setCloudKeysError(res.message ?? "Could not load control keys.");
      }
    } catch (err) {
      setCloudKeysError(err instanceof Error ? err.message : "Could not load control keys.");
    }
  };

  const handleEnroll = async (rotate = false) => {
    if (busyKey !== null) return;
    setBusyKey(rotate ? "rotate" : "enroll");
    setError(null);
    try {
      await onEnrollControlKey({
        label: label.trim() || defaultLabel,
        rotate,
        revokePrevious: rotate,
      });
      setConfirmAction(null);
      await reloadCloudKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not enroll control key.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevoke = async (keyId: string) => {
    if (busyKey !== null) return;
    setBusyKey(`revoke:${keyId}`);
    setError(null);
    try {
      await onRevokeControlKey(keyId);
      setConfirmAction(null);
      await reloadCloudKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not revoke control key.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleCopyPairCommand = async (keyId: string, command: string) => {
    const ok = await copyTextToClipboard(command);
    if (ok) {
      setCopiedKeyId(keyId);
      window.setTimeout(() => {
        setCopiedKeyId((current) => (current === keyId ? null : current));
      }, 2000);
    } else {
      setError("Could not copy pairing command.");
    }
  };

  const handleApproveOnLocalHost = async (key: CloudOwnerControlKeyDescriptor) => {
    if (busyKey !== null || !localHostPairing) return;
    setBusyKey(`approve:${key.keyId}`);
    setError(null);
    try {
      await localHostPairing.onApproveKeyOnLocalHost(key);
      await reloadCloudKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not approve control key on this Mac.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleConfirmPinHost = async (deviceId: string) => {
    if (busyKey !== null) return;
    const expectedSas = pinSasInput.trim();
    if (!expectedSas) {
      setError("Enter the Host SAS shown on your Host Mac.");
      return;
    }
    setBusyKey(`pin:${deviceId}`);
    setError(null);
    try {
      await onPinHost(deviceId, expectedSas);
      setPinningDeviceId(null);
      setPinSasInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not pin host identity.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleUnpinHost = async (deviceId: string) => {
    if (busyKey !== null) return;
    setBusyKey(`unpin:${deviceId}`);
    setError(null);
    try {
      await onUnpinHost(deviceId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not unpin host identity.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleEnrollRemoteClient = async () => {
    if (busyKey !== null || !pairing.onEnrollRemoteClient) return;
    setBusyKey("enroll-remote");
    setError(null);
    try {
      await pairing.onEnrollRemoteClient();
      await reloadCloudKeys();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not register this app.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleRenameLocalHost = async () => {
    if (busyKey !== null || !pairing.onRenameLocalHost) return;
    const next = renameInput.trim();
    if (!next) return;
    setBusyKey("rename");
    setError(null);
    try {
      await pairing.onRenameLocalHost(next);
      setRenaming(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not rename this Mac.");
    } finally {
      setBusyKey(null);
    }
  };

  const directoryUncertain = Boolean(pairing.directoryStale) || pairing.directoryLoaded === false;

  const handleRemoveHost = async (deviceId: string) => {
    if (busyKey !== null || !pairing.onRemoveHost || directoryUncertain) return;
    const row = hostRows.find((entry) => entry.idLower === deviceId.toLowerCase());
    if (!row || row.isLocalHost || isHostPresenceLive(row.reachability.kind)) return;
    setBusyKey(`remove:${deviceId}`);
    setError(null);
    try {
      await pairing.onRemoveHost(deviceId);
      setRemovingDeviceId(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not remove host.");
    } finally {
      setBusyKey(null);
    }
  };

  const handleConfigureLocalHostRuntimeLimit = async () => {
    if (busyKey !== null || !localHostPairing?.onConfigureRuntimeLimit) return;
    setBusyKey("runtime-limit");
    setError(null);
    try {
      await localHostPairing.onConfigureRuntimeLimit();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update the local host limit.");
    } finally {
      setBusyKey(null);
    }
  };

  const busy = busyKey !== null;
  const localKeyIdLower = localControlKey?.keyId.toLowerCase() ?? null;
  const localCloudMatch = localKeyIdLower
    ? cloudKeys.find((k) => k.keyId.toLowerCase() === localKeyIdLower) ?? null
    : null;
  const localKeyRevokedInCloud = Boolean(localCloudMatch?.revokedAt);

  let localPairCommand: string | null = null;
  let hardenedPairCommand: string | null = null;
  if (localControlKey && !localKeyRevokedInCloud) {
    try {
      localPairCommand = formatHostPairCommand(localControlKey.keyId, localControlKey.sasFingerprint);
      hardenedPairCommand = formatHardenedHostPairCommand(localControlKey.keyId, localControlKey.sasFingerprint);
    } catch {
      localPairCommand = null;
    }
  }

  const activeCloudKeys = cloudKeys.filter((k) => !k.revokedAt);
  const localApprovedKeySet = new Set(
    (localHostPairing?.approvedControlKeyIds ?? []).map((id) => id.toLowerCase()),
  );
  const localHostDeviceIdLower = localHostPairing?.deviceId.toLowerCase() ?? null;
  const nowMs = Date.now();

  const showControlKeys = section === "all" || section === "control-keys";
  const showHosts = section === "all" || section === "hosts";

  const activeDevices = devices.filter(
    (device) =>
      !device.revokedAt &&
      // A removed This Mac shows only the Removed card, never a live row with Rename or SAS.
      !(pairing.localHostRemoved && localHostDeviceIdLower !== null && device.deviceId.toLowerCase() === localHostDeviceIdLower),
  );
  const displayLabels = resolveHostDisplayLabels(activeDevices);
  const hostRows: HostRowModel[] = activeDevices.map((device) => {
    const idLower = device.deviceId.toLowerCase();
    const isLocalHost = localHostDeviceIdLower !== null && idLower === localHostDeviceIdLower;
    const presenceInput = {
      device,
      nowMs,
      isLocalHost,
      localRuntime: isLocalHost ? localHostPairing?.localRuntime ?? null : null,
      shell: pairing.hostShellStatesByDeviceId?.[idLower] ?? null,
      loaded: pairing.directoryLoaded ?? true,
      stale: pairing.directoryStale ?? false,
    };
    const reachability = resolveHostDevicePresence(presenceInput);
    const paired = hostPairedFact({ hasClientKey: pairing.hasRemoteClientKey ?? null, shell: presenceInput.shell });
    const presence = isLocalHost
      ? reachability
      : resolveHostDevicePresence({
          ...presenceInput,
          ...(paired !== undefined ? { paired } : {}),
          verified: Boolean(pinnedHostFingerprints[idLower]),
        });
    return { device, idLower, isLocalHost, presence, reachability };
  });
  const orderedHosts = orderHostRows(hostRows, nowMs);
  const remoteControlKey = pairing.remoteControlKey;
  const showRemoteClient = remoteControlKey !== undefined && Boolean(pairing.onEnrollRemoteClient);
  const remoteKeyRegistered = Boolean(
    remoteControlKey && cloudKeys.some((k) => k.keyId.toLowerCase() === remoteControlKey.keyId.toLowerCase() && !k.revokedAt),
  );
  const unverifiedRemoteHosts = hostRows.filter((row) => !row.isLocalHost && !pinnedHostFingerprints[row.idLower]);

  function renderHostRow(row: HostRowModel) {
    const { device, idLower, isLocalHost, presence, reachability } = row;
    const pinnedSas = pinnedHostFingerprints[idLower] ?? null;
    const localHostSas = isLocalHost ? localHostPairing?.identitySasFingerprint ?? null : null;
    const shownSas = localHostSas ?? pinnedSas;
    const isPinning = pinningDeviceId === idLower;
    const isRenaming = isLocalHost && renaming;
    const isRemoving = removingDeviceId === idLower;
    const agentCount = pairing.agentCountsByDeviceId?.[idLower] ?? 0;
    const meta = formatHostRowMeta({
      device,
      ...(pairing.agentCountsByDeviceId ? { agentCount } : {}),
      presence: reachability,
      nowMs,
    });
    const label = hostDisplayLabel(device, displayLabels);
    const removeBlocked = directoryUncertain || isHostPresenceLive(reachability.kind);
    const detail = presence.detail && !presence.detail.startsWith("last seen") ? presence.detail : null;

    return (
      <li
        key={device.deviceId}
        data-slot="account-row"
        data-host-device-id={idLower}
        data-host-presence={presence.kind}
        data-pinned={pinnedSas ? "true" : "false"}
        data-confirming={isPinning || isRemoving || isRenaming ? "" : undefined}
      >
        <div data-slot="account-main">
          {pinnedSas || isLocalHost ? (
            <ShieldCheckIcon className="size-4 shrink-0 text-working" aria-hidden="true" />
          ) : (
            <ShieldAlertIcon className="size-4 shrink-0 text-needs-you" aria-hidden="true" />
          )}
          <div data-slot="account-body">
            <div data-slot="account-head">
              <span data-slot="account-label">{label}</span>
              {isLocalHost ? <StatusPill tone="working">This Mac</StatusPill> : null}
              <StatusPill tone={presence.tone}>{presence.label}</StatusPill>
            </div>
            {meta ? (
              <span data-slot="account-meta" data-host-meta={idLower}>
                {meta}
              </span>
            ) : null}
            {detail ? (
              <span data-slot="account-meta" data-host-presence-detail={idLower}>
                {detail}
              </span>
            ) : null}
            {shownSas ? (
              <span data-slot="account-meta" data-host-sas={idLower}>
                SAS {shownSas}
              </span>
            ) : null}
            {isLocalHost && localHostPairing?.maxRuntimeMode ? (
              <span data-slot="account-meta" data-host-runtime-limit={idLower}>
                This Mac limit: {formatRuntimeModeLabel(localHostPairing.maxRuntimeMode)}
              </span>
            ) : null}
          </div>
        </div>

        <div data-slot="account-actions">
          {isLocalHost && localHostPairing?.onConfigureRuntimeLimit ? (
            <Button
              tone="secondary"
              size="xs"
              type="button"
              disabled={busy}
              data-host-change-runtime-limit={idLower}
              onClick={() => void handleConfigureLocalHostRuntimeLimit()}
            >
              {busyKey === "runtime-limit" ? "Opening…" : "Change Mac limit…"}
            </Button>
          ) : null}
          {isLocalHost && pairing.onRenameLocalHost ? (
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={busy}
              data-host-rename={idLower}
              onClick={() => {
                setError(null);
                setRenameInput(device.label);
                setRenaming((cur) => !cur);
              }}
            >
              Rename
            </Button>
          ) : null}
          {localHostSas ? (
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={busy}
              data-host-copy-sas={idLower}
              onClick={() => void handleCopyPairCommand(`host-sas:${idLower}`, localHostSas)}
            >
              {copiedKeyId === `host-sas:${idLower}` ? (
                <>
                  <CheckIcon className="size-3.5" aria-hidden="true" />
                  Copied SAS
                </>
              ) : (
                <>
                  <CopyIcon className="size-3.5" aria-hidden="true" />
                  Copy Host SAS
                </>
              )}
            </Button>
          ) : null}
          {isLocalHost ? null : pinnedSas ? (
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={busy}
              data-host-unpin={idLower}
              onClick={() => void handleUnpinHost(idLower)}
            >
              {busyKey === `unpin:${idLower}` ? "Unpinning…" : "Unpin"}
            </Button>
          ) : (
            <Button
              tone="secondary"
              size="xs"
              type="button"
              disabled={busy || !device.identityPubEd25519}
              data-host-pin={idLower}
              onClick={() => {
                setError(null);
                setPinSasInput("");
                setPinningDeviceId((cur) => (cur === idLower ? null : idLower));
              }}
            >
              Verify
            </Button>
          )}
          {!isLocalHost && pairing.onRemoveHost ? (
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={busy || removeBlocked}
              title={removeBlocked ? (directoryUncertain ? "Refresh hosts before removing" : presence.label) : undefined}
              data-host-remove={idLower}
              onClick={() => {
                if (removeBlocked) return;
                setError(null);
                setRemovingDeviceId((cur) => (cur === idLower ? null : idLower));
              }}
            >
              Remove
            </Button>
          ) : null}
        </div>

        {isRenaming ? (
          <form
            data-slot="pairing-pin-confirm"
            onSubmit={(event) => {
              event.preventDefault();
              void handleRenameLocalHost();
            }}
          >
            <div data-slot="pairing-pin-controls">
              <div data-slot="pairing-enroll-input">
                <Input
                  aria-label="Host name"
                  required
                  maxLength={80}
                  value={renameInput}
                  disabled={busy}
                  onChange={(event) => setRenameInput(event.currentTarget.value)}
                />
              </div>
              <Button tone="secondary" size="xs" type="button" disabled={busy} onClick={() => setRenaming(false)}>
                Cancel
              </Button>
              <Button
                tone="primary"
                size="xs"
                type="submit"
                disabled={busy || renameInput.trim().length === 0}
                data-host-confirm-rename={idLower}
              >
                {busyKey === "rename" ? "Saving…" : "Save"}
              </Button>
            </div>
          </form>
        ) : null}

        {isRemoving && !removeBlocked ? (
          <div data-slot="settings-confirm" role="group" aria-label={`Confirm removing ${label}`}>
            <span data-slot="settings-confirm-text" data-host-remove-impact={idLower}>
              Remove {label}?{meta ? ` ${meta}.` : ""}
              {agentCount > 0 ? ` ${formatAgentCount(agentCount)} on it stop working.` : ""}
            </span>
            <div data-slot="settings-confirm-actions">
              <Button tone="secondary" size="xs" type="button" disabled={busy} onClick={() => setRemovingDeviceId(null)}>
                Keep
              </Button>
              <Button
                tone="danger"
                size="xs"
                type="button"
                disabled={busy || removeBlocked}
                data-host-confirm-remove={idLower}
                onClick={() => void handleRemoveHost(idLower)}
              >
                {busyKey === `remove:${idLower}` ? "Removing…" : "Remove"}
              </Button>
            </div>
          </div>
        ) : null}

        {isPinning ? (
          <form
            data-slot="pairing-pin-confirm"
            onSubmit={(event) => {
              event.preventDefault();
              void handleConfirmPinHost(idLower);
            }}
          >
            <p data-slot="pairing-guide">
              Enter the Host SAS from Settings on that host, or from <code>cswarm host status</code> / <code>{HARDENED_HOST_STATUS_COMMAND}</code>.
            </p>
            <div data-slot="pairing-pin-controls">
              <div data-slot="pairing-enroll-input">
                <Input
                  aria-label="Host SAS"
                  placeholder="Host SAS"
                  required
                  value={pinSasInput}
                  disabled={busy}
                  onChange={(event) => setPinSasInput(event.currentTarget.value)}
                />
              </div>
              <Button
                tone="secondary"
                size="xs"
                type="button"
                disabled={busy}
                onClick={() => {
                  setPinningDeviceId(null);
                  setPinSasInput("");
                }}
              >
                Cancel
              </Button>
              <Button
                tone="primary"
                size="xs"
                type="submit"
                disabled={busy || pinSasInput.trim().length === 0}
                data-host-confirm-pin={idLower}
              >
                {busyKey === `pin:${idLower}` ? "Verifying…" : "Verify"}
              </Button>
            </div>
          </form>
        ) : null}
      </li>
    );
  }

  return (
    <>
      {showControlKeys ? (
      <section data-slot="settings-section" aria-label="Control keys">
        <div data-slot="settings-section-head">
          <h3 data-slot="settings-heading">
            Control keys
            {cloudKeysLoaded ? <span data-slot="settings-count">{activeCloudKeys.length}</span> : null}
          </h3>
          <Button
            tone="quiet"
            size="xs"
            type="button"
            disabled={busy}
            aria-label="Refresh control keys"
            onClick={() => void reloadCloudKeys()}
          >
            <RefreshCwIcon className="size-3.5" aria-hidden="true" />
          </Button>
        </div>

        {error ? (
          <p role="alert" data-slot="settings-error">
            {error}
          </p>
        ) : null}
        {cloudKeysError ? (
          <p role="alert" data-slot="settings-error">
            {cloudKeysError}
          </p>
        ) : null}

        <div data-slot="pairing-card" data-paired={localControlKey && !localKeyRevokedInCloud ? "true" : "false"}>
          {!localControlKeyLoaded ? (
            <span data-slot="account-meta">Loading…</span>
          ) : localControlKey && !localKeyRevokedInCloud ? (
            <>
              <div data-slot="pairing-card-head">
                <div data-slot="account-head">
                  <KeyRoundIcon className="size-4 shrink-0 text-ink-secondary" aria-hidden="true" />
                  <span data-slot="account-label">
                    {sanitizeDisplayText(localControlKey.label ?? defaultLabel)}
                  </span>
                  <span data-slot="account-active">This client</span>
                  {localControlKey.clientKind ? (
                    <span data-slot="pairing-badge">{localControlKey.clientKind}</span>
                  ) : null}
                </div>
                <div data-slot="account-actions">
                  {!pairing.onSetupEmbeddedHost && <Button
                    tone="secondary"
                    size="xs"
                    type="button"
                    disabled={busy}
                    data-pairing-rotate=""
                    onClick={() => {
                      setError(null);
                      setConfirmAction((cur) => (cur?.kind === "rotate" ? null : { kind: "rotate" }));
                    }}
                  >
                    Rotate
                  </Button>}
                  <Button
                    tone="quiet"
                    size="xs"
                    type="button"
                    disabled={busy}
                    data-pairing-revoke-local=""
                    onClick={() => {
                      setError(null);
                      setConfirmAction((cur) =>
                        cur?.kind === "revoke" && cur.keyId === localControlKey.keyId
                          ? null
                          : {
                              kind: "revoke",
                              keyId: localControlKey.keyId,
                              label: localControlKey.label ?? defaultLabel,
                            },
                      );
                    }}
                  >
                    Revoke
                  </Button>
                </div>
              </div>

              <div data-slot="pairing-meta-row">
                <span data-slot="pairing-field-label">Client SAS</span>
                <code data-slot="pairing-code" data-pairing-client-sas="">
                  {localControlKey.sasFingerprint}
                </code>
                <Button
                  tone="quiet"
                  size="xs"
                  type="button"
                  disabled={busy}
                  data-pairing-copy-sas=""
                  onClick={() => void handleCopyPairCommand("local-client-sas", localControlKey.sasFingerprint)}
                >
                  {copiedKeyId === "local-client-sas" ? (
                    <>
                      <CheckIcon className="size-3.5" aria-hidden="true" />
                      Copied
                    </>
                  ) : (
                    <>
                      <CopyIcon className="size-3.5" aria-hidden="true" />
                      Copy
                    </>
                  )}
                </Button>
                {localHostPairing && localApprovedKeySet.has(localControlKey.keyId.toLowerCase()) ? (
                  <StatusPill tone="working">Approved on this Mac</StatusPill>
                ) : null}
              </div>

              {localHostPairing &&
              localCloudMatch &&
              !localApprovedKeySet.has(localControlKey.keyId.toLowerCase()) ? (
                <div data-slot="pairing-meta-row">
                  <Button
                    tone="secondary"
                    size="xs"
                    type="button"
                    disabled={busy}
                    data-pairing-approve-local={localControlKey.keyId}
                    onClick={() => void handleApproveOnLocalHost(localCloudMatch)}
                  >
                    {busyKey === `approve:${localControlKey.keyId}` ? "Approving…" : "Approve on this Mac"}
                  </Button>
                </div>
              ) : null}

              {!localHostPairing ? (
                <p data-slot="pairing-guide">
                  On your Host Mac, open Settings -&gt; Control keys -&gt; Approve on this Mac and verify the Client SAS matches, then confirm the Host SAS below to pin it.
                </p>
              ) : null}

              {localPairCommand && !showRemoteClient ? (
                <details data-slot="pairing-cli-disclosure">
                  <summary data-slot="pairing-cli-summary">Pairing a headless host?</summary>
                  <div data-slot="pairing-cli-body">
                    <div data-slot="pairing-cmd-row">
                      <code data-slot="pairing-cmd" data-pairing-command="">
                        {localPairCommand}
                      </code>
                      <Button
                        tone="secondary"
                        size="xs"
                        type="button"
                        disabled={busy}
                        data-pairing-copy=""
                        onClick={() => void handleCopyPairCommand(localControlKey.keyId, localPairCommand!)}
                      >
                        {copiedKeyId === localControlKey.keyId ? (
                          <>
                            <CheckIcon className="size-3.5" aria-hidden="true" />
                            Copied
                          </>
                        ) : (
                          <>
                            <CopyIcon className="size-3.5" aria-hidden="true" />
                            Copy
                          </>
                        )}
                      </Button>
                    </div>
                    {hardenedPairCommand ? (
                      <div data-slot="pairing-cmd-row">
                        <code data-slot="pairing-cmd">{hardenedPairCommand}</code>
                        <Button
                          tone="secondary"
                          size="xs"
                          type="button"
                          disabled={busy}
                          onClick={() => void handleCopyPairCommand("hardened", hardenedPairCommand!)}
                        >
                          {copiedKeyId === "hardened" ? "Copied" : "Copy"}
                        </Button>
                      </div>
                    ) : null}
                  </div>
                </details>
              ) : null}

              {confirmAction?.kind === "rotate" ? (
                <div data-slot="settings-confirm" role="group" aria-label="Confirm key rotation">
                  <span data-slot="settings-confirm-text">
                    Replace this client key and revoke the previous key? Hosts must approve the new SAS.
                  </span>
                  <div data-slot="settings-confirm-actions">
                    <Button
                      tone="secondary"
                      size="xs"
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmAction(null)}
                    >
                      Keep
                    </Button>
                    <Button
                      tone="danger"
                      size="xs"
                      type="button"
                      disabled={busy}
                      data-pairing-confirm-rotate=""
                      onClick={() => void handleEnroll(true)}
                    >
                      {busyKey === "rotate" ? "Rotating…" : "Rotate"}
                    </Button>
                  </div>
                </div>
              ) : null}

              {confirmAction?.kind === "revoke" && confirmAction.keyId === localControlKey.keyId ? (
                <div data-slot="settings-confirm" role="group" aria-label="Confirm key revocation">
                  <span data-slot="settings-confirm-text">
                    Revoke {sanitizeDisplayText(confirmAction.label)}? This client will stop signing host commands.
                  </span>
                  <div data-slot="settings-confirm-actions">
                    <Button
                      tone="secondary"
                      size="xs"
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmAction(null)}
                    >
                      Keep
                    </Button>
                    <Button
                      tone="danger"
                      size="xs"
                      type="button"
                      disabled={busy}
                      data-pairing-confirm-revoke={confirmAction.keyId}
                      onClick={() => void handleRevoke(confirmAction.keyId)}
                    >
                      {busyKey === `revoke:${confirmAction.keyId}` ? "Revoking…" : "Revoke"}
                    </Button>
                  </div>
                </div>
              ) : null}
            </>
          ) : pairing.onSetupEmbeddedHost ? (
            <Button size="sm" onClick={pairing.onSetupEmbeddedHost}>Set up this Mac</Button>
          ) : (
            <form
              data-slot="pairing-enroll-form"
              onSubmit={(event) => {
                event.preventDefault();
                void handleEnroll(false);
              }}
            >
              <div data-slot="pairing-enroll-input">
                <Input
                  aria-label="Client label"
                  placeholder={defaultLabel}
                  maxLength={120}
                  value={label}
                  disabled={busy}
                  onChange={(event) => setLabel(event.currentTarget.value)}
                />
              </div>
              <Button
                tone="primary"
                size="sm"
                type="submit"
                disabled={busy}
                data-pairing-enroll=""
              >
                <KeyRoundIcon className="size-3.5" aria-hidden="true" />
                {busyKey === "enroll"
                  ? "Creating…"
                  : localKeyRevokedInCloud
                    ? "Create replacement key"
                    : "Create control key"}
              </Button>
            </form>
          )}
        </div>


        {activeCloudKeys.some((k) => k.keyId.toLowerCase() !== localKeyIdLower) ? (
          <ul data-slot="account-rows" aria-label="Registered control keys">
            {activeCloudKeys
              .filter((k) => k.keyId.toLowerCase() !== localKeyIdLower)
              .map((key) => {
                const isConfirming = confirmAction?.kind === "revoke" && confirmAction.keyId === key.keyId;
                const isApprovedLocally = localApprovedKeySet.has(key.keyId.toLowerCase());
                return (
                  <li
                    key={key.keyId}
                    data-slot="account-row"
                    data-control-key-id={key.keyId}
                    data-confirming={isConfirming ? "" : undefined}
                  >
                    <div data-slot="account-main">
                      <KeyRoundIcon className="size-4 shrink-0 text-ink-muted" aria-hidden="true" />
                      <div data-slot="account-body">
                        <div data-slot="account-head">
                          <span data-slot="account-label">{sanitizeDisplayText(key.label)}</span>
                          <span data-slot="pairing-badge">{key.clientKind}</span>
                          {localHostPairing && isApprovedLocally ? (
                            <StatusPill tone="working">Approved on this Mac</StatusPill>
                          ) : null}
                        </div>
                        <span data-slot="account-meta">{key.sasFingerprint}</span>
                      </div>
                    </div>
                    <div data-slot="account-actions">
                      {localHostPairing && !isApprovedLocally ? (
                        <Button
                          tone="secondary"
                          size="xs"
                          type="button"
                          disabled={busy}
                          data-pairing-approve-local={key.keyId}
                          onClick={() => void handleApproveOnLocalHost(key)}
                        >
                          {busyKey === `approve:${key.keyId}` ? "Approving…" : "Approve on this Mac"}
                        </Button>
                      ) : null}
                      <Button
                        tone="quiet"
                        size="xs"
                        type="button"
                        disabled={busy}
                        data-pairing-revoke={key.keyId}
                        onClick={() => {
                          setError(null);
                          setConfirmAction((cur) =>
                            cur?.kind === "revoke" && cur.keyId === key.keyId
                              ? null
                              : { kind: "revoke", keyId: key.keyId, label: key.label },
                          );
                        }}
                      >
                        Revoke
                      </Button>
                    </div>
                    {isConfirming ? (
                      <div data-slot="settings-confirm" role="group" aria-label={`Confirm revoking ${key.label}`}>
                        <span data-slot="settings-confirm-text">
                          Revoke {sanitizeDisplayText(key.label)}?
                        </span>
                        <div data-slot="settings-confirm-actions">
                          <Button
                            tone="secondary"
                            size="xs"
                            type="button"
                            disabled={busy}
                            onClick={() => setConfirmAction(null)}
                          >
                            Keep
                          </Button>
                          <Button
                            tone="danger"
                            size="xs"
                            type="button"
                            disabled={busy}
                            data-pairing-confirm-revoke={key.keyId}
                            onClick={() => void handleRevoke(key.keyId)}
                          >
                            {busyKey === `revoke:${key.keyId}` ? "Revoking…" : "Revoke"}
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </li>
                );
              })}
          </ul>
        ) : null}
      </section>
      ) : null}

      {showHosts ? (
      <section data-slot="settings-section" aria-label="Enrolled hosts">
        <div data-slot="settings-section-head">
          <h3 data-slot="settings-heading">
            Hosts
            <span data-slot="settings-count">{activeDevices.length}</span>
          </h3>
        </div>

        {showHosts && !showControlKeys && error ? (
          <p role="alert" data-slot="settings-error">
            {error}
          </p>
        ) : null}

        {showRemoteClient ? (
          <RemoteClientCard
            remoteKey={remoteControlKey ?? null}
            registered={remoteKeyRegistered || !cloudKeysLoaded}
            unverifiedHosts={unverifiedRemoteHosts.length}
            busy={busy}
            registering={busyKey === "enroll-remote"}
            copied={copiedKeyId === "remote-client-sas" ? "sas" : copiedKeyId === "remote-pair-command" ? "command" : null}
            onRegister={() => void handleEnrollRemoteClient()}
            onCopy={(kind, text) => void handleCopyPairCommand(kind === "sas" ? "remote-client-sas" : "remote-pair-command", text)}
          />
        ) : null}

        {pairing.localHostRemoved ? (
          <div data-slot="pairing-card" data-host-removed="">
            <div data-slot="pairing-card-head">
              <div data-slot="account-head">
                <span data-slot="account-label">This Mac</span>
                <StatusPill tone="needs-you">Removed</StatusPill>
              </div>
              {pairing.onSetupEmbeddedHost ? (
                <div data-slot="account-actions">
                  <Button
                    tone="primary"
                    size="xs"
                    type="button"
                    disabled={busy}
                    data-host-setup-again=""
                    onClick={pairing.onSetupEmbeddedHost}
                  >
                    Set up again
                  </Button>
                </div>
              ) : null}
            </div>
          </div>
        ) : null}

        {activeDevices.length === 0 && !pairing.localHostRemoved ? (
          <div data-slot="pairing-card">
            <span data-slot="account-meta">No hosts</span>
          </div>
        ) : null}
        {orderedHosts.visible.length > 0 ? (
          <ul data-slot="account-rows" aria-label="Enrolled host devices" ref={hostRowsRef}>
            {orderedHosts.visible.map((row) => renderHostRow(row))}
          </ul>
        ) : null}
        {orderedHosts.inactive.length > 0 ? (
          <details data-slot="host-inactive" open={orderedHosts.inactive.some((row) => row.idLower === verifyFocusDeviceId) || undefined}>
            <summary data-slot="host-inactive-summary">Inactive ({orderedHosts.inactive.length})</summary>
            <ul data-slot="account-rows" aria-label="Inactive hosts">
              {orderedHosts.inactive.map((row) => renderHostRow(row))}
            </ul>
          </details>
        ) : null}
      </section>
      ) : null}
    </>
  );
}

function RemoteClientCard({
  remoteKey,
  registered,
  unverifiedHosts,
  busy,
  registering,
  copied,
  onRegister,
  onCopy,
}: {
  readonly remoteKey: OwnerControlKeyMetadata | null;
  readonly registered: boolean;
  readonly unverifiedHosts: number;
  readonly busy: boolean;
  readonly registering: boolean;
  readonly copied: "sas" | "command" | null;
  readonly onRegister: () => void;
  readonly onCopy: (kind: "sas" | "command", text: string) => void;
}) {
  const ready = remoteKey !== null && registered;
  let pairCommand: string | null = null;
  if (ready) {
    try {
      pairCommand = formatHostPairCommand(remoteKey.keyId, remoteKey.sasFingerprint);
    } catch {
      pairCommand = null;
    }
  }
  return (
    <div data-slot="pairing-card" data-remote-client="" data-paired={ready ? "true" : "false"}>
      <div data-slot="pairing-card-head">
        <div data-slot="account-head">
          <KeyRoundIcon className="size-4 shrink-0 text-ink-secondary" aria-hidden="true" />
          <span data-slot="account-label">Other hosts</span>
        </div>
        {!ready ? (
          <div data-slot="account-actions">
            <Button
              tone="primary"
              size="xs"
              type="button"
              disabled={busy}
              data-pairing-enroll-remote=""
              onClick={onRegister}
            >
              {registering ? "Registering…" : "Register"}
            </Button>
          </div>
        ) : null}
      </div>
      {ready ? (
        <ol data-slot="pairing-steps" aria-label="Pair another host">
          <li data-slot="pairing-step" data-done="true">Registered</li>
          <li data-slot="pairing-step">
            <span data-slot="pairing-field-label">Approve on the host</span>
            <code data-slot="pairing-code" data-pairing-remote-client-sas="">
              {remoteKey.sasFingerprint}
            </code>
            <Button
              tone="quiet"
              size="xs"
              type="button"
              disabled={busy}
              data-pairing-copy-remote-sas=""
              onClick={() => onCopy("sas", remoteKey.sasFingerprint)}
            >
              {copied === "sas" ? (
                <CheckIcon className="size-3.5" aria-hidden="true" />
              ) : (
                <CopyIcon className="size-3.5" aria-hidden="true" />
              )}
              {copied === "sas" ? "Copied" : "Copy"}
            </Button>
          </li>
          <li data-slot="pairing-step" data-done={unverifiedHosts === 0 ? "true" : "false"}>
            {unverifiedHosts === 0 ? "Hosts verified" : `Verify ${unverifiedHosts === 1 ? "1 host" : `${unverifiedHosts} hosts`} below`}
          </li>
        </ol>
      ) : null}
      {pairCommand ? (
        <details data-slot="pairing-cli-disclosure">
          <summary data-slot="pairing-cli-summary">Headless host</summary>
          <div data-slot="pairing-cli-body">
            <div data-slot="pairing-cmd-row">
              <code data-slot="pairing-cmd" data-pairing-remote-command="">
                {pairCommand}
              </code>
              <Button
                tone="secondary"
                size="xs"
                type="button"
                disabled={busy}
                onClick={() => onCopy("command", pairCommand!)}
              >
                {copied === "command" ? "Copied" : "Copy"}
              </Button>
            </div>
          </div>
        </details>
      ) : null}
    </div>
  );
}
