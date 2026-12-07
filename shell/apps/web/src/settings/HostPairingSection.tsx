import { CheckIcon, CopyIcon, KeyRoundIcon, RefreshCwIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import { useEffect, useState } from "react";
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
  resolveHostDevicePresence,
  sanitizeDisplayText,
  type LocalHostRuntimePresence,
} from "../agent-dm/model.ts";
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

              {localPairCommand ? (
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
            <span data-slot="settings-count">{devices.length}</span>
          </h3>
        </div>

        {devices.length === 0 ? (
          <div data-slot="pairing-card">
            <span data-slot="account-meta">No enrolled hosts</span>
          </div>
        ) : (
          <ul data-slot="account-rows" aria-label="Enrolled host devices">
            {devices.map((device) => {
              const idLower = device.deviceId.toLowerCase();
              const pinnedSas = pinnedHostFingerprints[idLower] ?? null;
              const isLocalHost = localHostDeviceIdLower !== null && idLower === localHostDeviceIdLower;
              const localHostSas = isLocalHost ? localHostPairing?.identitySasFingerprint ?? null : null;
              const presence = resolveHostDevicePresence({
                device,
                nowMs,
                isLocalHost,
                localRuntime: isLocalHost ? localHostPairing?.localRuntime ?? null : null,
              });
              const isPinning = pinningDeviceId === idLower;

              return (
                <li
                  key={device.deviceId}
                  data-slot="account-row"
                  data-host-device-id={idLower}
                  data-host-presence={presence.kind}
                  data-pinned={pinnedSas ? "true" : "false"}
                  data-confirming={isPinning ? "" : undefined}
                >
                  <div data-slot="account-main">
                    {pinnedSas ? (
                      <ShieldCheckIcon className="size-4 shrink-0 text-working" aria-hidden="true" />
                    ) : (
                      <ShieldAlertIcon className="size-4 shrink-0 text-needs-you" aria-hidden="true" />
                    )}
                    <div data-slot="account-body">
                      <div data-slot="account-head">
                        <span data-slot="account-label">{sanitizeDisplayText(device.label)}</span>
                        {isLocalHost ? <StatusPill tone="working">This Mac</StatusPill> : null}
                        <StatusPill tone={presence.tone}>
                          {presence.label}
                        </StatusPill>
                        {pinnedSas ? (
                          <StatusPill tone="brand">Pinned</StatusPill>
                        ) : null}
                      </div>
                      {presence.detail ? (
                        <span data-slot="account-meta" data-host-presence-detail={idLower}>
                          {presence.detail}
                        </span>
                      ) : null}
                      <span data-slot="account-meta" data-host-sas={idLower}>
                        {localHostSas ?? pinnedSas ?? device.deviceId}
                      </span>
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
                    {pinnedSas ? (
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
                        Pin host
                      </Button>
                    )}
                  </div>

                  {isPinning ? (
                    <form
                      data-slot="pairing-pin-confirm"
                      onSubmit={(event) => {
                        event.preventDefault();
                        void handleConfirmPinHost(idLower);
                      }}
                    >
                      <p data-slot="pairing-guide">
                        Enter the Host SAS shown on your Host Mac in Settings -&gt; Hosts (or from <code>cswarm host status</code> / <code>{HARDENED_HOST_STATUS_COMMAND}</code> on a headless host).
                      </p>
                      <div data-slot="pairing-pin-controls">
                        <div data-slot="pairing-enroll-input">
                          <Input
                            aria-label="Host SAS"
                            placeholder="Enter Host SAS"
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
                          {busyKey === `pin:${idLower}` ? "Pinning…" : "Confirm pin"}
                        </Button>
                      </div>
                    </form>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
      ) : null}
    </>
  );
}
