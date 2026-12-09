import { useEffect, useRef, useState } from "react";
import type { PinnedAccountContext } from "../../../../packages/contracts/src/index.ts";
import type { ControlKeyStore } from "../../../../packages/session-client/src/index.ts";
import type { DesktopAuthoritativeClaim } from "../desktop-bridge.ts";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Input,
} from "../kit/index.ts";
import {
  pinVerifiedLocalHostIdentity,
  localHostDiagnostic,
  type DesktopLocalHostStatusSnapshot,
  type DesktopOnboardingBridgeLike,
} from "./desktop-onboarding.ts";

export interface LocalHostSetupDialogProps {
  readonly open: boolean;
  readonly status?: DesktopLocalHostStatusSnapshot | null;
  readonly onClose: () => void;
  readonly bridge: DesktopOnboardingBridgeLike;
  readonly apiUrl: string;
  readonly pinActiveContext: () => PinnedAccountContext | null;
  readonly controlKeyStore: ControlKeyStore | null;
  readonly onRefreshDirectory: () => Promise<void>;
  /** Called with the newly enrolled host deviceId so the caller opens the unified launch flow. */
  readonly onSetupComplete?: (deviceId: string) => void;
}

function claimOf(pinned: PinnedAccountContext): DesktopAuthoritativeClaim {
  return {
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  };
}

export function LocalHostSetupDialog({
  open,
  onClose,
  status,
  bridge,
  apiUrl,
  pinActiveContext,
  controlKeyStore,
  onRefreshDirectory,
  onSetupComplete,
}: LocalHostSetupDialogProps) {
  const [hostLabel, setHostLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState<"idle" | "enrolling" | "finishing">("idle");
  const [error, setError] = useState<string | null>(null);
  const derivedReconnect = Boolean(
    status?.deviceId && status.ownerUserId && status.state !== "needs_setup" && !status.enrollmentRevoked,
  );
  // Pin setup vs reconnect mode when the dialog opens so mid-enrollment status updates
  // never switch the heading from "Set up this Mac" to "Connect this Mac" mid-flight.
  const [reconnectMode, setReconnectMode] = useState(derivedReconnect);
  // A removed host gets a new identity; captured on open like `reconnectMode`.
  const [freshIdentity, setFreshIdentity] = useState(status?.enrollmentRevoked === true);
  const action = reconnectMode ? "Connect this Mac" : "Set up this Mac";
  const openingRef = useRef(0);

  useEffect(() => {
    if (!open) {
      openingRef.current += 1;
      setBusy(false);
      setPhase("idle");
      setError(null);
      return;
    }
    openingRef.current += 1;
    setReconnectMode(Boolean(status?.deviceId && status.ownerUserId && status.state !== "needs_setup"));
    if (status?.enrollmentRevoked) setReconnectMode(false);
    setFreshIdentity(status?.enrollmentRevoked === true);
    setPhase("idle");
    setError(null);
    // Intentionally capture mode on dialog open only, never mid-enrollment.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const handleConfirmSetup = async () => {
    if (busy) return;
    const pinned = pinActiveContext();
    if (!pinned || !controlKeyStore) {
      setError("Sign in first.");
      return;
    }
    const token = openingRef.current;
    setBusy(true);
    setPhase("enrolling");
    setError(null);
    try {
      const setupRes = await bridge.setupLocalHost({
        context: claimOf(pinned),
        ...(!reconnectMode && hostLabel.trim() ? { label: hostLabel.trim() } : {}),
        ...(freshIdentity ? { freshIdentity: true as const } : {}),
      });
      if (openingRef.current !== token) return;
      if (!pinned.isCurrent()) {
        setError("Account changed during setup.");
        return;
      }
      if (!setupRes.ok) {
        setError(setupRes.error.message);
        return;
      }

      setPhase("finishing");
      await pinVerifiedLocalHostIdentity({
        apiUrl,
        pinned,
        controlKeyStore,
        setup: setupRes.data,
        pair: setupRes.data.pair,
      });
      if (openingRef.current !== token || !pinned.isCurrent()) return;

      await onRefreshDirectory();
      if (openingRef.current !== token || !pinned.isCurrent()) return;

      onClose();
      onSetupComplete?.(setupRes.data.deviceId);
    } catch (err) {
      if (openingRef.current !== token) return;
      setError(err instanceof Error ? err.message : "Local setup failed.");
    } finally {
      if (openingRef.current === token) {
        setBusy(false);
        setPhase("idle");
      }
    }
  };

  const progressText =
    phase === "finishing"
      ? "Finishing setup and opening New agent…"
      : phase === "enrolling"
        ? reconnectMode
          ? "Connecting this Mac…"
          : "Setting up this Mac…"
        : null;

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next && !busy) onClose(); }}>
      <DialogPopup data-local-host-setup-dialog="">
        <DialogHeader>
          <DialogTitle>{action}</DialogTitle>
        </DialogHeader>

        <DialogPanel>
          {error ? (
            <p role="alert" data-slot="local-host-setup-error">
              {error}
            </p>
          ) : null}

          {progressText ? (
            <p role="status" data-slot="local-host-setup-progress">
              {progressText}
            </p>
          ) : (
            status && localHostDiagnostic(status) && <p>{localHostDiagnostic(status)}</p>
          )}
          {!reconnectMode && <div data-slot="local-host-setup-form">
            <label data-slot="local-host-setup-field">
              <span data-slot="local-host-setup-label">Host name</span>
              <Input
                value={hostLabel}
                placeholder="Mac name"
                maxLength={80}
                disabled={busy}
                data-local-host-label=""
                onChange={(e) => setHostLabel(e.target.value)}
              />
            </label>
          </div>}
        </DialogPanel>

        <DialogFooter>
          <Button tone="quiet" size="sm" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button
            tone="primary"
            size="sm"
            disabled={busy}
            data-local-host-confirm=""
            onClick={() => void handleConfirmSetup()}
          >
            {busy ? (phase === "finishing" ? "Finishing…" : reconnectMode ? "Connecting…" : "Setting up…") : action}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
