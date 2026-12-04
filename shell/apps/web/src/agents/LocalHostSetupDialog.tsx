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
  ensureDesktopLocalControlKey,
  pinVerifiedLocalHostIdentity,
  type DesktopOnboardingBridgeLike,
  type DesktopOnboardingCommandPort,
} from "./desktop-onboarding.ts";

export interface LocalHostSetupDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly bridge: DesktopOnboardingBridgeLike;
  readonly apiUrl: string;
  readonly pinActiveContext: () => PinnedAccountContext | null;
  readonly controlKeyStore: ControlKeyStore | null;
  readonly connection: DesktopOnboardingCommandPort;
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
  bridge,
  apiUrl,
  pinActiveContext,
  controlKeyStore,
  connection,
  onRefreshDirectory,
  onSetupComplete,
}: LocalHostSetupDialogProps) {
  const [hostLabel, setHostLabel] = useState("This Mac");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openingRef = useRef(0);

  useEffect(() => {
    if (!open) {
      openingRef.current += 1;
      setBusy(false);
      setError(null);
      return;
    }
    openingRef.current += 1;
    setError(null);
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
    setError(null);
    try {
      const setupRes = await bridge.setupLocalHost({
        context: claimOf(pinned),
        ...(hostLabel.trim() ? { label: hostLabel.trim() } : {}),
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

      const key = await ensureDesktopLocalControlKey({
        apiUrl,
        pinned,
        controlKeyStore,
        connection,
        label: "CommonSwarm Desktop",
      });
      if (openingRef.current !== token) return;
      if (!pinned.isCurrent()) {
        setError("Account changed during setup.");
        return;
      }

      const pairRes = await bridge.pairLocalHost({
        context: claimOf(pinned),
        expectedDeviceId: setupRes.data.deviceId,
        expectedDeviceGeneration: setupRes.data.deviceGeneration,
        expectedIdentityPubEd25519: setupRes.data.identityPubEd25519,
        keyId: key.keyId,
        publicKeyP256: key.publicKeyP256,
        label: key.label || "CommonSwarm Desktop",
        clientKind: "desktop",
      });
      if (openingRef.current !== token) return;
      if (!pinned.isCurrent()) {
        setError("Account changed during setup.");
        return;
      }
      if (!pairRes.ok) {
        setError(pairRes.error.message);
        return;
      }

      await pinVerifiedLocalHostIdentity({
        apiUrl,
        pinned,
        controlKeyStore,
        setup: setupRes.data,
        pair: pairRes.data,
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
      if (openingRef.current === token) setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next && !busy) onClose(); }}>
      <DialogPopup data-local-host-setup-dialog="">
        <DialogHeader>
          <DialogTitle>Set up this Mac</DialogTitle>
        </DialogHeader>

        <DialogPanel>
          {error ? (
            <p role="alert" data-slot="local-host-setup-error">
              {error}
            </p>
          ) : null}

          <div data-slot="local-host-setup-form">
            <label data-slot="local-host-setup-field">
              <span data-slot="local-host-setup-label">Host name</span>
              <Input
                value={hostLabel}
                maxLength={80}
                disabled={busy}
                data-local-host-label=""
                onChange={(e) => setHostLabel(e.target.value)}
              />
            </label>
          </div>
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
            {busy ? "Setting up…" : "Set up this Mac"}
          </Button>
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
