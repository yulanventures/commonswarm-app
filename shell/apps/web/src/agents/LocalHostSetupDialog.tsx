import { CheckIcon } from "lucide-react";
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
  selectDefaultInstalledProvider,
  type DesktopLocalHostStatusSnapshot,
  type DesktopOnboardingBridgeLike,
  type DesktopOnboardingCommandPort,
  type DetectedLocalProviderInfo,
  type LaunchNativeAgentResult,
} from "./desktop-onboarding.ts";

export interface LocalHostSetupDialogProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly bridge: DesktopOnboardingBridgeLike;
  readonly status: DesktopLocalHostStatusSnapshot | null;
  readonly apiUrl: string;
  readonly workspaceId: string | null;
  readonly pinActiveContext: () => PinnedAccountContext | null;
  readonly controlKeyStore: ControlKeyStore | null;
  readonly connection: DesktopOnboardingCommandPort;
  readonly onRefreshDirectory: () => Promise<void>;
  readonly onAgentLaunched: (result: LaunchNativeAgentResult) => Promise<void> | void;
}

function claimOf(pinned: PinnedAccountContext): DesktopAuthoritativeClaim {
  return {
    loginId: pinned.loginId,
    workspaceId: pinned.workspaceId,
    viewGeneration: pinned.viewGeneration,
  };
}

type Step = "setup" | "agent";

export function LocalHostSetupDialog({
  open,
  onClose,
  bridge,
  status,
  apiUrl,
  workspaceId,
  pinActiveContext,
  controlKeyStore,
  connection,
  onRefreshDirectory,
  onAgentLaunched,
}: LocalHostSetupDialogProps) {
  const hostAlreadyRunning = status?.state === "running";
  const [step, setStep] = useState<Step>(hostAlreadyRunning ? "agent" : "setup");
  const [hostLabel, setHostLabel] = useState("This Mac");
  const [providers, setProviders] = useState<readonly DetectedLocalProviderInfo[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<string>("");
  const [agentName, setAgentName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openingRef = useRef(0);
  const pendingLaunchRef = useRef<{
    readonly operationId: string;
    readonly targetKey: string;
  } | null>(null);

  useEffect(() => {
    if (!open) {
      openingRef.current += 1;
      pendingLaunchRef.current = null;
      setBusy(false);
      setError(null);
      return;
    }
    const token = ++openingRef.current;
    setStep(status?.state === "running" ? "agent" : "setup");
    setError(null);
    void bridge.detectLocalProviders().then((res) => {
      if (openingRef.current !== token) return;
      if (res.ok) {
        setProviders(res.data.providers);
        setSelectedProvider((prev) => prev || selectDefaultInstalledProvider(res.data.providers) || "");
      }
    });
  }, [open, bridge, status?.state]);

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

      setStep("agent");
    } catch (err) {
      if (openingRef.current !== token) return;
      setError(err instanceof Error ? err.message : "Local setup failed.");
    } finally {
      if (openingRef.current === token) setBusy(false);
    }
  };

  const handleLaunchAgent = async () => {
    if (busy) return;
    const pinned = pinActiveContext();
    const trimmedName = agentName.trim();
    if (!pinned || !workspaceId || !pinned.isCurrent(workspaceId)) {
      setError("Select a workspace first.");
      return;
    }
    if (!trimmedName) {
      setError("Enter an agent name.");
      return;
    }
    if (!selectedProvider) {
      setError("Install a local CLI to launch an agent.");
      return;
    }
    const targetKey = `${pinned.userId}:${workspaceId}:${trimmedName}:${selectedProvider}`;
    const operationId =
      pendingLaunchRef.current?.targetKey === targetKey
        ? pendingLaunchRef.current.operationId
        : crypto.randomUUID();
    pendingLaunchRef.current = { operationId, targetKey };

    const token = openingRef.current;
    setBusy(true);
    setError(null);
    try {
      const res = await bridge.launchNativeAgent({
        context: claimOf(pinned),
        operationId,
        workspaceId,
        name: trimmedName,
        provider: selectedProvider,
      });
      if (openingRef.current !== token || !pinned.isCurrent(workspaceId)) return;
      if (!res.ok) {
        setError(res.error.message);
        return;
      }
      pendingLaunchRef.current = null;
      await onAgentLaunched(res.data);
      if (openingRef.current !== token) return;
      setAgentName("");
      onClose();
    } catch (err) {
      if (openingRef.current !== token) return;
      setError(err instanceof Error ? err.message : "Could not launch agent.");
    } finally {
      if (openingRef.current === token) setBusy(false);
    }
  };

  const installedCount = providers.filter((p) => p.installed).length;

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next && !busy) onClose(); }}>
      <DialogPopup data-local-host-setup-dialog="">
        <DialogHeader>
          <DialogTitle>
            {step === "setup" ? "Set up this Mac" : "Launch local agent"}
          </DialogTitle>
        </DialogHeader>

        <DialogPanel>
          {error ? (
            <p role="alert" data-slot="local-host-setup-error">
              {error}
            </p>
          ) : null}

          {step === "setup" ? (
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
          ) : (
            <div data-slot="local-host-setup-form">
              <label data-slot="local-host-setup-field">
                <span data-slot="local-host-setup-label">Name</span>
                <Input
                  value={agentName}
                  maxLength={80}
                  placeholder="Builder"
                  disabled={busy}
                  data-local-agent-name=""
                  onChange={(e) => setAgentName(e.target.value)}
                />
              </label>

              <div data-slot="local-host-setup-field">
                <span data-slot="local-host-setup-label">CLI</span>
                <div data-slot="local-provider-grid" role="radiogroup" aria-label="Local CLI">
                  {providers.map((provider) => {
                    const selected = selectedProvider === provider.engineProvider;
                    return (
                      <button
                        key={provider.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        disabled={busy || !provider.installed}
                        data-slot="local-provider-option"
                        data-provider-id={provider.id}
                        data-installed={provider.installed ? "true" : "false"}
                        data-selected={selected ? "true" : "false"}
                        onClick={() => setSelectedProvider(provider.engineProvider)}
                      >
                        <span>{provider.label}</span>
                        {selected ? <CheckIcon className="size-3.5" aria-hidden="true" /> : null}
                      </button>
                    );
                  })}
                </div>
                {providers.length > 0 && installedCount === 0 ? (
                  <p data-slot="local-host-setup-empty">No supported CLI found in PATH.</p>
                ) : null}
              </div>
            </div>
          )}
        </DialogPanel>

        <DialogFooter>
          {step === "setup" ? (
            <>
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
            </>
          ) : (
            <>
              <Button tone="quiet" size="sm" disabled={busy} onClick={onClose}>
                Skip
              </Button>
              <Button
                tone="primary"
                size="sm"
                disabled={busy || !agentName.trim() || !selectedProvider}
                data-local-agent-launch=""
                onClick={() => void handleLaunchAgent()}
              >
                {busy ? "Launching…" : "Create & Launch"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
