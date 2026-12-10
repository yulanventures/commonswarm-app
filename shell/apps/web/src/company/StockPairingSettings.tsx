import { useState, type FormEvent } from "react";
import { stockRecord } from "../../../../packages/contracts/src/stock-scope.ts";
import { fetchOwnerHostDirectoryResult } from "../../../../packages/session-client/src/host-directory.ts";
import { formatHostPairCommand } from "../../../../packages/session-client/src/owner-pairing.ts";
import type { DesktopOnboardingBridgeLike } from "../agents/desktop-onboarding.ts";
import { Button, Input, Textarea } from "../kit/index.ts";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

export function StockPairingSettings({
  desktop,
  open,
  onOpenChange,
  onPaired,
}: {
  readonly desktop: boolean;
  readonly open?: boolean;
  readonly onOpenChange?: (next: boolean) => void;
  readonly onPaired?: () => void;
}) {
  const { runtime } = useCompanyWorkspace();
  const scopeKey = useCompanyContextScopeKey();
  const [formState, setFormState] = useState<{
    readonly scopeKey: string;
    readonly challenge: string;
    readonly hostSas: string;
    readonly approval?: Awaited<ReturnType<NonNullable<typeof runtime.stockPairing>["pair"]>>;
    readonly failed: boolean;
  }>({ scopeKey, challenge: "", hostSas: "", failed: false });
  const [pending, setPending] = useState(false);

  const scoped = formState.scopeKey === scopeKey
    ? formState
    : { scopeKey, challenge: "", hostSas: "", approval: undefined, failed: false };

  const updateForm = (
    patch: Partial<{
      readonly challenge: string;
      readonly hostSas: string;
      readonly approval: Awaited<ReturnType<NonNullable<typeof runtime.stockPairing>["pair"]>> | undefined;
      readonly failed: boolean;
    }>,
  ) => {
    setFormState((prev) => {
      const base = prev.scopeKey === scopeKey
        ? prev
        : { scopeKey, challenge: "", hostSas: "", approval: undefined, failed: false };
      return { ...base, ...patch, scopeKey };
    });
  };

  const pair = async (event: FormEvent) => {
    event.preventDefault();
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || !runtime.stockPairing || pending) return;
    setPending(true);
    updateForm({ failed: false, approval: undefined });
    try {
      const packet = JSON.parse(scoped.challenge);
      if (typeof packet?.challenge !== "string" || typeof packet.attestation?.device_id !== "string") {
        throw new Error();
      }
      const result = await fetchOwnerHostDirectoryResult({
        apiUrl: runtime.config.apiUrl,
        anonKey: runtime.config.anonKey,
        pinned,
        getAccessToken: (context) => runtime.accounts.getValidAccessToken(context),
        readOwnerDirectoryRpc: (resource, context, signal) =>
          runtime.connection.read<Record<string, unknown>>(context, { resource }, signal),
      });
      const host =
        result.kind === "ok"
          ? result.directory.devices.find((row) => row.deviceId === packet.attestation.device_id)
          : undefined;
      if (!host) throw new Error();
      const response = await runtime.stockPairing.pair({
        pinned,
        host,
        hostSas: scoped.hostSas,
        attestationCarrier: packet.attestation,
        challenge: packet.challenge,
        clientKind: desktop ? "desktop" : "web",
      });
      if (!pinned.isCurrent(pinned.workspaceId)) return;
      updateForm({ approval: response, challenge: "", hostSas: "", failed: false });
      onPaired?.();
    } catch {
      if (pinned.isCurrent(pinned.workspaceId)) updateForm({ failed: true });
    } finally {
      setPending(false);
    }
  };

  return (
    <details
      data-slot="manual-remote-pairing"
      className="px-1 py-1"
      open={open}
      onToggle={
        onOpenChange
          ? (event) => {
              onOpenChange((event.currentTarget as HTMLDetailsElement).open);
            }
          : undefined
      }
    >
      <summary className="cursor-pointer select-none font-medium text-ink-muted text-xs hover:text-ink">
        Pair a remote host manually
      </summary>
      <div className="mt-2.5 rounded-xl border border-hairline bg-raised/60 p-4">
      <form className="flex max-w-xl flex-col gap-3" onSubmit={(event) => void pair(event)}>
        <p className="text-ink-muted text-xs">
          Run <code className="rounded bg-subtle px-1.5 py-0.5 font-mono text-ink">cswarm host pair --stock-challenge</code> on the host.
        </p>
        <label className="flex flex-col gap-1 text-ink-secondary text-xs">
          Host challenge
          <Textarea
            required
            maxLength={16000}
            rows={3}
            className="font-mono text-xs"
            value={scoped.challenge}
            onChange={(event) => updateForm({ challenge: event.target.value })}
          />
        </label>
        <label className="flex flex-col gap-1 text-ink-secondary text-xs">
          Host verification fingerprint
          <Input
            required
            maxLength={39}
            autoComplete="off"
            className="font-mono text-xs"
            value={scoped.hostSas}
            onChange={(event) => updateForm({ hostSas: event.target.value })}
          />
        </label>
        <div>
          <Button type="submit" tone="primary" size="sm" disabled={pending}>
            Verify host
          </Button>
        </div>
      </form>
      {scoped.failed && (
        <p role="alert" className="mt-3 text-needs-you-ink text-xs">
          Could not pair. Check the fingerprint and request a fresh challenge.
        </p>
      )}
      {scoped.approval && (
        <div className="mt-3 max-w-xl space-y-2">
          <label className="flex flex-col gap-1 text-ink-secondary text-xs">
            Client pairing proof
            <Textarea
              readOnly
              rows={3}
              className="font-mono text-xs"
              value={JSON.stringify(scoped.approval.proof)}
            />
          </label>
          <p className="text-ink-muted text-xs">
            Save the proof as <code className="font-mono text-ink">pairing.json</code> on the host and verify{" "}
            <code className="font-mono text-ink">{scoped.approval.sas}</code>.
          </p>
          <code className="block break-all rounded-control border border-hairline bg-ground px-2.5 py-2 font-mono text-ink-body text-xs">
            {formatHostPairCommand(scoped.approval.proof.key_id, scoped.approval.sas)} --stock-proof pairing.json
          </code>
        </div>
      )}
      </div>
    </details>
  );
}

export function LocalStockPairing({
  pair,
  identitySasFingerprint,
}: {
  readonly pair: NonNullable<DesktopOnboardingBridgeLike["pairStockClient"]>;
  readonly identitySasFingerprint?: string | null;
}) {
  const { runtime } = useCompanyWorkspace();
  const scopeKey = useCompanyContextScopeKey();
  const [state, setState] = useState<{
    readonly scopeKey: string;
    readonly challenge?: { readonly json: string; readonly sas: string };
    readonly proof: string;
    readonly sas: string;
    readonly notice?: string;
  }>({ scopeKey, proof: "", sas: "" });
  const [pending, setPending] = useState(false);

  const scoped = state.scopeKey === scopeKey ? state : { scopeKey, proof: "", sas: "" };
  const updateState = (
    patch: Partial<{
      readonly challenge: { readonly json: string; readonly sas: string } | undefined;
      readonly proof: string;
      readonly sas: string;
      readonly notice: string | undefined;
    }>,
  ) => {
    setState((prev) => {
      const base = prev.scopeKey === scopeKey ? prev : { scopeKey, proof: "", sas: "" };
      return { ...base, ...patch, scopeKey };
    });
  };

  const run = async (approve: boolean) => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || pending) return;
    const context = {
      loginId: pinned.loginId,
      workspaceId: pinned.workspaceId,
      viewGeneration: pinned.viewGeneration,
    };
    setPending(true);
    updateState({ notice: undefined });
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(context.workspaceId)) return;
      const result = await pair({
        context,
        ...(approve ? { proof: scoped.proof, sas: scoped.sas.trim().toLowerCase() } : {}),
      });
      if (!pinned.isCurrent(context.workspaceId)) return;
      if (!result.ok) throw new Error();
      if (approve) {
        updateState({ proof: "", sas: "", challenge: undefined, notice: "Client approved." });
      } else {
        const packet = stockRecord(result.data);
        if (typeof packet?.sas !== "string") throw new Error();
        updateState({ challenge: { json: JSON.stringify(packet), sas: packet.sas } });
      }
    } catch {
      if (pinned.isCurrent(context.workspaceId)) {
        updateState({ notice: "Could not pair the client. Check the fingerprints and try again." });
      }
    } finally {
      setPending(false);
    }
  };

  return (
    <details
      data-slot="manual-local-pairing"
      className="px-1 py-1"
    >
      <summary className="cursor-pointer select-none font-medium text-ink-muted text-xs hover:text-ink">
        Pair a client with this Mac
      </summary>
      <div className="mt-2.5 space-y-3 rounded-xl border border-hairline bg-raised/60 p-4">
        {identitySasFingerprint ? (
          <p className="text-ink-muted text-xs">
            Host verification fingerprint{" "}
            <code className="rounded bg-subtle px-1.5 py-0.5 font-mono text-ink">
              {identitySasFingerprint}
            </code>
          </p>
        ) : null}
        <Button type="button" tone="secondary" size="sm" disabled={pending} onClick={() => void run(false)}>
          Create host challenge
        </Button>
        {scoped.challenge && (
          <form
            className="flex max-w-xl flex-col gap-3"
            onSubmit={(event) => {
              event.preventDefault();
              void run(true);
            }}
          >
            <label className="flex flex-col gap-1 text-ink-secondary text-xs">
              Host challenge
              <Textarea readOnly rows={3} className="font-mono text-xs" value={scoped.challenge.json} />
            </label>
            <p className="text-ink-muted text-xs">
              Host verification fingerprint{" "}
              <code className="font-mono text-ink">{scoped.challenge.sas}</code>
            </p>
            <label className="flex flex-col gap-1 text-ink-secondary text-xs">
              Client pairing proof
              <Textarea
                required
                maxLength={16_384}
                rows={3}
                className="font-mono text-xs"
                value={scoped.proof}
                onChange={(event) => updateState({ proof: event.target.value })}
              />
            </label>
            <label className="flex flex-col gap-1 text-ink-secondary text-xs">
              Client fingerprint
              <Input
                required
                maxLength={39}
                className="font-mono text-xs"
                value={scoped.sas}
                onChange={(event) => updateState({ sas: event.target.value })}
              />
            </label>
            <div>
              <Button type="submit" tone="primary" size="sm" disabled={pending}>
                Approve client
              </Button>
            </div>
          </form>
        )}
        {scoped.notice && (
          <p role="status" className="text-ink-secondary text-xs">
            {scoped.notice}
          </p>
        )}
      </div>
    </details>
  );
}
