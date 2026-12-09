import { useState, type FormEvent } from "react";
import { stockRecord } from "../../../../packages/contracts/src/stock-scope.ts";
import { fetchOwnerHostDirectoryResult } from "../../../../packages/session-client/src/host-directory.ts";
import { formatHostPairCommand } from "../../../../packages/session-client/src/owner-pairing.ts";
import type { DesktopOnboardingBridgeLike } from "../agents/desktop-onboarding.ts";
import { useCompanyWorkspace } from "./workspace.tsx";

export function StockPairingSettings({ desktop }: { readonly desktop: boolean }) {
  const { runtime } = useCompanyWorkspace();
  const [challenge, setChallenge] = useState("");
  const [hostSas, setHostSas] = useState("");
  const [approval, setApproval] = useState<Awaited<ReturnType<NonNullable<typeof runtime.stockPairing>["pair"]>>>();
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const pair = async (event: FormEvent) => {
    event.preventDefault();
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || !runtime.stockPairing || pending) return;
    setPending(true);
    setFailed(false);
    setApproval(undefined);
    try {
      const packet = JSON.parse(challenge);
      if (typeof packet?.challenge !== "string" || typeof packet.attestation?.device_id !== "string") throw new Error();
      const result = await fetchOwnerHostDirectoryResult({
        apiUrl: runtime.config.apiUrl, anonKey: runtime.config.anonKey, pinned,
        getAccessToken: context => runtime.accounts.getValidAccessToken(context),
        readOwnerDirectoryRpc: (resource, context, signal) =>
          runtime.connection.read<Record<string, unknown>>(context, { resource }, signal),
      });
      const host = result.kind === "ok" ? result.directory.devices.find(row => row.deviceId === packet.attestation.device_id) : undefined;
      if (!host) throw new Error();
      const response = await runtime.stockPairing.pair({
        pinned, host, hostSas, attestationCarrier: packet.attestation, challenge: packet.challenge,
        clientKind: desktop ? "desktop" : "web",
      });
      if (!pinned.isCurrent(pinned.workspaceId)) return;
      setApproval(response);
      setChallenge("");
      setHostSas("");
    } catch {
      if (pinned.isCurrent(pinned.workspaceId)) setFailed(true);
    } finally {
      setPending(false);
    }
  };
  return (
    <details className="mt-4 space-y-3">
      <summary>Pair a remote host</summary>
      <form className="flex max-w-xl flex-col gap-2" onSubmit={pair}>
        <p>Run <code>cswarm host pair --stock-challenge</code> on the host.</p>
        <label className="flex flex-col gap-1">
          Host challenge
          <textarea required maxLength={16000} className="rounded border p-2" value={challenge}
            onChange={event => setChallenge(event.target.value)} />
        </label>
        <label className="flex flex-col gap-1">
          Host verification fingerprint
          <input required maxLength={39} autoComplete="off" className="rounded border p-2" value={hostSas}
            onChange={event => setHostSas(event.target.value)} />
        </label>
        <button type="submit" disabled={pending}>Verify host</button>
      </form>
      {failed && <p role="alert">Could not pair. Check the fingerprint and request a fresh challenge.</p>}
      {approval && (
        <div className="max-w-xl space-y-2">
          <label className="flex flex-col gap-1">
            Browser pairing proof
            <textarea className="rounded border p-2" readOnly value={JSON.stringify(approval.proof)} />
          </label>
          <p>Save the proof as <code>pairing.json</code> on the host. Verify the browser fingerprint <code>{approval.sas}</code> when approving.</p>
          <code className="break-all">{formatHostPairCommand(approval.proof.key_id, approval.sas)} --stock-proof pairing.json</code>
        </div>
      )}
    </details>
  );
}

export function LocalStockPairing({ pair }: { readonly pair: NonNullable<DesktopOnboardingBridgeLike["pairStockClient"]> }) {
  const { runtime } = useCompanyWorkspace();
  const [challenge, setChallenge] = useState<{ json: string; sas: string }>();
  const [proof, setProof] = useState("");
  const [sas, setSas] = useState("");
  const [notice, setNotice] = useState<string>();
  const [pending, setPending] = useState(false);
  const run = async (approve: boolean) => {
    const pinned = runtime.accounts.pinContext();
    if (!pinned?.workspaceId || pending) return;
    const context = { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration };
    setPending(true);
    setNotice(undefined);
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent(context.workspaceId)) return;
      const result = await pair({ context, ...(approve ? { proof, sas: sas.trim().toLowerCase() } : {}) });
      if (!pinned.isCurrent(context.workspaceId)) return;
      if (!result.ok) throw new Error();
      if (approve) {
        setProof("");
        setSas("");
        setChallenge(undefined);
        setNotice("Client approved.");
      } else {
        const packet = stockRecord(result.data);
        if (typeof packet?.sas !== "string") throw new Error();
        setChallenge({ json: JSON.stringify(packet), sas: packet.sas });
      }
    } catch {
      if (pinned.isCurrent(context.workspaceId)) setNotice("Could not pair the client. Check the fingerprints and try again.");
    } finally {
      setPending(false);
    }
  };
  return (
    <details className="mt-4 space-y-3">
      <summary>Pair a client with this Mac</summary>
      <button type="button" disabled={pending} onClick={() => void run(false)}>Create host challenge</button>
      {challenge && (
        <form className="flex max-w-xl flex-col gap-2" onSubmit={event => { event.preventDefault(); void run(true); }}>
          <label className="flex flex-col gap-1">Host challenge<textarea readOnly value={challenge.json} /></label>
          <p>Host verification fingerprint <code>{challenge.sas}</code></p>
          <label className="flex flex-col gap-1">Browser pairing proof<textarea required maxLength={16_384} value={proof}
            onChange={event => setProof(event.target.value)} /></label>
          <label className="flex flex-col gap-1">Browser fingerprint<input required maxLength={39} value={sas}
            onChange={event => setSas(event.target.value)} /></label>
          <button type="submit" disabled={pending}>Approve client</button>
        </form>
      )}
      {notice && <p role="status">{notice}</p>}
    </details>
  );
}
