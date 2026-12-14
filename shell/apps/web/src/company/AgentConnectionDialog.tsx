import { LaptopIcon, MonitorIcon } from "lucide-react";
import { useRef, useState } from "react";
import type { ShellAuthProvider } from "../../../../packages/contracts/src/index.ts";
import {
  localHostStartFailure, type DesktopLocalHostStatusSnapshot, type DesktopOnboardingBridgeLike,
} from "../agents/desktop-onboarding.ts";
import { resolveWebOAuthCallbackUrl } from "../bootstrap.ts";
import {
  Button, Dialog, DialogDescription, DialogFooter, DialogHeader, DialogPanel, DialogPopup, DialogTitle,
} from "../kit/index.ts";
import { GitHubMark, GoogleMark } from "../shell/marks.tsx";
import { formatOwnerDirectoryScopeKey, type OwnerHostEntry } from "./host-directory-view.ts";
import { mapLocalOwnerActionError } from "./hosts-settings-model.ts";
import { useCompanyContextScopeKey, useCompanyWorkspace } from "./workspace.tsx";

export function verificationTitle(desktop: boolean) {
  return desktop ? "Verify this Mac" : "Verify this browser";
}

type ConnectionTarget = {
  readonly name: string;
  readonly selection: string;
  readonly host: OwnerHostEntry;
  readonly computerConnected: boolean;
  readonly retryThread?: () => Promise<void>;
  readonly localStatus: DesktopLocalHostStatusSnapshot | null;
  readonly bridge: DesktopOnboardingBridgeLike | null;
};

/** A directory entry proves that a thread exists. Only a live, admitted environment
 * can open it. The parent keeps the exact assignment while this dialog is open. */
export function AgentConnectionDialog({
  target, onClose, onRefresh, refreshing = false,
}: {
  /** Settings can verify the client independently of a particular agent. */
  readonly target?: ConnectionTarget;
  readonly onClose: () => void;
  readonly onRefresh: () => void;
  readonly refreshing?: boolean;
}) {
  const { runtime, state } = useCompanyWorkspace();
  const scope = useCompanyContextScopeKey();
  const [busy, setBusy] = useState<"verify" | "resume" | "retry" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [verified, setVerified] = useState(false);
  const working = useRef(false);
  const account = state.activeAccount;
  const host = target?.host;
  const local = host?.isLocalMac;
  const localStatus = local ? target?.localStatus : null;
  const hosting = localStatus?.hosting;
  const exactLocal = host && hosting?.ownedByThisAccount && hosting.hostProfile === "embedded" &&
    hosting.deviceId === host.deviceId && hosting.deviceGeneration === host.deviceGeneration &&
    !localStatus?.enrollmentRevoked;
  const paused = exactLocal && hosting.state === "stopped_by_owner";
  const startFailed = exactLocal && localStatus && localHostStartFailure(localStatus);
  const stopped = exactLocal && hosting.state === "stopped" &&
    (localStatus?.state === "idle" || localStatus?.state === "stopped");
  const canResume = Boolean(target?.bridge?.resumeHostingOnThisMac && (paused || startFailed || stopped));
  const verify = !host || (!local && host.presenceKind === "sign_in_required");
  const client = verificationTitle(Boolean(runtime.desktopAuth));
  const connected = target?.computerConnected;
  const offline = host && !host.online && !connected;
  const waitingForHost = local && (localStatus?.state === "starting" || localStatus?.state === "stopping");
  function connectionInstruction() {
    if (!host) return null;
    if (local) {
      if (paused) return "Hosting is paused on this Mac.";
      if (startFailed) return "CommonSwarm couldn’t start your agents on this Mac.";
      if (waitingForHost) return "This Mac is restarting its agent service.";
      return host.online ? "This Mac hasn’t connected to the thread yet." : "This Mac isn’t hosting agents right now.";
    }
    if (target?.retryThread) return error ? null : "This agent’s thread is unavailable.";
    if (offline) return `Open CommonSwarm on ${host.label} and keep that computer awake.`;
    if (verify) return null;
    if (host.presenceKind === "identity_pending") return `Waiting for CommonSwarm on ${host.label} to connect.`;
    return "Waiting for the agent to connect.";
  }
  const instruction = connectionInstruction();
  const actionLabel = canResume ? (paused ? "Resume hosting" : "Start agents on this Mac")
    : target?.retryThread ? "Try again" : "Check again";
  const pin = () => {
    const context = runtime.accounts.pinContext();
    return context?.workspaceId && context.isCurrent() &&
      formatOwnerDirectoryScopeKey(context.loginId, context.workspaceId, context.viewGeneration) === scope
      ? context : null;
  };

  const verifyClient = async (provider: ShellAuthProvider) => {
    const pinned = pin();
    if (!pinned || working.current) return;
    working.current = true;
    setBusy("verify");
    setError(null);
    try {
      if (!runtime.desktopAuth) {
        if (!runtime.accounts.sharedPersistenceAvailable) {
          setError("Allow site storage in this browser to keep your workspace open during verification.");
          return;
        }
        const { authorizeUrl } = runtime.accounts.beginOAuthSignIn({
          provider, purpose: "verify-account", callbackUrl: resolveWebOAuthCallbackUrl(),
          ...(target ? { verificationSelection: target.selection } : {}),
        });
        window.location.assign(authorizeUrl);
        return;
      }
      await runtime.desktopAuth.beginOAuthSignIn({ provider, purpose: "verify-account" });
      if (!pinned.isCurrent()) return;
      setVerified(true);
      // Retry account trust even if the person dismissed the dialog in the browser.
      // Navigation is owned solely by the still-open, scoped selection.
      onRefresh();
    } catch (err) {
      if (!pinned.isCurrent()) return;
      const mismatch = err instanceof Error && "code" in err && err.code === "identity_mismatch";
      setError(mismatch ? "That’s a different account. Choose the one shown here."
        : "Verification didn’t finish. Try again with the same account.");
    } finally {
      working.current = false;
      setBusy(null);
    }
  };

  const resume = async () => {
    const pinned = pin();
    if (!pinned || !target?.bridge?.resumeHostingOnThisMac || !canResume || working.current) return;
    working.current = true;
    setBusy("resume");
    setError(null);
    try {
      await runtime.desktopAuth?.waitForPendingSync();
      if (!pinned.isCurrent()) return;
      const context = { loginId: pinned.loginId, workspaceId: pinned.workspaceId, viewGeneration: pinned.viewGeneration };
      const result = await target.bridge.resumeHostingOnThisMac({ context });
      if (!pinned.isCurrent()) return;
      if (!result.ok) {
        setError(mapLocalOwnerActionError(result.error, "resume").message);
      } else if (result.data.state !== "running" || !result.data.ownedByThisAccount ||
        result.data.deviceId !== target.host.deviceId || result.data.deviceGeneration !== target.host.deviceGeneration) {
        setError("This Mac couldn’t start hosting agents.");
      }
      onRefresh();
    } catch {
      if (pinned.isCurrent()) setError("This Mac couldn’t start hosting agents. Try again.");
    } finally {
      working.current = false;
      setBusy(null);
    }
  };

  const retryThread = async () => {
    const pinned = pin();
    if (!pinned || working.current || !target?.retryThread) return;
    working.current = true;
    setBusy("retry");
    try {
      await target.retryThread();
    } catch {
      if (pinned.isCurrent()) setError("The thread still couldn’t connect.");
    } finally {
      working.current = false;
      setBusy(null);
    }
  };

  const Icon = local ? LaptopIcon : MonitorIcon;
  const identity = account?.email || account?.label;
  return (
    <Dialog open onOpenChange={(next) => { if (!next) onClose(); }}>
      <DialogPopup data-agent-connection="" className="sm:w-112">
        <DialogHeader>
          <DialogTitle className="break-words pe-6">{target ? `Open ${target.name}` : client}</DialogTitle>
          {host && (
            <DialogDescription className="flex min-w-0 items-center gap-2 text-ink-muted">
              <Icon aria-hidden="true" className="size-4 shrink-0" />
              <span className="truncate">{host.label}</span>
              <span aria-hidden="true">·</span>
              <span className="shrink-0">{local ? "This Mac" : connected ? "Online" : offline ? "Offline" : "Recently active"}</span>
            </DialogDescription>
          )}
        </DialogHeader>
        <DialogPanel className="space-y-4 text-sm text-ink-secondary">
          {instruction && <p>{instruction}</p>}
          {verify && (
            <div className={instruction ? "space-y-2 border-t border-hairline pt-4" : "space-y-2"}>
              {target && <h3 className="font-medium text-ink">{client}</h3>}
              <p className="break-words">You’re signed in{identity ? <> as <strong className="font-medium text-ink">{identity}</strong></> : null}. Confirm it’s you once to access your other computers.</p>
              {busy === "verify" ? <p role="status">Finish verification in your browser.</p> :
                verified ? <p role="status">{refreshing ? "Connecting…" : "Your account is verified. Access is still pending."}</p> :
                <div className="grid gap-2 pt-2 sm:grid-cols-2">
                  <Button block className="max-sm:min-h-touch" onClick={() => void verifyClient("google")}><GoogleMark />Verify with Google</Button>
                  <Button block className="max-sm:min-h-touch" onClick={() => void verifyClient("github")}><GitHubMark />Verify with GitHub</Button>
                </div>}
            </div>
          )}
          {error && <p className="text-danger-ink" role="alert">{error}</p>}
        </DialogPanel>
        {(!verify || (verified && !refreshing)) &&
          <DialogFooter>
            <Button tone="quiet" size="sm" className="max-sm:min-h-touch" onClick={onClose}>Close</Button>
            <Button tone="primary" size="sm" className="max-sm:min-h-touch" disabled={Boolean(busy || refreshing || waitingForHost)}
              onClick={() => {
                setError(null);
                if (canResume) void resume();
                else if (target?.retryThread) void retryThread();
                else onRefresh();
              }}>
              {busy === "resume" ? "Starting…" : busy === "retry" ? "Connecting…" : refreshing ? "Checking…" : actionLabel}
            </Button>
          </DialogFooter>}
      </DialogPopup>
    </Dialog>
  );
}
