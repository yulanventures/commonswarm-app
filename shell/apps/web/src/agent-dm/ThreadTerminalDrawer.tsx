import { PlusIcon, SquareIcon, TerminalSquareIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import type {
  LocalExecutionPort,
  PinnedAccountContext,
} from "../../../../packages/contracts/src/index.ts";
import { getTerminalLabel } from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
import {
  Button,
  Input,
  MiddleTruncate,
  PanelTabCloseButton,
  RefreshIcon,
} from "../kit/index.ts";
import { sanitizeDisplayText } from "./model.ts";
import {
  MAX_TERMINAL_DRAWER_TABS,
  ThreadTerminalSessionController,
  canUseLocalThreadTerminal,
  type ThreadTerminalScope,
} from "./terminal-drawer-model.ts";

export {
  MAX_TERMINAL_DRAWER_TABS,
  MAX_TERMINAL_OUTPUT_CHARS,
  ThreadTerminalSessionController,
  appendBoundedTerminalOutput,
  canUseLocalThreadTerminal,
  pickNextTerminalTabId,
  type LocalTerminalEligibilityInput,
  type TerminalTabRecord,
  type ThreadTerminalScope,
  type ThreadTerminalSnapshot,
} from "./terminal-drawer-model.ts";

const TERMINAL_POLL_INTERVAL_MS = 1_500;

export interface ThreadTerminalDrawerProps {
  readonly open: boolean;
  readonly workspaceId: string;
  readonly threadId: string;
  readonly localHostDeviceId: string | null;
  readonly threadHostDeviceId: string | null;
  readonly cwd: string | null;
  readonly localExecution: LocalExecutionPort;
  readonly pinContext: () => PinnedAccountContext | null;
  readonly onClose: () => void;
}

/**
 * Embedded bottom terminal drawer for local Desktop execution inside `AgentThreadView`.
 *
 * Delegates session ownership, fail-closed host-device matching, scope-change/unmount
 * `closeTerminal` cleanup, and entry-time pinned queued writes to `ThreadTerminalSessionController`.
 */
export function ThreadTerminalDrawer({
  open,
  workspaceId,
  threadId,
  localHostDeviceId,
  threadHostDeviceId,
  cwd,
  localExecution,
  pinContext,
  onClose,
}: ThreadTerminalDrawerProps) {
  const [inputText, setInputText] = useState("");
  const outputEndRef = useRef<HTMLPreElement | null>(null);
  const pinContextRef = useRef(pinContext);
  pinContextRef.current = pinContext;

  const eligible = canUseLocalThreadTerminal({
    supportsTerminal: localExecution.getCapabilities().supportsTerminal,
    workspaceId,
    localHostDeviceId,
    threadHostDeviceId,
  });

  const scope = useMemo<ThreadTerminalScope>(
    () => ({
      workspaceId,
      threadId,
      localHostDeviceId,
      threadHostDeviceId,
    }),
    [workspaceId, threadId, localHostDeviceId, threadHostDeviceId],
  );

  const controller = useMemo(
    () =>
      new ThreadTerminalSessionController(
        localExecution,
        () => pinContextRef.current(),
        scope,
        sanitizeDisplayText,
      ),
    // Recreate controller only when localExecution port instance changes; scope transitions
    // run through `controller.updateScope(scope)` so previous sessions are explicitly closed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [localExecution],
  );

  // Explicitly close every opened backend session on unmount.
  useEffect(() => {
    return () => {
      void controller.dispose();
    };
  }, [controller]);

  // Explicitly close every opened backend session and drop queued writes on any scope change.
  useEffect(() => {
    setInputText("");
    void controller.updateScope(scope);
  }, [controller, scope]);

  const snap = useSyncExternalStore(controller.subscribe, controller.getSnapshot);
  const activeTab = snap.tabs.find((t) => t.tabId === snap.activeTabId) ?? snap.tabs[0] ?? null;

  // Poll the active open terminal session while the drawer is open and eligible.
  useEffect(() => {
    if (!open || !eligible || !activeTab || activeTab.session.closed) return;
    const timer = setInterval(() => {
      void controller.pollTab(activeTab.tabId);
    }, TERMINAL_POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [open, eligible, activeTab, controller]);

  useEffect(() => {
    if (outputEndRef.current) {
      outputEndRef.current.scrollTop = outputEndRef.current.scrollHeight;
    }
  }, [activeTab?.output]);

  if (!open || !eligible) return null;

  return (
    <section
      data-slot="agent-terminal-drawer"
      aria-label="Thread terminal"
      className="flex h-56 min-h-44 shrink-0 flex-col border-t border-border/70 bg-background"
    >
      <header className="flex h-9 shrink-0 items-center justify-between gap-2 border-b border-border/60 px-2">
        <div className="flex min-w-0 items-center gap-1 overflow-x-auto">
          <TerminalSquareIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          {snap.tabs.length === 0 ? (
            <span className="text-xs font-medium text-muted-foreground">Terminal</span>
          ) : (
            snap.tabs.map((tab) => {
              const isSelected = tab.tabId === activeTab?.tabId;
              const label = getTerminalLabel(tab.tabId);
              return (
                <div
                  key={tab.tabId}
                  className={
                    isSelected
                      ? "group/tab flex items-center gap-1 rounded bg-accent px-1.5 py-0.5 text-xs font-medium"
                      : "group/tab flex items-center gap-1 rounded px-1.5 py-0.5 text-xs text-muted-foreground hover:bg-accent/50"
                  }
                >
                  <button
                    type="button"
                    aria-pressed={isSelected}
                    onClick={() => controller.setActiveTab(tab.tabId)}
                  >
                    {label}
                  </button>
                  <PanelTabCloseButton
                    label={`Close ${label}`}
                    onClick={() => void controller.closeTab(tab.tabId)}
                  >
                    <TerminalSquareIcon className="size-3" aria-hidden="true" />
                  </PanelTabCloseButton>
                </div>
              );
            })
          )}
          <Button
            iconOnly
            size="xs"
            tone="quiet"
            type="button"
            disabled={snap.busy || !cwd?.trim() || snap.tabs.length >= MAX_TERMINAL_DRAWER_TABS}
            aria-label="New terminal"
            onClick={() => void controller.openTab(cwd)}
          >
            <PlusIcon className="size-3.5" aria-hidden="true" />
          </Button>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          {cwd ? (
            <MiddleTruncate value={cwd} className="hidden max-w-48 font-mono text-[11px] text-muted-foreground sm:block" />
          ) : null}
          {activeTab && !activeTab.session.closed ? (
            <>
              <Button
                iconOnly
                size="xs"
                tone="quiet"
                type="button"
                aria-label="Refresh terminal output"
                onClick={() => void controller.pollTab(activeTab.tabId)}
              >
                <RefreshIcon refreshing={snap.polling} className="size-3.5" />
              </Button>
              <Button
                iconOnly
                size="xs"
                tone="quiet"
                type="button"
                aria-label="Send interrupt (Ctrl+C)"
                onClick={() => void controller.sendData("\u0003", activeTab.tabId)}
              >
                <SquareIcon className="size-3" aria-hidden="true" />
              </Button>
            </>
          ) : null}
          <Button
            iconOnly
            size="xs"
            tone="quiet"
            type="button"
            aria-label="Hide terminal drawer"
            onClick={onClose}
          >
            <TerminalSquareIcon className="size-3.5" aria-hidden="true" />
          </Button>
        </div>
      </header>

      {snap.error ? (
        <p role="alert" className="border-b border-border/60 px-2.5 py-1 text-xs text-destructive">
          {snap.error}
        </p>
      ) : null}

      {activeTab ? (
        <>
          <pre
            ref={outputEndRef}
            data-slot="agent-terminal-output"
            className="min-h-0 flex-1 overflow-auto px-2.5 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap"
          >
            {activeTab.output || (activeTab.session.closed ? "Terminal exited." : "Ready.")}
          </pre>
          {!activeTab.session.closed ? (
            <form
              className="flex shrink-0 items-center gap-1.5 border-t border-border/60 px-2 py-1.5"
              onSubmit={(event) => {
                event.preventDefault();
                const value = inputText;
                if (!value) return;
                setInputText("");
                void controller.sendData(value.endsWith("\n") ? value : `${value}\n`, activeTab.tabId);
              }}
            >
              <Input
                aria-label="Terminal command"
                placeholder="Run command…"
                value={inputText}
                onChange={(event) => setInputText(event.currentTarget.value)}
              />
              <Button size="xs" tone="secondary" type="submit" disabled={!inputText}>
                Send
              </Button>
            </form>
          ) : null}
        </>
      ) : (
        <div className="flex min-h-0 flex-1 items-center justify-center gap-2 px-3 text-xs text-muted-foreground">
          {cwd?.trim() ? (
            <Button size="xs" tone="secondary" type="button" disabled={snap.busy} onClick={() => void controller.openTab(cwd)}>
              Open terminal
            </Button>
          ) : (
            <span>No local project directory available for this thread.</span>
          )}
        </div>
      )}
    </section>
  );
}
