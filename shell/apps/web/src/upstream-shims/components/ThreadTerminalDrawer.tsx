import { useAtomValue } from "@effect/atom-react";
import { terminalOutputText } from "@stock/client-runtime/state/terminal";
import {
  AuthTerminalOperateScope,
  type EnvironmentId,
  type ThreadId,
} from "@stock/contracts";
import { useEffect, useMemo, useRef, useState } from "react";
import type { TerminalContextSelection } from "~/lib/terminalContext";
import { useEnvironmentScope } from "~/state/session";
import { terminalEnvironment } from "~/state/terminal";
import { attachedTerminalSessionAtom } from "~/state/terminalSessions";
import { useAtomCommand } from "~/state/use-atom-command";

interface TerminalDrawerProps {
  readonly mode?: "drawer" | "panel";
  readonly visible?: boolean;
  readonly threadRef?: { readonly environmentId: EnvironmentId; readonly threadId: ThreadId };
  readonly threadId?: ThreadId;
  readonly cwd?: string;
  readonly worktreePath?: string | null;
  readonly runtimeEnv?: Record<string, string>;
  readonly height?: number;
  readonly composerHeight?: number;
  readonly terminalIds?: readonly string[];
  readonly activeTerminalId?: string;
  readonly terminalGroups?: readonly unknown[];
  readonly activeTerminalGroupId?: string;
  readonly terminalLabelsById?: ReadonlyMap<string, string>;
  readonly terminalLaunchLocationsById?: ReadonlyMap<string, unknown>;
  readonly keybindings?: readonly unknown[];
  readonly splitShortcutLabel?: string | undefined;
  readonly splitVerticalShortcutLabel?: string | undefined;
  readonly newShortcutLabel?: string | undefined;
  readonly closeShortcutLabel?: string | undefined;
  readonly onSplitTerminal?: () => void;
  readonly onSplitTerminalVertical?: () => void;
  readonly onNewTerminal?: () => void;
  readonly onActiveTerminalChange?: (terminalId: string) => void;
  readonly onCloseTerminal?: (terminalId: string) => void;
  readonly onHeightChange?: (height: number) => void;
  readonly onAddTerminalContext?: (selection: TerminalContextSelection) => void;
}

// Strip ANSI CSI/OSC control sequences so pure-React terminal output stays clean and CSP-safe.
function stripAnsi(raw: string): string {
  return raw
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "")
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "")
    .replace(/\u001b[@-_]/g, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "");
}

export default function ThreadTerminalDrawer(props: TerminalDrawerProps) {
  const environmentId = props.threadRef?.environmentId ?? null;
  const threadId = props.threadRef?.threadId ?? props.threadId ?? null;
  const terminalIds = props.terminalIds && props.terminalIds.length > 0 ? props.terminalIds : ["term-1"];
  const activeTerminalId = props.activeTerminalId && terminalIds.includes(props.activeTerminalId)
    ? props.activeTerminalId
    : terminalIds[0]!;
  const cwd = props.cwd ?? "";
  const visible = props.visible !== false;

  const canOperate = useEnvironmentScope(environmentId, AuthTerminalOperateScope);
  const writeTerminal = useAtomCommand(terminalEnvironment.write, "terminal write");
  const clearTerminal = useAtomCommand(terminalEnvironment.clear, "terminal clear");

  const attachInput = useMemo(() => {
    if (!visible || !threadId || !cwd) return null;
    return {
      threadId,
      terminalId: activeTerminalId,
      cwd,
      ...(props.worktreePath ? { worktreePath: props.worktreePath } : {}),
      ...(props.runtimeEnv && Object.keys(props.runtimeEnv).length > 0 ? { env: props.runtimeEnv } : {}),
      cols: 120,
      rows: 24,
      resume: true,
    };
  }, [visible, threadId, activeTerminalId, cwd, props.worktreePath, props.runtimeEnv]);

  const sessionAtom = useMemo(
    () => attachedTerminalSessionAtom(visible ? environmentId : null, attachInput),
    [visible, environmentId, attachInput],
  );
  const session = useAtomValue(sessionAtom);

  const [command, setCommand] = useState("");
  const [history, setHistory] = useState<readonly string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);
  const outputRef = useRef<HTMLPreElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const renderedOutput = useMemo(() => stripAnsi(terminalOutputText(session.output)), [session.output]);

  useEffect(() => {
    const el = outputRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [renderedOutput]);

  useEffect(() => {
    if (visible && canOperate) {
      inputRef.current?.focus();
    }
  }, [visible, activeTerminalId, canOperate]);

  const sendRaw = (data: string) => {
    if (!environmentId || !threadId || !canOperate) return;
    void writeTerminal({
      environmentId,
      input: { threadId, terminalId: activeTerminalId, data },
    });
  };

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!canOperate) return;
    const text = command;
    sendRaw(`${text}\n`);
    if (text.trim().length > 0) {
      setHistory((prev) => [text, ...prev.slice(0, 49)]);
    }
    setHistoryIdx(-1);
    setCommand("");
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowUp" && history.length > 0) {
      event.preventDefault();
      const next = Math.min(historyIdx + 1, history.length - 1);
      setHistoryIdx(next);
      setCommand(history[next] ?? "");
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      if (historyIdx <= 0) {
        setHistoryIdx(-1);
        setCommand("");
      } else {
        const next = historyIdx - 1;
        setHistoryIdx(next);
        setCommand(history[next] ?? "");
      }
    } else if (event.ctrlKey && event.key.toLowerCase() === "c") {
      event.preventDefault();
      sendRaw("\u0003");
    }
  };

  const handleClear = () => {
    if (!environmentId || !threadId || !canOperate) return;
    void clearTerminal({
      environmentId,
      input: { threadId, terminalId: activeTerminalId },
    });
  };

  const containerClass = props.mode === "panel"
    ? "flex h-full min-h-0 flex-col bg-background text-foreground"
    : "flex h-64 min-h-48 flex-col border-t border-border bg-background text-foreground";

  return (
    <section
      aria-label="Terminal"
      className={containerClass}
      data-slot="thread-terminal-drawer"
      data-terminal-status={session.status}
    >
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-1.5 text-xs">
        <div className="flex min-w-0 items-center gap-1.5 overflow-x-auto">
          {terminalIds.map((id) => {
            const label = props.terminalLabelsById?.get(id) ?? id;
            const active = id === activeTerminalId;
            return (
              <button
                key={id}
                type="button"
                onClick={() => props.onActiveTerminalChange?.(id)}
                className={
                  active
                    ? "rounded px-2 py-0.5 font-medium bg-accent text-accent-foreground"
                    : "rounded px-2 py-0.5 text-muted-foreground hover:bg-accent/50"
                }
              >
                {label}
              </button>
            );
          })}
          {props.onNewTerminal && canOperate ? (
            <button
              type="button"
              onClick={props.onNewTerminal}
              aria-label="New terminal"
              className="rounded px-1.5 py-0.5 text-muted-foreground hover:bg-accent/50"
            >
              +
            </button>
          ) : null}
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <span className="text-muted-foreground">{session.status}</span>
          {canOperate ? (
            <>
              <button
                type="button"
                onClick={() => sendRaw("\u0003")}
                className="rounded border border-border px-2 py-0.5 hover:bg-accent/50"
              >
                Ctrl+C
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="rounded border border-border px-2 py-0.5 hover:bg-accent/50"
              >
                Clear
              </button>
            </>
          ) : null}
          {props.onCloseTerminal ? (
            <button
              type="button"
              onClick={() => props.onCloseTerminal?.(activeTerminalId)}
              aria-label="Close terminal"
              className="rounded border border-border px-2 py-0.5 hover:bg-accent/50"
            >
              Close
            </button>
          ) : null}
        </div>
      </div>

      <pre
        ref={outputRef}
        data-slot="thread-terminal-output"
        className="flex-1 min-h-0 overflow-auto whitespace-pre-wrap break-words px-3 py-2 font-mono text-xs leading-5 text-foreground"
      >
        {session.error ? `Terminal error: ${session.error}` : (renderedOutput || (session.status === "running" ? "" : "Connecting..."))}
      </pre>

      {canOperate ? (
        <form
          onSubmit={handleSubmit}
          className="flex items-center gap-2 border-t border-border px-3 py-1.5"
        >
          <span className="font-mono text-xs text-muted-foreground">$</span>
          <input
            ref={inputRef}
            type="text"
            value={command}
            onChange={(event) => setCommand(event.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Run a shell command"
            aria-label="Terminal command input"
            data-slot="thread-terminal-input"
            className="flex-1 bg-transparent font-mono text-xs text-foreground outline-none placeholder:text-muted-foreground"
            autoComplete="off"
            spellCheck={false}
          />
          <button
            type="submit"
            className="rounded border border-border px-2 py-0.5 text-xs hover:bg-accent/50"
          >
            Run
          </button>
        </form>
      ) : null}
    </section>
  );
}
