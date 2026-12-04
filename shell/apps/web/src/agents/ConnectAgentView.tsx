import { ArrowLeftIcon } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import {
  AGENT_CONNECTOR_ADDRESS,
  COPY_BLOCKED_NOTE,
  JOIN_CHECK_FAILING,
  JOIN_WATCH_EVERY_MS,
  JOIN_WATCH_FOR_MS,
  WORKSPACE_CHOICE_LEAD,
  agentJoinedSentence,
  hostCanJoin,
  hostJoinSentence,
  hostNotes,
  hostStatusLabel,
  joinWaitingLine,
  openDestination,
  stepLinkOpensEverywhere,
  stepPieces,
  takenAgentName,
  takenNameNote,
  type AgentConnectQuestion,
  type AgentHostEntry,
  type AgentHostStep,
} from "../../../../packages/runtime/src/index.ts";
import { Button, Collapsible, CollapsiblePanel, CollapsibleTrigger, DialogFooter, DialogHeader, DialogPanel, DialogTitle, Field } from "../kit/index.ts";
import { EXTERNAL_LINK_REL, EXTERNAL_LINK_TARGET, handleExternalLinkClick } from "../shell/external-link.ts";

export interface ConnectAgentViewProps {
  readonly host: AgentHostEntry;
  readonly workspaceName: string | null;
  readonly email: string | null;
  /** The names of the agents here, for saying a typed name is taken. The server decides. */
  readonly agentNames: readonly string[];
  /** This shell opens app links (`cursor://…`). The desktop shell does not; there they are copied. */
  readonly opensAppLinks: boolean;
  /** Begin a watch for the join, bound to the account and workspace open at that moment. */
  readonly onBeginConnect: () => AgentConnectQuestion;
  /** An agent joined: read the workspace's agents again. */
  readonly onJoined: () => Promise<void>;
  /** Back to the list of apps. */
  readonly onBack: () => void;
  readonly onDone: () => void;
}

/** A value with its Copy button. "Copied" is said only after the clipboard took it. */
function Copyable({ value, label, children, onBlocked }: { readonly value: string; readonly label: string; readonly children: ReactNode; readonly onBlocked: () => void }) {
  const [said, setSaid] = useState<"Copy" | "Copied" | "Selected">("Copy");
  const text = useRef<HTMLDivElement | null>(null);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const copy = async () => {
    const copied = await copyTextToClipboard(value);
    if (!copied) {
      // The clipboard refused. The text is selected so the keyboard can copy it.
      const node = text.current;
      if (node) {
        const range = document.createRange();
        range.selectNodeContents(node);
        const selection = window.getSelection();
        selection?.removeAllRanges();
        selection?.addRange(range);
      }
      onBlocked();
    }
    setSaid(copied ? "Copied" : "Selected");
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setSaid("Copy"), 1600);
  };
  return (
    <div data-slot="connect-copyable">
      <div data-slot="connect-value" ref={text}>
        {children}
      </div>
      <Button tone="secondary" size="sm" aria-label={label} data-copy-state={said} onClick={() => void copy()}>
        {said}
      </Button>
    </div>
  );
}

function Steps({ steps, workspaceName, email, opensAppLinks, onBlocked }: { readonly steps: readonly AgentHostStep[]; readonly workspaceName: string | null; readonly email: string | null; readonly opensAppLinks: boolean; readonly onBlocked: () => void }) {
  return (
    <ol data-slot="connect-steps">
      {steps.map((step, index) => (
        <li key={index} data-slot="connect-step">
          <p>
            {stepPieces(step.text).map((piece, at) =>
              piece.kind === "workspace" ? <strong key={at}>{workspaceName?.trim() || "this workspace"}</strong> : piece.kind === "email" ? <span key={at}>{email?.trim() || "your account"}</span> : piece.value,
            )}
          </p>
          {step.address ? (
            <Copyable value={AGENT_CONNECTOR_ADDRESS} label="Copy the connector address" onBlocked={onBlocked}>
              <code>{AGENT_CONNECTOR_ADDRESS}</code>
            </Copyable>
          ) : null}
          {step.code ? (
            <Copyable value={step.code} label="Copy the command" onBlocked={onBlocked}>
              <pre>{step.code}</pre>
            </Copyable>
          ) : null}
          {step.say ? (
            <Copyable value={step.say} label="Copy the request" onBlocked={onBlocked}>
              <p>{step.say}</p>
            </Copyable>
          ) : null}
          {step.link ? (
            stepLinkOpensEverywhere(step) ? (
              <p data-slot="connect-open">
                <a
                  href={step.link.href}
                  target={EXTERNAL_LINK_TARGET}
                  rel={EXTERNAL_LINK_REL}
                  data-slot="connect-link"
                  onClick={(event) => handleExternalLinkClick(event, step.link?.href)}
                >
                  {step.link.label}
                </a>
                <span data-slot="connect-destination">{openDestination(step.link.href)}</span>
              </p>
            ) : opensAppLinks ? (
              <p data-slot="connect-open">
                <a href={step.link.href} rel="noopener noreferrer" data-slot="connect-link" data-app-link="">
                  {step.link.label}
                </a>
              </p>
            ) : (
              // This shell opens https addresses only. The link is text to copy and open where the app is.
              <Copyable value={step.link.href} label="Copy the link" onBlocked={onBlocked}>
                <code data-app-link="">{step.link.href}</code>
              </Copyable>
            )
          ) : null}
        </li>
      ))}
    </ol>
  );
}

/**
 * One app: the sentence to paste, how to set the app up, and the wait for the agent to join
 * (docs/slices/slice-3.md, part 4). Nothing is sent from here.
 */
export function ConnectAgentView({ host, workspaceName, email, agentNames, opensAppLinks, onBeginConnect, onJoined, onBack, onDone }: ConnectAgentViewProps) {
  const canJoin = hostCanJoin(host);
  const [name, setName] = useState("");
  const nameNow = useRef("");
  nameNow.current = name;
  const [blocked, setBlocked] = useState(false);
  /** `starting`: the agents here are being read. `failed`: they could not be, so nothing is watched. `over`: fifteen minutes passed. */
  const [watch, setWatch] = useState<"starting" | "watching" | "failed" | "over">("starting");
  const [waited, setWaited] = useState(0);
  const [joined, setJoined] = useState<AgentSeatRecord | null>(null);
  /** The watch's last read failed. That is not "nobody joined", and the line says so until a read answers. */
  const [failing, setFailing] = useState(false);
  const bound = useRef<AgentConnectQuestion | null>(null);
  /** The view's heading. It takes focus when the view opens and when it becomes the joined statement: the control that was focused is gone by then. */
  const heading = useRef<HTMLHeadingElement | null>(null);
  useEffect(() => {
    heading.current?.focus();
  }, [joined !== null]); // eslint-disable-line react-hooks/exhaustive-deps
  /** Each start of the watch has its own number; an answer for an earlier one is dropped. */
  const run = useRef(0);

  const start = (fresh: boolean) => {
    const mine = (run.current += 1);
    setWaited(0);
    setFailing(false);
    if (fresh || !bound.current) {
      // What is here now is read through the watch itself. If that fails, nothing is watched.
      const question = onBeginConnect();
      bound.current = question;
      setWatch("starting");
      question.begin().then(
        () => run.current === mine && setWatch("watching"),
        () => run.current === mine && setWatch("failed"),
      );
      return;
    }
    setWatch("watching");
  };

  useEffect(() => {
    if (canJoin) start(true);
    return () => {
      // Closed, or back to the list: this watch reads nothing more and its answers are dropped.
      run.current += 1;
      bound.current = null;
    };
    // One watch per opening of an app.
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (watch !== "watching" || joined) return;
    const mine = run.current;
    const began = Date.now() - waited;
    let asking = false;
    const timer = window.setInterval(() => {
      const question = bound.current;
      if (run.current !== mine || !question) return;
      const elapsed = Date.now() - began;
      setWaited(elapsed);
      if (elapsed > JOIN_WATCH_FOR_MS) return setWatch("over");
      // A hidden tab reads nothing; nor does a watch whose account or workspace is no longer open.
      if (document.visibilityState !== "visible" || !question.isCurrent() || asking) return;
      asking = true;
      question.joined(nameNow.current).then(
        (agent) => {
          asking = false;
          if (run.current !== mine) return;
          setFailing(false);
          if (!agent) return;
          // Once it is set, this effect ends and with it the timer: nothing is read after a match.
          setJoined(agent);
          void onJoined().catch(() => {});
        },
        () => {
          // Not known this time. That is not "nobody joined": the line says it cannot check, and
          // the next read asks again.
          asking = false;
          if (run.current === mine) setFailing(true);
        },
      );
    }, JOIN_WATCH_EVERY_MS);
    return () => window.clearInterval(timer);
    // `waited` is read once, when the watch resumes.
  }, [watch, joined]); // eslint-disable-line react-hooks/exhaustive-deps

  if (joined) {
    // The one thing to say is the title. The agent is in the list behind.
    return (
      <>
        <DialogHeader>
          <DialogTitle ref={heading} tabIndex={-1} data-connect-joined="">
            {agentJoinedSentence(joined.name, workspaceName?.trim() || "this workspace")}
          </DialogTitle>
        </DialogHeader>
        <DialogFooter variant="bare">
          <Button tone="quiet" onClick={onBack}>
            Add another
          </Button>
          <Button tone="secondary" onClick={onDone}>
            Done
          </Button>
        </DialogFooter>
      </>
    );
  }

  const taken = takenAgentName(name, agentNames);
  // The copied sentence never carries the workspace's name: a model in another app reads it.
  const sentence = hostJoinSentence(host, name);
  const notes = hostNotes(host);
  const onBlocked = () => setBlocked(true);
  const stepsProps = { workspaceName, email, opensAppLinks, onBlocked };
  const status = hostStatusLabel(host);
  return (
    <>
      <DialogHeader>
        {/* The way back and the status stand beside the title, not inside it: the dialog is named by its title alone. */}
        <div data-slot="connect-head">
          <Button tone="quiet" size="sm" aria-label="Back to the list" data-connect-back="" onClick={onBack}>
            <ArrowLeftIcon aria-hidden="true" />
          </Button>
          <DialogTitle ref={heading} tabIndex={-1} data-connect-title="">
            Connect {host.name}
          </DialogTitle>
          {status ? <span data-slot="connect-status">{status}</span> : null}
        </div>
      </DialogHeader>
      <DialogPanel scrollFade={false}>
        <div data-slot="connect-body" data-connect-host={host.id} data-connect-watch={canJoin ? watch : "none"}>
          {canJoin ? (
            <>
              <Field label="Name (optional)" value={name} maxLength={80} autoComplete="off" spellCheck={false} error={taken ? takenNameNote(taken, workspaceName) : null} onChange={(event) => setName(event.target.value)} />
              <Copyable value={sentence} label="Copy the sentence" onBlocked={onBlocked}>
                <p data-slot="connect-sentence">{sentence}</p>
              </Copyable>
              {/* Which workspace to choose on the approval page. Shown here, never copied. */}
              <p data-slot="connect-choose">
                {WORKSPACE_CHOICE_LEAD} <strong>{workspaceName?.trim() || "the one open here"}</strong>.
              </p>
              {host.open ? (
                <p data-slot="connect-open">
                  <a
                    href={host.open.href}
                    target={EXTERNAL_LINK_TARGET}
                    rel={EXTERNAL_LINK_REL}
                    data-slot="connect-link"
                    onClick={(event) => handleExternalLinkClick(event, host.open?.href)}
                  >
                    {host.open.label}
                  </a>
                  <span data-slot="connect-destination">{openDestination(host.open.href)}</span>
                </p>
              ) : null}
              <Collapsible>
                <CollapsibleTrigger data-opens="setup">Set up {host.name}</CollapsibleTrigger>
                <CollapsiblePanel>
                  <Steps steps={host.steps} {...stepsProps} />
                  {notes.length > 0 ? (
                    <ul data-slot="connect-notes">
                      {notes.map((note) => (
                        <li key={note}>{note}</li>
                      ))}
                    </ul>
                  ) : null}
                </CollapsiblePanel>
              </Collapsible>
            </>
          ) : (
            <>
              <Steps steps={host.steps} {...stepsProps} />
              {host.testing ? (
                <Collapsible>
                  <CollapsibleTrigger data-opens="setup">{host.testing.heading}</CollapsibleTrigger>
                  <CollapsiblePanel>
                    <Steps steps={host.testing.steps} {...stepsProps} />
                  </CollapsiblePanel>
                </Collapsible>
              ) : null}
              {notes.length > 0 ? (
                <ul data-slot="connect-notes">
                  {notes.map((note) => (
                    <li key={note}>{note}</li>
                  ))}
                </ul>
              ) : null}
            </>
          )}
          {blocked ? (
            <p data-slot="connect-blocked" role="status">
              {COPY_BLOCKED_NOTE}
            </p>
          ) : null}
          {canJoin ? (
            <p data-slot="connect-waiting" role="status" data-failed={watch === "failed" ? "" : undefined}>
              {watch === "watching" ? (
                failing ? (
                  JOIN_CHECK_FAILING
                ) : (
                  <>
                    <span data-slot="connect-pulse" aria-hidden="true" />
                    {joinWaitingLine(name, workspaceName, waited)}
                  </>
                )
              ) : watch === "failed" ? (
                <>
                  Could not watch for it
                  <Button tone="secondary" size="sm" onClick={() => start(true)}>
                    Try again
                  </Button>
                </>
              ) : watch === "over" ? (
                <>
                  Stopped watching
                  <Button tone="secondary" size="sm" onClick={() => start(false)}>
                    Watch again
                  </Button>
                </>
              ) : null}
            </p>
          ) : null}
        </div>
      </DialogPanel>
      <DialogFooter variant="bare">
        <Button tone="quiet" onClick={onDone}>
          Done
        </Button>
      </DialogFooter>
    </>
  );
}
