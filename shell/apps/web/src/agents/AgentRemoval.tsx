import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import {
  removalCopy,
  removalNeedsRoster,
  settleRemoval,
  type AgentRemovalQuestion,
  type AgentRemovalScope,
} from "../../../../packages/runtime/src/index.ts";
import {
  Button,
  Dialog,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "../kit/index.ts";

/**
 * One opened removal question. It lives at the page, not in the row, so that a regrouping or a
 * re-read of the list cannot drop it while a removal is out.
 */
interface RemovalQuestion {
  /** Which opening this is. A late answer for an earlier opening is dropped. */
  readonly opening: number;
  /** The question itself: bound to the account and workspace it was opened in, with one request id. */
  readonly bound: AgentRemovalQuestion;
  readonly workspaceName: string | null;
  readonly agent: AgentSeatRecord;
  /** The server's answer, or where the asking stands. `none`: the server says it may not be removed. */
  readonly scope: "asking" | "failed" | "none" | AgentRemovalScope;
  readonly busy: boolean;
  readonly failed: string | null;
  /** The last answer could not be read, and nothing has settled it yet. */
  readonly unknown: boolean;
  /**
   * A press of this question once ended with an outcome nobody knows. It stays so for the
   * question's whole life: nothing read later tells what that request did, only what is true now.
   */
  readonly doubted: boolean;
  /** The button that removes has been pressed at least once. */
  readonly pressed: boolean;
}

export interface AgentRemoval {
  /** Open the question for one agent (`controller.beginAgentRemoval`) and ask the server its scope. */
  readonly ask: (bound: AgentRemovalQuestion, workspaceName: string | null, agent: AgentSeatRecord) => void;
  /** Set to the control that asked, so focus returns to it when the question closes. */
  readonly returnFocus: RefObject<HTMLElement | null>;
  /** The question itself. Draw it once, at a place that does not come and go with the rows. */
  readonly dialog: ReactNode;
}

/**
 * The one removal question for an agent, shared by the Agents page and the navigation column so
 * both ask the server the same thing and settle an unknown outcome the same way.
 */
export function useAgentRemoval({ roster, onReload, onRemoved, fallbackFocus }: {
  readonly roster: readonly AgentSeatRecord[];
  readonly onReload: () => Promise<void>;
  /** Called once when cloud removal is confirmed (never on cancel, refusal, failure, or stale scope). */
  readonly onRemoved?: (removed: { readonly agent: AgentSeatRecord; readonly scope: AgentRemovalScope }) => void | Promise<void>;
  /** Where focus goes once the agent's own row is gone. */
  readonly fallbackFocus: RefObject<HTMLElement | null>;
}): AgentRemoval {
  const [question, setQuestion] = useState<RemovalQuestion | null>(null);
  const openings = useRef(0);
  /**
   * Where focus goes when the question closes: the control that asked, or, once its row is gone,
   * the caller's fallback (the dialog then puts focus on the first control in it).
   */
  const returnFocus = useRef<HTMLElement | null>(null);

  // Ask the server what a removal would do. The answer is kept only for this opening: a late
  // answer for an earlier one, or for another agent, words nothing.
  const ask = (bound: AgentRemovalQuestion, workspaceName: string | null, agent: AgentSeatRecord) => {
    openings.current += 1;
    const opening = openings.current;
    setQuestion((was) => ({ opening, bound, workspaceName, agent, scope: "asking", busy: false, failed: null, unknown: false, pressed: was?.bound === bound ? was.pressed : false, doubted: was?.bound === bound ? was.doubted : false }));
    const answered = (scope: RemovalQuestion["scope"]) => setQuestion((current) => (current && current.opening === opening ? { ...current, scope } : current));
    bound.readScope().then(
      (scope) => answered(scope ?? "none"),
      // The account or the workspace changed: the question is over, not failed.
      () => (bound.isCurrent() ? answered("failed") : setQuestion((current) => (current && current.opening === opening ? null : current))),
    );
  };
  const closeQuestion = () => setQuestion((current) => (current && !current.busy ? null : current));

  const remove = async () => {
    const asked = question;
    if (!asked || asked.busy || (asked.scope !== "workspace" && asked.scope !== "permanent")) return;
    const scope = asked.scope;
    const mine = (current: RemovalQuestion | null): current is RemovalQuestion => current !== null && current.opening === asked.opening;
    setQuestion({ ...asked, busy: true, failed: null, unknown: false, pressed: true });
    try {
      await asked.bound.remove(scope);
      // Its row is about to go, so focus returns to the page.
      returnFocus.current = fallbackFocus.current;
      setQuestion((current) => (mine(current) ? null : current));
      void Promise.resolve(onRemoved?.({ agent: asked.agent, scope })).catch(() => {});
      void onReload().catch(() => {});
    } catch (error) {
      // The question refuses by itself once its account or workspace is no longer the open one
      // (it sent nothing). That is the question being over, not a removal that failed.
      if (!asked.bound.isCurrent()) return setQuestion((current) => (mine(current) ? null : current));
      // Whether the roster can settle it, and what is said after, is one rule (`settleRemoval`):
      // from this workspace, the agent's own row marked removed means it is out; a permanent
      // removal closes on the server's own answer and on nothing else; and once an outcome of
      // this question was not known, no later refusal is said as "nothing changed".
      const seen = removalNeedsRoster(scope, error, asked.doubted) ? await asked.bound.outcome().catch(() => "unknown" as const) : null;
      if (!asked.bound.isCurrent()) return setQuestion((current) => (mine(current) ? null : current));
      const settled = settleRemoval(scope, error, asked.doubted, seen);
      if (settled.removed) {
        returnFocus.current = fallbackFocus.current;
        setQuestion((current) => (mine(current) ? null : current));
        void Promise.resolve(onRemoved?.({ agent: asked.agent, scope })).catch(() => {});
        return void onReload().catch(() => {});
      }
      // The row left the list while the request was out. Back now, its button is a new element.
      if (!returnFocus.current?.isConnected) returnFocus.current = fallbackFocus.current;
      setQuestion((current) => (mine(current) ? { ...current, busy: false, failed: settled.message, unknown: settled.unknown, doubted: current.doubted || settled.unknown } : current));
    }
  };

  // A question nobody has pressed claims nothing, so it goes when its agent leaves the list
  // (someone else removed it). One that has been pressed stays until it is answered or closed:
  // an agent missing from the list is not an answer.
  const stillListed = question ? roster.some((agent) => agent.principalId === question.agent.principalId) : true;
  useEffect(() => {
    if (question && !question.pressed && !question.busy && !stillListed) setQuestion(null);
  }, [question, stillListed]);

  const dialog = (
    <RemovalDialog
      question={question}
      returnFocus={returnFocus}
      onClose={closeQuestion}
      onCheckAgain={() => question && ask(question.bound, question.workspaceName, question.agent)}
      onRemove={() => void remove()}
    />
  );
  return { ask, returnFocus, dialog };
}

/**
 * The removal question. What it says and what its button sends both come from the scope the
 * server answered, so they cannot part. With no answer there is no button that removes.
 */
function RemovalDialog({ question, returnFocus, onClose, onCheckAgain, onRemove }: {
  readonly question: RemovalQuestion | null;
  readonly returnFocus: RefObject<HTMLElement | null>;
  readonly onClose: () => void;
  readonly onCheckAgain: () => void;
  readonly onRemove: () => void;
}) {
  const scope = question?.scope ?? "asking";
  const copy = question && (scope === "workspace" || scope === "permanent") ? removalCopy(scope, question.agent.name, question.workspaceName, question.agent.transport) : null;
  const busy = question?.busy ?? false;
  return (
    <Dialog
      open={question !== null}
      onOpenChange={(next) => {
        // A removal that is out cannot be walked away from: it would land with nobody told.
        if (!next) onClose();
      }}
    >
      <DialogPopup showCloseButton={false} finalFocus={returnFocus} data-agent-removal={scope}>
        <DialogHeader>
          <DialogTitle>{copy?.title ?? `Remove ${question?.agent.name ?? "agent"}?`}</DialogTitle>
        </DialogHeader>
        <DialogPanel scrollFade={false}>
          {copy ? (
            <ul data-slot="removal-facts">
              {copy.ends.map((line) => (
                <li key={line} data-fact="ends">
                  {line}
                </li>
              ))}
              {copy.stays.map((line) => (
                <li key={line} data-fact="stays">
                  {line}
                </li>
              ))}
            </ul>
          ) : (
            <p data-slot="removal-note" role={scope === "failed" ? "alert" : "status"}>
              {scope === "asking"
                ? "Checking what removing it would do"
                : scope === "none"
                  ? "This agent cannot be removed from here."
                  : "Could not check what removing it would do."}
            </p>
          )}
          {question?.failed ? (
            <p role="alert" data-slot="removal-failed">
              {question.failed}
            </p>
          ) : null}
        </DialogPanel>
        <DialogFooter variant="bare">
          {/* The question always opens while the server is still being asked, when Cancel is the
              only button there is. So first focus is on Cancel, and the button that removes
              arrives afterwards without taking it. */}
          <Button tone="quiet" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          {copy ? (
            <Button tone="danger" disabled={busy} data-remove-agent={scope} onClick={onRemove}>
              {question?.unknown ? "Check again" : copy.action}
            </Button>
          ) : scope === "failed" ? (
            <Button tone="secondary" onClick={onCheckAgain}>
              Check again
            </Button>
          ) : null}
        </DialogFooter>
      </DialogPopup>
    </Dialog>
  );
}
