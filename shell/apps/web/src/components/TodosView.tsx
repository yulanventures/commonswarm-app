import { useState } from "react";
import {
  TODO_DECISION_NOTE_LIMIT,
  type InlineOfferTermsResult,
  type TodoCommentRecord,
  type TodoItem,
  type TodoKind,
  type TodoPlacement,
  type TodoState,
  type WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";

export interface TodosViewProps {
  readonly todos: readonly TodoItem[];
  readonly activeDetail: TodoItem | null;
  readonly activeComments: readonly TodoCommentRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
  readonly getInlineOfferTerms: (todo: TodoItem) => InlineOfferTermsResult;
  readonly onReadDetail: (todoId: string) => Promise<void>;
  readonly onCreateTodo: (input: {
    title: string;
    notes?: string;
    kind?: TodoKind;
    assignUserId?: string;
    placement?: TodoPlacement;
  }) => Promise<void>;
  readonly onStartTodo: (todo: TodoItem) => Promise<void>;
  readonly onSetState: (todo: TodoItem, state: TodoState) => Promise<void>;
  readonly onDecideApproval: (todo: TodoItem, decision: "approve" | "decline", note?: string) => Promise<void>;
  readonly onAnswerOffer: (
    todo: TodoItem,
    answer: "accept" | "decline" | "withdraw",
    fromDetail: boolean,
  ) => Promise<void>;
}

const PLACEMENT_LABELS: Record<TodoPlacement, string> = {
  workspace: "Workspace",
  general: "#general",
  channel: "Channel",
  dm: "DM",
  group_dm: "Group DM",
};

export function TodosView(props: TodosViewProps) {
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [kind, setKind] = useState<TodoKind>("task");
  const [assignUserId, setAssignUserId] = useState("");
  const [decisionNote, setDecisionNote] = useState("");

  return (
    <div className={props.activeDetail ? "cs-split" : "cs-split-single"}>
      <div className="cs-stage">
        <header className="cs-topbar">
          <span className="cs-topbar-title">Waiting &amp; To-dos</span>
        </header>

        <div className="cs-pane">
          <form
            className="cs-card"
            onSubmit={(e) => {
              e.preventDefault();
              if (!title.trim()) return;
              void props
                .onCreateTodo({
                  title: title.trim(),
                  ...(notes.trim() ? { notes: notes.trim() } : {}),
                  kind,
                  ...(assignUserId ? { assignUserId } : {}),
                  placement: "workspace",
                })
                .then(() => {
                  setTitle("");
                  setNotes("");
                });
            }}
          >
            <div className="cs-row">
              <input
                className="cs-input"
                placeholder="New to-do or approval"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
              <select
                aria-label="Kind"
                className="cs-select cs-w-130"
                value={kind}
                onChange={(e) => setKind(e.target.value as TodoKind)}
              >
                <option value="task">Task</option>
                <option value="approval">Approval</option>
              </select>
              {kind === "approval" ? (
                <select
                  aria-label="Approver"
                  className="cs-select cs-w-160"
                  value={assignUserId}
                  onChange={(e) => setAssignUserId(e.target.value)}
                  required
                >
                  <option value="">Approver</option>
                  {props.members
                    .filter((m) => !m.revokedAt)
                    .map((m) => (
                      <option key={m.userId} value={m.userId}>
                        {m.displayName}
                      </option>
                    ))}
                </select>
              ) : null}
              <button type="submit" className="cs-btn-primary">
                Add
              </button>
            </div>
            <input
              className="cs-input"
              placeholder="Notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </form>

          {props.todos.map((item) => {
            const offerTerms = item.offer ? props.getInlineOfferTerms(item) : null;
            return (
              <article key={item.todoId} className="cs-card">
                <div className="cs-row">
                  <strong>{item.title}</strong>
                  <div className="cs-topbar-actions">
                    <span className="cs-badge">{PLACEMENT_LABELS[item.placement]}</span>
                    <span className="cs-badge">{item.kind === "approval" ? "Approval" : item.state}</span>
                  </div>
                </div>

                {item.decision ? (
                  <div className="cs-meta">
                    {item.decision.status} · {item.decision.at}
                    {item.decision.note ? ` — ${item.decision.note}` : ""}
                  </div>
                ) : null}

                {item.offer && offerTerms ? (
                  <div className="cs-row">
                    {offerTerms.eligible ? (
                      <>
                        <span className="cs-meta">
                          {offerTerms.gateText ?? "No gate"}
                        </span>
                        <div className="cs-topbar-actions">
                          <button
                            type="button"
                            className="cs-btn-primary"
                            onClick={() => void props.onAnswerOffer(item, "accept", false)}
                          >
                            Accept
                          </button>
                          <button
                            type="button"
                            className="cs-btn"
                            onClick={() => void props.onAnswerOffer(item, "decline", false)}
                          >
                            Decline
                          </button>
                        </div>
                      </>
                    ) : (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void props.onReadDetail(item.todoId)}
                      >
                        Review &amp; decide
                      </button>
                    )}
                  </div>
                ) : null}

                <div className="cs-row">
                  <button
                    type="button"
                    className="cs-btn"
                    onClick={() => void props.onReadDetail(item.todoId)}
                  >
                    Open
                  </button>
                  <div className="cs-topbar-actions">
                    {item.kind === "approval" && item.state === "open" ? (
                      <>
                        <button
                          type="button"
                          className="cs-btn-primary"
                          onClick={() => void props.onDecideApproval(item, "approve")}
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          className="cs-btn-danger"
                          onClick={() => void props.onDecideApproval(item, "decline")}
                        >
                          Decline
                        </button>
                      </>
                    ) : null}
                    {item.kind === "task" && item.state === "open" ? (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void props.onStartTodo(item)}
                      >
                        Start
                      </button>
                    ) : null}
                    {item.kind === "task" && (item.state === "open" || item.state === "doing") ? (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void props.onSetState(item, "done")}
                      >
                        Done
                      </button>
                    ) : null}
                    {item.state === "done" || item.state === "dropped" ? (
                      <button
                        type="button"
                        className="cs-btn"
                        onClick={() => void props.onSetState(item, "open")}
                      >
                        Reopen
                      </button>
                    ) : null}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      </div>

      {props.activeDetail ? (
        <aside className="cs-inspector" aria-label="To-do detail">
          <div className="cs-row">
            <strong>{props.activeDetail.title}</strong>
            <span className="cs-mono cs-meta">v{props.activeDetail.version}</span>
          </div>
          {props.activeDetail.notes ? <pre className="cs-pre">{props.activeDetail.notes}</pre> : null}

          {props.activeDetail.offerPrerequisite ? (
            <div className="cs-card">
              <span className="cs-meta">Prerequisite</span>
              <strong>{props.activeDetail.offerPrerequisite.title}</strong>
              <span className="cs-badge">{props.activeDetail.offerPrerequisite.state}</span>
            </div>
          ) : null}

          {props.activeDetail.offer ? (
            <div className="cs-card">
              <div className="cs-topbar-actions">
                <button
                  type="button"
                  className="cs-btn-primary"
                  onClick={() => void props.onAnswerOffer(props.activeDetail!, "accept", true)}
                >
                  Accept
                </button>
                <button
                  type="button"
                  className="cs-btn"
                  onClick={() => void props.onAnswerOffer(props.activeDetail!, "decline", true)}
                >
                  Decline
                </button>
                <button
                  type="button"
                  className="cs-btn"
                  onClick={() => void props.onAnswerOffer(props.activeDetail!, "withdraw", true)}
                >
                  Withdraw
                </button>
              </div>
            </div>
          ) : null}

          {props.activeDetail.kind === "approval" && props.activeDetail.state === "open" ? (
            <div className="cs-card">
              <textarea
                className="cs-textarea"
                maxLength={TODO_DECISION_NOTE_LIMIT}
                placeholder="Decision note"
                value={decisionNote}
                onChange={(e) => setDecisionNote(e.target.value)}
              />
              <div className="cs-topbar-actions">
                <button
                  type="button"
                  className="cs-btn-primary"
                  onClick={() =>
                    void props
                      .onDecideApproval(props.activeDetail!, "approve", decisionNote || undefined)
                      .then(() => setDecisionNote(""))
                  }
                >
                  Approve
                </button>
                <button
                  type="button"
                  className="cs-btn-danger"
                  onClick={() =>
                    void props
                      .onDecideApproval(props.activeDetail!, "decline", decisionNote || undefined)
                      .then(() => setDecisionNote(""))
                  }
                >
                  Decline
                </button>
              </div>
            </div>
          ) : null}

          {props.activeComments.map((c) => (
            <div key={c.commentId} className="cs-card">
              <div className="cs-row">
                <strong>{c.authorName}</strong>
                <span className="cs-meta">{c.createdAt}</span>
              </div>
              <pre className="cs-pre">{c.body}</pre>
            </div>
          ))}
        </aside>
      ) : null}
    </div>
  );
}
