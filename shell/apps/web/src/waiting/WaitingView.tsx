import { ArrowLeftIcon, PlusIcon, XIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import {
  EMPTY_CHOICE_DRAFT,
  OTHER_TEXT_MAX,
  STALE_ASK_CLOSE_BODY,
  TODO_DECISION_NOTE_LIMIT,
  cleanOtherText,
  draftSubmission,
  orderedChoiceOptions,
  splitChoicePrompt,
  type ActiveFeedTarget,
  type AgentSeatRecord,
  type AskChoiceState,
  type ChannelRecord,
  type ChoiceDraft,
  type ChoiceSubmission,
  type ConversationRecord,
  type DecisionAsk,
  type TodoCommandResult,
  type TodoCommentRecord,
  type TodoGate,
  type TodoItem,
  type TodoKind,
  type TodoParty,
  type TodoPlacement,
  type TodoState,
  type WaitingTodoEntry,
  type WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  assignmentSnapshot,
  canAnswerOffer,
  canAssignTodo,
  canDecideApproval,
  canStartNowForAssignee,
  canWithdrawOffer,
  evaluateWaitingApproval,
  evaluateWaitingOffer,
  formatTodoDue,
  resolveAskPlace,
  resolveTodoPartyLabel,
  resolveTodoPlace,
  todoRefusalMessage,
  waitingReasonLabel,
  type AgentStatusIndicator,
} from "../../../../packages/runtime/src/index.ts";
import {
  ApprovalRequestCard,
  SecretRequestCard,
  UserInputRequestCard,
} from "../agent-dm/RequestCards.tsx";
import type { EnrichedOwnerWaitingItem } from "../agent-dm/model.ts";
import type { ApprovalDecision } from "../../../../packages/session-client/src/index.ts";
import { Markdown } from "../chat/Markdown.tsx";
import type { MarkdownContext } from "../chat/markdown-pipeline.ts";
import { clockTime } from "../chat/timeline-model.ts";
import {
  AgentStatusInline,
  Avatar,
  Button,
  DetailPane,
  Dialog,
  DialogClose,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  Field,
  Input,
  Popover, PopoverPopup, PopoverTrigger,
  Select,
  SelectGroup,
  SelectGroupLabel,
  SelectItem,
  SelectPopup,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
  StatusPill,
  Textarea,
  Tooltip,
  TooltipPopup,
  TooltipTrigger,
} from "../kit/index.ts";
import { StageNotice, type StageNoticeAction } from "../shell/AuthScreen.tsx";

export interface WaitingViewProps {
  readonly waitingAsks: readonly DecisionAsk[];
  readonly waitingAsksTotal: number;
  readonly waitingAsksLoaded: boolean;
  readonly waitingAsksFailed: boolean;
  readonly waitingAskChoices: Readonly<Record<string, AskChoiceState>>;
  readonly waitingTodos: readonly WaitingTodoEntry[];
  readonly waitingTodosTotal: number;
  readonly waitingTodosLoaded: boolean;
  readonly waitingTodosFailed: boolean;
  readonly todos: readonly TodoItem[];
  readonly todosLoaded: boolean;
  readonly todosFailed: boolean;
  readonly listsNoticeTitle: string | null;
  readonly listsNoticeAction?: StageNoticeAction;
  readonly activeDetail: TodoItem | null;
  readonly activeComments: readonly TodoCommentRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly brainTopics: readonly { readonly topic: string }[];
  readonly viewerUserId: string | null;
  readonly viewerRole: "owner" | "admin" | "member" | null;
  /** Live agent status resolver for agent avatars & names on open questions. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** Returns a click handler opening an agent's active live thread (or DM), or null if unavailable. */
  readonly agentStatusActionFor?: (principalId: string) => (() => void) | null;
  readonly onOpenFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenBrainTopic: (topic: string) => void;
  readonly onRetryWaiting: () => Promise<void>;
  readonly onRetryTodos: () => Promise<void>;
  readonly onAnswerChoice: (
    signalId: string,
    multi: boolean,
    submission: ChoiceSubmission,
  ) => Promise<{ readonly ok: true } | { readonly ok: false; readonly message: string }>;
  readonly onAnswerPlainAsk: (
    signalId: string,
    bodyText: string,
  ) => Promise<{ readonly ok: true } | { readonly ok: false; readonly message: string }>;
  readonly onReadForAssignment: (todoId: string) => Promise<TodoItem | null>;
  readonly onReadDetail: (todoId: string) => Promise<void>;
  readonly onCloseDetail: () => void;
  readonly onCreateTodo: (input: {
    title: string;
    notes?: string;
    kind?: TodoKind;
    assignTo?: TodoParty;
    placement?: TodoPlacement;
  }) => Promise<TodoCommandResult>;
  readonly onAssignTodo: (
    todo: TodoItem,
    input: {
      readonly to: { readonly kind: "user" | "agent"; readonly id: string } | null;
      readonly start?: "queue" | "now";
    },
  ) => Promise<TodoCommandResult>;
  readonly onStartTodo: (todo: TodoItem) => Promise<TodoCommandResult>;
  readonly onSetState: (todo: TodoItem, state: TodoState) => Promise<TodoCommandResult>;
  readonly onDecideApproval: (
    todo: TodoItem,
    decision: "approve" | "decline",
    note?: string,
  ) => Promise<TodoCommandResult>;
  readonly onDecideApprovalEntry: (
    entry: { readonly todoId: string; readonly version: number; readonly notesTruncated?: boolean },
    decision: "approve" | "decline",
    note?: string,
  ) => Promise<TodoCommandResult>;
  readonly onAnswerOffer: (
    todo: TodoItem,
    answer: "accept" | "decline" | "withdraw",
    fromDetail: boolean,
  ) => Promise<TodoCommandResult>;
  readonly onAnswerOfferEntry: (
    entry: {
      readonly todoId: string;
      readonly offerId: string;
      readonly version: number;
      readonly notesTruncated?: boolean;
      readonly offerGate?: TodoGate | null;
    },
    answer: "accept" | "decline" | "withdraw",
    fromDetail: boolean,
  ) => Promise<TodoCommandResult>;
  readonly onMarkWaitingTodoDone: (entry: {
    readonly todoId: string;
    readonly version: number;
  }) => Promise<TodoCommandResult>;
  /** Deduplicated live owner engine requests (approvals, ask_question, E2EE request_secret). */
  readonly ownerWaitingItems?: readonly EnrichedOwnerWaitingItem[];
  readonly onRespondOwnerApproval?: (
    bindingId: string,
    requestId: string,
    decision: ApprovalDecision,
  ) => Promise<void>;
  readonly onRespondOwnerUserInput?: (
    bindingId: string,
    requestId: string,
    answers: Readonly<Record<string, unknown>>,
  ) => Promise<void>;
  readonly onRespondOwnerSecret?: (
    bindingId: string,
    requestId: string,
    values: Readonly<Record<string, string>>,
  ) => Promise<void>;
  readonly onOpenOwnerAgentDm?: (principalId: string) => void;
  readonly onOpenHostThread?: (deviceId: string, threadId: string) => void;
  readonly onOpenPairing?: () => void;
}

const CHOICE_LETTERS = ["A", "B", "C", "D", "E", "F", "G"] as const;
const WAITING_DETAIL_WIDTH_KEY = "commonswarm:shell:v1:waiting-detail-width";
const WAITING_DETAIL_DEFAULT_WIDTH = 360;

type WaitingTab = "needs-you" | "all-todos";

function resultError(result: TodoCommandResult): string | null {
  if (result.status === "committed") return null;
  if (result.status === "conflict") return result.message;
  return todoRefusalMessage(result.reason);
}

function todoStateLabel(state: TodoState): string {
  switch (state) {
    case "doing":
      return "Doing";
    case "done":
      return "Done";
    case "dropped":
      return "Dropped";
    default:
      return "Open";
  }
}

function todoDecisionLabel(status: "approved" | "declined"): string {
  return status === "approved" ? "Approved" : "Declined";
}

function encodePartyValue(party: Pick<TodoParty, "kind" | "id"> | null): string {
  return party ? `${party.kind}:${party.id.toLowerCase()}` : "";
}

function decodePartyValue(value: string): { readonly kind: "user" | "agent"; readonly id: string } | null {
  if (value.startsWith("user:") && value.length > 5) return { kind: "user", id: value.slice(5) };
  if (value.startsWith("agent:") && value.length > 6) return { kind: "agent", id: value.slice(6) };
  return null;
}

export function AskCard({
  ask,
  choiceState,
  agentStatus,
  onOpenAgentStatus,
  channels,
  conversations,
  markdownContext,
  hidePlace = false,
  onOpenFeed,
  onOpenBrainTopic,
  onAnswerChoice,
  onAnswerPlainAsk,
}: {
  readonly ask: DecisionAsk;
  readonly choiceState: AskChoiceState | null;
  readonly agentStatus: AgentStatusIndicator | null;
  readonly onOpenAgentStatus?: (() => void) | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly markdownContext: MarkdownContext;
  readonly hidePlace?: boolean;
  readonly onOpenFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenBrainTopic: (topic: string) => void;
  readonly onAnswerChoice: WaitingViewProps["onAnswerChoice"];
  readonly onAnswerPlainAsk: WaitingViewProps["onAnswerPlainAsk"];
}) {
  const [draft, setDraft] = useState<ChoiceDraft>(EMPTY_CHOICE_DRAFT);
  const [replyText, setReplyText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const place = useMemo(
    () => resolveAskPlace(ask, channels, conversations),
    [ask, channels, conversations],
  );
  const senderName = ask.from.name ?? (ask.from.kind === "agent" ? "Agent" : "Member");
  const split = useMemo(
    () => (choiceState ? splitChoicePrompt(ask.body) : { prose: ask.body, question: null }),
    [ask.body, choiceState],
  );
  const ordered = useMemo(
    () => (choiceState ? orderedChoiceOptions(choiceState.options) : []),
    [choiceState],
  );

  async function submitChoice(submission: ChoiceSubmission) {
    if (!choiceState || busy) return;
    setBusy(true);
    setError(null);
    const res = await onAnswerChoice(ask.signal_id, choiceState.multi, submission);
    if (!res.ok) setError(res.message);
    setBusy(false);
  }

  async function submitPlain(text: string) {
    if (busy) return;
    setBusy(true);
    setError(null);
    const res = await onAnswerPlainAsk(ask.signal_id, text);
    if (res.ok) {
      setReplyText("");
    } else {
      setError(res.message);
    }
    setBusy(false);
  }

  const pendingSubmission = choiceState ? draftSubmission(choiceState, draft) : null;
  const otherLetter = CHOICE_LETTERS[ordered.length] ?? "G";

  const liveAgentStatus = ask.from.kind === "agent" ? agentStatus : null;
  const senderAvatar = (
    <Avatar
      id={ask.from.id}
      name={senderName}
      size="sm"
      shape={ask.from.kind === "agent" ? "tile" : "round"}
      status={liveAgentStatus}
      cutout="raised"
    />
  );

  return (
    <article data-slot="waiting-card" data-ask-id={ask.signal_id}>
      <header data-slot="waiting-card-head">
        {liveAgentStatus ? (
          <Tooltip>
            <TooltipTrigger
              render={
                <span
                  data-slot="waiting-avatar-status"
                  tabIndex={liveAgentStatus.inlineLabel ? undefined : 0}
                  aria-label={liveAgentStatus.inlineLabel ? undefined : `${senderName}: ${liveAgentStatus.detail}`}
                  className="inline-flex rounded-tag focus-visible:outline-2 focus-visible:outline-accent focus-visible:outline-offset-2"
                />
              }
            >
              {senderAvatar}
            </TooltipTrigger>
            <TooltipPopup>{liveAgentStatus.detail}</TooltipPopup>
          </Tooltip>
        ) : (
          senderAvatar
        )}
        <span data-slot="waiting-sender">{senderName}</span>
        <AgentStatusInline
          status={liveAgentStatus}
          agentName={senderName}
          onClick={ask.from.kind === "agent" ? onOpenAgentStatus : null}
        />
        {!hidePlace && place.label ? (
          place.target ? (
            <button
              type="button"
              data-slot="waiting-place"
              onClick={() => onOpenFeed(place.target!)}
            >
              <span data-slot="waiting-place-pill">{place.label}</span>
            </button>
          ) : (
            <span data-slot="waiting-meta">{place.label}</span>
          )
        ) : null}
        <time dateTime={ask.created_at} data-slot="waiting-meta">
          {clockTime(ask.created_at)}
        </time>
        {ask.reraised ? (
          <StatusPill tone="needs-you">
            {ask.reraised.count > 1 ? `Asked again ×${ask.reraised.count}` : "Asked again"}
          </StatusPill>
        ) : null}
      </header>

      {split.prose ? (
        <Markdown
          text={split.prose}
          context={markdownContext}
          mentions={null}
          onOpenTopic={onOpenBrainTopic}
        />
      ) : null}

      {split.question ? <h4 data-slot="waiting-title">{split.question}</h4> : null}

      {choiceState ? (
        <div data-slot="choice-list">
          {ordered.map((option, index) => {
            const letter = CHOICE_LETTERS[index] ?? String(index + 1);
            const selected = choiceState.multi && draft.selected.includes(option.id);
            return (
              <button
                key={option.id}
                type="button"
                data-slot="choice-row"
                data-choice-option={option.id}
                data-selected={selected ? "" : undefined}
                aria-pressed={choiceState.multi ? selected : undefined}
                disabled={busy}
                onClick={() => {
                  if (choiceState.multi) {
                    setDraft((prev) => ({
                      ...prev,
                      selected: prev.selected.includes(option.id)
                        ? prev.selected.filter((id) => id !== option.id)
                        : [...prev.selected, option.id],
                    }));
                    setError(null);
                  } else {
                    void submitChoice({ optionIds: [option.id], otherText: null });
                  }
                }}
              >
                <span data-slot="choice-letter" aria-hidden="true">
                  {letter}
                </span>
                <span data-slot="choice-copy">
                  <span data-slot="choice-label-row">
                    <span data-slot="choice-label">{option.label}</span>
                    {option.recommended ? (
                      <span data-slot="choice-recommended">Recommended</span>
                    ) : null}
                  </span>
                  {option.description ? (
                    <span data-slot="choice-desc">{option.description}</span>
                  ) : null}
                </span>
              </button>
            );
          })}

          <button
            type="button"
            data-slot="choice-row"
            data-choice-other=""
            data-selected={draft.otherOpen ? "" : undefined}
            aria-expanded={draft.otherOpen}
            disabled={busy}
            onClick={() => {
              setDraft((prev) => ({ ...prev, otherOpen: !prev.otherOpen }));
              setError(null);
            }}
          >
            <span data-slot="choice-letter" aria-hidden="true">
              {otherLetter}
            </span>
            <span data-slot="choice-copy">
              <span data-slot="choice-label-row">
                <span data-slot="choice-label">Something else</span>
              </span>
            </span>
          </button>

          {draft.otherOpen ? (
            <form
              data-slot="waiting-inline-form"
              onSubmit={(event) => {
                event.preventDefault();
                if (choiceState.multi) {
                  if (pendingSubmission) void submitChoice(pendingSubmission);
                } else {
                  const cleaned = cleanOtherText(draft.otherText);
                  if (cleaned) void submitChoice({ optionIds: [], otherText: cleaned });
                }
              }}
            >
              <div data-slot="waiting-inline-input">
                <Input
                  aria-label="Other answer"
                  placeholder="Write your answer"
                  maxLength={OTHER_TEXT_MAX}
                  value={draft.otherText}
                  disabled={busy}
                  onChange={(event) => setDraft((prev) => ({ ...prev, otherText: event.currentTarget.value }))}
                />
              </div>
              {!choiceState.multi ? (
                <Button
                  tone="primary"
                  size="sm"
                  type="submit"
                  disabled={busy || cleanOtherText(draft.otherText) === null}
                >
                  Send
                </Button>
              ) : null}
            </form>
          ) : null}

          {choiceState.multi ? (
            <div data-slot="waiting-actions">
              <Button
                tone="primary"
                size="sm"
                disabled={busy || pendingSubmission === null}
                onClick={() => {
                  if (pendingSubmission) void submitChoice(pendingSubmission);
                }}
              >
                Send answer
              </Button>
            </div>
          ) : null}
        </div>
      ) : (
        <form
          data-slot="waiting-inline-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (replyText.trim()) void submitPlain(replyText.trim());
          }}
        >
          <div data-slot="waiting-inline-input">
            <Input
              aria-label={`Reply to ${senderName}`}
              placeholder="Write a reply"
              value={replyText}
              disabled={busy}
              onChange={(event) => setReplyText(event.currentTarget.value)}
            />
          </div>
          <Button tone="primary" size="sm" type="submit" disabled={busy || !replyText.trim()}>
            Reply
          </Button>
          <Button
            tone="quiet"
            size="sm"
            type="button"
            disabled={busy}
            onClick={() => void submitPlain(STALE_ASK_CLOSE_BODY)}
          >
            Close as stale
          </Button>
        </form>
      )}

      {error ? (
        <p role="alert" data-slot="waiting-error">
          {error}
        </p>
      ) : null}
    </article>
  );
}

export type WaitingAssignmentProps = Pick<WaitingViewProps,
  "members" | "agents" | "viewerUserId" | "viewerRole" | "onReadForAssignment" | "onAssignTodo">;

type AssignmentProps = WaitingAssignmentProps;

const EMPTY_SELECT_VALUE = "__none__";

function toSelectValue(raw: string): string {
  return raw === "" ? EMPTY_SELECT_VALUE : raw;
}

function fromSelectValue(selected: unknown): string {
  if (typeof selected !== "string" || selected === EMPTY_SELECT_VALUE) return "";
  return selected;
}

function resolveChoiceDisplayLabel(
  value: string,
  kind: TodoKind,
  members: readonly WorkspaceMemberRecord[],
  agents: readonly AgentSeatRecord[],
  fallbackParty?: TodoParty | null,
): string {
  const emptyLabel = kind === "approval" ? "Choose a person" : "Unassigned";
  if (!value) return emptyLabel;
  const party = decodePartyValue(value);
  if (party) return resolveTodoPartyLabel(party, members, agents) ?? emptyLabel;
  if (fallbackParty) return resolveTodoPartyLabel(fallbackParty, members, agents) ?? emptyLabel;
  return emptyLabel;
}

function AssigneeSelectItems({ todo, members, agents }: {
  todo: TodoItem; members: readonly WorkspaceMemberRecord[]; agents: readonly AgentSeatRecord[];
}) {
  const current = todo.assignee;
  const listed = !current || (current.kind === "user"
    ? members.some((member) => member.userId.toLowerCase() === current.id.toLowerCase())
    : agents.some((agent) => agent.principalId.toLowerCase() === current.id.toLowerCase()));
  return <>
    {todo.kind === "task" ? <SelectItem value={EMPTY_SELECT_VALUE}>Unassigned</SelectItem> : null}
    {!listed && current ? (
      <SelectItem value={encodePartyValue(current)} disabled>
        {resolveTodoPartyLabel(current, members, agents)}
      </SelectItem>
    ) : null}
    {todo.kind === "approval" && !current ? (
      <SelectItem value={EMPTY_SELECT_VALUE} disabled>Choose a person</SelectItem>
    ) : null}
    {members.length > 0 ? (
      <SelectGroup>
        <SelectGroupLabel>People</SelectGroupLabel>
        {members.map((member) => (
          <SelectItem key={member.userId} value={encodePartyValue({ kind: "user", id: member.userId })}>
            {member.displayName}
          </SelectItem>
        ))}
      </SelectGroup>
    ) : null}
    {todo.kind === "task" && members.length > 0 && agents.length > 0 ? <SelectSeparator /> : null}
    {todo.kind === "task" && agents.length > 0 ? (
      <SelectGroup>
        <SelectGroupLabel>Agents</SelectGroupLabel>
        {agents.map((agent) => (
          <SelectItem key={agent.principalId} value={encodePartyValue({ kind: "agent", id: agent.principalId })}>
            {agent.name}
          </SelectItem>
        ))}
      </SelectGroup>
    ) : null}
  </>;
}

function ReassignControl({ todo, todoId, disabled, assignment, minimumVersion = 1 }: {
  todo: TodoItem | null; todoId: string; disabled: boolean; assignment: AssignmentProps; minimumVersion?: number;
}) {
  const [open, setOpen] = useState(false);
  const [reviewed, setReviewed] = useState<TodoItem | null>(null);
  const [choice, setChoice] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const triggerRef = useRef<HTMLButtonElement>(null);
  const [side, setSide] = useState<"top" | "bottom">("bottom");
  const request = useRef(0);
  const submitting = useRef(false);
  const { members, agents, viewerUserId, viewerRole } = assignment;
  async function review(item: TodoItem | null, seq: number) {
    const current = await assignmentSnapshot(todoId, minimumVersion, item, assignment.onReadForAssignment);
    if (seq !== request.current) return;
    if (!current) {
      throw new Error("Missing to-do version");
    }
    setReviewed(current);
    setChoice(encodePartyValue(current.assignee));
  }
  async function changeOpen(next: boolean) {
    if (submitting.current) return;
    const seq = ++request.current;
    const anchor = triggerRef.current?.getBoundingClientRect();
    if (next && anchor) setSide(anchor.top > window.innerHeight - anchor.bottom ? "top" : "bottom");
    setOpen(next);
    setReviewed(null);
    setError("");
    if (!next) return;
    try {
      await review(todo, seq);
    } catch {
      if (seq === request.current) setError("Could not load this to-do. Reopen to try again.");
    }
  }
  const target = decodePartyValue(choice);
  const liveMembers = members.filter((member) => !member.revokedAt);
  const listed = target?.kind === "agent" ? agents.some((agent) => agent.principalId.toLowerCase() === target.id)
    : target ? liveMembers.some((member) => member.userId.toLowerCase() === target.id) : reviewed?.kind === "task";
  const mayAssign = reviewed && canAssignTodo(reviewed, viewerUserId, viewerRole);
  const changed = reviewed && (choice !== encodePartyValue(reviewed.assignee) || Boolean(reviewed.offer));
  const startNow = reviewed?.kind === "task" && reviewed.gateClear && canStartNowForAssignee(target, agents, viewerUserId);
  async function submit(now: boolean) {
    if (!reviewed || !mayAssign || !listed || !changed || disabled || submitting.current || (now && !startNow)) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await assignment.onAssignTodo(reviewed, { to: target, ...(now ? { start: "now" } : {}) });
      if (result.status === "committed") setOpen(false);
      else {
        setError(resultError(result) ?? "");
        if (result.status === "conflict") {
          setReviewed(null);
          await review(result.current, request.current);
        }
      }
    } catch {
      setError("Could not update this to-do. Reopen to try again.");
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  return <Popover open={open} onOpenChange={(next) => void changeOpen(next)}>
    <PopoverTrigger ref={triggerRef} disabled={disabled} render={<Button tone="quiet" size="xs" />}>Reassign</PopoverTrigger>
    <PopoverPopup side={side} width="sm" padding="compact" align="start" aria-label="Reassign to-do" touchBackdrop>
      <div className="grid gap-2">
        {mayAssign ? <>
          <div className="grid gap-1 text-xs text-ink-secondary">
            <span>{reviewed.kind === "approval" ? "Approver" : "Assignee"}</span>
            <Select
              value={toSelectValue(choice)}
              disabled={busy}
              onValueChange={(next) => setChoice(fromSelectValue(next))}
            >
              <SelectTrigger
                size="sm"
                data-slot="waiting-select"
                aria-label={reviewed.kind === "approval" ? "Approver" : "Assignee"}
              >
                <SelectValue>
                  {resolveChoiceDisplayLabel(choice, reviewed.kind, liveMembers, agents, reviewed.assignee)}
                </SelectValue>
              </SelectTrigger>
              <SelectPopup>
                <AssigneeSelectItems todo={reviewed} members={liveMembers} agents={agents} />
              </SelectPopup>
            </Select>
          </div>
          <div className="flex gap-2">
            <Button size="sm" tone="primary" disabled={disabled || busy || !changed || !listed} onClick={() => void submit(startNow)}>
              {startNow ? "Reassign & start" : "Reassign"}
            </Button>
            {startNow && <Button size="sm" tone="quiet" disabled={disabled || busy || !changed || !listed} onClick={() => void submit(false)}>Queue</Button>}
          </div>
        </> : !error && <span role="status" className="text-xs text-ink-muted">{reviewed ? "This to-do cannot be reassigned." : "Loading to-do…"}</span>}
        {error && <p role="alert" data-slot="waiting-error">{error}</p>}
      </div>
    </PopoverPopup>
  </Popover>;
}

export function WaitingTodoCard({
  assignment,
  entry,
  fullTodo,
  channels,
  conversations,
  viewerUserId,
  hidePlace = false,
  onOpenFeed,
  onOpenDetail,
  onDecideApprovalEntry,
  onAnswerOfferEntry,
  onMarkWaitingTodoDone,
}: {
  readonly assignment: AssignmentProps;
  readonly entry: WaitingTodoEntry;
  readonly fullTodo: TodoItem | null;
  readonly channels: readonly ChannelRecord[];
  readonly conversations: readonly ConversationRecord[];
  readonly viewerUserId: string | null;
  readonly hidePlace?: boolean;
  readonly onOpenFeed: (target: ActiveFeedTarget) => void;
  readonly onOpenDetail: (todoId: string) => Promise<void>;
  readonly onDecideApprovalEntry: WaitingViewProps["onDecideApprovalEntry"];
  readonly onAnswerOfferEntry: WaitingViewProps["onAnswerOfferEntry"];
  readonly onMarkWaitingTodoDone: WaitingViewProps["onMarkWaitingTodoDone"];
}) {
  const [noteOpen, setNoteOpen] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const approval = useMemo(
    () => evaluateWaitingApproval(entry, fullTodo, viewerUserId),
    [entry, fullTodo, viewerUserId],
  );
  const offer = useMemo(
    () => evaluateWaitingOffer(entry, fullTodo, viewerUserId),
    [entry, fullTodo, viewerUserId],
  );
  const place = useMemo(
    () => resolveTodoPlace(entry.placement, entry.channel_id, entry.conversation_id ?? null, channels, conversations),
    [entry.placement, entry.channel_id, entry.conversation_id, channels, conversations],
  );
  const due = formatTodoDue(entry.due_on);
  const isWarm = approval.isApproval || offer.isRequest;
  const requesterName = entry.requested_by?.name ?? null;
  const offerToName = entry.offer_to?.name ?? null;

  const assignable = fullTodo && fullTodo.version >= (entry.version ?? 1)
    ? canAssignTodo(fullTodo, viewerUserId, assignment.viewerRole)
    : Boolean(viewerUserId && (entry.state === "open" || entry.state === "doing") &&
      (entry.kind !== "approval" || entry.reason === "assigned" || assignment.viewerRole === "owner" || assignment.viewerRole === "admin"));
  const reassign = assignable ? <ReassignControl todo={fullTodo} todoId={entry.todo_id}
    assignment={assignment} minimumVersion={entry.version} disabled={busy} /> : null;

  async function runAction(action: () => Promise<TodoCommandResult>) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const outcome = await action();
      const message = resultError(outcome);
      if (message) {
        setError(message);
      } else {
        setNote("");
        setNoteOpen(false);
      }
    } catch {
      setError(todoRefusalMessage("command_failed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <article
      data-slot="waiting-card"
      data-waiting-todo-id={entry.todo_id}
      data-approval={isWarm ? "" : undefined}
    >
      <header data-slot="waiting-card-head">
        <StatusPill tone={isWarm ? "needs-you" : "idle"}>
          {waitingReasonLabel(entry.reason, entry.kind)}
        </StatusPill>
        {requesterName ? <span data-slot="waiting-sender">{requesterName}</span> : null}
        {!hidePlace && place.label ? (
          place.target ? (
            <button
              type="button"
              data-slot="waiting-place"
              onClick={() => onOpenFeed(place.target!)}
            >
              <span data-slot="waiting-place-pill">{place.label}</span>
            </button>
          ) : (
            <span data-slot="waiting-meta">{place.label}</span>
          )
        ) : null}
        {due ? <span data-slot="waiting-meta">{due}</span> : null}
      </header>

      <h4 data-slot="waiting-title">{entry.title}</h4>

      {entry.notes_preview ? (
        <p data-slot="waiting-body">
          {entry.notes_preview}
          {entry.notes_truncated ? "…" : ""}
        </p>
      ) : null}

      {offer.isRequest ? (
        <div data-slot="waiting-terms">
          {offerToName ? <span data-slot="waiting-term">For {offerToName}</span> : null}
          {entry.offer_start ? (
            <span data-slot="waiting-term">
              {entry.offer_start === "now" ? "Starts now" : "Adds to queue"}
            </span>
          ) : null}
          {offer.terms?.eligible && offer.terms.gateText ? <span data-slot="waiting-term">{offer.terms.gateText}</span> : null}
        </div>
      ) : null}

      {approval.canInline ? (
        <>
          {noteOpen ? (
            <Input
              aria-label="Decision note"
              placeholder="Optional note"
              maxLength={TODO_DECISION_NOTE_LIMIT}
              value={note}
              disabled={busy}
              onChange={(event) => setNote(event.currentTarget.value)}
            />
          ) : (
            <button
              type="button"
              data-slot="waiting-note-toggle"
              onClick={() => setNoteOpen(true)}
            >
              + Add note
            </button>
          )}
          <div data-slot="waiting-actions">
            <Button
              tone="primary"
              size="sm"
              disabled={busy}
              onClick={() =>
                void runAction(() =>
                  onDecideApprovalEntry(
                    { todoId: entry.todo_id, version: entry.version!, notesTruncated: entry.notes_truncated },
                    "approve",
                    note.trim() || undefined,
                  ),
                )
              }
            >
              Approve
            </Button>
            <Button
              tone="secondary"
              size="sm"
              disabled={busy}
              onClick={() =>
                void runAction(() =>
                  onDecideApprovalEntry(
                    { todoId: entry.todo_id, version: entry.version!, notesTruncated: entry.notes_truncated },
                    "decline",
                    note.trim() || undefined,
                  ),
                )
              }
            >
              Decline
            </Button>
            <Button
              tone="ghost"
              size="sm"
              disabled={busy}
              onClick={() => void onOpenDetail(entry.todo_id)}
            >
              Open
            </Button>
            {reassign}
          </div>
        </>
      ) : approval.isApproval ? (
        <div data-slot="waiting-actions">
          <Button
            tone="secondary"
            size="sm"
            disabled={busy}
            onClick={() => void onOpenDetail(entry.todo_id)}
          >
            {approval.canDecide ? "Review & decide" : "Open"}
          </Button>
          {reassign}
        </div>
      ) : offer.canInline ? (
        <div data-slot="waiting-actions">
          <Button
            tone="primary"
            size="sm"
            disabled={busy}
            onClick={() =>
              void runAction(() =>
                onAnswerOfferEntry(
                  {
                    todoId: entry.todo_id,
                    offerId: entry.offer_id!,
                    version: entry.version!,
                    notesTruncated: entry.notes_truncated,
                    offerGate: entry.offer_gate,
                  },
                  "accept",
                  false,
                ),
              )
            }
          >
            Approve
          </Button>
          <Button
            tone="secondary"
            size="sm"
            disabled={busy}
            onClick={() =>
              void runAction(() =>
                onAnswerOfferEntry(
                  {
                    todoId: entry.todo_id,
                    offerId: entry.offer_id!,
                    version: entry.version!,
                    notesTruncated: entry.notes_truncated,
                    offerGate: entry.offer_gate,
                  },
                  "decline",
                  false,
                ),
              )
            }
          >
            Decline
          </Button>
          <Button
            tone="ghost"
            size="sm"
            disabled={busy}
            onClick={() => void onOpenDetail(entry.todo_id)}
          >
            Open
          </Button>
          {reassign}
        </div>
      ) : offer.isRequest ? (
        <div data-slot="waiting-actions">
          <Button
            tone="secondary"
            size="sm"
            disabled={busy}
            onClick={() => void onOpenDetail(entry.todo_id)}
          >
            {offer.canAnswer ? "Review & decide" : "Open"}
          </Button>
          {reassign}
        </div>
      ) : entry.reason === "assigned" && typeof entry.version === "number" && entry.version >= 1 ? (
        <div data-slot="waiting-actions">
          <Button
            tone="secondary"
            size="sm"
            disabled={busy}
            onClick={() =>
              void runAction(() =>
                onMarkWaitingTodoDone({ todoId: entry.todo_id, version: entry.version! }),
              )
            }
          >
            Mark done
          </Button>
          <Button
            tone="ghost"
            size="sm"
            disabled={busy}
            onClick={() => void onOpenDetail(entry.todo_id)}
          >
            Open
          </Button>
          {reassign}
        </div>
      ) : (
        <div data-slot="waiting-actions">
          <Button
            tone="ghost"
            size="sm"
            disabled={busy}
            onClick={() => void onOpenDetail(entry.todo_id)}
          >
            Open
          </Button>
          {reassign}
        </div>
      )}

      {error ? (
        <p role="alert" data-slot="waiting-error">
          {error}
        </p>
      ) : null}
    </article>
  );
}

function NewTodoDialog({
  open,
  members,
  agents,
  onOpenChange,
  onCreate,
}: {
  readonly open: boolean;
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly onOpenChange: (open: boolean) => void;
  readonly onCreate: WaitingViewProps["onCreateTodo"];
}) {
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [kind, setKind] = useState<TodoKind>("task");
  const [assigneeValue, setAssigneeValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const liveMembers = useMemo(() => members.filter((member) => !member.revokedAt), [members]);
  const selectedParty = decodePartyValue(assigneeValue);
  const canSubmit = title.trim().length > 0 && (kind !== "approval" || selectedParty?.kind === "user");

  async function submit() {
    if (!canSubmit || busy) return;
    setBusy(true);
    setError(null);
    const outcome = await onCreate({
      title: title.trim(),
      ...(notes.trim() ? { notes: notes.trim() } : {}),
      kind,
      ...(selectedParty ? { assignTo: selectedParty } : {}),
      placement: "workspace",
    });
    const message = resultError(outcome);
    if (message) {
      setError(message);
    } else {
      setTitle("");
      setNotes("");
      setKind("task");
      setAssigneeValue("");
      onOpenChange(false);
    }
    setBusy(false);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) setError(null);
        onOpenChange(next);
      }}
    >
      <DialogPopup className="sm:max-w-[460px]" showCloseButton={false}>
        <form
          className="contents"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <DialogHeader>
            <DialogTitle>New to-do</DialogTitle>
          </DialogHeader>
          <DialogPanel scrollFade={false}>
            <div data-slot="waiting-dialog-fields">
              <Field
                label="Title"
                name="todo-title"
                autoComplete="off"
                placeholder="Approve production deploy"
                value={title}
                onChange={(event) => setTitle(event.currentTarget.value)}
              />

              <div data-slot="waiting-dialog-field">
                <span id="waiting-new-kind-label" data-slot="waiting-dialog-label">
                  Kind
                </span>
                <Select
                  value={kind}
                  onValueChange={(next) => {
                    if (next !== "task" && next !== "approval") return;
                    setKind(next);
                    if (next === "approval" && assigneeValue.startsWith("agent:")) {
                      setAssigneeValue("");
                    }
                  }}
                >
                  <SelectTrigger
                    id="waiting-new-kind"
                    size="sm"
                    data-slot="waiting-select"
                    aria-labelledby="waiting-new-kind-label"
                  >
                    <SelectValue>{kind === "approval" ? "Approval" : "Task"}</SelectValue>
                  </SelectTrigger>
                  <SelectPopup>
                    <SelectItem value="task">Task</SelectItem>
                    <SelectItem value="approval">Approval</SelectItem>
                  </SelectPopup>
                </Select>
              </div>

              {kind === "approval" ? (
                <div data-slot="waiting-dialog-field">
                  <span id="waiting-new-approver-label" data-slot="waiting-dialog-label">
                    Approver
                  </span>
                  <Select
                    value={toSelectValue(assigneeValue)}
                    onValueChange={(next) => setAssigneeValue(fromSelectValue(next))}
                  >
                    <SelectTrigger
                      id="waiting-new-approver"
                      size="sm"
                      data-slot="waiting-select"
                      aria-labelledby="waiting-new-approver-label"
                    >
                      <SelectValue>
                        {assigneeValue
                          ? resolveChoiceDisplayLabel(assigneeValue, "approval", liveMembers, agents)
                          : "Select approver"}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectPopup>
                      <SelectItem value={EMPTY_SELECT_VALUE} disabled>Select approver</SelectItem>
                      {liveMembers.map((member) => (
                        <SelectItem key={member.userId} value={encodePartyValue({ kind: "user", id: member.userId })}>
                          {member.displayName}
                        </SelectItem>
                      ))}
                    </SelectPopup>
                  </Select>
                </div>
              ) : (
                <div data-slot="waiting-dialog-field">
                  <span id="waiting-new-assignee-label" data-slot="waiting-dialog-label">
                    Assignee
                  </span>
                  <Select
                    value={toSelectValue(assigneeValue)}
                    onValueChange={(next) => setAssigneeValue(fromSelectValue(next))}
                  >
                    <SelectTrigger
                      id="waiting-new-assignee"
                      size="sm"
                      data-slot="waiting-select"
                      aria-labelledby="waiting-new-assignee-label"
                    >
                      <SelectValue>
                        {resolveChoiceDisplayLabel(assigneeValue, "task", liveMembers, agents)}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectPopup>
                      <SelectItem value={EMPTY_SELECT_VALUE}>Unassigned</SelectItem>
                      {liveMembers.length > 0 ? (
                        <SelectGroup>
                          <SelectGroupLabel>People</SelectGroupLabel>
                          {liveMembers.map((member) => (
                            <SelectItem key={member.userId} value={encodePartyValue({ kind: "user", id: member.userId })}>
                              {member.displayName}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      ) : null}
                      {liveMembers.length > 0 && agents.length > 0 ? <SelectSeparator /> : null}
                      {agents.length > 0 ? (
                        <SelectGroup>
                          <SelectGroupLabel>Agents</SelectGroupLabel>
                          {agents.map((agent) => (
                            <SelectItem key={agent.principalId} value={encodePartyValue({ kind: "agent", id: agent.principalId })}>
                              {agent.name}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      ) : null}
                    </SelectPopup>
                  </Select>
                </div>
              )}

              <div data-slot="waiting-dialog-field">
                <label htmlFor="waiting-new-notes" data-slot="waiting-dialog-label">
                  Notes
                </label>
                <Textarea
                  id="waiting-new-notes"
                  size="sm"
                  data-slot="waiting-textarea"
                  placeholder="Optional details"
                  value={notes}
                  onChange={(event) => setNotes(event.currentTarget.value)}
                />
              </div>

              {error ? (
                <p role="alert" data-slot="waiting-error">
                  {error}
                </p>
              ) : null}
            </div>
          </DialogPanel>
          <DialogFooter variant="bare">
            <DialogClose render={<Button tone="ghost" />}>Cancel</DialogClose>
            <Button tone="primary" type="submit" disabled={!canSubmit || busy}>
              Create
            </Button>
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}

export function WaitingView(props: WaitingViewProps) {
  const [tab, setTab] = useState<WaitingTab>("needs-you");
  const [newOpen, setNewOpen] = useState(false);
  const [decisionNote, setDecisionNote] = useState("");
  const [assigneeValue, setAssigneeValue] = useState(() => encodePartyValue(props.activeDetail?.assignee ?? null));
  const [detailBusy, setDetailBusy] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [rowBusyId, setRowBusyId] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<Record<string, string>>({});
  const needsTabRef = useRef<HTMLButtonElement>(null);
  const allTabRef = useRef<HTMLButtonElement>(null);

  const showAllTodosTab = props.todosLoaded && !props.todosFailed && props.listsNoticeTitle === null;
  const activeTab: WaitingTab = tab === "all-todos" && showAllTodosTab ? "all-todos" : "needs-you";

  useEffect(() => {
    setDecisionNote("");
    setDetailError(null);
  }, [props.activeDetail?.todoId]);

  useEffect(() => {
    setAssigneeValue(encodePartyValue(props.activeDetail?.assignee ?? null));
  }, [
    props.activeDetail?.todoId,
    props.activeDetail?.version,
    props.activeDetail?.assignee?.kind,
    props.activeDetail?.assignee?.id,
  ]);

  useEffect(() => {
    if (!props.activeDetail) return;
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") return;
      const modalOpen = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].some(
        (dialog) => dialog.getClientRects().length > 0,
      );
      if (!modalOpen) props.onCloseDetail();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [props.activeDetail, props.onCloseDetail]);

  const markdownContext = useMemo<MarkdownContext>(() => {
    return { brainTopics: props.brainTopics.map((topic) => topic.topic) };
  }, [props.brainTopics]);

  const todosById = useMemo(() => {
    const map = new Map<string, TodoItem>();
    for (const todo of props.todos) map.set(todo.todoId.toLowerCase(), todo);
    return map;
  }, [props.todos]);

  const openTodos = useMemo(
    () => props.todos.filter((todo) => todo.state === "open" || todo.state === "doing"),
    [props.todos],
  );
  const closedTodos = useMemo(
    () => props.todos.filter((todo) => todo.state === "done" || todo.state === "dropped"),
    [props.todos],
  );

  const ownerWaitingItems = props.ownerWaitingItems ?? [];
  const needsCount =
    ownerWaitingItems.length +
    Math.max(props.waitingAsksTotal, props.waitingAsks.length) +
    (props.listsNoticeTitle === null ? Math.max(props.waitingTodosTotal, props.waitingTodos.length) : 0);

  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>) => {
    if (!showAllTodosTab) return;
    if (event.key === "ArrowRight" || event.key === "ArrowLeft" || event.key === "Home" || event.key === "End") {
      event.preventDefault();
      const next: WaitingTab =
        event.key === "Home"
          ? "needs-you"
          : event.key === "End"
            ? "all-todos"
            : activeTab === "needs-you"
              ? "all-todos"
              : "needs-you";
      setTab(next);
      (next === "needs-you" ? needsTabRef : allTabRef).current?.focus();
    }
  };

  async function runDetailAction(action: () => Promise<TodoCommandResult>) {
    if (detailBusy) return;
    setDetailBusy(true);
    setDetailError(null);
    try {
      const outcome = await action();
      const message = resultError(outcome);
      if (message) {
        setDetailError(message);
      } else {
        setDecisionNote("");
      }
    } finally {
      setDetailBusy(false);
    }
  }

  async function runRowAction(todoId: string, action: () => Promise<TodoCommandResult>) {
    if (rowBusyId) return;
    setRowBusyId(todoId);
    setRowErrors((prev) => {
      if (!(todoId in prev)) return prev;
      const next = { ...prev };
      delete next[todoId];
      return next;
    });
    try {
      const outcome = await action();
      const message = resultError(outcome);
      if (message) setRowErrors((prev) => ({ ...prev, [todoId]: message }));
    } finally {
      setRowBusyId(null);
    }
  }

  const liveMembers = useMemo(() => props.members.filter((member) => !member.revokedAt), [props.members]);
  const detail = props.activeDetail;
  const detailCanDecide = detail ? canDecideApproval(detail, props.viewerUserId) : false;
  const detailCanAnswerOffer = detail ? canAnswerOffer(detail, props.viewerUserId) : false;
  const detailCanWithdrawOffer = detail
    ? canWithdrawOffer(detail, props.viewerUserId, props.viewerRole)
    : false;
  const detailCanAssign = detail
    ? canAssignTodo(detail, props.viewerUserId, props.viewerRole)
    : false;
  const detailCurrentAssigneeValue = encodePartyValue(detail?.assignee ?? null);
  const detailCurrentAssigneeLabel = detail
    ? resolveTodoPartyLabel(detail.assignee, props.members, props.agents)
    : null;
  const detailSelectedParty = decodePartyValue(assigneeValue);
  const detailAssigneeChanged = assigneeValue !== detailCurrentAssigneeValue;
  const detailCanStartNow =
    detail?.kind === "task" &&
    detailSelectedParty !== null &&
    canStartNowForAssignee(detailSelectedParty, props.agents, props.viewerUserId) &&
    (detail.gateClear || detail.gate.kind !== "after");
  const detailCanSubmitAssign =
    detailCanAssign &&
    !detailBusy &&
    (detail?.kind !== "approval" || detailSelectedParty?.kind === "user") &&
    (detailAssigneeChanged || Boolean(detail?.offer));
  const detailPlace = detail
    ? resolveTodoPlace(
        detail.placement,
        detail.originChannelId,
        detail.originConversationId,
        props.channels,
        props.conversations,
      )
    : null;

  const isEmptyNeedsYou =
    props.listsNoticeTitle === null &&
    !props.waitingAsksFailed &&
    !props.waitingTodosFailed &&
    props.waitingAsksLoaded &&
    props.waitingTodosLoaded &&
    ownerWaitingItems.length === 0 &&
    props.waitingAsks.length === 0 &&
    props.waitingTodos.length === 0;

  return (
    <div data-slot="waiting">
      <div data-slot="waiting-main">
        <div data-slot="waiting-inner">
          {showAllTodosTab ? (
            <div data-slot="waiting-toolbar">
              <div role="tablist" aria-label="Waiting views" data-slot="waiting-tabs">
                <button
                  ref={needsTabRef}
                  id="waiting-tab-needs-you"
                  role="tab"
                  type="button"
                  data-slot="waiting-tab"
                  aria-selected={activeTab === "needs-you"}
                  aria-controls="waiting-panel-needs-you"
                  tabIndex={activeTab === "needs-you" ? 0 : -1}
                  onClick={() => setTab("needs-you")}
                  onKeyDown={onTabKeyDown}
                >
                  <span>Needs you</span>
                  {needsCount > 0 ? <span data-slot="waiting-tab-count">{needsCount}</span> : null}
                </button>
                <button
                  ref={allTabRef}
                  id="waiting-tab-all-todos"
                  role="tab"
                  type="button"
                  data-slot="waiting-tab"
                  aria-selected={activeTab === "all-todos"}
                  aria-controls="waiting-panel-all-todos"
                  tabIndex={activeTab === "all-todos" ? 0 : -1}
                  onClick={() => setTab("all-todos")}
                  onKeyDown={onTabKeyDown}
                >
                  <span>All to-dos</span>
                  {openTodos.length > 0 ? (
                    <span data-slot="waiting-tab-count">{openTodos.length}</span>
                  ) : null}
                </button>
              </div>

              <Button
                tone="secondary"
                size="sm"
                data-waiting-new-todo=""
                onClick={() => setNewOpen(true)}
              >
                <PlusIcon className="size-3.5" aria-hidden="true" />
                New to-do
              </Button>
            </div>
          ) : null}

          {activeTab === "needs-you" ? (
            <div
              id="waiting-panel-needs-you"
              role={showAllTodosTab ? "tabpanel" : undefined}
              aria-labelledby={showAllTodosTab ? "waiting-tab-needs-you" : undefined}
              className="flex flex-col gap-5"
            >
              {ownerWaitingItems.length > 0 ? (
                <section data-slot="waiting-section" aria-label="Agent requests">
                  <h3 data-slot="waiting-section-head">
                    <span>Agent requests</span>
                    <span data-slot="waiting-section-count">{ownerWaitingItems.length}</span>
                  </h3>
                  {ownerWaitingItems.map((entry) => {
                    const { item, agentName, threadTitle, hostLabel, hostSasFingerprint } = entry;
                    const openAgent =
                      item.threadId && props.onOpenHostThread
                        ? () => props.onOpenHostThread!(item.deviceId, item.threadId!)
                        : item.principalId && props.onOpenOwnerAgentDm
                          ? () => props.onOpenOwnerAgentDm!(item.principalId!)
                          : null;
                    const contextLabel =
                      threadTitle && threadTitle.toLowerCase() !== agentName.toLowerCase()
                        ? `${agentName} · ${threadTitle}`
                        : agentName;
                    const cardContext = {
                      agentName: contextLabel,
                      hostLabel,
                      onOpenAgent: openAgent,
                    };
                    if (item.kind === "approval" && item.approval && props.onRespondOwnerApproval) {
                      return (
                        <ApprovalRequestCard
                          key={item.key}
                          approval={item.approval}
                          context={cardContext}
                          onRespond={(requestId, decision) =>
                            props.onRespondOwnerApproval!(item.bindingId, requestId, decision)
                          }
                        />
                      );
                    }
                    if (item.kind === "user_input" && item.userInput && props.onRespondOwnerUserInput) {
                      return (
                        <UserInputRequestCard
                          key={item.key}
                          userInput={item.userInput}
                          context={cardContext}
                          onRespond={(requestId, answers) =>
                            props.onRespondOwnerUserInput!(item.bindingId, requestId, answers)
                          }
                        />
                      );
                    }
                    if (item.kind === "secret" && item.secret && props.onRespondOwnerSecret) {
                      return (
                        <SecretRequestCard
                          key={item.key}
                          secret={item.secret}
                          hostSasFingerprint={hostSasFingerprint}
                          context={cardContext}
                          onOpenPairing={props.onOpenPairing}
                          onRespond={(requestId, values) =>
                            props.onRespondOwnerSecret!(item.bindingId, requestId, values)
                          }
                        />
                      );
                    }
                    return null;
                  })}
                </section>
              ) : null}

              {props.waitingAsksFailed ? (
                <div role="status" data-slot="waiting-notice">
                  <span>Questions did not load.</span>
                  <Button tone="secondary" size="xs" onClick={() => void props.onRetryWaiting()}>
                    Try again
                  </Button>
                </div>
              ) : null}

              {props.waitingAsks.length > 0 ? (
                <section data-slot="waiting-section" aria-label="Questions">
                  <h3 data-slot="waiting-section-head">
                    <span>Questions</span>
                    <span data-slot="waiting-section-count">
                      {Math.max(props.waitingAsksTotal, props.waitingAsks.length)}
                    </span>
                  </h3>
                  {props.waitingAsks.map((ask) => (
                    <AskCard
                      key={ask.signal_id}
                      ask={ask}
                      choiceState={props.waitingAskChoices[ask.signal_id.toLowerCase()] ?? null}
                      agentStatus={ask.from.kind === "agent" ? (props.agentStatusFor?.(ask.from.id) ?? null) : null}
                      onOpenAgentStatus={ask.from.kind === "agent" ? (props.agentStatusActionFor?.(ask.from.id) ?? null) : null}
                      channels={props.channels}
                      conversations={props.conversations}
                      markdownContext={markdownContext}
                      onOpenFeed={props.onOpenFeed}
                      onOpenBrainTopic={props.onOpenBrainTopic}
                      onAnswerChoice={props.onAnswerChoice}
                      onAnswerPlainAsk={props.onAnswerPlainAsk}
                    />
                  ))}
                </section>
              ) : null}

              {props.listsNoticeTitle ? (
                <div data-slot="waiting-lists-notice">
                  <StageNotice title={props.listsNoticeTitle} action={props.listsNoticeAction} />
                </div>
              ) : (
                <>
                  {props.waitingTodosFailed ? (
                    <div role="status" data-slot="waiting-notice">
                      <span>Waiting to-dos did not load.</span>
                      <Button tone="secondary" size="xs" onClick={() => void props.onRetryWaiting()}>
                        Try again
                      </Button>
                    </div>
                  ) : null}

                  {props.waitingTodos.length > 0 ? (
                    <section data-slot="waiting-section" aria-label="To-dos waiting on you">
                      <h3 data-slot="waiting-section-head">
                        <span>To-dos waiting on you</span>
                        <span data-slot="waiting-section-count">
                          {Math.max(props.waitingTodosTotal, props.waitingTodos.length)}
                        </span>
                      </h3>
                      {props.waitingTodos.map((entry) => (
                        <WaitingTodoCard
                          key={entry.todo_id}
                          assignment={props}
                          entry={entry}
                          fullTodo={todosById.get(entry.todo_id.toLowerCase()) ?? null}
                          channels={props.channels}
                          conversations={props.conversations}
                          viewerUserId={props.viewerUserId}
                          onOpenFeed={props.onOpenFeed}
                          onOpenDetail={props.onReadDetail}
                          onDecideApprovalEntry={props.onDecideApprovalEntry}
                          onAnswerOfferEntry={props.onAnswerOfferEntry}
                          onMarkWaitingTodoDone={props.onMarkWaitingTodoDone}
                        />
                      ))}
                    </section>
                  ) : null}

                  {props.todosFailed && !props.waitingTodosFailed ? (
                    <div role="status" data-slot="waiting-notice">
                      <span>All to-dos did not load.</span>
                      <Button tone="secondary" size="xs" onClick={() => void props.onRetryTodos()}>
                        Try again
                      </Button>
                    </div>
                  ) : null}
                </>
              )}

              {isEmptyNeedsYou ? <StageNotice title="Nothing waiting on you" /> : null}
            </div>
          ) : (
            <div
              id="waiting-panel-all-todos"
              role="tabpanel"
              aria-labelledby="waiting-tab-all-todos"
              className="flex flex-col gap-5"
            >
              {openTodos.length === 0 && closedTodos.length === 0 ? (
                <StageNotice title="No to-dos yet" />
              ) : (
                <>
                  {openTodos.length > 0 ? (
                    <section data-slot="waiting-section" aria-label="Open to-dos">
                      <h3 data-slot="waiting-section-head">
                        <span>Open</span>
                        <span data-slot="waiting-section-count">{openTodos.length}</span>
                      </h3>
                      <ul data-slot="todo-rows">
                        {openTodos.map((item) => {
                          const place = resolveTodoPlace(
                            item.placement,
                            item.originChannelId,
                            item.originConversationId,
                            props.channels,
                            props.conversations,
                          );
                          const due = formatTodoDue(item.dueOn);
                          const canDecide = canDecideApproval(item, props.viewerUserId);
                          const busy = rowBusyId === item.todoId;
                          return (
                            <li key={item.todoId} data-slot="todo-row" data-todo-id={item.todoId}>
                              <button
                                type="button"
                                data-slot="todo-row-main"
                                onClick={() => void props.onReadDetail(item.todoId)}
                              >
                                <span data-slot="todo-row-title">{item.title}</span>
                                <span data-slot="todo-row-meta">
                                  <span>{item.kind === "approval" ? "Approval" : item.state === "doing" ? "Doing" : "Open"}</span>
                                  {item.assignee ? (
                                    <span>{resolveTodoPartyLabel(item.assignee, props.members, props.agents)}</span>
                                  ) : null}
                                  {place.label ? <span>{place.label}</span> : null}
                                  {due ? <span>{due}</span> : null}
                                </span>
                              </button>
                              <div data-slot="todo-row-actions">
                                {item.kind === "task" && item.state === "open" ? (
                                  <Button
                                    tone="ghost"
                                    size="xs"
                                    disabled={busy}
                                    onClick={() => void runRowAction(item.todoId, () => props.onStartTodo(item))}
                                  >
                                    Start
                                  </Button>
                                ) : null}
                                {item.kind === "task" ? (
                                  <Button
                                    tone="secondary"
                                    size="xs"
                                    disabled={busy}
                                    onClick={() => void runRowAction(item.todoId, () => props.onSetState(item, "done"))}
                                  >
                                    Done
                                  </Button>
                                ) : null}
                                {canAssignTodo(item, props.viewerUserId, props.viewerRole) && <ReassignControl
                                  todo={item} todoId={item.todoId} assignment={props} disabled={busy} />}
                                {canDecide ? (
                                  <Button
                                    tone="secondary"
                                    size="xs"
                                    onClick={() => void props.onReadDetail(item.todoId)}
                                  >
                                    Review &amp; decide
                                  </Button>
                                ) : null}
                              </div>
                              {rowErrors[item.todoId] ? (
                                <p role="alert" data-slot="waiting-error" className="w-full">
                                  {rowErrors[item.todoId]}
                                </p>
                              ) : null}
                            </li>
                          );
                        })}
                      </ul>
                    </section>
                  ) : null}

                  {closedTodos.length > 0 ? (
                    <section data-slot="waiting-section" aria-label="Closed to-dos">
                      <h3 data-slot="waiting-section-head">
                        <span>Closed</span>
                        <span data-slot="waiting-section-count">{closedTodos.length}</span>
                      </h3>
                      <ul data-slot="todo-rows">
                        {closedTodos.map((item) => {
                          const busy = rowBusyId === item.todoId;
                          return (
                            <li
                              key={item.todoId}
                              data-slot="todo-row"
                              data-todo-id={item.todoId}
                              data-closed=""
                            >
                              <button
                                type="button"
                                data-slot="todo-row-main"
                                onClick={() => void props.onReadDetail(item.todoId)}
                              >
                                <span data-slot="todo-row-title">{item.title}</span>
                                <span data-slot="todo-row-meta">
                                  <span>{item.decision ? todoDecisionLabel(item.decision.status) : todoStateLabel(item.state)}</span>
                                  {item.assignee ? (
                                    <span>{resolveTodoPartyLabel(item.assignee, props.members, props.agents)}</span>
                                  ) : null}
                                </span>
                              </button>
                              <div data-slot="todo-row-actions">
                                {item.kind === "task" ? (
                                  <Button
                                    tone="ghost"
                                    size="xs"
                                    disabled={busy}
                                    onClick={() => void runRowAction(item.todoId, () => props.onSetState(item, "open"))}
                                  >
                                    Reopen
                                  </Button>
                                ) : null}
                              </div>
                              {rowErrors[item.todoId] ? (
                                <p role="alert" data-slot="waiting-error" className="w-full">
                                  {rowErrors[item.todoId]}
                                </p>
                              ) : null}
                            </li>
                          );
                        })}
                      </ul>
                    </section>
                  ) : null}
                </>
              )}
            </div>
          )}
        </div>
      </div>

      {detail ? (
        <DetailPane
          slot="waiting-detail"
          resizeSlot="waiting-detail-resize"
          storageKey={WAITING_DETAIL_WIDTH_KEY}
          aria-label="To-do detail"
          resizeLabel="Resize to-do detail"
          defaultWidth={WAITING_DETAIL_DEFAULT_WIDTH}
          mobileMode="overlay"
        >
          <header data-slot="waiting-detail-head">
            <Button
              tone="quiet"
              size="xs"
              iconOnly
              aria-label="Back to waiting list"
              className="min-[900px]:hidden"
              onClick={props.onCloseDetail}
            >
              <ArrowLeftIcon className="size-4" aria-hidden="true" />
            </Button>
            <span data-slot="waiting-detail-title">{detail.title}</span>
            <span data-slot="waiting-detail-version">v{detail.version}</span>
            <Button
              tone="quiet"
              size="xs"
              iconOnly
              aria-label="Close detail"
              className="max-[899px]:hidden"
              onClick={props.onCloseDetail}
            >
              <XIcon className="size-4" aria-hidden="true" />
            </Button>
          </header>

          <div data-slot="waiting-detail-body">
            <div data-slot="waiting-card-head">
              <StatusPill tone={detail.kind === "approval" || detail.offer ? "needs-you" : "idle"}>
                {detail.kind === "approval" ? "Approval" : todoStateLabel(detail.state)}
              </StatusPill>
              {detailCurrentAssigneeLabel ? (
                <span data-slot="waiting-meta">{detailCurrentAssigneeLabel}</span>
              ) : null}
              {detailPlace?.label ? (
                detailPlace.target ? (
                  <button
                    type="button"
                    data-slot="waiting-place"
                    onClick={() => props.onOpenFeed(detailPlace.target!)}
                  >
                    <span data-slot="waiting-place-pill">{detailPlace.label}</span>
                  </button>
                ) : (
                  <span data-slot="waiting-meta">{detailPlace.label}</span>
                )
              ) : null}
              {formatTodoDue(detail.dueOn) ? (
                <span data-slot="waiting-meta">{formatTodoDue(detail.dueOn)}</span>
              ) : null}
            </div>

            {detail.notes ? <p data-slot="waiting-detail-notes">{detail.notes}</p> : null}

            {detailCanAssign ? (
              <div data-slot="waiting-assign">
                <span id="waiting-detail-assignee-label" data-slot="waiting-dialog-label">
                  {detail.kind === "approval" ? "Approver" : "Assignee"}
                </span>
                <div data-slot="waiting-assign-controls">
                  <Select
                    value={toSelectValue(assigneeValue)}
                    disabled={detailBusy}
                    onValueChange={(next) => {
                      setAssigneeValue(fromSelectValue(next));
                      setDetailError(null);
                    }}
                  >
                    <SelectTrigger
                      id="waiting-detail-assignee"
                      size="sm"
                      data-slot="waiting-select"
                      aria-labelledby="waiting-detail-assignee-label"
                    >
                      <SelectValue>
                        {resolveChoiceDisplayLabel(assigneeValue, detail.kind, liveMembers, props.agents, detail.assignee)}
                      </SelectValue>
                    </SelectTrigger>
                    <SelectPopup>
                      <AssigneeSelectItems todo={detail} members={liveMembers} agents={props.agents} />
                    </SelectPopup>
                  </Select>
                  <Button
                    tone="secondary"
                    size="sm"
                    data-waiting-reassign=""
                    disabled={!detailCanSubmitAssign}
                    onClick={() =>
                      void runDetailAction(() =>
                        props.onAssignTodo(detail, { to: detailSelectedParty }),
                      )
                    }
                  >
                    {detailSelectedParty === null
                      ? "Unassign"
                      : detail.assignee === null
                        ? "Assign"
                        : "Reassign"}
                  </Button>
                  {detailCanStartNow ? (
                    <Button
                      tone="ghost"
                      size="sm"
                      data-waiting-reassign-start=""
                      disabled={detailBusy}
                      onClick={() =>
                        void runDetailAction(() =>
                          props.onAssignTodo(detail, { to: detailSelectedParty, start: "now" }),
                        )
                      }
                    >
                      Start now
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : null}

            {detail.decision ? (
              <div data-slot="waiting-detail-block">
                <span data-slot="waiting-sender">
                  {detail.decision.status === "approved" ? "Approved" : "Declined"}
                </span>
                <span data-slot="waiting-meta">{clockTime(detail.decision.at)}</span>
                {detail.decision.note ? (
                  <p data-slot="waiting-detail-notes">{detail.decision.note}</p>
                ) : null}
              </div>
            ) : null}

            {detail.offerPrerequisite ? (
              <div data-slot="waiting-detail-block">
                <span data-slot="waiting-meta">Prerequisite</span>
                <span data-slot="waiting-sender">{detail.offerPrerequisite.title}</span>
                <span data-slot="waiting-meta">{detail.offerPrerequisite.state}</span>
              </div>
            ) : null}

            {detail.offer && (detailCanAnswerOffer || detailCanWithdrawOffer) ? (
              <div data-slot="waiting-detail-block" data-approval="">
                <span data-slot="waiting-sender">
                  Request for {resolveTodoPartyLabel(detail.offer.to, props.members, props.agents)}
                </span>
                <div data-slot="waiting-actions">
                  {detailCanAnswerOffer ? (
                    <>
                      <Button
                        tone="primary"
                        size="sm"
                        disabled={detailBusy}
                        onClick={() =>
                          void runDetailAction(() => props.onAnswerOffer(detail, "accept", true))
                        }
                      >
                        Approve
                      </Button>
                      <Button
                        tone="secondary"
                        size="sm"
                        disabled={detailBusy}
                        onClick={() =>
                          void runDetailAction(() => props.onAnswerOffer(detail, "decline", true))
                        }
                      >
                        Decline
                      </Button>
                    </>
                  ) : null}
                  {detailCanWithdrawOffer ? (
                    <Button
                      tone="ghost"
                      size="sm"
                      disabled={detailBusy}
                      onClick={() =>
                        void runDetailAction(() => props.onAnswerOffer(detail, "withdraw", true))
                      }
                    >
                      Withdraw
                    </Button>
                  ) : null}
                </div>
              </div>
            ) : null}

            {detailCanDecide ? (
              <div data-slot="waiting-detail-block" data-approval="">
                <Textarea
                  size="sm"
                  aria-label="Decision note"
                  data-slot="waiting-textarea"
                  maxLength={TODO_DECISION_NOTE_LIMIT}
                  placeholder="Optional decision note"
                  value={decisionNote}
                  disabled={detailBusy}
                  onChange={(event) => setDecisionNote(event.currentTarget.value)}
                />
                <div data-slot="waiting-actions">
                  <Button
                    tone="primary"
                    size="sm"
                    disabled={detailBusy}
                    onClick={() =>
                      void runDetailAction(() =>
                        props.onDecideApproval(detail, "approve", decisionNote.trim() || undefined),
                      )
                    }
                  >
                    Approve
                  </Button>
                  <Button
                    tone="secondary"
                    size="sm"
                    disabled={detailBusy}
                    onClick={() =>
                      void runDetailAction(() =>
                        props.onDecideApproval(detail, "decline", decisionNote.trim() || undefined),
                      )
                    }
                  >
                    Decline
                  </Button>
                </div>
              </div>
            ) : null}

            {detail.kind === "task" ? (
              <div data-slot="waiting-actions">
                {detail.state === "open" ? (
                  <Button
                    tone="secondary"
                    size="sm"
                    disabled={detailBusy}
                    onClick={() => void runDetailAction(() => props.onStartTodo(detail))}
                  >
                    Start
                  </Button>
                ) : null}
                {detail.state === "open" || detail.state === "doing" ? (
                  <Button
                    tone="secondary"
                    size="sm"
                    disabled={detailBusy}
                    onClick={() => void runDetailAction(() => props.onSetState(detail, "done"))}
                  >
                    Mark done
                  </Button>
                ) : (
                  <Button
                    tone="secondary"
                    size="sm"
                    disabled={detailBusy}
                    onClick={() => void runDetailAction(() => props.onSetState(detail, "open"))}
                  >
                    Reopen
                  </Button>
                )}
              </div>
            ) : null}

            {detailError ? (
              <p role="alert" data-slot="waiting-error">
                {detailError}
              </p>
            ) : null}

            {props.activeComments.length > 0 ? (
              <section data-slot="waiting-comments" aria-label="Comments">
                <h4 data-slot="waiting-section-head">
                  <span>Comments</span>
                  <span data-slot="waiting-section-count">{props.activeComments.length}</span>
                </h4>
                {props.activeComments.map((comment) => (
                  <div key={comment.commentId} data-slot="waiting-comment">
                    <div data-slot="waiting-card-head">
                      <span data-slot="waiting-sender">{comment.authorName}</span>
                      <time dateTime={comment.createdAt} data-slot="waiting-meta">
                        {clockTime(comment.createdAt)}
                      </time>
                    </div>
                    <p data-slot="waiting-detail-notes">{comment.body}</p>
                  </div>
                ))}
              </section>
            ) : null}
          </div>
        </DetailPane>
      ) : null}

      <NewTodoDialog
        open={newOpen}
        members={props.members}
        agents={props.agents}
        onOpenChange={setNewOpen}
        onCreate={props.onCreateTodo}
      />
    </div>
  );
}
