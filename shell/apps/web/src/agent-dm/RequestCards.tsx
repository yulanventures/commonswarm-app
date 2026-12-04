import { EyeIcon, EyeOffIcon, KeyRoundIcon, ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type {
  ApprovalDecision,
  PendingApproval,
  PendingSecret,
  PendingUserInput,
  PendingUserInputQuestion,
} from "../../../../packages/session-client/src/index.ts";
import { Button, Input, StatusPill } from "../kit/index.ts";
import { clockTime } from "../chat/timeline-model.ts";
import { formatToolKindLabel, sanitizeDisplayText } from "./model.ts";

const OPTION_LETTERS = ["A", "B", "C", "D", "E", "F", "G", "H"] as const;

export interface RequestCardHeaderContext {
  readonly agentName?: string;
  readonly hostLabel?: string | null;
  readonly onOpenAgent?: (() => void) | null;
}

function RequestProvenance({
  createdAt,
  context,
}: {
  readonly createdAt: string;
  readonly context?: RequestCardHeaderContext;
}) {
  return (
    <>
      {context?.agentName ? (
        context.onOpenAgent ? (
          <button type="button" data-slot="waiting-place" onClick={context.onOpenAgent}>
            <span data-slot="waiting-place-pill">{context.agentName}</span>
          </button>
        ) : (
          <span data-slot="waiting-sender">{context.agentName}</span>
        )
      ) : null}
      {context?.hostLabel ? <span data-slot="agent-chip">{context.hostLabel}</span> : null}
      <time dateTime={createdAt} data-slot="waiting-meta">
        {clockTime(createdAt)}
      </time>
    </>
  );
}

/* ---------------- Inline Approval Card ---------------- */

export interface ApprovalRequestCardProps {
  readonly approval: PendingApproval;
  readonly disabled?: boolean;
  readonly context?: RequestCardHeaderContext;
  readonly onRespond: (requestId: string, decision: ApprovalDecision) => Promise<void>;
}

export function ApprovalRequestCard({
  approval,
  disabled = false,
  context,
  onRespond,
}: ApprovalRequestCardProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function decide(decision: ApprovalDecision) {
    if (busy || disabled) return;
    setBusy(true);
    setError(null);
    try {
      await onRespond(approval.requestId, decision);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not send decision.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <article
      data-slot="agent-request-card"
      data-request-kind="approval"
      data-request-id={approval.requestId}
    >
      <header data-slot="agent-request-head">
        <StatusPill tone="needs-you">{formatToolKindLabel(approval.toolKind)}</StatusPill>
        <RequestProvenance createdAt={approval.createdAt} context={context} />
      </header>

      <p data-slot="agent-request-body">{sanitizeDisplayText(approval.description)}</p>

      <div data-slot="agent-request-actions">
        <Button
          tone="primary"
          size="sm"
          disabled={busy || disabled}
          data-approval-action="approve"
          onClick={() => void decide("approve")}
        >
          Approve
        </Button>
        {approval.allowAcceptAlways ? (
          <Button
            tone="secondary"
            size="sm"
            disabled={busy || disabled}
            data-approval-action="approve_always"
            onClick={() => void decide("approve_always")}
          >
            Always allow
          </Button>
        ) : null}
        <Button
          tone="secondary"
          size="sm"
          disabled={busy || disabled}
          data-approval-action="deny"
          onClick={() => void decide("deny")}
        >
          Decline
        </Button>
      </div>

      {error ? (
        <p role="alert" data-slot="agent-request-error">
          {error}
        </p>
      ) : null}
    </article>
  );
}

/* ---------------- Inline `ask_question` Card ---------------- */

export interface UserInputRequestCardProps {
  readonly userInput: PendingUserInput;
  readonly disabled?: boolean;
  readonly context?: RequestCardHeaderContext;
  readonly onRespond: (requestId: string, answers: Readonly<Record<string, unknown>>) => Promise<void>;
}

function normalizeUserInputQuestions(userInput: PendingUserInput): readonly PendingUserInputQuestion[] {
  if (userInput.questions && userInput.questions.length > 0) {
    return userInput.questions;
  }
  return [
    {
      id: "answer",
      question: userInput.prompt,
      ...(userInput.options && userInput.options.length > 0
        ? { options: userInput.options.map((label) => ({ label })) }
        : {}),
    },
  ];
}

export function UserInputRequestCard({
  userInput,
  disabled = false,
  context,
  onRespond,
}: UserInputRequestCardProps) {
  const questions = normalizeUserInputQuestions(userInput);
  const isSingleSimple = questions.length === 1 && questions[0]!.multiSelect !== true;
  const [selectedByQuestion, setSelectedByQuestion] = useState<Record<string, string | readonly string[]>>(() => {
    const init: Record<string, string | readonly string[]> = {};
    for (const q of questions) {
      if (q.initialAnswer) {
        init[q.id] = q.multiSelect ? [q.initialAnswer] : q.initialAnswer;
      }
    }
    return init;
  });
  const [textByQuestion, setTextByQuestion] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(answers: Readonly<Record<string, unknown>>) {
    if (busy || disabled) return;
    setBusy(true);
    setError(null);
    try {
      await onRespond(userInput.requestId, answers);
      setTextByQuestion({});
      setSelectedByQuestion({});
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not send answer.");
    } finally {
      setBusy(false);
    }
  }

  function resolveAnswerPayload(): Record<string, unknown> {
    const answers: Record<string, unknown> = {};
    for (const q of questions) {
      const typed = (textByQuestion[q.id] ?? "").trim();
      const picked = selectedByQuestion[q.id];
      if (q.multiSelect) {
        const list = Array.isArray(picked) ? [...picked] : [];
        if (typed.length > 0 && !list.includes(typed)) {
          list.push(typed);
        }
        if (list.length > 0) {
          answers[q.id] = list;
        }
      } else if (typed.length > 0) {
        answers[q.id] = typed;
      } else if (typeof picked === "string" && picked.trim().length > 0) {
        answers[q.id] = picked.trim();
      }
    }
    return answers;
  }

  const resolvedPayload = resolveAnswerPayload();
  const canSubmitAll =
    Object.keys(resolvedPayload).length > 0 &&
    questions.every((q) => q.required !== true || resolvedPayload[q.id] !== undefined);

  return (
    <article
      data-slot="agent-request-card"
      data-request-kind="user_input"
      data-request-id={userInput.requestId}
    >
      <header data-slot="agent-request-head">
        <StatusPill tone="brand">Question</StatusPill>
        <RequestProvenance createdAt={userInput.createdAt} context={context} />
      </header>

      <form
        onSubmit={(event) => {
          event.preventDefault();
          const payload = resolveAnswerPayload();
          if (Object.keys(payload).length > 0) {
            void submit(payload);
          }
        }}
      >
        {questions.map((q) => {
          const opts = q.options ?? [];
          const picked = selectedByQuestion[q.id];
          const textVal = textByQuestion[q.id] ?? "";
          return (
            <div key={q.id} data-user-input-question-id={q.id}>
              {q.header ? <div data-slot="agent-chip">{sanitizeDisplayText(q.header)}</div> : null}
              <p data-slot="agent-request-body">{sanitizeDisplayText(q.question)}</p>

              {opts.length > 0 ? (
                <div data-slot="choice-list">
                  {opts.map((opt, idx) => {
                    const cleanLabel = sanitizeDisplayText(opt.label);
                    const submitValue = opt.value !== undefined ? opt.value : cleanLabel;
                    const letter = OPTION_LETTERS[idx] ?? String(idx + 1);
                    const isSelected = q.multiSelect
                      ? Array.isArray(picked) && picked.includes(submitValue)
                      : picked === submitValue;
                    return (
                      <button
                        key={`${q.id}:${idx}:${cleanLabel}`}
                        type="button"
                        data-slot="choice-row"
                        data-selected={isSelected ? "true" : undefined}
                        data-user-input-question-id={q.id}
                        data-user-input-option={submitValue}
                        disabled={busy || disabled}
                        onClick={() => {
                          if (isSingleSimple) {
                            void submit({ [q.id]: submitValue });
                            return;
                          }
                          setSelectedByQuestion((prev) => {
                            if (q.multiSelect) {
                              const current = Array.isArray(prev[q.id]) ? [...(prev[q.id] as readonly string[])] : [];
                              const next = current.includes(submitValue)
                                ? current.filter((v) => v !== submitValue)
                                : [...current, submitValue];
                              return { ...prev, [q.id]: next };
                            }
                            return { ...prev, [q.id]: submitValue };
                          });
                        }}
                      >
                        <span data-slot="choice-letter" aria-hidden="true">
                          {letter}
                        </span>
                        <span data-slot="choice-copy">
                          <span data-slot="choice-label">{cleanLabel}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              ) : null}

              {q.allowCustomAnswer !== false || opts.length === 0 ? (
                <div data-slot="waiting-inline-form">
                  <div data-slot="waiting-inline-input">
                    <Input
                      aria-label={q.header ? `${q.header} answer` : "Answer"}
                      placeholder="Write an answer"
                      value={textVal}
                      disabled={busy || disabled}
                      onChange={(event) => {
                        const nextValue = event.currentTarget.value;
                        setTextByQuestion((prev) => ({ ...prev, [q.id]: nextValue }));
                      }}
                    />
                  </div>
                  {isSingleSimple ? (
                    <Button
                      tone="primary"
                      size="sm"
                      type="submit"
                      disabled={busy || disabled || !canSubmitAll}
                    >
                      Send
                    </Button>
                  ) : null}
                </div>
              ) : null}
            </div>
          );
        })}

        {!isSingleSimple ? (
          <div data-slot="agent-request-actions">
            <Button
              tone="primary"
              size="sm"
              type="submit"
              disabled={busy || disabled || !canSubmitAll}
            >
              Send
            </Button>
          </div>
        ) : null}
      </form>

      {error ? (
        <p role="alert" data-slot="agent-request-error">
          {error}
        </p>
      ) : null}
    </article>
  );
}

/* ---------------- Inline E2EE `request_secret` Card ---------------- */

export interface SecretRequestCardProps {
  readonly secret: PendingSecret;
  readonly hostSasFingerprint: string | null;
  readonly disabled?: boolean;
  readonly context?: RequestCardHeaderContext;
  readonly onOpenPairing?: (() => void) | null;
  readonly onRespond: (requestId: string, values: Readonly<Record<string, string>>) => Promise<void>;
}

/**
 * End-to-end encrypted `request_secret` card.
 *
 * Security invariants:
 * - Plaintext secret values are NEVER held in React state; inputs remain uncontrolled DOM refs.
 * - On submit (and unmount), every input value is cleared immediately (`input.value = ""`) and
 *   the transient submission map is zeroed after sealing so plaintext never lingers in UI state.
 * - Displays the pinned host Ed25519 SAS fingerprint explicitly before sealing.
 */
export function SecretRequestCard({
  secret,
  hostSasFingerprint,
  disabled = false,
  context,
  onOpenPairing,
  onRespond,
}: SecretRequestCardProps) {
  const inputRefs = useRef<Record<string, HTMLInputElement | null>>({});
  const [revealed, setRevealed] = useState<Readonly<Record<string, boolean>>>({});
  const [hasInput, setHasInput] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fields =
    secret.fields.length > 0
      ? secret.fields
      : [{ name: "value", label: secret.label || "Secret", secret: true }];

  const clearAllInputs = () => {
    for (const key of Object.keys(inputRefs.current)) {
      const el = inputRefs.current[key];
      if (el) el.value = "";
    }
    setHasInput(false);
  };

  useEffect(() => {
    return () => {
      for (const key of Object.keys(inputRefs.current)) {
        const el = inputRefs.current[key];
        if (el) el.value = "";
      }
      inputRefs.current = {};
    };
  }, []);

  const recomputeHasInput = () => {
    const anyFilled = fields.some((field) => (inputRefs.current[field.name]?.value ?? "").length > 0);
    setHasInput(anyFilled);
  };

  async function handleSubmit() {
    if (busy || disabled || !hostSasFingerprint) return;
    const values: Record<string, string> = {};
    for (const field of fields) {
      values[field.name] = inputRefs.current[field.name]?.value ?? "";
    }
    // Clear DOM inputs immediately on submit so plaintext never lingers in the DOM.
    clearAllInputs();

    const missing = fields.some((field) => values[field.name]!.length === 0);
    if (missing) {
      for (const key of Object.keys(values)) values[key] = "";
      setError("All fields are required.");
      return;
    }

    setBusy(true);
    setError(null);
    try {
      await onRespond(secret.requestId, values);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not seal secret.");
    } finally {
      for (const key of Object.keys(values)) values[key] = "";
      clearAllInputs();
      setBusy(false);
    }
  }

  return (
    <article
      data-slot="agent-request-card"
      data-request-kind="secret"
      data-request-id={secret.requestId}
    >
      <header data-slot="agent-request-head">
        <StatusPill tone="brand">
          <KeyRoundIcon className="size-3" aria-hidden="true" />
          Secret · {secret.delivery}
        </StatusPill>
        <RequestProvenance createdAt={secret.createdAt} context={context} />
      </header>

      <h4 data-slot="waiting-title">{sanitizeDisplayText(secret.label)}</h4>
      {secret.reason ? (
        <p data-slot="agent-request-body">{sanitizeDisplayText(secret.reason)}</p>
      ) : null}

      <div
        data-slot="agent-secret-sas"
        data-verified={hostSasFingerprint ? "true" : "false"}
      >
        {hostSasFingerprint ? (
          <>
            <ShieldCheckIcon className="size-3.5 shrink-0 text-working" aria-hidden="true" />
            <span>E2EE</span>
            <code data-slot="agent-sas-code">{hostSasFingerprint}</code>
          </>
        ) : (
          <>
            <ShieldAlertIcon className="size-3.5 shrink-0 text-needs-you" aria-hidden="true" />
            <span>Host identity not pinned</span>
            {onOpenPairing ? (
              <Button tone="secondary" size="xs" type="button" onClick={onOpenPairing}>
                Pin host
              </Button>
            ) : null}
          </>
        )}
      </div>

      <form
        data-slot="agent-secret-form"
        autoComplete="off"
        onSubmit={(event) => {
          event.preventDefault();
          void handleSubmit();
        }}
      >
        {fields.map((field) => {
          const isSecretField = field.secret !== false;
          const isVisible = Boolean(revealed[field.name]);
          const fieldId = `secret-${secret.requestId}-${field.name}`;
          return (
            <div key={field.name} data-slot="agent-secret-field">
              <label htmlFor={fieldId} data-slot="waiting-dialog-label">
                {sanitizeDisplayText(field.label)}
              </label>
              <div data-slot="agent-secret-input-row">
                <input
                  id={fieldId}
                  ref={(node) => {
                    inputRefs.current[field.name] = node;
                  }}
                  type={isSecretField && !isVisible ? "password" : "text"}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={busy || disabled || !hostSasFingerprint}
                  data-slot="agent-secret-input"
                  onInput={recomputeHasInput}
                />
                {isSecretField ? (
                  <Button
                    tone="quiet"
                    size="xs"
                    iconOnly
                    type="button"
                    aria-label={isVisible ? `Hide ${field.label}` : `Show ${field.label}`}
                    onClick={() =>
                      setRevealed((prev) => ({ ...prev, [field.name]: !prev[field.name] }))
                    }
                  >
                    {isVisible ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  </Button>
                ) : null}
              </div>
            </div>
          );
        })}

        <div data-slot="agent-request-actions">
          <Button
            tone="primary"
            size="sm"
            type="submit"
            disabled={busy || disabled || !hostSasFingerprint || !hasInput}
            data-secret-submit=""
          >
            {busy ? "Sealing…" : "Seal & send"}
          </Button>
        </div>
      </form>

      {error ? (
        <p role="alert" data-slot="agent-request-error">
          {error}
        </p>
      ) : null}
    </article>
  );
}
