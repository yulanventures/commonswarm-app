import { ArrowLeftIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { copyTextToClipboard } from "../shell/clipboard.ts";
import type { AgentSeatRecord } from "../../../../packages/contracts/src/index.ts";
import {
  COPY_BLOCKED_NOTE,
  JOIN_CHECK_FAILING,
  JOIN_WATCH_EVERY_MS,
  JOIN_WATCH_FOR_MS,
  agentJoinedSentence,
  joinWaitingLine,
  takenAgentName,
  takenNameNote,
  type AgentConnectQuestion,
} from "../../../../packages/runtime/src/index.ts";
import {
  Button,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogTitle,
  Field,
  Input,
  StatusPill,
} from "../kit/index.ts";
import {
  buildAcpOnboardingCommands,
  getLocalAcpAgentSpec,
  type LocalAcpAgentKind,
} from "./acp-onboarding.ts";

export interface AcpAgentOnboardingViewProps {
  readonly kind: LocalAcpAgentKind;
  readonly workspaceId: string | null;
  readonly workspaceName: string | null;
  readonly agentNames: readonly string[];
  readonly onBeginConnect: () => AgentConnectQuestion;
  readonly onJoined: () => Promise<void>;
  readonly onBack: () => void;
  readonly onDone: () => void;
}

function CommandCopyRow({
  value,
  label,
  disabled = false,
  onBlocked,
}: {
  readonly value: string;
  readonly label: string;
  readonly disabled?: boolean;
  readonly onBlocked: () => void;
}) {
  const [said, setSaid] = useState<"Copy" | "Copied" | "Selected">("Copy");
  const textRef = useRef<HTMLDivElement | null>(null);
  const timerRef = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timerRef.current), []);

  const copy = async () => {
    if (disabled) return;
    const copied = await copyTextToClipboard(value);
    if (!copied) {
      const node = textRef.current;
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
    window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setSaid("Copy"), 1600);
  };

  return (
    <div data-slot="connect-copyable">
      <div data-slot="connect-value" ref={textRef}>
        <code>{value}</code>
      </div>
      <Button
        tone="secondary"
        size="sm"
        disabled={disabled}
        aria-label={label}
        data-copy-state={said}
        onClick={() => void copy()}
      >
        {said}
      </Button>
    </div>
  );
}

/**
 * Guided local-host onboarding for Hermes (`hermes-t3-acp`) and OpenClaw (`openclaw-t3-acp`).
 * Generates copyable owner-local CLI commands with mandatory `owner_only`, `mcpServers: []`,
 * and an isolated anchor root; never executes commands from the browser or cloud.
 */
export function AcpAgentOnboardingView({
  kind,
  workspaceId,
  workspaceName,
  agentNames,
  onBeginConnect,
  onJoined,
  onBack,
  onDone,
}: AcpAgentOnboardingViewProps) {
  const spec = getLocalAcpAgentSpec(kind);
  const [name, setName] = useState(spec.name);
  const [anchorRoot, setAnchorRoot] = useState("");
  const [blocked, setBlocked] = useState(false);
  const [watch, setWatch] = useState<"starting" | "watching" | "failed" | "over">("starting");
  const [waited, setWaited] = useState(0);
  const [joined, setJoined] = useState<AgentSeatRecord | null>(null);
  const [failing, setFailing] = useState(false);

  const nameRef = useRef(name);
  nameRef.current = name;
  const boundRef = useRef<AgentConnectQuestion | null>(null);
  const headingRef = useRef<HTMLHeadingElement | null>(null);
  const runRef = useRef(0);

  useEffect(() => {
    setName(spec.name);
    setAnchorRoot("");
    setBlocked(false);
  }, [spec.name]);

  useEffect(() => {
    headingRef.current?.focus();
  }, [joined !== null]); // eslint-disable-line react-hooks/exhaustive-deps

  const startWatch = (fresh: boolean) => {
    const mine = (runRef.current += 1);
    setWaited(0);
    setFailing(false);
    if (fresh || !boundRef.current) {
      const question = onBeginConnect();
      boundRef.current = question;
      setWatch("starting");
      question.begin().then(
        () => runRef.current === mine && setWatch("watching"),
        () => runRef.current === mine && setWatch("failed"),
      );
      return;
    }
    setWatch("watching");
  };

  useEffect(() => {
    startWatch(true);
    return () => {
      runRef.current += 1;
      boundRef.current = null;
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (watch !== "watching" || joined) return;
    const mine = runRef.current;
    const began = Date.now() - waited;
    let asking = false;
    const timer = window.setInterval(() => {
      const question = boundRef.current;
      if (runRef.current !== mine || !question) return;
      const elapsed = Date.now() - began;
      setWaited(elapsed);
      if (elapsed > JOIN_WATCH_FOR_MS) return setWatch("over");
      if (document.visibilityState !== "visible" || !question.isCurrent() || asking) return;
      asking = true;
      question.joined(nameRef.current).then(
        (agent) => {
          asking = false;
          if (runRef.current !== mine) return;
          setFailing(false);
          if (!agent) return;
          setJoined(agent);
          void onJoined().catch(() => {});
        },
        () => {
          asking = false;
          if (runRef.current === mine) setFailing(true);
        },
      );
    }, JOIN_WATCH_EVERY_MS);
    return () => window.clearInterval(timer);
  }, [watch, joined]); // eslint-disable-line react-hooks/exhaustive-deps

  const commands = useMemo(
    () =>
      buildAcpOnboardingCommands({
        kind,
        agentName: name,
        workspaceId,
        anchorRoot,
      }),
    [kind, name, workspaceId, anchorRoot],
  );

  const taken = takenAgentName(name, agentNames);

  if (joined) {
    return (
      <>
        <DialogHeader>
          <DialogTitle ref={headingRef} tabIndex={-1} data-connect-joined="">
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

  return (
    <>
      <DialogHeader>
        <div data-slot="connect-head">
          <Button tone="quiet" size="xs" iconOnly aria-label="All apps" onClick={onBack}>
            <ArrowLeftIcon />
          </Button>
          <DialogTitle ref={headingRef} tabIndex={-1}>
            Add {spec.name}
          </DialogTitle>
        </div>
      </DialogHeader>
      <DialogPanel scrollFade={false}>
        <div data-slot="acp-onboarding-body" className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-1.5" data-slot="acp-enforced-defaults">
            {spec.enforcedDefaults.map((badge) => (
              <StatusPill key={badge} tone="idle">
                {badge}
              </StatusPill>
            ))}
          </div>

          <Field
            label="Agent name"
            error={taken ? takenNameNote(taken, workspaceName) : undefined}
          >
            <Input
              aria-label="Agent name"
              data-acp-name=""
              maxLength={80}
              value={name}
              onChange={(event) => setName(event.currentTarget.value)}
            />
          </Field>

          <Field
            label="Anchor directory (optional)"
            error={commands.anchorError ?? undefined}
          >
            <Input
              aria-label="Anchor directory"
              data-acp-anchor=""
              placeholder={commands.defaultAnchorDisplay}
              value={anchorRoot}
              onChange={(event) => setAnchorRoot(event.currentTarget.value)}
            />
          </Field>

          <ol data-slot="connect-steps">
            <li data-slot="connect-step">
              <p>Verify <code>{spec.binaryName}</code> on your host</p>
              <CommandCopyRow
                value={commands.discoverCommand}
                label="Copy discovery command"
                onBlocked={() => setBlocked(true)}
              />
            </li>
            <li data-slot="connect-step">
              <p>Register {commands.displayName} on your host</p>
              <CommandCopyRow
                value={commands.addCommand}
                label={`Copy ${spec.name} setup command`}
                disabled={Boolean(commands.anchorError)}
                onBlocked={() => setBlocked(true)}
              />
            </li>
          </ol>

          {blocked ? (
            <p role="status" data-slot="connect-note">
              {COPY_BLOCKED_NOTE}
            </p>
          ) : null}

          {watch === "watching" ? (
            <p role="status" data-slot="connect-waiting">
              {failing ? JOIN_CHECK_FAILING : joinWaitingLine(commands.displayName, workspaceName, waited)}
            </p>
          ) : watch === "failed" ? (
            <p role="status" data-slot="connect-waiting">
              {JOIN_CHECK_FAILING}{" "}
              <Button tone="quiet" size="xs" onClick={() => startWatch(true)}>
                Try again
              </Button>
            </p>
          ) : watch === "over" ? (
            <p role="status" data-slot="connect-waiting">
              <Button tone="quiet" size="xs" onClick={() => startWatch(false)}>
                Keep checking
              </Button>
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
