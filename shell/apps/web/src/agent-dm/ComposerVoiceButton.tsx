import { MicIcon, SquareIcon } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Button } from "../kit/index.ts";
import {
  INITIAL_VOICE_INPUT_SNAPSHOT,
  LocalVoiceInputController,
  createBrowserLocalSpeechRecognizer,
  type DesktopMicPermissionPort,
  type LocalSpeechRecognizerPort,
  type VoiceInputSnapshot,
} from "../speech/voice-input.ts";

export interface ComposerVoiceButtonProps {
  /** Scope key (thread/workspace) so active listening aborts automatically on switch. */
  readonly scopeKey: string;
  readonly disabled?: boolean;
  readonly onAppendTranscript: (text: string) => void;
  readonly recognizerOverride?: LocalSpeechRecognizerPort | null;
  readonly permissionsOverride?: DesktopMicPermissionPort | null;
}

function detectDesktopMicPermissions(): DesktopMicPermissionPort | null {
  if (typeof window === "undefined") return null;
  const candidate = (window as { commonswarmDesktop?: DesktopMicPermissionPort }).commonswarmDesktop;
  if (!candidate || typeof candidate !== "object") return null;
  return candidate;
}

/**
 * Local, permission-gated voice dictation toggle for the composer.
 * Starts strictly on direct click and aborts cleanly on thread/workspace switch or unmount.
 */
export function ComposerVoiceButton({
  scopeKey,
  disabled = false,
  onAppendTranscript,
  recognizerOverride,
  permissionsOverride,
}: ComposerVoiceButtonProps) {
  const onAppendRef = useRef(onAppendTranscript);
  onAppendRef.current = onAppendTranscript;

  const [snapshot, setSnapshot] = useState<VoiceInputSnapshot>(INITIAL_VOICE_INPUT_SNAPSHOT);

  const controller = useMemo(() => {
    const recognizer =
      recognizerOverride !== undefined ? recognizerOverride : createBrowserLocalSpeechRecognizer();
    const permissions =
      permissionsOverride !== undefined ? permissionsOverride : detectDesktopMicPermissions();
    return new LocalVoiceInputController({
      recognizer,
      permissions,
      onTranscriptCommit: (text) => onAppendRef.current(text),
      onSnapshotChange: (next) => setSnapshot(next),
    });
  }, [recognizerOverride, permissionsOverride]);

  useEffect(() => {
    return () => {
      controller.abort();
    };
  }, [controller, scopeKey]);

  if (!controller.isSupported()) {
    return null;
  }

  const isActive = snapshot.phase === "listening" || snapshot.phase === "requesting_permission";

  const handleToggle = () => {
    if (disabled) return;
    if (isActive) {
      controller.stop();
    } else {
      void controller.start({ userInitiated: true });
    }
  };

  return (
    <div data-slot="composer-voice-control" className="inline-flex items-center gap-1.5">
      <Button
        type="button"
        size="xs"
        iconOnly
        tone={isActive ? "danger" : "ghost"}
        disabled={disabled}
        aria-label={isActive ? "Stop voice input" : "Start voice input"}
        aria-pressed={isActive}
        title={isActive ? "Stop voice input" : "Voice input"}
        onClick={handleToggle}
      >
        {isActive ? <SquareIcon className="size-3.5" /> : <MicIcon className="size-3.5" />}
      </Button>
      {snapshot.phase === "listening" ? (
        <span data-slot="composer-voice-status" className="text-xs text-muted-foreground">
          {snapshot.interimTranscript || "Listening..."}
        </span>
      ) : null}
      {snapshot.phase === "error" && snapshot.errorMessage ? (
        <span data-slot="composer-voice-error" role="alert" className="inline-flex items-center gap-1 text-xs text-destructive">
          <span>{snapshot.errorMessage}</span>
          {snapshot.canOpenMicSettings ? (
            <Button
              type="button"
              size="xs"
              tone="secondary"
              onClick={() => {
                void controller.openMicSettings();
              }}
            >
              Open Settings
            </Button>
          ) : null}
        </span>
      ) : null}
    </div>
  );
}
