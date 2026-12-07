/**
 * Safe local/permission-gated Voice / Speech Input controller for CommonSwarm composer
 * (Slice 4d).
 *
 * Security invariants:
 * - Strictly user-gesture initiated (`start()` never runs automatically on mount).
 * - Fail-closed local-only verification: `createBrowserLocalSpeechRecognizer` NEVER marks
 *   a generic cloud-capable `SpeechRecognition`/`webkitSpeechRecognition` constructor as
 *   local. It requires BOTH explicit W3C `processLocally` support on the prototype AND
 *   runtime confirmation via `SpeechRecognition.available({ langs, processLocally: true })
 *   === "available"`, and enforces `instance.processLocally = true` before calling `.start()`.
 *   Otherwise voice input stays disabled and `.start()` is never called.
 * - Checks explicit OS microphone permission via Desktop IPC on macOS before starting;
 *   refuses capture cleanly when denied/restricted and exposes a Settings deep-link.
 * - NEVER transmits audio to paid or third-party cloud transcription APIs.
 * - Bounded session duration (`MAX_VOICE_DURATION_MS`) and automatic abort on unmount,
 *   thread switch, or workspace/account change.
 */

export type VoiceInputPhase =
  | "idle"
  | "requesting_permission"
  | "listening"
  | "error";

export interface VoiceInputSnapshot {
  readonly phase: VoiceInputPhase;
  readonly interimTranscript: string;
  readonly errorCode:
    | null
    | "unsupported"
    | "permission_denied"
    | "duration_limit"
    | "recognition_error";
  readonly errorMessage: string | null;
  readonly canOpenMicSettings: boolean;
}

export interface LocalSpeechRecognizerEvent {
  readonly transcript: string;
  readonly isFinal: boolean;
}

export interface LocalSpeechRecognizerPort {
  readonly onDevice: true;
  /** Optional runtime probe confirming on-device speech packs/engine are ready before capture. */
  verifyOnDeviceAvailable?(): Promise<boolean>;
  start(callbacks: {
    readonly onResult: (event: LocalSpeechRecognizerEvent) => void;
    readonly onError: (code: string, message: string) => void;
    readonly onEnd: () => void;
  }): void;
  stop(): void;
  abort(): void;
}

export interface DesktopMicPermissionPort {
  getPermissionsStatus?: () => Promise<{
    readonly ok: boolean;
    readonly data?: {
      readonly macOsSupported: boolean;
      readonly permissions: {
        readonly microphone: {
          readonly status: string;
          readonly canRequest: boolean;
          readonly canOpenSettings: boolean;
        };
      };
    };
  }>;
  requestPermission?: (input: { readonly kind: "microphone" }) => Promise<{
    readonly ok: boolean;
    readonly data?: {
      readonly granted: boolean;
    };
  }>;
  openPermissionSettings?: (input: { readonly kind: "microphone" }) => Promise<unknown>;
}

export const MAX_VOICE_DURATION_MS = 120_000;

export const INITIAL_VOICE_INPUT_SNAPSHOT: VoiceInputSnapshot = Object.freeze({
  phase: "idle",
  interimTranscript: "",
  errorCode: null,
  errorMessage: null,
  canOpenMicSettings: false,
});

interface BrowserSpeechRecognitionInstance {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  processLocally?: boolean;
  onresult: ((ev: {
    readonly resultIndex: number;
    readonly results: ArrayLike<{
      readonly isFinal: boolean;
      readonly 0?: { readonly transcript?: string };
    }>;
  }) => void) | null;
  onerror: ((ev: { readonly error?: string; readonly message?: string }) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
  abort(): void;
}

interface BrowserSpeechRecognitionCtor {
  new (): BrowserSpeechRecognitionInstance;
  readonly prototype?: Record<string, unknown>;
  available?: (options: {
    readonly langs: readonly string[];
    readonly processLocally: true;
  }) => Promise<string> | string;
}

/**
 * Create a strictly on-device browser SpeechRecognition adapter.
 * Fails closed (`null`) if the runtime does not expose W3C `processLocally` support AND
 * `SpeechRecognition.available({ langs, processLocally: true })` so cloud-capable or
 * unknown Web Speech backends can NEVER be started.
 */
export function createBrowserLocalSpeechRecognizer(
  win: unknown = typeof window !== "undefined" ? window : undefined,
): LocalSpeechRecognizerPort | null {
  if (!win || typeof win !== "object") return null;
  const w = win as {
    SpeechRecognition?: BrowserSpeechRecognitionCtor;
    webkitSpeechRecognition?: BrowserSpeechRecognitionCtor;
    navigator?: { language?: string };
  };
  const Ctor = w.SpeechRecognition ?? w.webkitSpeechRecognition;
  if (typeof Ctor !== "function") return null;

  // Fail closed unless the constructor explicitly advertises on-device `processLocally`
  // AND exposes the W3C `available({ langs, processLocally: true })` availability check.
  const hasProcessLocally = Boolean(Ctor.prototype && "processLocally" in Ctor.prototype);
  const availableFn = Ctor.available;
  if (!hasProcessLocally || typeof availableFn !== "function") {
    return null;
  }

  const targetLang =
    typeof w.navigator?.language === "string" && w.navigator.language.trim().length > 0
      ? w.navigator.language.trim()
      : "en-US";

  let active: BrowserSpeechRecognitionInstance | null = null;
  let verifiedOnDevice = false;

  return {
    onDevice: true,
    async verifyOnDeviceAvailable(): Promise<boolean> {
      try {
        const status = await availableFn.call(Ctor, {
          langs: [targetLang],
          processLocally: true,
        });
        verifiedOnDevice = status === "available";
        return verifiedOnDevice;
      } catch {
        verifiedOnDevice = false;
        return false;
      }
    },
    start(callbacks) {
      if (!verifiedOnDevice) {
        throw new Error("On-device speech recognition availability was not verified.");
      }
      if (active) {
        try {
          active.abort();
        } catch {
          // Ignore stale recognizer cleanup.
        }
      }
      const instance = new Ctor();
      instance.continuous = false;
      instance.interimResults = true;
      instance.lang = targetLang;
      instance.processLocally = true;
      if (instance.processLocally !== true) {
        throw new Error("Speech recognition instance refused local-only mode.");
      }
      instance.onresult = (ev) => {
        for (let i = ev.resultIndex; i < ev.results.length; i += 1) {
          const item = ev.results[i];
          const text = item?.[0]?.transcript ?? "";
          if (text) {
            callbacks.onResult({ transcript: text, isFinal: Boolean(item?.isFinal) });
          }
        }
      };
      instance.onerror = (ev) => {
        const code = String(ev?.error ?? "recognition_error");
        const message =
          code === "not-allowed" || code === "service-not-allowed"
            ? "Microphone access was denied."
            : ev?.message || "Voice input failed.";
        callbacks.onError(code, message);
      };
      instance.onend = () => {
        if (active === instance) {
          active = null;
        }
        callbacks.onEnd();
      };
      active = instance;
      instance.start();
    },
    stop() {
      active?.stop();
    },
    abort() {
      const current = active;
      active = null;
      try {
        current?.abort();
      } catch {
        // Ignore abort errors.
      }
    },
  };
}

export interface LocalVoiceInputControllerOptions {
  readonly recognizer: LocalSpeechRecognizerPort | null;
  readonly permissions?: DesktopMicPermissionPort | null;
  readonly maxDurationMs?: number;
  readonly onTranscriptCommit: (text: string) => void;
  readonly onSnapshotChange?: (snapshot: VoiceInputSnapshot) => void;
}

export class LocalVoiceInputController {
  private readonly recognizer: LocalSpeechRecognizerPort | null;
  private readonly permissions: DesktopMicPermissionPort | null;
  private readonly maxDurationMs: number;
  private readonly onTranscriptCommit: (text: string) => void;
  private readonly onSnapshotChange: ((snapshot: VoiceInputSnapshot) => void) | null;
  private snapshot: VoiceInputSnapshot = INITIAL_VOICE_INPUT_SNAPSHOT;
  private generation = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: LocalVoiceInputControllerOptions) {
    this.recognizer = options.recognizer;
    this.permissions = options.permissions ?? null;
    this.maxDurationMs = Math.min(Math.max(5_000, options.maxDurationMs ?? MAX_VOICE_DURATION_MS), MAX_VOICE_DURATION_MS);
    this.onTranscriptCommit = options.onTranscriptCommit;
    this.onSnapshotChange = options.onSnapshotChange ?? null;
  }

  getSnapshot(): VoiceInputSnapshot {
    return this.snapshot;
  }

  isSupported(): boolean {
    return this.recognizer !== null && this.recognizer.onDevice === true;
  }

  private setSnapshot(next: VoiceInputSnapshot): void {
    this.snapshot = Object.freeze(next);
    this.onSnapshotChange?.(this.snapshot);
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  async start(options: { readonly userInitiated: boolean }): Promise<boolean> {
    if (options.userInitiated !== true) {
      this.setSnapshot({
        phase: "error",
        interimTranscript: "",
        errorCode: "permission_denied",
        errorMessage: "Voice input requires a direct user action.",
        canOpenMicSettings: false,
      });
      return false;
    }
    if (!this.isSupported() || !this.recognizer) {
      this.setSnapshot({
        phase: "error",
        interimTranscript: "",
        errorCode: "unsupported",
        errorMessage: "Local on-device speech recognition is unavailable in this environment.",
        canOpenMicSettings: false,
      });
      return false;
    }

    const runGen = ++this.generation;
    this.clearTimer();

    // Confirm on-device language/engine availability BEFORE touching the microphone or calling start().
    if (typeof this.recognizer.verifyOnDeviceAvailable === "function") {
      let onDeviceReady = false;
      try {
        onDeviceReady = Boolean(await this.recognizer.verifyOnDeviceAvailable());
      } catch {
        onDeviceReady = false;
      }
      if (runGen !== this.generation) return false;
      if (!onDeviceReady) {
        this.setSnapshot({
          phase: "error",
          interimTranscript: "",
          errorCode: "unsupported",
          errorMessage: "On-device speech recognition is not available for this language.",
          canOpenMicSettings: false,
        });
        return false;
      }
    }

    // Explicit OS microphone permission check on macOS Desktop before starting capture.
    if (this.permissions?.getPermissionsStatus) {
      this.setSnapshot({
        phase: "requesting_permission",
        interimTranscript: "",
        errorCode: null,
        errorMessage: null,
        canOpenMicSettings: false,
      });
      try {
        const res = await this.permissions.getPermissionsStatus();
        if (runGen !== this.generation) return false;
        const mic = res.ok ? res.data?.permissions?.microphone : undefined;
        if (res.ok && res.data?.macOsSupported && mic) {
          if (mic.status === "denied" || mic.status === "restricted") {
            this.setSnapshot({
              phase: "error",
              interimTranscript: "",
              errorCode: "permission_denied",
              errorMessage: "Microphone permission is blocked in System Settings.",
              canOpenMicSettings: mic.canOpenSettings,
            });
            return false;
          }
          if (mic.status === "not-determined" && this.permissions.requestPermission) {
            const req = await this.permissions.requestPermission({ kind: "microphone" });
            if (runGen !== this.generation) return false;
            if (!req.ok || !req.data?.granted) {
              this.setSnapshot({
                phase: "error",
                interimTranscript: "",
                errorCode: "permission_denied",
                errorMessage: "Microphone permission was not granted.",
                canOpenMicSettings: mic.canOpenSettings,
              });
              return false;
            }
          }
        }
      } catch {
        if (runGen !== this.generation) return false;
        this.setSnapshot({
          phase: "error",
          interimTranscript: "",
          errorCode: "permission_denied",
          errorMessage: "Could not verify microphone permission.",
          canOpenMicSettings: false,
        });
        return false;
      }
    }

    if (runGen !== this.generation) return false;

    this.setSnapshot({
      phase: "listening",
      interimTranscript: "",
      errorCode: null,
      errorMessage: null,
      canOpenMicSettings: false,
    });

    this.timer = setTimeout(() => {
      if (runGen !== this.generation) return;
      this.abort("duration_limit");
    }, this.maxDurationMs);

    try {
      this.recognizer.start({
        onResult: (ev) => {
          if (runGen !== this.generation) return;
          const cleaned = ev.transcript.trim();
          if (!cleaned) return;
          if (ev.isFinal) {
            this.setSnapshot({
              ...this.snapshot,
              interimTranscript: "",
            });
            this.onTranscriptCommit(cleaned);
          } else {
            this.setSnapshot({
              ...this.snapshot,
              interimTranscript: cleaned,
            });
          }
        },
        onError: (code, message) => {
          if (runGen !== this.generation) return;
          this.clearTimer();
          const denied = code === "not-allowed" || code === "service-not-allowed";
          this.setSnapshot({
            phase: "error",
            interimTranscript: "",
            errorCode: denied ? "permission_denied" : "recognition_error",
            errorMessage: message || "Voice input failed.",
            canOpenMicSettings: denied && typeof this.permissions?.openPermissionSettings === "function",
          });
        },
        onEnd: () => {
          if (runGen !== this.generation) return;
          this.clearTimer();
          if (this.snapshot.phase === "listening") {
            this.setSnapshot(INITIAL_VOICE_INPUT_SNAPSHOT);
          }
        },
      });
      return true;
    } catch {
      this.clearTimer();
      this.setSnapshot({
        phase: "error",
        interimTranscript: "",
        errorCode: "recognition_error",
        errorMessage: "Could not start local voice input.",
        canOpenMicSettings: false,
      });
      return false;
    }
  }

  stop(): void {
    this.clearTimer();
    try {
      this.recognizer?.stop();
    } catch {
      // Ignore stop errors.
    }
    if (this.snapshot.phase === "listening" || this.snapshot.phase === "requesting_permission") {
      this.generation += 1;
      this.setSnapshot(INITIAL_VOICE_INPUT_SNAPSHOT);
    }
  }

  abort(reason?: "duration_limit"): void {
    this.generation += 1;
    this.clearTimer();
    try {
      this.recognizer?.abort();
    } catch {
      // Ignore abort errors.
    }
    if (reason === "duration_limit") {
      this.setSnapshot({
        phase: "error",
        interimTranscript: "",
        errorCode: "duration_limit",
        errorMessage: "Voice input stopped after the 2 minute limit.",
        canOpenMicSettings: false,
      });
    } else {
      this.setSnapshot(INITIAL_VOICE_INPUT_SNAPSHOT);
    }
  }

  async openMicSettings(): Promise<void> {
    await this.permissions?.openPermissionSettings?.({ kind: "microphone" });
  }
}
