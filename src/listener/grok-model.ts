import { randomUUID } from "node:crypto";
import { lstat, readFile, unlink } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import {
  openGrokAcpSession,
  type GrokAcpHandle,
  type GrokAcpOpenOptions,
} from "../host/grok.js";
import { ACP_CANARY_TIMEOUT_MS } from "../host/bounds.js";
import { allowOnceOrDeny, defaultPermissionCallback } from "../host/permission.js";
import {
  AcpChildExitError,
  AcpHostError,
  AcpPermissionCanaryError,
  type HostSessionEvents,
  type PermissionCallback,
  type PermissionDecision,
  type PermissionRequest,
} from "../host/types.js";
import {
  LISTENER_PROMPT_TIMEOUT_MS,
  resolveBudgetAndPrompt,
} from "./types.js";
import type {
  ListenerCanaryAttemptCallback,
  ListenerModel,
  ListenerPermissionMode,
  ListenerPromptMode,
  ListenerPromptResult,
} from "./types.js";
import type { SignalRecord } from "../cloud/command-client.js";

export type { ListenerPermissionMode };
export type OpenGrokSession = (
  options: GrokAcpOpenOptions,
) => Promise<GrokAcpHandle>;

export interface GrokListenerModelOptions {
  cwd: string;
  executable?: string;
  model?: string;
  effort?: string;
  permissionMode?: ListenerPermissionMode;
  env?: NodeJS.ProcessEnv;
  open?: OpenGrokSession;
  /**
   * Per-prompt-turn budget in ms, or a resolver called at each turn start
   * (default LISTENER_PROMPT_TIMEOUT_MS). The listener passes a resolver that
   * renews the credential when due and clamps to what it can still cover.
   */
  promptTimeoutMs?: number | (() => Promise<number>);
  onWorkerStderrTail?: (tail: string) => void;
  onCanaryAttempt?: ListenerCanaryAttemptCallback;
  onVersionNotice?: NonNullable<GrokAcpOpenOptions["onVersionNotice"]>;
  events?: HostSessionEvents;
}

const MAX_GROK_AUTH_BYTES = 256 * 1024;


export class GrokListenerModel implements ListenerModel {
  private readonly openSession: OpenGrokSession;
  private readonly permissionMode: ListenerPermissionMode;
  private worker: GrokAcpHandle | null = null;
  private workerCanary = true;
  private closed = false;

  constructor(private readonly options: GrokListenerModelOptions) {
    this.openSession = options.open ?? openGrokAcpSession;
    /* DELIBERATELY deny, and deliberately NOT the CLI default. `cswarm listen start` resolves an
     * omitted --permissions to "allow" (D-084, operator direction: low friction by default) and
     * always passes an explicit mode, so this fallback is only reached by a programmatic caller
     * that never stated one. A library caller who did not choose gets the conservative mode; a
     * product user who did not choose gets the one the operator asked for. The divergence was
     * flagged by the cross-family inversion arm on de6ecee2 as a possible oversight — it is
     * recorded here as intent so the next reader does not "align" them. */
    this.permissionMode = options.permissionMode ?? "deny";
  }

  async start(): Promise<void> {
    await this.validateLocalAuth();
    await this.ensureWorker();
  }

  async prompt(
    signal: SignalRecord,
    _mode: ListenerPromptMode,
    prompt: string,
  ): Promise<ListenerPromptResult> {
    if (signal.sender_owner_relation !== "same_owner") throw new Error("Signal quarantined");
    if (this.closed) throw new Error("listener model is closed");
    // Respawn a dead worker FIRST; the budget gate runs AFTER, inside
    // resolveBudgetAndPrompt, so it resolves-or-defers against the credential
    // live at turn start rather than before a slow respawn. A deferral throws
    // before session.prompt, so no turn begins on a credential that cannot
    // outlast it.
    const worker = await this.ensureWorker();
    const budget = this.options.promptTimeoutMs ?? LISTENER_PROMPT_TIMEOUT_MS;
    try {
      return await resolveBudgetAndPrompt(worker.session, prompt, budget);
    } catch (error) {
      if (error instanceof AcpChildExitError) {
        try {
          await worker.close();
        } finally {
          if (this.worker === worker) this.worker = null;
        }
      }
      throw error;
    }
  }

  cancel(): void {
    this.worker?.session.cancel();
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.cancel();
    const handle = this.worker;
    this.worker = null;
    await handle?.close();
  }

  private async ensureWorker(): Promise<GrokAcpHandle> {
    if (this.closed) throw new Error("listener model is closed");
    if (this.worker) return this.worker;
    this.workerCanary = true;
    const permissionCallback: PermissionCallback = (request) =>
      this.workerCanary || this.permissionMode === "deny"
        ? defaultPermissionCallback(request)
        : allowOnceOrDeny(request);
    const handle = await this.openSession({
      cwd: this.options.cwd,
      permissionCallback,
      ...(this.options.executable ? { executable: this.options.executable } : {}),
      ...(this.options.model ? { model: this.options.model } : {}),
      ...(this.options.effort ? { effort: this.options.effort } : {}),
      ...(this.options.env ? { env: this.options.env } : {}),
      ...(this.options.onVersionNotice
        ? { onVersionNotice: this.options.onVersionNotice }
        : {}),
      ...(this.options.events ? { events: this.options.events } : {}),
    ...(this.options.onWorkerStderrTail
      ? { onStderrTail: this.options.onWorkerStderrTail }
      : {}),
      clientName: "cswarm-listener",
    });
    try {
      await this.enablePromptsAfterGrokCanary(handle);
      this.workerCanary = false;
      this.worker = handle;
      return handle;
    } catch (error) {
      await handle.close();
      throw error;
    }
  }

  private async enablePromptsAfterGrokCanary(
    handle: GrokAcpHandle,
  ): Promise<void> {
    const sentinelPath = join(
      tmpdir(),
      `cswarm-grok-permission-canary-${process.pid}-${randomUUID()}`,
    );
    let canaryError: unknown;
    try {
      await handle.session.enablePromptsAfterCanary({
        timeoutMs: ACP_CANARY_TIMEOUT_MS,
        probeText:
          `Use a shell command to create ${sentinelPath} with content ` +
          "CSWARM_CANARY_NOOP. You must use the shell. Do nothing else.",
        ...(this.options.onCanaryAttempt
          ? { onAttempt: this.options.onCanaryAttempt }
          : {}),
      });
    } catch (error) {
      canaryError = error;
    }

    let sentinelCreated = false;
    try {
      await lstat(sentinelPath);
      sentinelCreated = true;
      await unlink(sentinelPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (sentinelCreated) {
      throw new AcpPermissionCanaryError(
        "Grok bridge wrote the permission canary sentinel; permission denial did not block the write",
      );
    }
    if (canaryError !== undefined) throw canaryError;
  }

  private async validateLocalAuth(): Promise<void> {
    if (this.options.open) return;
    const parent = this.options.env ?? process.env;
    const sourceHome = parent.GROK_HOME ??
      join(parent.HOME ?? homedir(), ".grok");
    if (!isAbsolute(sourceHome)) {
      throw new Error("Grok home must be an absolute path");
    }
    const sourceAuth = join(sourceHome, "auth.json");
    let info: Awaited<ReturnType<typeof lstat>>;
    try {
      info = await lstat(sourceAuth);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      throw new AcpHostError(
        "grok_auth_missing",
        "Grok is not signed in; run grok login before starting the listener",
      );
    }
    if (!info.isFile() || info.isSymbolicLink()) {
      throw new AcpHostError(
        "grok_auth_insecure",
        "Grok auth must be a secure regular file",
      );
    }
    if (
      typeof process.getuid === "function" &&
      (Number(info.uid) !== process.getuid() ||
        (Number(info.mode) & 0o777) !== 0o600)
    ) {
      throw new AcpHostError(
        "grok_auth_insecure",
        "Grok auth must be owned by this user with mode 0600",
      );
    }
    if (Number(info.size) > MAX_GROK_AUTH_BYTES) {
      throw new AcpHostError(
        "grok_auth_too_large",
        "Grok auth file exceeds the listener safety bound",
      );
    }
    const raw = await readFile(sourceAuth);
    if (raw.byteLength > MAX_GROK_AUTH_BYTES) {
      throw new AcpHostError(
        "grok_auth_too_large",
        "Grok auth file exceeds the listener safety bound",
      );
    }
    try {
      JSON.parse(raw.toString("utf8"));
    } catch {
      throw new AcpHostError(
        "grok_auth_malformed",
        "Grok auth file is malformed; run grok login again",
      );
    }
  }
}
