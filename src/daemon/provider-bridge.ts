/**
 * Local CLI / ACP provider registry & bounded execution run manager for the `cswarm` daemon
 * (Phase B1, blueprint §5 & §5.1).
 *
 * Bridges:
 * - Local ACP v1 host providers (`claude`, `codex`, `grok`, `opencode` in `src/host/`)
 * - First-class `--provider t3` runtime verification (`verifyT3Runtime` in `src/cloud/native-wake-t3.ts`)
 *
 * Enforces strict cwd confinement inside explicitly registered workspace roots,
 * bounded concurrency/retention, AbortController cancellation, secret redaction,
 * and clean shutdown reaping.
 */
import { randomUUID } from "node:crypto";
import { verifyT3RuntimeBinding, type VerifyT3RuntimeInput } from "../cloud/native-wake-t3.js";
import {
  DaemonSecurityError,
  confinePathInsideRoots,
  redactDaemonSecret,
} from "./auth.js";
import {
  LOCAL_PROVIDER_IDS,
  type LocalExecutionRunRecord,
  type LocalProviderId,
  type LocalProviderInfo,
  type LocalT3StatusResult,
} from "./types.js";

const DEFAULT_MAX_ACTIVE_RUNS = 16;
const MAX_RETAINED_RUNS = 200;
const MAX_PROMPT_BYTES = 32 * 1024;
const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export interface LocalRunExecutionRequest {
  readonly runId: string;
  readonly workspaceId: string;
  readonly threadId: string;
  readonly provider: LocalProviderId;
  readonly cwd: string;
  readonly prompt: string;
  readonly signal: AbortSignal;
}

export interface LocalRunExecutionResult {
  readonly summary: string;
}

export type LocalRunExecutor = (
  request: LocalRunExecutionRequest,
) => Promise<LocalRunExecutionResult>;

export interface T3BindingConfig {
  readonly t3Home: string;
  readonly projectId: string;
  readonly threadId: string;
  readonly authTokenFile?: string;
}

export interface LocalProviderBridgeOptions {
  readonly canonicalWorkspaceRoots: readonly string[];
  readonly providers?: readonly LocalProviderInfo[];
  readonly executor?: LocalRunExecutor;
  readonly maxActiveRuns?: number;
  readonly t3Binding?: T3BindingConfig | null;
  readonly verifyT3Options?: Omit<VerifyT3RuntimeInput, "t3Home" | "projectId" | "threadId" | "authTokenFile">;
  readonly now?: () => Date;
}

const DEFAULT_PROVIDERS: readonly LocalProviderInfo[] = Object.freeze([
  { id: "claude", kind: "acp", available: true },
  { id: "codex", kind: "acp", available: true },
  { id: "grok", kind: "acp", available: true },
  { id: "opencode", kind: "acp", available: true },
  { id: "t3", kind: "t3_wake", available: true },
]);

export class LocalProviderBridge {
  private readonly canonicalWorkspaceRoots: readonly string[];
  private readonly providers: readonly LocalProviderInfo[];
  private readonly executor: LocalRunExecutor | null;
  private readonly maxActiveRuns: number;
  private readonly t3Binding: T3BindingConfig | null;
  private readonly verifyT3Options: Omit<VerifyT3RuntimeInput, "t3Home" | "projectId" | "threadId" | "authTokenFile">;
  private readonly now: () => Date;

  private readonly runs = new Map<string, LocalExecutionRunRecord>();
  private readonly inFlightRuns = new Set<string>();
  private readonly inFlightPromises = new Map<string, Promise<void>>();
  private readonly controllers = new Map<string, AbortController>();
  private readonly runOrder: string[] = [];

  constructor(options: LocalProviderBridgeOptions) {
    this.canonicalWorkspaceRoots = options.canonicalWorkspaceRoots;
    this.providers = options.providers ?? DEFAULT_PROVIDERS;
    this.executor = options.executor ?? null;
    const cap = options.maxActiveRuns ?? DEFAULT_MAX_ACTIVE_RUNS;
    if (!Number.isInteger(cap) || cap < 1 || cap > 128) {
      throw new DaemonSecurityError("invalid_config", "maxActiveRuns must be an integer in 1..128.", 400);
    }
    this.maxActiveRuns = cap;
    this.t3Binding = options.t3Binding ?? null;
    this.verifyT3Options = options.verifyT3Options ?? {};
    this.now = options.now ?? (() => new Date());
  }

  listProviders(): readonly LocalProviderInfo[] {
    return this.providers;
  }

  getActiveRunCount(): number {
    return this.inFlightRuns.size;
  }

  listRuns(filter: { readonly workspaceId: string; readonly threadId?: string }): readonly LocalExecutionRunRecord[] {
    if (!ID_RE.test(filter.workspaceId)) {
      throw new DaemonSecurityError("invalid_params", "workspaceId must be a valid identifier.", 400);
    }
    if (filter.threadId !== undefined && !ID_RE.test(filter.threadId)) {
      throw new DaemonSecurityError("invalid_params", "threadId must be a valid identifier.", 400);
    }
    const out: LocalExecutionRunRecord[] = [];
    for (const run of this.runs.values()) {
      if (run.workspaceId !== filter.workspaceId) continue;
      if (filter.threadId !== undefined && run.threadId !== filter.threadId) continue;
      out.push(run);
    }
    return out;
  }

  async startRun(input: {
    readonly workspaceId: string;
    readonly threadId: string;
    readonly provider: string;
    readonly cwd: string;
    readonly prompt: string;
  }): Promise<LocalExecutionRunRecord> {
    if (!ID_RE.test(input.workspaceId)) {
      throw new DaemonSecurityError("invalid_params", "workspaceId must be a valid identifier.", 400);
    }
    if (!ID_RE.test(input.threadId)) {
      throw new DaemonSecurityError("invalid_params", "threadId must be a valid identifier.", 400);
    }
    if (!LOCAL_PROVIDER_IDS.includes(input.provider as LocalProviderId)) {
      throw new DaemonSecurityError("unknown_provider", `Unsupported local provider: ${input.provider}.`, 400);
    }
    const providerId = input.provider as LocalProviderId;
    const providerInfo = this.providers.find((p) => p.id === providerId);
    if (!providerInfo || !providerInfo.available) {
      throw new DaemonSecurityError("provider_unavailable", `Local provider ${providerId} is not available.`, 400);
    }
    if (typeof input.prompt !== "string" || input.prompt.trim().length === 0) {
      throw new DaemonSecurityError("invalid_params", "prompt must be a non-empty string.", 400);
    }
    if (Buffer.byteLength(input.prompt, "utf8") > MAX_PROMPT_BYTES) {
      throw new DaemonSecurityError("prompt_too_large", "prompt exceeds 32 KiB bound.", 400);
    }

    const confinedCwd = await confinePathInsideRoots(input.cwd, this.canonicalWorkspaceRoots);

    if (!this.executor) {
      throw new DaemonSecurityError("executor_not_configured", "No local execution runner is configured for this daemon.", 501);
    }

    // Check AND reserve capacity synchronously AFTER all async path validation completes
    // (zero await gap between cap check and reservation, preventing concurrent bursts
    // from bypassing maxActiveRuns). Capacity is retained in `inFlightRuns` until the
    // executor promise actually settles (even after cancelRun).
    if (this.inFlightRuns.size >= this.maxActiveRuns) {
      throw new DaemonSecurityError(
        "run_capacity_exceeded",
        `Maximum concurrent local runs (${this.maxActiveRuns}) reached.`,
        429,
      );
    }

    const runId = `run_${randomUUID()}`;
    const startedAt = this.now().toISOString();
    const initial: LocalExecutionRunRecord = Object.freeze({
      runId,
      workspaceId: input.workspaceId,
      threadId: input.threadId,
      provider: providerId,
      cwd: confinedCwd,
      status: "running",
      startedAt,
      finishedAt: null,
      summary: null,
      error: null,
    });
    const controller = new AbortController();
    this.inFlightRuns.add(runId);
    this.runs.set(runId, initial);
    this.controllers.set(runId, controller);
    this.runOrder.push(runId);
    this.pruneRetainedRuns();

    const executor = this.executor;
    const settlement = Promise.resolve()
      .then(() =>
        executor({
          runId,
          workspaceId: input.workspaceId,
          threadId: input.threadId,
          provider: providerId,
          cwd: confinedCwd,
          prompt: input.prompt,
          signal: controller.signal,
        }),
      )
      .then(
        (res) => {
          const current = this.runs.get(runId);
          if (!current || current.status === "cancelled") return;
          this.runs.set(
            runId,
            Object.freeze({
              ...current,
              status: "completed",
              finishedAt: this.now().toISOString(),
              summary: redactDaemonSecret(String(res.summary ?? "")),
              error: null,
            }),
          );
        },
        (error: unknown) => {
          const current = this.runs.get(runId);
          if (!current || current.status === "cancelled") return;
          const msg = error instanceof Error ? error.message : String(error);
          this.runs.set(
            runId,
            Object.freeze({
              ...current,
              status: controller.signal.aborted ? "cancelled" : "failed",
              finishedAt: this.now().toISOString(),
              error: redactDaemonSecret(msg),
            }),
          );
        },
      )
      .finally(() => {
        this.controllers.delete(runId);
        this.inFlightRuns.delete(runId);
        this.inFlightPromises.delete(runId);
      });
    this.inFlightPromises.set(runId, settlement);

    return initial;
  }

  cancelRun(input: { readonly workspaceId: string; readonly runId: string }): LocalExecutionRunRecord {
    if (!ID_RE.test(input.workspaceId) || !ID_RE.test(input.runId)) {
      throw new DaemonSecurityError("invalid_params", "workspaceId and runId must be valid identifiers.", 400);
    }
    const existing = this.runs.get(input.runId);
    if (!existing || existing.workspaceId !== input.workspaceId) {
      throw new DaemonSecurityError("run_not_found", "Execution run not found in this workspace.", 404);
    }
    // Signal abort, but DO NOT remove from `inFlightRuns`: capacity remains reserved
    // until the executor promise actually settles in `.finally()`.
    const controller = this.controllers.get(input.runId);
    if (controller) {
      controller.abort();
    }
    if (existing.status === "queued" || existing.status === "running") {
      const updated: LocalExecutionRunRecord = Object.freeze({
        ...existing,
        status: "cancelled",
        finishedAt: this.now().toISOString(),
      });
      this.runs.set(input.runId, updated);
      return updated;
    }
    return existing;
  }

  cancelAllRuns(): void {
    for (const [runId, controller] of this.controllers.entries()) {
      controller.abort();
      const existing = this.runs.get(runId);
      if (existing && (existing.status === "queued" || existing.status === "running")) {
        this.runs.set(
          runId,
          Object.freeze({
            ...existing,
            status: "cancelled",
            finishedAt: this.now().toISOString(),
          }),
        );
      }
    }
  }

  async waitForAllRunsToSettle(): Promise<void> {
    while (this.inFlightPromises.size > 0) {
      await Promise.allSettled([...this.inFlightPromises.values()]);
    }
  }

  async getT3Status(): Promise<LocalT3StatusResult> {
    if (!this.t3Binding) {
      return Object.freeze({ configured: false, verified: false });
    }
    try {
      const verified = await verifyT3RuntimeBinding({
        t3Home: this.t3Binding.t3Home,
        projectId: this.t3Binding.projectId,
        threadId: this.t3Binding.threadId,
        ...(this.t3Binding.authTokenFile ? { authTokenFile: this.t3Binding.authTokenFile } : {}),
        ...this.verifyT3Options,
      });
      return Object.freeze({
        configured: true,
        verified: true,
        environmentId: verified.environmentId,
        projectId: verified.projectId,
        threadId: verified.threadId,
        origin: verified.origin,
        pid: verified.pid,
      });
    } catch (error) {
      const errCode =
        error && typeof error === "object" && "code" in error && typeof (error as { code?: unknown }).code === "string"
          ? (error as { code: string }).code
          : "t3_verification_failed";
      const message = error instanceof Error ? redactDaemonSecret(error.message) : "T3 runtime verification failed.";
      return Object.freeze({
        configured: true,
        verified: false,
        errorCode: errCode,
        message,
      });
    }
  }

  private pruneRetainedRuns(): void {
    while (this.runOrder.length > MAX_RETAINED_RUNS) {
      const oldest = this.runOrder[0]!;
      if (this.inFlightRuns.has(oldest)) break;
      this.runOrder.shift();
      this.runs.delete(oldest);
    }
  }
}
