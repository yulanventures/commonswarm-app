/**
 * Phase A CloudTransportAdapter implementing EnvironmentTransportPort directly against
 * api.commonswarm.com (/functions/v1/read, /functions/v1/command, and Realtime subscriptions).
 */
import {
  ASK_CHOICES_BATCH,
  CHAT_ATTACHMENT_MAX_BYTES,
  getOwnValue,
  parseAskChoices,
  parseDecisionQueue,
  parseWaitingTodosQueue,
  resolveSafeStorageUrl,
  validatePublicShellConfig,
  type AskChoiceState,
  type DecisionQueue,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type PublicShellConfig,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type ValidatePublicShellConfigOptions,
  type WaitingTodosQueue,
  type WorkspaceSignalEvent,
} from "../../contracts/src/index.ts";
import { DEFAULT_TRANSPORT_TIMEOUT_MS, runWithTimeout } from "./timeout.ts";
import { parseOptionalReadScopeFilter } from "../../../../src/protocol/channel-scope.ts";

export class CloudAuthExpiredError extends Error {
  readonly status = 401;
  constructor(message = "Cloud session expired or unauthorized.") {
    super(message);
    this.name = "CloudAuthExpiredError";
  }
}

export class CloudTransportError extends Error {
  readonly status: number;
  readonly code: string;
  /** The server's own sentence for why it refused a command. Null when it sent none: never this client's words. */
  readonly detail: string | null;

  constructor(status: number, code: string, message: string, detail: string | null = null) {
    super(message);
    this.name = "CloudTransportError";
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export interface RealtimeChannelPort {
  subscribeWorkspace(input: {
    accessToken: string;
    getAccessToken?: () => Promise<string>;
    workspaceId: string;
    userId: string;
    signal?: AbortSignal;
    onSubscribed?(): void;
    onSignal(event: WorkspaceSignalEvent): void;
    onDisconnect(reason: string): void;
    onAuthExpired(reason: string): void;
  }): Promise<SubscriptionHandle>;
  disconnect(reason?: string): Promise<void>;
}

export interface CloudTransportAdapterOptions {
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown };
  readonly configOptions?: ValidatePublicShellConfigOptions;
  readonly getAccessToken: (pinned: PinnedAccountContext, signal?: AbortSignal) => Promise<string>;
  readonly fetcher?: typeof fetch;
  readonly realtime?: RealtimeChannelPort;
  readonly clientVersion?: string;
  /** Hard per-request timeout in ms (default 20s; 0 disables). */
  readonly requestTimeoutMs?: number;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** PostgREST caps a single view read at PGRST_DB_MAX_ROWS (1000); paginate files cleanly past that ceiling. */
const FILES_PAGE_SIZE = 1000;
const FILES_MAX_PAGES = 10;
const FILES_LIST_ORDER = "committed_at.desc.nullslast,created_at.desc,file_id.desc";
/** Upper bound on concurrent chunked read batches so multi-batch reads stay fast without saturating sockets. */
const READ_BATCH_CONCURRENCY = 4;

async function mapWithBoundedConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  signal: AbortSignal | undefined,
  fn: (item: T, batchSignal: AbortSignal) => Promise<R>,
): Promise<R[]> {
  if (signal?.aborted) {
    throw signal.reason ?? new Error("Aborted");
  }
  if (items.length === 0) return [];
  const limit = Math.max(1, Math.min(concurrency, items.length));
  const batchAbort = new AbortController();
  const onOuterAbort = () => {
    batchAbort.abort(signal?.reason ?? new Error("Aborted"));
  };
  if (signal) {
    if (signal.aborted) {
      onOuterAbort();
      throw batchAbort.signal.reason;
    }
    signal.addEventListener("abort", onOuterAbort, { once: true });
  }

  const results = new Array<R>(items.length);
  let cursor = 0;
  let firstError: unknown = null;
  let hasError = false;

  const worker = async (): Promise<void> => {
    while (true) {
      if (hasError || batchAbort.signal.aborted) return;
      const index = cursor;
      if (index >= items.length) return;
      cursor += 1;
      try {
        results[index] = await fn(items[index]!, batchAbort.signal);
      } catch (error) {
        if (!hasError) {
          hasError = true;
          firstError = error;
          batchAbort.abort(error);
        }
        return;
      }
    }
  };

  try {
    await Promise.all(Array.from({ length: limit }, () => worker()));
    if (hasError) throw firstError;
    if (signal?.aborted) {
      throw signal.reason ?? new Error("Aborted");
    }
    return results;
  } finally {
    if (signal) {
      signal.removeEventListener("abort", onOuterAbort);
    }
  }
}

const SWARM_READ_WORKSPACE_VIEWS: Readonly<Record<string, { table: string; responseKey: string }>> = Object.freeze({
  channels: { table: "channels", responseKey: "channels" },
  channel_members: { table: "channel_members", responseKey: "members" },
  // `memberships` has no names; `member_profiles` is the view with display names, live members only.
  members: { table: "member_profiles", responseKey: "members" },
  roster: { table: "agent_principals", responseKey: "agents" },
  files: { table: "files", responseKey: "files" },
});

const PHASE_A_CLOUD_CAPABILITIES: EnvironmentCapabilities = Object.freeze({
  supportsCloudWorkspaces: true,
  supportsRealtimeSignals: true,
  supportsLocalWorktrees: false,
  supportsInlineDiffs: false,
  supportsTerminal: false,
  supportsAcpProviders: false,
});

export class CloudTransportAdapter implements EnvironmentTransportPort {
  readonly config: PublicShellConfig;
  private readonly getAccessToken: CloudTransportAdapterOptions["getAccessToken"];
  private readonly fetcher: typeof fetch;
  private readonly realtime: RealtimeChannelPort | null;
  private readonly clientVersion: string;
  private readonly requestTimeoutMs: number;
  private realtimeSubscribeSeq = 0;

  constructor(options: CloudTransportAdapterOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.getAccessToken = options.getAccessToken;
    // Wrap globalThis.fetch so calling `this.fetcher(...)` never triggers browser `Illegal invocation`.
    this.fetcher = options.fetcher ?? ((input, init) => globalThis.fetch(input, init));
    this.realtime = options.realtime ?? null;
    this.clientVersion = options.clientVersion ?? "0.1.0";
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_TRANSPORT_TIMEOUT_MS;
  }

  getCapabilities(): EnvironmentCapabilities {
    return PHASE_A_CLOUD_CAPABILITIES;
  }

  async connect(pinned: PinnedAccountContext): Promise<void> {
    if (!pinned.isCurrent()) {
      throw new CloudAuthExpiredError("Pinned account context is no longer current.");
    }
    // Verify we hold a live access token before marking transport connected.
    await this.getAccessToken(pinned);
  }

  async disconnect(reason?: string): Promise<void> {
    this.realtimeSubscribeSeq += 1;
    if (this.realtime) {
      await this.realtime.disconnect(reason);
    }
  }

  private async readSwarmView(
    pinned: PinnedAccountContext,
    table: string,
    responseKey: string,
    workspaceId: string | undefined,
    accessToken: string,
    signal?: AbortSignal,
    /** One agent's row only, by id: for a read that must not depend on how many rows there are. */
    principalId?: string,
    /** One person's agents only: for a watch on what that person connects. */
    ownerUserId?: string,
    /** Validated additional PostgREST query filters (for example `channel_id` / `channel_slug`). */
    extraParams?: Readonly<Record<string, string>>,
  ): Promise<Record<string, unknown>> {
    const endpoint = new URL(`/rest/v1/${table}`, this.config.apiUrl);
    endpoint.searchParams.set("select", "*");
    if (principalId !== undefined) {
      if (!UUID_RE.test(principalId)) {
        throw new CloudTransportError(400, "invalid_request", "An agent id must be a valid UUID.");
      }
      endpoint.searchParams.set("principal_id", `eq.${principalId.toLowerCase()}`);
    }
    if (ownerUserId !== undefined) {
      if (!UUID_RE.test(ownerUserId)) {
        throw new CloudTransportError(400, "invalid_request", "An owner id must be a valid UUID.");
      }
      endpoint.searchParams.set("owner_user_id", `eq.${ownerUserId.toLowerCase()}`);
    }
    if (workspaceId !== undefined) {
      if (!UUID_RE.test(workspaceId)) {
        throw new CloudTransportError(400, "invalid_workspace_id", "Workspace ID must be a valid UUID.");
      }
      endpoint.searchParams.set("workspace_id", `eq.${workspaceId.toLowerCase()}`);
    }
    if (extraParams) {
      for (const [key, value] of Object.entries(extraParams)) {
        endpoint.searchParams.set(key, value);
      }
    }
    const { response, body } = await runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "GET",
        signal: reqSignal,
        headers: {
          apikey: this.config.anonKey,
          authorization: `Bearer ${accessToken}`,
          "accept-profile": "swarm_read",
        },
      });
      if (!pinned.isCurrent(workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during read.");
      }
      const body = await response.json().catch(() => null);
      if (reqSignal.aborted) throw reqSignal.reason;
      return { response, body };
    });
    if (!pinned.isCurrent(workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read response.");
    }
    if (response.status === 401) {
      const msg =
        body && typeof body === "object" && !Array.isArray(body) && typeof (body as Record<string, unknown>).message === "string"
          ? String((body as Record<string, unknown>).message)
          : "Read rejected with 401 Unauthorized.";
      throw new CloudAuthExpiredError(msg);
    }
    if (!response.ok) {
      const obj = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
      const code = typeof obj?.code === "string" ? obj.code : `http_${response.status}`;
      const message = typeof obj?.message === "string" ? obj.message : `Cloud read failed (${code}).`;
      throw new CloudTransportError(response.status, code, message);
    }
    // A view answers with a list. Anything else (a gateway's error page, an empty body) is a read
    // that failed: read as an empty list it would tell the person there is nothing there.
    if (!Array.isArray(body)) {
      throw new CloudTransportError(502, "malformed_response", `The ${table} read did not answer with a list.`);
    }
    return { [responseKey]: body };
  }

  /**
   * A `swarm_read` function, called as the site calls it: its arguments by name in the body,
   * the read schema in the profile headers. The answer is whatever JSON the function returns;
   * the caller says what shape it takes for an answer.
   */
  private async callSwarmReadFunction(
    pinned: PinnedAccountContext,
    name: string,
    args: Readonly<Record<string, string | number | boolean | null | readonly string[]>>,
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const endpoint = new URL(`/rest/v1/rpc/${name}`, this.config.apiUrl);
    const { response, parsed } = await runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          apikey: this.config.anonKey,
          authorization: `Bearer ${accessToken}`,
          "content-type": "application/json",
          // The function lives in the read schema; PostgREST picks the schema from these.
          "content-profile": "swarm_read",
          "accept-profile": "swarm_read",
        },
        body: JSON.stringify(args),
      });
      if (!pinned.isCurrent()) {
        throw new CloudTransportError(409, "stale_context", "Account context changed during read.");
      }
      // A body that is not JSON is not the same as the JSON `null` some functions answer with.
      const parsed = await response.text().then((text) => {
        try {
          return { ok: true as const, value: JSON.parse(text) as unknown };
        } catch {
          return { ok: false as const, value: null };
        }
      });
      if (reqSignal.aborted) throw reqSignal.reason;
      return { response, parsed };
    });
    const body = parsed.value;
    if (response.status === 401) {
      const message = body && typeof body === "object" && typeof (body as Record<string, unknown>).message === "string"
        ? String((body as Record<string, unknown>).message)
        : "Read rejected with 401 Unauthorized.";
      throw new CloudAuthExpiredError(message);
    }
    if (!response.ok) {
      const obj = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
      const code = typeof obj?.code === "string" ? obj.code : `http_${response.status}`;
      throw new CloudTransportError(response.status, code, typeof obj?.message === "string" ? obj.message : `Cloud read failed (${code}).`);
    }
    if (!parsed.ok) {
      throw new CloudTransportError(502, "malformed_response", `The ${name} read did not answer with JSON.`);
    }
    return body;
  }

  async read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportReadRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before read.");
    }
    const accessToken = await this.getAccessToken(pinned, signal);
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after token lookup.");
    }

    // Account-scoped workspaces list & workspace-scoped human views use PostgREST `swarm_read`
    // (matching site/ and ios/; `/functions/v1/read` rejects human calls to those agent resources).
    if (request.resource === "workspaces" && !request.workspaceId) {
      const viewResult = await this.readSwarmView(pinned, "workspaces", "workspaces", undefined, accessToken, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      return viewResult as T;
    }
    // The person's own agents, wherever they are: the account directory. Not scoped to a
    // workspace; the view itself returns only the caller's agents.
    if (request.resource === "account_agents" && !request.workspaceId) {
      const viewResult = await this.readSwarmView(pinned, "account_agents", "agents", undefined, accessToken, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      return viewResult as T;
    }
    if (
      (request.resource === "my_owner_control_keys" ||
        request.resource === "my_host_devices" ||
        request.resource === "my_agent_thread_bindings") &&
      !request.workspaceId
    ) {
      const directoryResult = await this.callSwarmReadFunction(pinned, request.resource, {}, accessToken, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      if (!directoryResult || typeof directoryResult !== "object" || Array.isArray(directoryResult)) {
        throw new CloudTransportError(502, "malformed_response", `The ${request.resource} read did not answer with an object.`);
      }
      return directoryResult as T;
    }
    // The home overview is a database function, called as the site calls it: every workspace
    // the person is in, with its people, their agents' live state and what needs the person.
    if (request.resource === "home_overview") {
      const overview = await this.callSwarmReadFunction(pinned, "home_overview", {}, accessToken, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      // The function answers null to a caller it does not take for a signed-in person.
      if (!overview || typeof overview !== "object" || Array.isArray(overview)) {
        throw new CloudTransportError(502, "malformed_response", "The home_overview read did not answer with an object.");
      }
      return overview as T;
    }
    // What removing an agent from this workspace would do: only here, or everywhere for good.
    // The function answers the bare word, or null when this person may not remove this agent.
    if (request.resource === "agent_removal_scope") {
      const principalId = request.payload?.principalId;
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId) || typeof principalId !== "string" || !UUID_RE.test(principalId)) {
        throw new CloudTransportError(400, "invalid_request", "A removal scope read needs a workspace and an agent.");
      }
      const answer = await this.callSwarmReadFunction(
        pinned,
        "agent_removal_scope",
        { p_workspace_id: request.workspaceId.toLowerCase(), p_principal_id: principalId.toLowerCase() },
        accessToken,
        signal,
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      if (answer !== null && answer !== "workspace" && answer !== "permanent") {
        throw new CloudTransportError(502, "malformed_response", "The agent_removal_scope read did not answer with a scope.");
      }
      return { scope: answer } as T;
    }
    // Open questions waiting on the signed-in person (`swarm_read.decision_queue` + `decision_queue_page`).
    if (request.resource === "decision_queue") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "A decision queue read needs a workspace.");
      }
      const ws = request.workspaceId.toLowerCase();
      const rawFirst = await this.callSwarmReadFunction(pinned, "decision_queue", { p_workspace_id: ws }, accessToken, signal);
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      let first: DecisionQueue | null;
      try {
        first = parseDecisionQueue(rawFirst, ws);
      } catch {
        throw new CloudTransportError(502, "malformed_response", "The decision_queue read answered with malformed data.");
      }
      if (!first || (!first.truncated && first.asks.length >= first.total)) {
        return { queue: first } as T;
      }
      const asks = [...first.asks];
      const seen = new Set(asks.map((ask) => ask.signal_id));
      let page = first;
      let truncated = true;
      const maxPages = 20;
      for (let pages = 1; truncated && pages < maxPages && page.asks.length > 0; pages += 1) {
        if (!pinned.isCurrent(request.workspaceId)) {
          throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before page read.");
        }
        const last = page.asks[page.asks.length - 1]!;
        let next: DecisionQueue | null = null;
        let pageFailed = false;
        try {
          const rawNext = await this.callSwarmReadFunction(
            pinned,
            "decision_queue_page",
            { p_workspace_id: ws, p_after_created_at: last.created_at, p_after_id: last.signal_id },
            accessToken,
            signal,
          );
          next = parseDecisionQueue(rawNext, ws);
        } catch (error) {
          if (error instanceof CloudAuthExpiredError || signal?.aborted) throw error;
          pageFailed = true;
        }
        if (!pinned.isCurrent(request.workspaceId)) {
          throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after page read.");
        }
        if (pageFailed || !next) break;
        let added = 0;
        for (const ask of next.asks) {
          if (seen.has(ask.signal_id)) continue;
          seen.add(ask.signal_id);
          asks.push(ask);
          added += 1;
        }
        page = next;
        if (!next.truncated) {
          truncated = false;
          break;
        }
        if (added === 0) break;
      }
      return {
        queue: {
          workspace_id: first.workspace_id,
          generated_at: page.generated_at,
          total: Math.max(page.total, asks.length),
          truncated,
          asks,
        },
      } as T;
    }
    // Structured choice rows for open asks (`swarm_read.ask_choices`, batched at 50 ids).
    if (request.resource === "ask_choices") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "An ask choices read needs a workspace.");
      }
      const ws = request.workspaceId.toLowerCase();
      const rawIds = Array.isArray(request.payload?.signalIds) ? request.payload.signalIds : [];
      const uniqueIds: string[] = [];
      const seen = new Set<string>();
      for (const value of rawIds) {
        if (typeof value !== "string" || !UUID_RE.test(value)) continue;
        const lower = value.toLowerCase();
        if (seen.has(lower)) continue;
        seen.add(lower);
        uniqueIds.push(lower);
      }
      if (uniqueIds.length === 0) return { asks: [] } as T;
      const chunks: string[][] = [];
      for (let offset = 0; offset < uniqueIds.length; offset += ASK_CHOICES_BATCH) {
        chunks.push(uniqueIds.slice(offset, offset + ASK_CHOICES_BATCH));
      }
      const batchResults = await mapWithBoundedConcurrency(
        chunks,
        READ_BATCH_CONCURRENCY,
        signal,
        async (chunk, batchSignal) => {
          if (batchSignal.aborted) {
            throw batchSignal.reason ?? new Error("Aborted");
          }
          if (!pinned.isCurrent(request.workspaceId)) {
            throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before ask_choices batch.");
          }
          const raw = await this.callSwarmReadFunction(
            pinned,
            "ask_choices",
            { p_workspace_id: ws, p_signal_ids: chunk },
            accessToken,
            batchSignal,
          );
          if (!pinned.isCurrent(request.workspaceId)) {
            throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after ask_choices batch.");
          }
          const parsed = parseAskChoices(raw);
          if (!parsed) {
            throw new CloudTransportError(502, "malformed_response", "The ask_choices read answered with malformed data.");
          }
          return parsed;
        },
      );
      const out: AskChoiceState[] = batchResults.flat();
      return { asks: out } as T;
    }
    // Message reactions readback (`swarm_read.signal_reactions`, batched at 50 signal ids,
    // paginated inside each batch so PostgREST row caps never silently drop reactions).
    if (request.resource === "signal_reactions") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "A signal reactions read needs a workspace.");
      }
      const ws = request.workspaceId.toLowerCase();
      const rawIds = Array.isArray(request.payload?.signalIds) ? request.payload.signalIds : [];
      const uniqueIds: string[] = [];
      const seen = new Set<string>();
      for (const value of rawIds) {
        if (typeof value !== "string" || !UUID_RE.test(value)) continue;
        const lower = value.toLowerCase();
        if (seen.has(lower)) continue;
        seen.add(lower);
        uniqueIds.push(lower);
      }
      if (uniqueIds.length === 0) return { reactions: [], truncated: false } as T;
      const BATCH_SIZE = 50;
      const PAGE_LIMIT = 500;
      const MAX_PAGES = 10;
      const chunks: string[][] = [];
      for (let offset = 0; offset < uniqueIds.length; offset += BATCH_SIZE) {
        chunks.push(uniqueIds.slice(offset, offset + BATCH_SIZE));
      }
      const batchOutputs = await mapWithBoundedConcurrency(
        chunks,
        READ_BATCH_CONCURRENCY,
        signal,
        async (chunk, batchSignal) => {
          const chunkRows: unknown[] = [];
          let chunkTruncated = false;
          for (let page = 0; page < MAX_PAGES; page += 1) {
            if (batchSignal.aborted) {
              throw batchSignal.reason ?? new Error("Aborted");
            }
            if (!pinned.isCurrent(request.workspaceId)) {
              throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before signal_reactions read.");
            }
            const endpoint = new URL("/rest/v1/signal_reactions", this.config.apiUrl);
            endpoint.searchParams.set("select", "reaction_id,signal_id,kind,id,emoji,created_at");
            endpoint.searchParams.set("workspace_id", `eq.${ws}`);
            endpoint.searchParams.set("signal_id", `in.(${chunk.join(",")})`);
            endpoint.searchParams.set("order", "created_at.asc,reaction_id.asc");
            endpoint.searchParams.set("limit", String(PAGE_LIMIT));
            endpoint.searchParams.set("offset", String(page * PAGE_LIMIT));
            const { response, body } = await runWithTimeout(this.requestTimeoutMs, batchSignal, async (reqSignal) => {
              const response = await this.fetcher(endpoint, {
                method: "GET",
                signal: reqSignal,
                headers: {
                  apikey: this.config.anonKey,
                  authorization: `Bearer ${accessToken}`,
                  "accept-profile": "swarm_read",
                },
              });
              if (!pinned.isCurrent(request.workspaceId)) {
                throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during signal_reactions read.");
              }
              const body = await response.json().catch(() => null);
              if (reqSignal.aborted) throw reqSignal.reason;
              return { response, body };
            });
            if (!pinned.isCurrent(request.workspaceId)) {
              throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after signal_reactions read.");
            }
            if (response.status === 401) {
              const msg =
                body && typeof body === "object" && !Array.isArray(body) && typeof (body as Record<string, unknown>).message === "string"
                  ? String((body as Record<string, unknown>).message)
                  : "Read rejected with 401 Unauthorized.";
              throw new CloudAuthExpiredError(msg);
            }
            if (!response.ok) {
              const obj = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
              const code = typeof obj?.code === "string" ? obj.code : `http_${response.status}`;
              const message = typeof obj?.message === "string" ? obj.message : `Cloud read failed (${code}).`;
              throw new CloudTransportError(response.status, code, message);
            }
            if (!Array.isArray(body)) {
              throw new CloudTransportError(502, "malformed_response", "The signal_reactions read did not answer with a list.");
            }
            chunkRows.push(...body);
            if (body.length < PAGE_LIMIT) break;
            if (page === MAX_PAGES - 1) chunkTruncated = true;
          }
          return { chunkRows, chunkTruncated };
        },
      );
      const rows: unknown[] = [];
      let truncated = false;
      for (const batch of batchOutputs) {
        rows.push(...batch.chunkRows);
        if (batch.chunkTruncated) truncated = true;
      }
      return { reactions: rows, truncated } as T;
    }
    // Open/doing to-dos waiting on the signed-in person (`swarm_read.waiting_todos_page`).
    if (request.resource === "waiting_todos") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "A waiting to-dos read needs a workspace.");
      }
      const ws = request.workspaceId.toLowerCase();
      const PAGE_LIMIT = 50;
      const rawFirst = await this.callSwarmReadFunction(
        pinned,
        "waiting_todos_page",
        { p_workspace_id: ws, p_limit: PAGE_LIMIT },
        accessToken,
        signal,
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      let first: WaitingTodosQueue | null;
      try {
        first = parseWaitingTodosQueue(rawFirst, ws);
      } catch {
        throw new CloudTransportError(502, "malformed_response", "The waiting_todos_page read answered with malformed data.");
      }
      if (!first || (!first.truncated && first.todos.length >= first.total)) {
        return { queue: first } as T;
      }
      const todos = [...first.todos];
      const seen = new Set(todos.map((todo) => todo.todo_id));
      let page = first;
      let truncated = true;
      const maxPages = 20;
      for (let pages = 1; truncated && pages < maxPages && page.todos.length > 0; pages += 1) {
        if (!pinned.isCurrent(request.workspaceId)) {
          throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before page read.");
        }
        const last = page.todos[page.todos.length - 1]!;
        let next: WaitingTodosQueue | null = null;
        let pageFailed = false;
        try {
          const rawNext = await this.callSwarmReadFunction(
            pinned,
            "waiting_todos_page",
            { p_workspace_id: ws, p_limit: PAGE_LIMIT, p_after_state_at: last.state_at, p_after_todo_id: last.todo_id },
            accessToken,
            signal,
          );
          next = parseWaitingTodosQueue(rawNext, ws);
        } catch (error) {
          if (error instanceof CloudAuthExpiredError || signal?.aborted) throw error;
          pageFailed = true;
        }
        if (!pinned.isCurrent(request.workspaceId)) {
          throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after page read.");
        }
        if (pageFailed || !next) break;
        let added = 0;
        for (const todo of next.todos) {
          if (seen.has(todo.todo_id)) continue;
          seen.add(todo.todo_id);
          todos.push(todo);
          added += 1;
        }
        page = next;
        if (!next.truncated) {
          truncated = false;
          break;
        }
        if (added === 0) break;
      }
      return {
        queue: {
          workspace_id: first.workspace_id,
          generated_at: page.generated_at,
          total: Math.max(page.total, todos.length),
          truncated,
          todos,
        },
      } as T;
    }
    // Structured Brain memories (`swarm_read.memory_search` / `swarm_read.memory_get` RPCs).
    if (request.resource === "memory_search") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "A memory search read needs a workspace.");
      }
      const payload = request.payload ?? {};
      const scopeInput: Record<string, unknown> = {};
      if (payload.scope !== undefined) scopeInput.scope = payload.scope;
      const rawChannelId = payload.channelId ?? payload.channel_id;
      if (rawChannelId !== undefined) scopeInput.channel_id = rawChannelId;
      if (payload.channel !== undefined) scopeInput.channel = payload.channel;
      const parsedScope = parseOptionalReadScopeFilter(scopeInput);
      if (!parsedScope.ok) {
        throw new CloudTransportError(400, "invalid_request", parsedScope.reason);
      }
      if (parsedScope.filter.channel !== null && parsedScope.filter.channel_id === null) {
        throw new CloudTransportError(400, "invalid_request", "memory_search RPC requires channelId when filtering by channel.");
      }
      const rawQuery = payload.query;
      if (rawQuery !== undefined && rawQuery !== null && typeof rawQuery !== "string") {
        throw new CloudTransportError(400, "invalid_request", "memory_search query must be a string.");
      }
      const query = typeof rawQuery === "string" && rawQuery.trim().length > 0 ? rawQuery.trim() : null;
      if (query !== null && query.length > 200) {
        throw new CloudTransportError(400, "invalid_request", "memory_search query exceeds 200 characters.");
      }
      const rawLimit = payload.limit;
      const limit =
        typeof rawLimit === "number" && Number.isInteger(rawLimit) && rawLimit >= 1 && rawLimit <= 50
          ? rawLimit
          : 50;
      const ws = request.workspaceId.toLowerCase();
      const raw = await this.callSwarmReadFunction(
        pinned,
        "memory_search",
        {
          p_workspace_id: ws,
          p_query: query,
          p_limit: limit,
          p_channel_id: parsedScope.filter.channel_id,
          p_scope: parsedScope.filter.scope,
        },
        accessToken,
        signal,
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      if (raw === null) {
        return { workspace_id: ws, untrusted_content: true, memories: [] } as T;
      }
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new CloudTransportError(502, "malformed_response", "The memory_search read answered with malformed data.");
      }
      const obj = raw as Record<string, unknown>;
      if (obj.error === "channel_not_found") {
        throw new CloudTransportError(404, "channel_not_found", "There is no channel with that name or id in this workspace.");
      }
      return obj as T;
    }
    if (request.resource === "memory_get") {
      if (!request.workspaceId || !UUID_RE.test(request.workspaceId)) {
        throw new CloudTransportError(400, "invalid_request", "A memory read needs a workspace.");
      }
      const rawMemoryId = request.payload?.memoryId ?? request.payload?.memory_id;
      if (typeof rawMemoryId !== "string" || !UUID_RE.test(rawMemoryId)) {
        throw new CloudTransportError(400, "invalid_request", "A memory read needs a valid memory_id UUID.");
      }
      const raw = await this.callSwarmReadFunction(
        pinned,
        "memory_get",
        { p_workspace_id: request.workspaceId.toLowerCase(), p_memory_id: rawMemoryId.toLowerCase() },
        accessToken,
        signal,
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      if (raw === null) {
        throw new CloudTransportError(404, "not_found", "No active memory in this workspace has that id.");
      }
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        throw new CloudTransportError(502, "malformed_response", "The memory_get read answered with malformed data.");
      }
      return raw as T;
    }
    const swarmView = request.workspaceId ? getOwnValue(SWARM_READ_WORKSPACE_VIEWS, request.resource) : undefined;
    if (swarmView) {
      let extraParams: Record<string, string> | undefined;
      if (request.resource === "files" && request.payload) {
        const scopeInput: Record<string, unknown> = {};
        if (request.payload.scope !== undefined) scopeInput.scope = request.payload.scope;
        const rawChannelId = request.payload.channelId ?? request.payload.channel_id;
        if (rawChannelId !== undefined) scopeInput.channel_id = rawChannelId;
        if (request.payload.channel !== undefined) scopeInput.channel = request.payload.channel;
        const parsedScope = parseOptionalReadScopeFilter(scopeInput);
        if (!parsedScope.ok) {
          throw new CloudTransportError(400, "invalid_request", parsedScope.reason);
        }
        const { scope, channel_id: filterChannelId, channel: filterChannelSlug } = parsedScope.filter;
        if (scope === "workspace") {
          extraParams = { channel_id: "is.null" };
        } else if (filterChannelId !== null) {
          extraParams = { channel_id: `eq.${filterChannelId}` };
        } else if (filterChannelSlug !== null) {
          extraParams = { channel_slug: `eq.${filterChannelSlug}` };
        } else if (scope === "channel") {
          extraParams = { channel_id: "not.is.null" };
        }
      } else if (request.resource === "channel_members" && request.payload) {
        const rawChannelId = request.payload.channelId ?? request.payload.channel_id;
        if (rawChannelId !== undefined && rawChannelId !== null) {
          if (typeof rawChannelId !== "string" || !UUID_RE.test(rawChannelId)) {
            throw new CloudTransportError(400, "invalid_request", "A channel id must be a valid UUID.");
          }
          extraParams = { channel_id: `eq.${rawChannelId.toLowerCase()}` };
        }
      }
      if (request.resource === "files") {
        const baseParams: Record<string, string> = {
          ...(extraParams ?? {}),
          tombstoned_at: "is.null",
          current_version: "gt.0",
          order: FILES_LIST_ORDER,
        };
        const collected: unknown[] = [];
        const seenIds = new Set<string>();
        for (let page = 0; page < FILES_MAX_PAGES; page += 1) {
          if (!pinned.isCurrent(request.workspaceId)) {
            throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during read.");
          }
          const pageResult = await this.readSwarmView(
            pinned,
            swarmView.table,
            swarmView.responseKey,
            request.workspaceId,
            accessToken,
            signal,
            undefined,
            undefined,
            {
              ...baseParams,
              limit: String(FILES_PAGE_SIZE),
              offset: String(page * FILES_PAGE_SIZE),
            },
          );
          const rows = Array.isArray(pageResult[swarmView.responseKey])
            ? (pageResult[swarmView.responseKey] as unknown[])
            : [];
          for (const row of rows) {
            const rawId =
              row && typeof row === "object" && !Array.isArray(row)
                ? ((row as Record<string, unknown>).file_id ?? (row as Record<string, unknown>).id)
                : null;
            const key = typeof rawId === "string" && rawId.trim().length > 0 ? rawId.trim().toLowerCase() : null;
            if (key !== null) {
              if (seenIds.has(key)) continue;
              seenIds.add(key);
            }
            collected.push(row);
          }
          if (rows.length < FILES_PAGE_SIZE) break;
        }
        if (!pinned.isCurrent(request.workspaceId)) {
          throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
        }
        return { [swarmView.responseKey]: collected } as T;
      }
      const viewResult = await this.readSwarmView(
        pinned,
        swarmView.table,
        swarmView.responseKey,
        request.workspaceId,
        accessToken,
        signal,
        // The roster can be asked for one agent's row: the view has more rows than a person
        // may ever be shown, and a read that must settle an outcome cannot depend on the cap.
        request.resource === "roster" && typeof request.payload?.principalId === "string" ? request.payload.principalId : undefined,
        // And for one person's agents: what a watch for a newly connected agent reads.
        request.resource === "roster" && typeof request.payload?.ownerUserId === "string" ? request.payload.ownerUserId : undefined,
        extraParams,
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      return viewResult as T;
    }

    const endpoint = new URL("/functions/v1/read", this.config.apiUrl);
    const { response, body } = await runWithTimeout(this.requestTimeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          apikey: this.config.anonKey,
          authorization: `Bearer ${accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          resource: request.resource,
          ...(request.workspaceId ? { workspace_id: request.workspaceId } : {}),
          ...(request.payload ?? {}),
        }),
      });
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during read.");
      }

      const body = await response.json().catch(() => null) as Record<string, unknown> | null;
      if (reqSignal.aborted) throw reqSignal.reason;
      return { response, body };
    });
    if (!pinned.isCurrent(request.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read response.");
    }
    if (response.status === 401) {
      throw new CloudAuthExpiredError(
        typeof body?.message === "string" ? body.message : "Read rejected with 401 Unauthorized.",
      );
    }
    if (!response.ok) {
      const code = typeof body?.error === "string" ? body.error : `http_${response.status}`;
      const message = typeof body?.message === "string" ? body.message : `Cloud read failed (${code}).`;
      throw new CloudTransportError(response.status, code, message);
    }
    return (body ?? {}) as T;
  }

  async command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: TransportCommandRequest,
    signal?: AbortSignal,
  ): Promise<T> {
    const expectedWorkspace = request.scope === "account" ? undefined : request.workspaceId;
    if (!pinned.isCurrent(expectedWorkspace)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before command.");
    }
    const accessToken = await this.getAccessToken(pinned, signal);
    if (!pinned.isCurrent(expectedWorkspace)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after token lookup.");
    }

    const endpoint = new URL("/functions/v1/command", this.config.apiUrl);
    const minTimeoutMs =
      typeof request.timeoutMs === "number" && Number.isFinite(request.timeoutMs) && request.timeoutMs > 0
        ? request.timeoutMs
        : 0;
    const timeoutMs = this.requestTimeoutMs > 0 ? Math.max(this.requestTimeoutMs, minTimeoutMs) : 0;
    const { response, body } = await runWithTimeout(timeoutMs, signal, async (reqSignal) => {
      const response = await this.fetcher(endpoint, {
        method: "POST",
        signal: reqSignal,
        headers: {
          apikey: this.config.anonKey,
          authorization: `Bearer ${accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(
          request.scope === "account" && !UUID_RE.test(request.workspaceId)
            ? {
                command_id: request.commandId,
                client_version: this.clientVersion,
                command: request.command,
              }
            : {
                command_id: request.commandId,
                client_version: this.clientVersion,
                workspace_id: request.workspaceId,
                stream: { kind: "workspace" },
                command: request.command,
              },
        ),
      });

      const rawBody: unknown = await response.json().catch(() => null);
      if (reqSignal.aborted) throw reqSignal.reason;
      const body =
        rawBody !== null && typeof rawBody === "object" && !Array.isArray(rawBody)
          ? (rawBody as Record<string, unknown>)
          : null;
      return { response, body };
    });
    if (response.status === 401) {
      const code = typeof body?.error === "string" && body.error.trim().length > 0 ? body.error.trim() : null;
      if (code === "fresh_auth_required") {
        const said = typeof body?.message === "string" ? body.message : null;
        throw new CloudTransportError(401, code, said ?? "Fresh sign-in required for account trust.", said);
      }
      throw new CloudAuthExpiredError(
        typeof body?.message === "string" ? body.message : "Command rejected with 401 Unauthorized.",
      );
    }
    if (!response.ok) {
      const code = typeof body?.error === "string" ? body.error : `http_${response.status}`;
      // The edge puts its validator's sentence in `message` (for a rename: the rule for a name).
      // `detail` is only ever text the server sent, so a caller can show it as the server's.
      const said = typeof body?.message === "string" ? body.message : null;
      throw new CloudTransportError(response.status, code, said ?? `Cloud command failed (${code}).`, said);
    }
    if (body === null) {
      throw new CloudTransportError(
        502,
        "malformed_response",
        "The server returned an unreadable command response.",
      );
    }
    // The server answers a command it will not apply with HTTP 200 and `status: "rejected"` (or `ok: false`).
    // That is a failure: nothing changed, and the caller must not act as if it had.
    if (body.status === "rejected" || body.ok === false) {
      const code = typeof body.error === "string" ? body.error : typeof body.reason === "string" ? body.reason : "rejected";
      const message = typeof body.message === "string" ? body.message : `The server rejected the command (${code}).`;
      // A reducer's refusal carries its sentence in `detail` (for a rename: the name is in use).
      const said = typeof body.detail === "string" ? body.detail : typeof body.message === "string" ? body.message : null;
      throw new CloudTransportError(409, code, message, said);
    }
    return body as T;
  }

  async uploadStorageBytes(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly uploadPath: string;
      readonly contentType: string;
      readonly body: Blob;
    },
    signal?: AbortSignal,
  ): Promise<{ readonly ok: boolean; readonly status: number }> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before upload.");
    }
    let endpoint: URL;
    try {
      endpoint = resolveSafeStorageUrl(this.config.apiUrl, input.uploadPath);
    } catch {
      throw new CloudTransportError(502, "unsafe_storage_path", "CommonSwarm did not return a safe upload path.");
    }
    const timeoutMs = this.requestTimeoutMs > 0 ? Math.max(this.requestTimeoutMs, 60_000) : 0;
    const response = await runWithTimeout(timeoutMs, signal, async (reqSignal) => {
      const res = await this.fetcher(endpoint, {
        method: "PUT",
        signal: reqSignal,
        redirect: "error",
        headers: { "content-type": input.contentType },
        body: input.body,
      });
      if (reqSignal.aborted) throw reqSignal.reason;
      return res;
    });
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during upload.");
    }
    return { ok: response.ok, status: response.status };
  }

  async downloadStorageBytes(
    pinned: PinnedAccountContext,
    input: {
      readonly workspaceId: string;
      readonly downloadPath: string;
      readonly maxBytes?: number;
    },
    signal?: AbortSignal,
  ): Promise<Blob> {
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before download.");
    }
    let endpoint: URL;
    try {
      endpoint = resolveSafeStorageUrl(this.config.apiUrl, input.downloadPath);
    } catch {
      throw new CloudTransportError(502, "unsafe_storage_path", "CommonSwarm did not return a safe download path.");
    }
    const maxBytes = input.maxBytes ?? CHAT_ATTACHMENT_MAX_BYTES;
    const timeoutMs = this.requestTimeoutMs > 0 ? Math.max(this.requestTimeoutMs, 60_000) : 0;
    const blob = await runWithTimeout(timeoutMs, signal, async (reqSignal) => {
      const res = await this.fetcher(endpoint, {
        method: "GET",
        signal: reqSignal,
        redirect: "error",
      });
      if (!res.ok) {
        void res.body?.cancel().catch(() => {});
        throw new CloudTransportError(res.status, `http_${res.status}`, `File download failed (HTTP ${res.status}).`);
      }
      const contentLengthHeader = res.headers.get("content-length");
      if (contentLengthHeader !== null && contentLengthHeader.trim() !== "") {
        const declared = Number(contentLengthHeader);
        if (Number.isFinite(declared) && declared > maxBytes) {
          void res.body?.cancel().catch(() => {});
          throw new CloudTransportError(413, "file_too_large", "Attachment exceeds maximum allowed size.");
        }
      }
      const contentType = res.headers.get("content-type") ?? "";
      if (!res.body) {
        const data = await res.blob();
        if (reqSignal.aborted) throw reqSignal.reason;
        if (data.size > maxBytes) {
          throw new CloudTransportError(413, "file_too_large", "Attachment exceeds maximum allowed size.");
        }
        return data;
      }
      // Enforce maxBytes while streaming so absent or understated Content-Length headers
      // cannot buffer unbounded bytes before rejection. On overflow, invoke reader.cancel()
      // WITHOUT awaiting it so a hung producer cannot delay rejection.
      const reader = res.body.getReader();
      const chunks: BlobPart[] = [];
      let received = 0;
      let cancelled = false;
      try {
        while (true) {
          if (reqSignal.aborted) {
            cancelled = true;
            void reader.cancel().catch(() => {});
            throw reqSignal.reason;
          }
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          received += value.byteLength;
          if (received > maxBytes) {
            cancelled = true;
            void reader.cancel().catch(() => {});
            throw new CloudTransportError(413, "file_too_large", "Attachment exceeds maximum allowed size.");
          }
          chunks.push(new Uint8Array(value));
        }
      } finally {
        if (!cancelled) {
          try {
            reader.releaseLock();
          } catch {
            // ignore lock release errors on already-closed streams
          }
        }
      }
      if (reqSignal.aborted) throw reqSignal.reason;
      return new Blob(chunks, { type: contentType });
    });
    if (!pinned.isCurrent(input.workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed during download.");
    }
    return blob;
  }

  resolveStorageUrl(storagePath: string): string {
    return resolveSafeStorageUrl(this.config.apiUrl, storagePath).href;
  }

  async subscribeWorkspaceSignals(
    pinned: PinnedAccountContext,
    workspaceId: string,
    handlers: {
      readonly signal?: AbortSignal;
      onSubscribed?(): void;
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle> {
    if (!this.realtime) {
      return { unsubscribe() {} };
    }
    if (handlers.signal?.aborted || !pinned.isCurrent(workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before subscribe.");
    }
    const subscribeSeq = ++this.realtimeSubscribeSeq;
    const isSubscribeCurrent = (): boolean =>
      !handlers.signal?.aborted && subscribeSeq === this.realtimeSubscribeSeq && pinned.isCurrent(workspaceId);
    const accessToken = await this.getAccessToken(pinned, handlers.signal);
    if (!isSubscribeCurrent()) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after token lookup.");
    }
    return this.realtime.subscribeWorkspace({
      accessToken,
      getAccessToken: async () => {
        if (!isSubscribeCurrent()) {
          const stale = new Error("Account or workspace context changed before token refresh.");
          stale.name = "StaleContextError";
          throw stale;
        }
        const refreshed = await this.getAccessToken(pinned, handlers.signal);
        if (!isSubscribeCurrent()) {
          const stale = new Error("Account or workspace context changed after token refresh.");
          stale.name = "StaleContextError";
          throw stale;
        }
        return refreshed;
      },
      workspaceId,
      userId: pinned.userId,
      ...(handlers.signal ? { signal: handlers.signal } : {}),
      ...(handlers.onSubscribed ? { onSubscribed: handlers.onSubscribed } : {}),
      onSignal: handlers.onSignal,
      onDisconnect: handlers.onDisconnect,
      onAuthExpired: handlers.onAuthExpired,
    });
  }
}
