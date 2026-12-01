/**
 * Phase A CloudTransportAdapter implementing EnvironmentTransportPort directly against
 * api.commonswarm.com (/functions/v1/read, /functions/v1/command, and Realtime subscriptions).
 */
import {
  getOwnValue,
  validatePublicShellConfig,
  type EnvironmentCapabilities,
  type EnvironmentTransportPort,
  type PinnedAccountContext,
  type PublicShellConfig,
  type SubscriptionHandle,
  type TransportCommandRequest,
  type TransportReadRequest,
  type ValidatePublicShellConfigOptions,
  type WorkspaceSignalEvent,
} from "../../contracts/src/index.ts";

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
    workspaceId: string;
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
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const SWARM_READ_WORKSPACE_VIEWS: Readonly<Record<string, { table: string; responseKey: string }>> = Object.freeze({
  channels: { table: "channels", responseKey: "channels" },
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

  constructor(options: CloudTransportAdapterOptions) {
    this.config = validatePublicShellConfig(options.config, options.configOptions);
    this.getAccessToken = options.getAccessToken;
    // Wrap globalThis.fetch so calling `this.fetcher(...)` never triggers browser `Illegal invocation`.
    this.fetcher = options.fetcher ?? ((input, init) => globalThis.fetch(input, init));
    this.realtime = options.realtime ?? null;
    this.clientVersion = options.clientVersion ?? "0.1.0";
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
    const response = await this.fetcher(endpoint, {
      method: "GET",
      ...(signal ? { signal } : {}),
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
    args: Readonly<Record<string, string>>,
    accessToken: string,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const endpoint = new URL(`/rest/v1/rpc/${name}`, this.config.apiUrl);
    const response = await this.fetcher(endpoint, {
      method: "POST",
      ...(signal ? { signal } : {}),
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
    const swarmView = request.workspaceId ? getOwnValue(SWARM_READ_WORKSPACE_VIEWS, request.resource) : undefined;
    if (swarmView) {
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
      );
      if (!pinned.isCurrent(request.workspaceId)) {
        throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after read.");
      }
      return viewResult as T;
    }

    const endpoint = new URL("/functions/v1/read", this.config.apiUrl);
    const response = await this.fetcher(endpoint, {
      method: "POST",
      ...(signal ? { signal } : {}),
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
    const response = await this.fetcher(endpoint, {
      method: "POST",
      ...(signal ? { signal } : {}),
      headers: {
        apikey: this.config.anonKey,
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        command_id: request.commandId,
        client_version: this.clientVersion,
        workspace_id: request.workspaceId,
        stream: { kind: "workspace" },
        command: request.command,
      }),
    });

    const body = await response.json().catch(() => null) as Record<string, unknown> | null;
    if (response.status === 401) {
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
    // The server answers a command it will not apply with HTTP 200 and `status: "rejected"`.
    // That is a failure: nothing changed, and the caller must not act as if it had.
    if (body?.status === "rejected") {
      const code = typeof body.error === "string" ? body.error : typeof body.reason === "string" ? body.reason : "rejected";
      const message = typeof body.message === "string" ? body.message : `The server rejected the command (${code}).`;
      // A reducer's refusal carries its sentence in `detail` (for a rename: the name is in use).
      const said = typeof body.detail === "string" ? body.detail : typeof body.message === "string" ? body.message : null;
      throw new CloudTransportError(409, code, message, said);
    }
    return (body ?? {}) as T;
  }

  async subscribeWorkspaceSignals(
    pinned: PinnedAccountContext,
    workspaceId: string,
    handlers: {
      onSignal(event: WorkspaceSignalEvent): void;
      onDisconnect(reason: string): void;
      onAuthExpired(reason: string): void;
    },
  ): Promise<SubscriptionHandle> {
    if (!this.realtime) {
      return { unsubscribe() {} };
    }
    if (!pinned.isCurrent(workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed before subscribe.");
    }
    const accessToken = await this.getAccessToken(pinned);
    if (!pinned.isCurrent(workspaceId)) {
      throw new CloudTransportError(409, "stale_context", "Account or workspace context changed after token lookup.");
    }
    return this.realtime.subscribeWorkspace({
      accessToken,
      workspaceId,
      onSignal: handlers.onSignal,
      onDisconnect: handlers.onDisconnect,
      onAuthExpired: handlers.onAuthExpired,
    });
  }
}
