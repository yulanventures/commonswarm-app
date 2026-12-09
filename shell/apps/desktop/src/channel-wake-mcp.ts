import { randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { join } from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { checkChannelWakeSignal } from "../../../../src/cloud/agent-check.js";
import { replyToChannelWake } from "../../../../src/cloud/agent-channel.js";
import { bindSessionProof } from "../../../../src/cloud/session-proof.js";
import { readPrivateBridgeSeatTokenFile, readPrivateBridgeSessionProofFile } from "../../../../src/host/bridge/wake-journal.js";
import { wakeSeatDir, recordPresentedMention, flushPresentedMentions } from "../../../../src/host/bridge/seat-provisioning.js";
import { startProviderMcpTransport } from "../../../../src/host/provider-mcp/transport.js";
import type { ChannelWakeJob, DesktopChannelWake } from "./channel-wake.ts";
import type { EmbeddedHostSupervisor } from "./embedded-host.ts";

type Session = { job: ChannelWakeJob; loginId: string; expiresAtMs: number; providerSessionId?: string };

export class ChannelWakeMcp {
  private readonly sessions = new Map<string, Session>();
  private transport?: ReturnType<typeof startProviderMcpTransport>;

  constructor(private readonly wake: DesktopChannelWake, private readonly host: EmbeddedHostSupervisor,
    private readonly signedInLogin: (owner: string) => string | undefined) {}

  async issue(threadId: string, providerSessionId?: string) {
    const job = await this.wake.resolveJob(threadId);
    if (!job) return null;
    const loginId = this.signedInLogin(job.owner_user_id);
    if (!loginId) throw new Error("The wake account is signed out.");
    this.transport ??= startProviderMcpTransport(async token => Boolean(await this.live(token)),
      (req, res) => { void this.dispatch(req, res).catch(() => res.destroy()); }).catch(err => {
      this.transport = undefined;
      throw err;
    });
    const transport = await this.transport;
    transport.unref();
    const token = randomBytes(32).toString("base64url");
    const expiresAtMs = Date.now() + 30 * 60_000;
    for (const [key, session] of this.sessions) if (session.expiresAtMs <= Date.now()) this.sessions.delete(key);
    this.sessions.set(token, { job, loginId, expiresAtMs, providerSessionId });
    return { endpoint: transport.endpoint, token, expiresAtMs };
  }

  revoke(thread?: string, providerSession?: string, all = false) {
    let count = 0;
    for (const [token, session] of this.sessions) {
      if (all || (thread || providerSession) && (!thread || thread === session.job.thread_id) &&
          (!providerSession || providerSession === session.providerSessionId)) {
        this.sessions.delete(token);
        count++;
      }
    }
    return count;
  }

  private async live(token: string): Promise<Session | null> {
    const session = this.sessions.get(token);
    if (!session || session.expiresAtMs <= Date.now() || this.signedInLogin(session.job.owner_user_id) !== session.loginId) return null;
    const job = await this.wake.resolveJob(session.job.thread_id);
    if (!job || JSON.stringify(job) !== JSON.stringify(session.job) || this.sessions.get(token) !== session) return null;
    return session;
  }

  private async dispatch(req: IncomingMessage, res: ServerResponse) {
    if (req.method !== "POST") { res.writeHead(405).end(); return; }
    const token = req.headers.authorization?.slice(7) ?? "";
    const server = new Server({ name: "commonswarm-channel", version: "1" }, { capabilities: { tools: {} } });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => { void server.close(); });
    server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [
      { name: "cswarm_check", description: "Read this channel mention.", inputSchema: { type: "object", properties: {}, additionalProperties: false } },
      { name: "cswarm_reply", description: "Answer this mention in its original channel thread.",
        inputSchema: { type: "object", properties: { body: { type: "string" } }, required: ["body"], additionalProperties: false } },
    ] }));
    server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
      const session = await this.live(token);
      const root = this.host.getWakeStateDir();
      if (!session || !root) throw new Error("Channel wake authorization expired.");
      const { job } = session;
      const dir = wakeSeatDir(root, job.binding_id, job.binding_epoch);
      const proof = readPrivateBridgeSessionProofFile(join(dir, "session.json"));
      if (!proof) throw new Error("The seat session expired.");
      const fetcher = bindSessionProof(async (url, init) => {
        if (!await this.live(token)) throw new Error("Channel wake authorization expired.");
        return fetch(url, { ...init, redirect: "error" });
      }, proof);
      const input = { target: this.wake.target, credential: readPrivateBridgeSeatTokenFile(join(dir, "bearer.json")), fetcher,
        workspaceId: job.workspace_id, principalId: job.principal_id, ownerId: job.owner_user_id,
        signalId: job.signal_id, channelId: job.channel_id };
      const args = params.arguments ?? {};
      if (params.name === "cswarm_reply" && typeof args.body === "string" && Object.keys(args).length === 1) {
        const id = await replyToChannelWake(input, args.body);
        return { content: [{ type: "text", text: "Posted reply " + id }] };
      }
      if (params.name !== "cswarm_check" || Object.keys(args).length) throw new Error("Unknown channel wake tool or arguments.");
      const signal = await checkChannelWakeSignal(input);
      if (!await this.live(token)) throw new Error("Channel wake authorization expired.");
      res.once("finish", () => {
        try {
          recordPresentedMention(dir, signal.id);
          void flushPresentedMentions(dir, input.target, input.workspaceId, input.credential, fetcher).catch(() => {});
        } catch { /* The seat may have been removed while writing the response. */ }
      });
      return { content: [{ type: "text", text: signal.body }] };
    });
    await server.connect(transport);
    await transport.handleRequest(req, res);
  }

  async close(): Promise<void> {
    this.sessions.clear();
    const transport = await this.transport;
    this.transport = undefined;
    await transport?.close();
  }
}
