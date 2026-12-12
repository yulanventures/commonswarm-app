import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolResultSchema } from "@modelcontextprotocol/sdk/types.js";
import { connectCswarmMcp } from "../../../../src/mcp/server.js";
import {
  SEAT_TOOL_PREFIX, type ScopedProviderSession, type SeatToolsProvider,
} from "../../../../src/host/mcp-gateway/gateway-service.js";
import type { DesktopSeatAccess } from "./seat-access.js";

export const SEAT_TOOLS: readonly string[] = Object.freeze([
  "whoami", "check",
  "note", "reply", "react", "working_on", "channel_ls", "channel_read", "members",
  "file_get", "memory_search", "memory_get",
  "todo_list", "todo_read", "todo_queue", "comment_list", "todo_comment", "todo_start", "todo_set_state",
]);

type Diagnostic = "seat_connection_failed" | "seat_list_failed" | "seat_call_failed";

export class DesktopSeatTools implements SeatToolsProvider {
  // Cache the promise (including refusals) so concurrent requests share one ensure.
  private readonly clients = new Map<string, {
    bindingId: string; bindingEpoch: number; pending: Promise<Client | null>;
  }>();

  constructor(
    private readonly access: () => DesktopSeatAccess | undefined,
    private readonly record: (code: Diagnostic) => void,
  ) {}

  private async connect(session: ScopedProviderSession, seat: DesktopSeatAccess, bindingId: string, bindingEpoch: number) {
    const access = await seat.ensure({ bindingId, bindingEpoch, issue: false });
    if ("code" in access) {
      if (access.code === "setup_failed") this.record("seat_connection_failed");
      return null;
    }
    if (session.revoked) return null;
    const [local, remote] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "commonswarm-desktop", version: "1" });
    try {
      await connectCswarmMcp({
        profilePath: access.profilePath, hostSessionId: access.hostSessionId, seatStateDirectory: access.dir,
      }, remote);
      await client.connect(local);
      return client;
    } catch (error) {
      await remote.close();
      throw error;
    }
  }

  private async client(session: ScopedProviderSession) {
    const { bindingId, bindingEpoch } = session;
    const seat = this.access();
    if (!seat || !bindingId || !bindingEpoch || session.revoked) return null;
    let entry = this.clients.get(session.token);
    if (!entry) {
      const pending = this.connect(session, seat, bindingId, bindingEpoch).catch(() => {
        this.record("seat_connection_failed");
        return null;
      });
      entry = { bindingId, bindingEpoch, pending };
      this.clients.set(session.token, entry);
    }
    if (entry.bindingId !== bindingId || entry.bindingEpoch !== bindingEpoch) return null;
    const client = await entry.pending;
    if (!client || !await seat.isLive(bindingId, bindingEpoch) || session.revoked || this.clients.get(session.token) !== entry) return null;
    return client;
  }

  async list(session: ScopedProviderSession) {
    try {
      const client = await this.client(session);
      if (!client) return [];
      const { tools } = await client.listTools();
      return tools.filter(tool => SEAT_TOOLS.includes(tool.name))
        .map(tool => ({ ...tool, name: SEAT_TOOL_PREFIX + tool.name }));
    } catch {
      this.record("seat_list_failed");
      return [];
    }
  }

  async call(session: ScopedProviderSession, advertised: string, args: Record<string, unknown>, signal: AbortSignal) {
    const name = advertised.slice(SEAT_TOOL_PREFIX.length);
    if (!advertised.startsWith(SEAT_TOOL_PREFIX) || !SEAT_TOOLS.includes(name)) throw new Error("tool_denied");
    const client = await this.client(session);
    if (!client || signal.aborted) throw new Error("tool_denied");
    let result;
    try {
      result = await client.request({ method: "tools/call", params: { name, arguments: args } }, CallToolResultSchema, { signal });
    } catch {
      this.record("seat_call_failed");
      throw new Error("seat_call_failed");
    }
    // Turning tools off during a call withholds its result, not only later calls.
    if (!await this.stillServing(session, client)) throw new Error("tool_denied");
    return result;
  }

  private async stillServing(session: ScopedProviderSession, client: Client) {
    const seat = this.access();
    const entry = this.clients.get(session.token);
    if (!seat || !entry || session.revoked || await entry.pending !== client) return false;
    return await seat.isLive(entry.bindingId, entry.bindingEpoch);
  }

  release(session: ScopedProviderSession) {
    this.releaseToken(session.token);
  }

  releaseBinding(bindingId: string) {
    for (const [token, entry] of this.clients) {
      if (entry.bindingId === bindingId) this.releaseToken(token);
    }
  }

  private releaseToken(token: string) {
    const entry = this.clients.get(token);
    this.clients.delete(token);
    // Closing one end of a linked pair closes both, including late connections.
    void entry?.pending.then(client => client?.close()).catch(() => {});
  }
}
