import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

type Dispatch = (request: IncomingMessage, response: ServerResponse) => void;

// Preserve the native MCP transport, including streaming and tool discovery headers.
// The Engine must never interpret peer-supplied proxy, cookie or routing headers.
const mcpHeaders = new Set([
  "host", "authorization", "accept", "content-type", "content-length", "transfer-encoding",
  "mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id",
  "t3-tool-exposure", "t3-mode-limit",
]);

export async function startProviderMcpTransport(
  validSession: (token: string) => Promise<boolean>,
  dispatch: Dispatch,
) {
  const server = createServer(async (request, response) => {
    function reject(status: number) {
      response.writeHead(status, { connection: "close", "cache-control": "no-store" }).end();
    }
    if (request.url !== "/mcp") return reject(404);
    if (!["POST", "GET", "DELETE"].includes(request.method ?? "")) return reject(405);
    const headers = request.headersDistinct;
    const authority = "127.0.0.1:" + request.socket.localPort;
    const forwarded = Object.keys(headers).some(name => name === "forwarded" || name.startsWith("x-forwarded-"));
    if (headers.host?.length !== 1 || headers.host[0] !== authority || headers.origin || forwarded) {
      return reject(403);
    }
    const bearer = headers.authorization;
    const token = bearer?.length === 1 && /^Bearer ([A-Za-z0-9_-]{43})$/i.exec(bearer[0] ?? "")?.[1];
    if (!token) return reject(401);
    try {
      if (!(await validSession(token))) return reject(401);
      if (request.destroyed || response.destroyed) return;
      const normalized = request.headers;
      const rawHeaders: string[] = [];
      for (const [name, values] of Object.entries(headers)) {
        if (mcpHeaders.has(name)) {
          for (const value of values ?? []) rawHeaders.push(name, value);
        } else {
          delete normalized[name];
          delete headers[name];
        }
      }
      // The second registry check in the native MCP handler must also fail on revocation.
      // Mark this dispatch so it cannot fall through to the external OAuth authenticator.
      normalized["x-commonswarm-provider-only"] = "1";
      headers["x-commonswarm-provider-only"] = ["1"];
      rawHeaders.push("x-commonswarm-provider-only", "1");
      request.rawHeaders = rawHeaders;
      dispatch(request, response);
    } catch {
      if (response.headersSent) response.destroy();
      else reject(503);
    }
  });
  // Node never hands CONNECT or upgrades to the Engine's websocket handlers.
  server.on("connect", (_request, socket) => socket.destroy());
  server.on("upgrade", (_request, socket) => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const { port } = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${port}/mcp`,
    close: () => new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    }),
  };
}
