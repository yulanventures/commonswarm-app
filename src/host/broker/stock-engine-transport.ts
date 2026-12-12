import { randomBytes } from "node:crypto";
import { Agent, request, type IncomingMessage } from "node:http";
import { createConnection } from "node:net";
import { Readable } from "node:stream";
import {
  DESKTOP_READINESS_CHALLENGE_PARAM, DESKTOP_READINESS_PROOF_PATH, verifyDesktopReadinessProof,
} from "../engine-adapter/embedded-launcher.js";
import { STOCK_MAX_FRAME } from "./stock-scope.js";
import type { StockEngineLease, StockSocket } from "./stock-engine-bridge.js";

function get(lease: StockEngineLease, agent: Agent, method: string, path: string, signal: AbortSignal,
  headers: Record<string, string>, body?: Uint8Array): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: lease.port, agent, method, path, signal, headers }, resolve);
    req.once("error", reject);
    req.end(body);
  });
}

async function authenticate(lease: StockEngineLease, signal: AbortSignal): Promise<Agent> {
  const agent = new Agent({ keepAlive: true, maxSockets: 1, maxTotalSockets: 1, maxFreeSockets: 1 });
  let connected = false;
  // Each HTTP request or WS upgrade gets its own authenticated socket. The agent cannot
  // replace a socket the listener closed after the challenge, even on a reused port.
  agent.createConnection = (_options, callback) => {
    if (connected) {
      queueMicrotask(() => callback?.(new Error("The authenticated engine socket closed."), undefined!));
      return undefined;
    }
    connected = true;
    return createConnection({ host: "127.0.0.1", port: lease.port });
  };
  try {
    const challenge = randomBytes(16).toString("hex");
    const path = DESKTOP_READINESS_PROOF_PATH + "?" + DESKTOP_READINESS_CHALLENGE_PARAM + "=" + challenge;
    const response = await get(lease, agent, "GET", path, signal, { accept: "text/plain" });
    const socket = response.socket;
    if (response.statusCode !== 200 || response.headers.connection?.toLowerCase() === "close") throw new Error();
    let proof = "";
    for await (const chunk of response) {
      proof += Buffer.from(chunk).toString("ascii");
      if (proof.length > 256) throw new Error();
    }
    if (!verifyDesktopReadinessProof(lease.readinessSecret, challenge, proof) ||
        !socket || socket.destroyed || !socket.writable || signal.aborted) throw new Error();
    return agent;
  } catch {
    agent.destroy();
    throw new Error("Local engine identity could not be verified.");
  }
}

export async function requestStockEngine(
  lease: StockEngineLease, path: string, method: string, signal: AbortSignal,
  authorize: () => Promise<void>, range?: string, upload?: { bytes: Uint8Array; mimeType: string },
  beforeDispatch?: () => void,
): Promise<Response> {
  signal.throwIfAborted();
  const authStop = new AbortController();
  const authSignal = AbortSignal.any([signal, authStop.signal]);
  const [agentOutcome, authorizeOutcome] = await Promise.all([
    authenticate(lease, authSignal).then(
      (agent) => ({ ok: true as const, agent }),
      (reason) => ({ ok: false as const, reason }),
    ),
    authorize().then(
      () => ({ ok: true as const }),
      (reason) => {
        authStop.abort();
        return { ok: false as const, reason };
      },
    ),
  ]);
  if (!agentOutcome.ok) {
    if (!authorizeOutcome.ok && authStop.signal.aborted) {
      throw new Error("Local engine request failed.");
    }
    throw agentOutcome.reason;
  }
  const agent = agentOutcome.agent;
  if (!authorizeOutcome.ok || signal.aborted) {
    agent.destroy();
    throw new Error("Local engine request failed.");
  }
  try {
    signal.throwIfAborted();
    beforeDispatch?.();
    const response = await get(lease, agent, method, path, signal, {
      authorization: `Bearer ${lease.token}`, "x-t3-orchestration-protocol": "2", "cache-control": "no-store", ...(range ? { range } : {}),
      ...(upload ? { "content-type": upload.mimeType, "content-length": String(upload.bytes.byteLength) } : {}),
    }, upload?.bytes);
    const status = response.statusCode ?? 502;
    if (status >= 300 && status < 400) throw new Error();
    response.once("close", () => agent.destroy());
    const headers = new Headers();
    for (let i = 0; i < response.rawHeaders.length; i += 2) {
      headers.append(response.rawHeaders[i]!, response.rawHeaders[i + 1]!);
    }
    if (method === "HEAD" || status === 204) {
      response.resume();
      return new Response(null, { status, headers });
    }
    return new Response(Readable.toWeb(response) as ReadableStream<Uint8Array>, { status, headers });
  } catch {
    agent.destroy();
    throw new Error("Local engine request failed.");
  }
}

export async function connectAuthenticatedEngine(
  lease: StockEngineLease, signal: AbortSignal, authorize: () => Promise<void>,
  preview?: { path: string; maxPayload: number; beforeDispatch: () => void },
) {
  const { default: WebSocket } = await import("ws");
  signal.throwIfAborted();
  const authStop = new AbortController();
  const authSignal = AbortSignal.any([signal, authStop.signal]);
  const [agentOutcome, authorizeOutcome] = await Promise.all([
    authenticate(lease, authSignal).then(
      (agent) => ({ ok: true as const, agent }),
      (reason) => ({ ok: false as const, reason }),
    ),
    authorize().then(
      () => ({ ok: true as const }),
      (reason) => {
        authStop.abort();
        return { ok: false as const, reason };
      },
    ),
  ]);
  if (!agentOutcome.ok) {
    if (!authorizeOutcome.ok && authStop.signal.aborted) {
      throw new Error("Local engine socket failed.");
    }
    throw agentOutcome.reason;
  }
  const agent = agentOutcome.agent;
  if (!authorizeOutcome.ok || signal.aborted) {
    agent.destroy();
    throw new Error("Local engine socket failed.");
  }
  try {
    signal.throwIfAborted();
    const host = `127.0.0.1:${lease.port}`;
    preview?.beforeDispatch();
    const socket = new WebSocket(`ws://${host}` + (preview?.path ?? "/ws?orchestrationProtocol=2"), [], {
      agent, followRedirects: false, maxPayload: preview?.maxPayload ?? STOCK_MAX_FRAME * 8, perMessageDeflate: false,
      handshakeTimeout: 5_000,
      headers: {
        authorization: `Bearer ${lease.token}`, origin: `http://${host}`, "x-t3-orchestration-protocol": "2",
      },
    });
    socket.once("close", () => agent.destroy());
    socket.on("error", () => {});
    return socket;
  } catch {
    agent.destroy();
    throw new Error("Local engine socket failed.");
  }
}


export async function connectStockEngine(
  lease: StockEngineLease, signal: AbortSignal, authorize: () => Promise<void>,
): Promise<StockSocket> {
  const socket = await connectAuthenticatedEngine(lease, signal, authorize);
  return {
    addEventListener: (type, listener) => socket.addEventListener(type, listener as never),
    send: (frame) => socket.send(frame),
    close: () => socket.terminate(),
  };
}
