import {
  Agent as HttpAgent,
  request as httpRequest,
  type ClientRequest,
  type IncomingMessage,
} from "node:http";
import {
  Agent as HttpsAgent,
  request as httpsRequest,
} from "node:https";
import type { Socket } from "node:net";
import {
  brotliDecompressSync,
  gunzipSync,
  inflateSync,
} from "node:zlib";
import { AGENT_SESSION_PROOF_HEADERS } from "../cloud/session-contract.js";

export const LISTENER_HTTP_IDLE_TIMEOUT_MS = 60_000;
export const LISTENER_HTTP_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_CONTENT_ENCODING_LAYERS = 3;

function isSessionProofHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    (AGENT_SESSION_PROOF_HEADERS as readonly string[]).includes(lower) ||
    lower.startsWith("x-cswarm-session-") ||
    lower.startsWith("x-swarm-session-")
  );
}

function hasSessionProofHeaders(headers: Headers): boolean {
  for (const key of headers.keys()) {
    if (isSessionProofHeader(key)) return true;
  }
  return false;
}

export interface ListenerHttpMetrics {
  requests: number;
  connectionsOpened: number;
  connectionReuseRatio: number;
}

export interface ListenerHttpClientOptions {
  idleTimeoutMs?: number;
  maxResponseBytes?: number;
  followRedirects?: boolean;
}

type IdleTimer = ReturnType<typeof setTimeout>;

function responseHeaders(message: IncomingMessage): Headers {
  const headers = new Headers();
  for (let index = 0; index < message.rawHeaders.length; index += 2) {
    const name = message.rawHeaders[index];
    const value = message.rawHeaders[index + 1];
    if (name !== undefined && value !== undefined) headers.append(name, value);
  }
  return headers;
}

function decodeResponseBody(
  bytes: Buffer,
  headers: Headers,
  maxOutputLength: number,
): ArrayBuffer {
  if (bytes.byteLength > maxOutputLength) {
    throw new TypeError("response body exceeded maximum allowed bytes");
  }
  const codings = (headers.get("content-encoding") ?? "")
    .split(",")
    .map((coding) => coding.trim().toLowerCase())
    .filter((coding) => coding !== "" && coding !== "identity");
  if (codings.length > MAX_CONTENT_ENCODING_LAYERS) {
    throw new TypeError("response used too many content-encoding layers");
  }
  if (!codings.every((coding) => ["br", "deflate", "gzip", "x-gzip"].includes(coding))) {
    return Uint8Array.from(bytes).buffer;
  }
  let decoded = bytes;
  for (const coding of codings.reverse()) {
    if (coding === "br") {
      decoded = brotliDecompressSync(decoded, { maxOutputLength });
    } else if (coding === "deflate") {
      decoded = inflateSync(decoded, { maxOutputLength });
    } else {
      decoded = gunzipSync(decoded, { maxOutputLength });
    }
    if (decoded.byteLength > maxOutputLength) {
      throw new TypeError("decompressed response body exceeded maximum allowed bytes");
    }
  }
  return Uint8Array.from(decoded).buffer;
}

/**
 * Node's bundled fetch implementation does not expose its dispatcher without
 * the optional `undici` package. This native HTTP adapter is the platform
 * equivalent: one non-pipelined socket per origin, no transport retry, and an
 * explicit idle close. Callers still receive a standard Response and keep
 * their existing auth, deadline, parsing, and retry rules.
 */
export class ListenerHttpClient {
  readonly fetch: typeof fetch;

  private readonly httpAgent = new HttpAgent({
    keepAlive: true,
    maxSockets: 1,
    maxFreeSockets: 1,
    scheduling: "fifo",
  });
  private readonly httpsAgent = new HttpsAgent({
    keepAlive: true,
    maxSockets: 1,
    maxFreeSockets: 1,
    scheduling: "fifo",
  });
  private readonly idleTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly followRedirects: boolean;
  private readonly sockets = new WeakSet<Socket>();
  private requestCount = 0;
  private openedCount = 0;
  private activeRequests = 0;
  private idleTimer: IdleTimer | null = null;
  private closed = false;

  constructor(options: ListenerHttpClientOptions = {}) {
    const idleTimeoutMs = options.idleTimeoutMs ?? LISTENER_HTTP_IDLE_TIMEOUT_MS;
    if (!Number.isSafeInteger(idleTimeoutMs) || idleTimeoutMs <= 0) {
      throw new Error("listener HTTP idle timeout must be a positive integer");
    }
    const maxResponseBytes = options.maxResponseBytes ?? LISTENER_HTTP_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0) {
      throw new Error("listener HTTP max response bytes must be a positive integer");
    }
    this.idleTimeoutMs = idleTimeoutMs;
    this.maxResponseBytes = maxResponseBytes;
    this.followRedirects = options.followRedirects ?? true;
    this.fetch = this.request.bind(this) as typeof fetch;
  }

  metrics(): ListenerHttpMetrics {
    return {
      requests: this.requestCount,
      connectionsOpened: this.openedCount,
      connectionReuseRatio: this.openedCount === 0
        ? 0
        : this.requestCount / this.openedCount,
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.clearIdleTimer();
    this.destroyAgents();
  }

  private clearIdleTimer(): void {
    if (this.idleTimer === null) return;
    clearTimeout(this.idleTimer);
    this.idleTimer = null;
  }

  private destroyAgents(): void {
    this.httpAgent.destroy();
    this.httpsAgent.destroy();
  }

  private beginRequest(): void {
    if (this.closed) throw new Error("listener HTTP client is closed");
    this.clearIdleTimer();
    this.requestCount += 1;
    this.activeRequests += 1;
  }

  private finishRequest(): void {
    this.activeRequests -= 1;
    if (this.activeRequests !== 0 || this.closed) return;
    this.idleTimer = setTimeout(() => {
      this.idleTimer = null;
      if (this.activeRequests === 0 && !this.closed) this.destroyAgents();
    }, this.idleTimeoutMs);
    this.idleTimer.unref?.();
  }

  private trackSocket(request: ClientRequest): void {
    request.once("socket", (socket: Socket) => {
      if (this.sockets.has(socket)) return;
      this.sockets.add(socket);
      const opened = () => {
        this.openedCount += 1;
      };
      if (socket.connecting) socket.once("connect", opened);
      else opened();
    });
  }

  private async request(
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> {
    const webRequest = new Request(input, init);
    const body = webRequest.method === "GET" || webRequest.method === "HEAD"
      ? null
      : Buffer.from(await webRequest.arrayBuffer());
    let url = new URL(webRequest.url);
    let method = webRequest.method;
    let headers = new Headers(webRequest.headers);
    let redirected = false;
    for (let redirects = 0; ; redirects += 1) {
      const response = await this.sendOnce({
        url,
        method,
        headers,
        body: method === "GET" || method === "HEAD" ? null : body,
        signal: webRequest.signal,
        redirected,
      });
      const location = response.headers.get("location");
      if (
        location === null ||
        ![301, 302, 303, 307, 308].includes(response.status) ||
        webRequest.redirect === "manual"
      ) {
        return response;
      }
      if (
        webRequest.redirect === "error" ||
        !this.followRedirects ||
        hasSessionProofHeaders(headers) ||
        redirects >= 20
      ) {
        throw new TypeError("fetch failed while following a redirect");
      }
      const nextUrl = new URL(location, url);
      if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
        throw new TypeError("listener HTTP client accepts only http and https URLs");
      }
      const rewriteToGet =
        (response.status === 303 && method !== "HEAD") ||
        ((response.status === 301 || response.status === 302) && method === "POST");
      if (rewriteToGet) {
        method = "GET";
        for (const name of [
          "content-encoding",
          "content-language",
          "content-length",
          "content-location",
          "content-type",
          "transfer-encoding",
        ]) {
          headers.delete(name);
        }
      }
      if (nextUrl.origin !== url.origin) {
        for (const name of [
          "apikey",
          "authorization",
          "cookie",
          "host",
          "proxy-authorization",
          ...AGENT_SESSION_PROOF_HEADERS,
        ]) {
          headers.delete(name);
        }
        for (const key of [...headers.keys()]) {
          if (isSessionProofHeader(key)) headers.delete(key);
        }
      }
      url = nextUrl;
      redirected = true;
    }
  }

  private async sendOnce(options: {
    url: URL;
    method: string;
    headers: Headers;
    body: Buffer | null;
    signal: AbortSignal;
    redirected: boolean;
  }): Promise<Response> {
    if (options.url.protocol !== "http:" && options.url.protocol !== "https:") {
      throw new TypeError("listener HTTP client accepts only http and https URLs");
    }
    const headers = Object.fromEntries(options.headers.entries());
    if (!("accept-encoding" in headers)) headers["accept-encoding"] = "gzip, deflate";
    if (
      options.body !== null &&
      !("content-length" in headers) &&
      !("transfer-encoding" in headers)
    ) {
      headers["content-length"] = String(options.body.byteLength);
    }

    this.beginRequest();
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      this.finishRequest();
    };

    return await new Promise<Response>((resolve, reject) => {
      const send = options.url.protocol === "https:" ? httpsRequest : httpRequest;
      const agent = options.url.protocol === "https:" ? this.httpsAgent : this.httpAgent;
      let request: ClientRequest;
      try {
        request = send(options.url, {
          agent,
          method: options.method,
          headers,
          signal: options.signal,
        });
      } catch (error) {
        finish();
        reject(error);
        return;
      }
      this.trackSocket(request);
      request.once("error", (error) => {
        finish();
        reject(error);
      });
      request.once("response", (message) => {
        const chunks: Buffer[] = [];
        let receivedBytes = 0;
        let settled = false;
        const rejectResponse = (error: unknown) => {
          if (settled) return;
          settled = true;
          finish();
          reject(error);
        };
        message.on("data", (chunk: Buffer | string) => {
          if (settled) return;
          const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          receivedBytes += buffer.byteLength;
          if (receivedBytes > this.maxResponseBytes) {
            message.destroy();
            request.destroy();
            rejectResponse(new TypeError("response body exceeded maximum allowed bytes"));
            return;
          }
          chunks.push(buffer);
        });
        message.once("aborted", () => {
          rejectResponse(new TypeError("response body was aborted"));
        });
        message.once("error", rejectResponse);
        message.once("end", () => {
          if (settled) return;
          settled = true;
          finish();
          try {
            const status = message.statusCode ?? 0;
            const bytes = Buffer.concat(chunks);
            const webHeaders = responseHeaders(message);
            const responseBody = status === 204 || status === 205 || status === 304
              ? null
              : decodeResponseBody(bytes, webHeaders, this.maxResponseBytes);
            const response = new Response(responseBody, {
              status,
              statusText: message.statusMessage,
              headers: webHeaders,
            });
            Object.defineProperties(response, {
              redirected: { value: options.redirected },
              url: { value: options.url.href },
            });
            resolve(response);
          } catch (error) {
            reject(error);
          }
        });
      });
      try {
        if (options.body !== null && options.body.byteLength > 0) {
          request.write(options.body);
        }
        request.end();
      } catch (error) {
        request.destroy();
        finish();
        reject(error);
      }
    });
  }
}
