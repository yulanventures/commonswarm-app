/**
 * Desktop native OAuth callback handling — security review Criterion #3.
 *
 * Strategy order (blueprint §3.2 & §8):
 *   1. Claimed HTTPS callback URL (when explicitly configured & OS-claimed)
 *   2. Ephemeral loopback HTTP listener (`http://127.0.0.1:<ephemeral>/callback`)
 *   3. Custom URI scheme (`commonswarm://auth/callback`) fallback only when neither is available
 *
 * Security invariants:
 * - Single outstanding, expiring, single-use `(state, PKCE)` attempt bound to the exact
 *   callback endpoint and initiating `loginGeneration` via main-owned `ShellAccountManager`.
 * - Ephemeral loopback server binds strictly to `127.0.0.1` port `0`, serves ONLY `/callback`,
 *   shuts down immediately after receiving the first callback (or on expiry/cancel), and
 *   responds with `Content-Security-Policy: default-src 'none'` + `X-Frame-Options: DENY`
 *   (echoing zero query/code/state values into HTML).
 * - External system browser (`shell.openExternal`) only opens verified `https://` GoTrue
 *   authorize URLs matching the configured `apiUrl` origin.
 */
import { once } from "node:events";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { PublicShellConfig } from "../../../packages/contracts/src/index.ts";
import { DESKTOP_CUSTOM_CALLBACK_URL } from "./constants.ts";

export type DesktopCallbackMode = "claimed-https" | "loopback" | "custom-scheme";

export function validateExternalAuthorizeUrl(rawUrl: string, config: PublicShellConfig): string {
  const parsed = new URL(rawUrl);
  const expectedOrigin = new URL(config.apiUrl).origin;
  if (parsed.origin !== expectedOrigin || parsed.pathname !== "/auth/v1/authorize") {
    throw new Error("Refused to open untrusted OAuth authorize URL in external browser.");
  }
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && parsed.hostname === "127.0.0.1")) {
    throw new Error("OAuth authorize URL must use https://.");
  }
  return parsed.toString();
}

export function resolvePreferredCallbackMode(options: {
  readonly claimedHttpsCallbackUrl?: string | null;
  readonly allowLoopback?: boolean;
}): { readonly mode: DesktopCallbackMode; readonly staticCallbackUrl?: string } {
  if (options.claimedHttpsCallbackUrl) {
    const parsed = new URL(options.claimedHttpsCallbackUrl);
    if (parsed.protocol !== "https:") {
      throw new Error("Claimed desktop callback URL must use https://.");
    }
    return { mode: "claimed-https", staticCallbackUrl: `${parsed.origin}${parsed.pathname}` };
  }
  if (options.allowLoopback !== false) {
    return { mode: "loopback" };
  }
  return { mode: "custom-scheme", staticCallbackUrl: DESKTOP_CUSTOM_CALLBACK_URL };
}

const COMPLETE_HTML =
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CommonSwarm</title></head>" +
  "<body><p>Sign-in received. You can close this tab and return to CommonSwarm.</p></body></html>";

const ERROR_HTML =
  "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>CommonSwarm</title></head>" +
  "<body><p>Sign-in could not be completed. Return to CommonSwarm to try again.</p></body></html>";

const CALLBACK_RESPONSE_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "text/html; charset=utf-8",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  Connection: "close",
});

export interface EphemeralLoopbackHandle {
  readonly callbackUrl: string;
  readonly port: number;
  close(): Promise<void>;
}

/**
 * Starts a single-use loopback HTTP server on `127.0.0.1:0` waiting for ONE GET `/callback`.
 * Immediately closes after dispatching the first `/callback` hit or upon timeout/manual close.
 */
export async function startEphemeralLoopbackCallbackServer(options: {
  readonly onCallbackUrl: (rawCallbackUrl: string) => Promise<void>;
  readonly timeoutMs?: number;
}): Promise<EphemeralLoopbackHandle> {
  let settled = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const hostPort = (server.address() as AddressInfo | null)?.port ?? 0;
    const reqUrl = new URL(req.url ?? "/", `http://127.0.0.1:${hostPort}`);

    if (req.method !== "GET" || reqUrl.pathname !== "/callback") {
      res.writeHead(404, CALLBACK_RESPONSE_HEADERS);
      res.end(ERROR_HTML);
      return;
    }

    if (settled) {
      res.writeHead(409, CALLBACK_RESPONSE_HEADERS);
      res.end(ERROR_HTML);
      return;
    }
    settled = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }

    const fullCallbackUrl = reqUrl.toString();
    void options
      .onCallbackUrl(fullCallbackUrl)
      .then(() => {
        res.writeHead(200, CALLBACK_RESPONSE_HEADERS);
        res.end(COMPLETE_HTML);
      })
      .catch(() => {
        res.writeHead(400, CALLBACK_RESPONSE_HEADERS);
        res.end(ERROR_HTML);
      })
      .finally(() => {
        server.close();
        server.closeIdleConnections?.();
      });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as AddressInfo;
  const callbackUrl = `http://127.0.0.1:${port}/callback`;

  const close = (): Promise<void> =>
    new Promise((resolveClose) => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      settled = true;
      if (!server.listening) {
        resolveClose();
        return;
      }
      server.close(() => resolveClose());
      server.closeAllConnections?.();
    });

  if (options.timeoutMs && options.timeoutMs > 0) {
    timer = setTimeout(() => {
      void close();
    }, options.timeoutMs);
    timer.unref?.();
  }

  return { callbackUrl, port, close };
}
