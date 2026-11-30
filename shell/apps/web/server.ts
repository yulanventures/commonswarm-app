/**
 * Staging/preview HTTP server for `shell/apps/web/dist`.
 * Applies full HTTP security headers (`Content-Security-Policy` including
 * `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
 * and `Referrer-Policy: no-referrer`) to every served response.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildShellHttpSecurityHeaders,
  validatePublicShellConfig,
  type PublicShellConfig,
  type ValidatePublicShellConfigOptions,
} from "../../packages/contracts/src/security.ts";

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

export interface WebShellStaticServerOptions {
  readonly distDir: string;
  readonly config: { apiUrl?: unknown; anonKey?: unknown; mcpOrigin?: unknown } | PublicShellConfig;
  readonly configOptions?: ValidatePublicShellConfigOptions;
}

export function createWebShellStaticServer(options: WebShellStaticServerOptions): {
  server: Server;
  headers: Readonly<Record<string, string>>;
} {
  const validated = validatePublicShellConfig(options.config, options.configOptions);
  const headers = buildShellHttpSecurityHeaders(validated);
  const rootDir = resolve(options.distDir);

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    for (const [key, value] of Object.entries(headers)) {
      res.setHeader(key, value);
    }

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    let pathname: string;
    try {
      pathname = decodeURIComponent(reqUrl.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    const rel = pathname.replace(/^\/+/, "");
    const candidate = resolve(rootDir, rel);
    const insideRoot = candidate === rootDir || candidate.startsWith(`${rootDir}/`);

    let targetPath: string | null = null;
    if (insideRoot && existsSync(candidate) && statSync(candidate).isFile()) {
      targetPath = candidate;
    } else if (!extname(pathname)) {
      const fallback = join(rootDir, "index.html");
      if (existsSync(fallback) && statSync(fallback).isFile()) {
        targetPath = fallback;
      }
    }

    if (!targetPath) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const contentType = CONTENT_TYPES[extname(targetPath).toLowerCase()] ?? "application/octet-stream";
    const body = readFileSync(targetPath);
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": String(body.length),
      "Cache-Control": targetPath.endsWith("index.html") ? "no-store" : "public, max-age=31536000, immutable",
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    res.end(body);
  });

  return { server, headers };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const distDir = resolve(fileURLToPath(new URL("./dist", import.meta.url)));
  const port = Number(process.env.PORT ?? "4173");
  const { server } = createWebShellStaticServer({
    distDir,
    config: {
      apiUrl: process.env.PUBLIC_SUPABASE_URL ?? "https://api.commonswarm.com",
      anonKey: process.env.PUBLIC_SUPABASE_ANON_KEY,
      mcpOrigin: process.env.PUBLIC_MCP_ORIGIN ?? "https://mcp.commonswarm.com",
    },
    configOptions: { allowLoopbackHttp: process.env.SHELL_ALLOW_LOOPBACK_HTTP === "1" },
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`CommonSwarm Web shell listening on http://127.0.0.1:${port}`);
  });
}
