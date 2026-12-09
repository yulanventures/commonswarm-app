import { readFileSync } from "node:fs";
import { basename, resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, loadEnv, transformWithOxc, type Plugin } from "vite";
import { tanstackRouter } from "@tanstack/router-plugin/vite";
import { htmlSinks } from "../../scripts/web-source-security.mjs";
import { stockRouterOptions } from "./vite/stock-routes.mjs";
import { upstreamOverlayPlugin } from "./vite/upstream-overlay.ts";
import {
  buildShellHttpSecurityHeaders,
  validatePublicShellConfig,
} from "../../packages/contracts/src/security.ts";

const repoRoot = resolve(import.meta.dirname, "../../..");
const shellRoot = resolve(import.meta.dirname, "../..");
/** Screenshot harness entry. Built only when SHELL_CAPTURE=1; release builds never set it. */
const captureBuild = process.env.SHELL_CAPTURE === "1";
const stockEntry = process.env.SHELL_STOCK_ENTRY === "1";
if (captureBuild && stockEntry) throw new Error("Choose either the capture entry or the stock entry.");
const sharedSiteLibModules = new Set([
  resolve(repoRoot, "site/src/lib/brain-links.ts"),
  resolve(repoRoot, "site/src/lib/todo-offer-terms.ts"),
]);

const DEFAULT_API_ORIGIN = "https://api.commonswarm.com";
const DEFAULT_MCP_ORIGIN = "https://mcp.commonswarm.com";

export const SHELL_PRODUCTION_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' blob: data: https://api.commonswarm.com/storage/v1/object/sign/; connect-src 'self' https://api.commonswarm.com wss://api.commonswarm.com https://mcp.commonswarm.com; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'";

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function resolveBasePath(): string {
  const raw = (process.env.PUBLIC_BASE_PATH ?? "/").trim();
  if (!/^\/(?:[A-Za-z0-9_-]+\/)*$/.test(raw)) {
    throw new Error(`Invalid PUBLIC_BASE_PATH: ${raw} (must start and end with "/", e.g. "/" or "/app/").`);
  }
  if (stockEntry && raw !== "/") throw new Error("The stock entry uses a dedicated local origin at /.");
  return raw;
}

function buildMetaCsp(apiOrigin: string, mcpOrigin: string): string {
  const api = new URL(apiOrigin);
  const wsProto = api.protocol === "https:" ? "wss:" : "ws:";
  const mcp = new URL(mcpOrigin);
  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    `img-src 'self' blob: data: ${api.origin}/storage/v1/object/sign/`,
    `connect-src 'self' ${api.origin} ${wsProto}//${api.host} ${mcp.origin}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-src 'none'",
  ].join("; ");
}

interface ResolvedBuildMeta {
  readonly apiOrigin: string;
  readonly mcpOrigin: string;
  readonly runtimeConfig: {
    readonly url: string;
    readonly anonKey: string;
    readonly mcpOrigin: string;
    readonly h0LinkJoin?: "0" | "1";
  } | null;
}

function resolveBuildMeta(mode: string): ResolvedBuildMeta {
  const fileEnv = loadEnv(mode, process.cwd(), ["PUBLIC_", "VITE_PUBLIC_"]);
  const pick = (name: string): string =>
    (process.env[name] ?? process.env[`VITE_${name}`] ?? fileEnv[name] ?? fileEnv[`VITE_${name}`] ?? "").trim();

  const url = pick("PUBLIC_SUPABASE_URL");
  const anonKey = pick("PUBLIC_SUPABASE_ANON_KEY");
  const rawMcpOrigin = pick("PUBLIC_MCP_ORIGIN") || DEFAULT_MCP_ORIGIN;
  const rawH0 = pick("PUBLIC_H0_LINK_JOIN");

  if (Boolean(url) !== Boolean(anonKey)) {
    const missing = url ? "PUBLIC_SUPABASE_ANON_KEY" : "PUBLIC_SUPABASE_URL";
    throw new Error(
      `Incomplete CommonSwarm runtime config: set both PUBLIC_SUPABASE_URL and PUBLIC_SUPABASE_ANON_KEY, or omit both (missing ${missing}).`,
    );
  }
  if (rawH0 !== "" && rawH0 !== "0" && rawH0 !== "1") {
    throw new Error(`PUBLIC_H0_LINK_JOIN must be "0" or "1" when set (got ${JSON.stringify(rawH0)}).`);
  }

  const parsedMcp = new URL(rawMcpOrigin).origin;
  if (!url) {
    return {
      apiOrigin: DEFAULT_API_ORIGIN,
      mcpOrigin: parsedMcp,
      runtimeConfig: null,
    };
  }

  const validated = validatePublicShellConfig(
    { apiUrl: url, anonKey, mcpOrigin: parsedMcp },
    { allowLoopbackHttp: mode === "development" },
  );
  return {
    apiOrigin: validated.apiUrl,
    mcpOrigin: validated.mcpOrigin ?? parsedMcp,
    runtimeConfig: {
      url: validated.apiUrl,
      anonKey: validated.anonKey,
      mcpOrigin: validated.mcpOrigin ?? parsedMcp,
      ...(rawH0 === "0" || rawH0 === "1" ? { h0LinkJoin: rawH0 } : {}),
    },
  };
}

function commonSwarmWebHtmlPlugin(command: "build" | "serve", mode: string): Plugin {
  return {
    name: "commonswarm-web-html-meta",
    buildStart() {
      resolveBuildMeta(mode);
    },
    transformIndexHtml: {
      order: "pre",
      handler(html) {
        let out = stockEntry
          ? html.replace('/src/main.tsx', '/src/upstream-shims/stock-entry.tsx').replace('<body>', '<body data-shell-entry="stock">')
          : html;
        const resolved = resolveBuildMeta(mode);

        if (command === "build") {
          const cspContent = buildMetaCsp(resolved.apiOrigin, resolved.mcpOrigin);
          const cspMetaPattern = /(<meta\s+charset="UTF-8"\s*\/>)\n\s*<meta\s+http-equiv="Content-Security-Policy"\s+content="[^"]*"\s*\/>/;
          if (!cspMetaPattern.test(out)) {
            throw new Error(
              'shell/apps/web/index.html must declare <meta http-equiv="Content-Security-Policy" ... /> immediately after <meta charset="UTF-8" />.',
            );
          }
          out = out.replace(
            cspMetaPattern,
            `$1\n    <meta http-equiv="Content-Security-Policy" content="${cspContent}" />`,
          );
        }

        if (resolved.runtimeConfig && !stockEntry) {
          const metaLines = [
            `    <meta name="commonswarm:url" content="${escapeHtmlAttr(resolved.runtimeConfig.url)}" />`,
            `    <meta name="commonswarm:anon-key" content="${escapeHtmlAttr(resolved.runtimeConfig.anonKey)}" />`,
            `    <meta name="commonswarm:mcp-origin" content="${escapeHtmlAttr(resolved.runtimeConfig.mcpOrigin)}" />`,
          ];
          if (resolved.runtimeConfig.h0LinkJoin !== undefined) {
            metaLines.push(
              `    <meta name="commonswarm:h0-link-join" content="${resolved.runtimeConfig.h0LinkJoin}" />`,
            );
          }
          out = out.replace("  </head>", `${metaLines.join("\n")}\n  </head>`);
        }

        return out;
      },
    },
  };
}

function resolveStockProxy() {
  const port = process.env.SHELL_STOCK_ENGINE_PORT;
  if (!stockEntry || !port) return undefined;
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    throw new Error("SHELL_STOCK_ENGINE_PORT must be a valid loopback port.");
  }
  const target = `http://127.0.0.1:${Number(port)}`;
  return {
    "^/api(?:/|$)": { target },
    "^/ws(?:/|$|\\?)": { target, ws: true },
  };
}

function resolveDevCspHeaders(): Record<string, string> {
  const apiUrl = process.env.PUBLIC_SUPABASE_URL || process.env.VITE_PUBLIC_SUPABASE_URL || DEFAULT_API_ORIGIN;
  const mcpOrigin = process.env.PUBLIC_MCP_ORIGIN || process.env.VITE_PUBLIC_MCP_ORIGIN || DEFAULT_MCP_ORIGIN;
  return {
    ...buildShellHttpSecurityHeaders({
      apiUrl: new URL(apiUrl).origin,
      anonKey: "",
      mcpOrigin: new URL(mcpOrigin).origin,
    }),
  };
}

/**
 * Compile canonical pure TS modules imported from frozen `site/src/lib/` using
 * `shell/apps/web/tsconfig.json` instead of `site/tsconfig.json` (`astro/tsconfigs/strict`).
 */
function sharedSiteLibPlugin(): Plugin {
  return {
    name: "commonswarm-shared-site-lib",
    enforce: "pre",
    resolveId(source, importer) {
      if (!importer) return null;
      const resolved = resolve(importer, "..", source);
      if (sharedSiteLibModules.has(resolved)) {
        return `\0commonswarm-shared:${resolved}`;
      }
      return null;
    },
    async load(id) {
      if (!id.startsWith("\0commonswarm-shared:")) return null;
      const realPath = id.slice("\0commonswarm-shared:".length);
      const source = readFileSync(realPath, "utf8");
      if (stockEntry && htmlSinks(source).length) throw new Error(`Unreviewed HTML sink in ${basename(realPath)}`);
      const virtualPath = resolve(import.meta.dirname, "src", basename(realPath));
      const transformed = await transformWithOxc(source, virtualPath, {
        lang: "ts",
        target: "es2022",
      });
      return { code: transformed.code, map: transformed.map ?? null };
    },
  };
}

function resolveAppBuildVersion(): string {
  for (const rel of ["../desktop/package.json", "./package.json"]) {
    try {
      const parsed = JSON.parse(readFileSync(resolve(import.meta.dirname, rel), "utf8")) as { version?: unknown };
      if (typeof parsed.version === "string" && /^\d+\.\d+\.\d+$/.test(parsed.version.trim())) {
        return parsed.version.trim();
      }
    } catch {
      // Try fallback package manifest.
    }
  }
  return "0.0.0";
}

export default defineConfig(({ command, mode }) => ({
  base: resolveBasePath(),
  define: {
    __COMMONSWARM_APP_VERSION__: JSON.stringify(resolveAppBuildVersion()),
  },
  plugins: [
    upstreamOverlayPlugin(shellRoot, { stockEntry }),
    ...(stockEntry ? [tanstackRouter(stockRouterOptions)] : []),
    sharedSiteLibPlugin(),
    commonSwarmWebHtmlPlugin(command, mode),
    tailwindcss(),
    react(),
  ],
  ...(stockEntry ? { worker: { plugins: () => [upstreamOverlayPlugin(shellRoot, { stockEntry, worker: true })] } } : {}),
  envPrefix: ["PUBLIC_", "VITE_PUBLIC_"],
  resolve: {
    preserveSymlinks: false,
    alias: { "#company": resolve(import.meta.dirname, "src/company/entry.tsx") },
  },
  server: {
    host: "127.0.0.1",
    port: 4173,
    headers: resolveDevCspHeaders(),
    proxy: resolveStockProxy(),
    fs: {
      allow: [repoRoot],
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4173,
    headers: resolveDevCspHeaders(),
    proxy: resolveStockProxy(),
  },
  build: {
    target: "es2022",
    sourcemap: false,
    outDir: stockEntry ? "dist-stock" : captureBuild ? "dist-capture" : "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: captureBuild
        ? { index: resolve(import.meta.dirname, "index.html"), capture: resolve(import.meta.dirname, "capture.html") }
        : { index: resolve(import.meta.dirname, "index.html") },
    },
  },
}));
