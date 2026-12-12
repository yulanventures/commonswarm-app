import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import test from "node:test";
import { createWebShellStaticServer } from "../apps/web/server.ts";
import { detectEmbeddedFrame, resolveWebOAuthCallbackUrl } from "../apps/web/src/bootstrap.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

// @ts-expect-error plain ESM script without type declarations
import { htmlSinks, isReviewedHtmlSinkLocalPath } from "../scripts/web-source-security.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");

function fakeAnonJwt(): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify({ role: "anon", ref: "commonswarm" })).toString("base64url");
  return `${header}.${body}.sig`;
}

function walkSourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    if (["node_modules", "dist", "dist-stock", "dist-capture"].includes(entry)) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walkSourceFiles(full, out);
    else if (/\.(ts|tsx|js|mjs|css|html)$/.test(entry)) out.push(full);
  }
  return out;
}

test("Milestone A1 web security parity: strict CSP, zero unsafe HTML/inline styles, zero node:* in browser bundles, and zero trademark leaks", () => {
  // 1. Trademark, Clerk, relay, and service_role hygiene across all of shell/ including apps/web
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Hygiene violations: ${JSON.stringify(hygiene.violations)}`);

  // 2. Strict CSP in apps/web/index.html
  const indexHtml = readFileSync(join(SHELL_ROOT, "apps/web/index.html"), "utf8");
  assert.match(indexHtml, /default-src 'self'/);
  assert.match(indexHtml, /script-src 'self'/);
  assert.match(indexHtml, /style-src 'self'/);
  assert.match(indexHtml, /font-src 'self' blob: data:/);
  assert.match(indexHtml, /img-src 'self' blob: data: https:\/\/api\.commonswarm\.com\/storage\/v1\/object\/sign\/;/);
  assert.match(indexHtml, /media-src 'self' blob:/);
  assert.match(indexHtml, /worker-src 'self' blob:/);
  assert.match(indexHtml, /object-src 'none'/);
  assert.match(indexHtml, /base-uri 'none'/);
  assert.match(indexHtml, /form-action 'none'/);
  assert.match(indexHtml, /frame-src 'self' blob:/);
  assert.doesNotMatch(indexHtml, /unsafe-inline|unsafe-eval/i);
  // The device hub proxy is same-origin: no connect, image or media source is added for it.
  assert.match(
    indexHtml,
    /connect-src 'self' https:\/\/api\.commonswarm\.com wss:\/\/api\.commonswarm\.com https:\/\/mcp\.commonswarm\.com;/,
  );
  assert.doesNotMatch(indexHtml, /device-hub|localhost|127\.0\.0\.1/i);

  // 3. Staging Caddyfile & Vite dev/preview config enforce frame-ancestors 'none' + X-Frame-Options: DENY via HTTP headers
  const caddyfile = readFileSync(join(SHELL_ROOT, "apps/web/Caddyfile.staging"), "utf8");
  assert.match(caddyfile, /Content-Security-Policy\s+"[^"]*frame-ancestors 'none'/);
  assert.match(caddyfile, /Content-Security-Policy\s+"[^"]*frame-src 'self' blob:/);
  assert.match(caddyfile, /Content-Security-Policy\s+"[^"]*worker-src 'self' blob:/);
  assert.match(caddyfile, /Content-Security-Policy\s+"[^"]*font-src 'self' blob: data:/);
  assert.match(caddyfile, /Content-Security-Policy\s+"[^"]*media-src 'self' blob:/);
  assert.match(caddyfile, /X-Frame-Options\s+"DENY"/);
  assert.match(caddyfile, /X-Content-Type-Options\s+"nosniff"/);
  assert.match(caddyfile, /Referrer-Policy\s+"no-referrer"/);
  assert.doesNotMatch(caddyfile, /unsafe-inline|unsafe-eval/i);

  const viteConfig = readFileSync(join(SHELL_ROOT, "apps/web/vite.config.ts"), "utf8");
  assert.match(viteConfig, /buildShellHttpSecurityHeaders/);
  assert.match(viteConfig, /server:\s*\{[\s\S]*headers:\s*resolveDevCspHeaders\(\)/);
  assert.match(viteConfig, /preview:\s*\{[\s\S]*headers:\s*resolveDevCspHeaders\(\)/);

  // 4. Browser-safe source audit across apps/web/src and packages/*/src
  const browserFiles = [
    ...walkSourceFiles(join(SHELL_ROOT, "apps/web/src")),
    ...walkSourceFiles(join(SHELL_ROOT, "packages")),
  ];
  assert.ok(browserFiles.length > 10, "expected browser source files to scan");
  // The mirrored upstream UI files ship in the same bundle, so the injection rules cover them too.
  const mirroredFiles = walkSourceFiles(join(SHELL_ROOT, "apps/web/upstream/src"));
  assert.ok(mirroredFiles.length > 10, "expected mirrored upstream files to scan");
  for (const file of [...browserFiles, ...mirroredFiles]) {
    const rel = relative(SHELL_ROOT, file).replaceAll("\\", "/");
    const text = readFileSync(file, "utf8");
    if (!isReviewedHtmlSinkLocalPath(rel)) {
      assert.deepEqual(htmlSinks(text), [], `${rel} has an unreviewed HTML sink`);
    } else {
      assert.ok(rel.startsWith("apps/web/upstream/src/"), `${rel} must be a mirrored upstream viewer`);
    }
    if (!rel.includes("/upstream/")) {
      assert.doesNotMatch(text, /from\s+["']node:/, `${rel} must not import node:* modules in browser code`);
    }
    assert.doesNotMatch(text, /supabase\.from\(/, `${rel} must not issue raw PostgREST queries from UI`);
  }
  // CommonSwarm's own components style through classes and tokens, never ad-hoc inline styles.
  // (React applies `style` through the CSS object model, which `style-src 'self'` permits; the
  // mirrored primitives rely on that for positioning, and `scripts/capture-screens.mjs` fails on
  // any CSP violation in a real browser.)
  for (const file of browserFiles) {
    const rel = relative(SHELL_ROOT, file);
    if (rel.includes("/upstream/") || rel.startsWith("apps/web/src/upstream-shipping/")) continue;
    assert.doesNotMatch(readFileSync(file, "utf8"), /\bstyle=\{\{/, `${rel} must not use inline JSX style literals`);
  }
  // The primitives library must not inject <style> elements under `style-src 'self'`.
  const kitProvider = readFileSync(join(SHELL_ROOT, "apps/web/src/kit/provider.tsx"), "utf8");
  assert.match(kitProvider, /<CSPProvider disableStyleElements>/);

  // 5. bootstrap.ts preserves versioned storage/lock fail-closed wiring and embedded-frame block
  const bootstrap = readFileSync(join(SHELL_ROOT, "apps/web/src/bootstrap.ts"), "utf8");
  assert.match(bootstrap, /scrubAuthCallbackUrl/);
  assert.match(bootstrap, /detectEmbeddedFrame/);
  assert.match(bootstrap, /validatePublicShellConfig/);
  assert.match(bootstrap, /storage:\s*createBrowserStorage\(\)/);
  assert.match(bootstrap, /locks:\s*createBrowserLocks\(\)/);
});

test("Milestone A1 anti-framing HTTP witness: served web shell delivers frame-ancestors 'none' and X-Frame-Options: DENY on every route, plus runtime frame guard", async (t) => {
  const distDir = mkdtempSync(join(tmpdir(), "commonswarm-shell-a1-dist-"));
  t.after(() => rmSync(distDir, { recursive: true, force: true }));
  writeFileSync(join(distDir, "index.html"), readFileSync(join(SHELL_ROOT, "apps/web/index.html"), "utf8"));
  writeFileSync(join(distDir, "favicon.svg"), readFileSync(join(SHELL_ROOT, "apps/web/public/favicon.svg"), "utf8"));

  const { server } = createWebShellStaticServer({
    distDir,
    config: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: fakeAnonJwt(),
      mcpOrigin: "https://mcp.commonswarm.com",
    },
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise<void>((resolveClose) => server.close(() => resolveClose())));

  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  // Verify /, SPA route /todos, static asset /favicon.svg, and 404 /missing.js ALL carry anti-framing HTTP headers.
  for (const [path, expectedStatus] of [
    ["/", 200],
    ["/todos", 200],
    ["/favicon.svg", 200],
    ["/missing.js", 404],
  ] as const) {
    const res = await fetch(`${baseUrl}${path}`);
    assert.equal(res.status, expectedStatus, `${path} status`);
    const csp = res.headers.get("content-security-policy") ?? "";
    assert.match(csp, /\bframe-ancestors 'none'/, `${path} must deliver frame-ancestors 'none' in HTTP CSP header`);
    assert.match(csp, /\bframe-src 'self' blob:/, `${path} must scope frame-src to 'self' blob:`);
    assert.match(csp, /\bworker-src 'self' blob:/, `${path} must scope worker-src to 'self' blob:`);
    assert.match(csp, /\bfont-src 'self' blob: data:/, `${path} must scope font-src to 'self' blob: data:`);
    assert.match(csp, /\bmedia-src 'self' blob:/, `${path} must scope media-src to 'self' blob:`);
    assert.match(csp, /\bdefault-src 'self'/, `${path} must deliver default-src 'self'`);
    assert.match(csp, /\bscript-src 'self'/, `${path} must deliver script-src 'self'`);
    assert.match(csp, /\bstyle-src 'self'/, `${path} must deliver style-src 'self'`);
    assert.match(
      csp,
      /\bimg-src 'self' blob: data: https:\/\/api\.commonswarm\.com\/storage\/v1\/object\/sign\/;/,
      `${path} must scope img-src strictly to signed storage objects`,
    );
    assert.match(csp, /\bobject-src 'none'/, `${path} must deliver object-src 'none'`);
    assert.match(csp, /\bbase-uri 'none'/, `${path} must deliver base-uri 'none'`);
    assert.match(csp, /\bform-action 'none'/, `${path} must deliver form-action 'none'`);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/i);
    assert.equal(res.headers.get("x-frame-options"), "DENY", `${path} must deliver X-Frame-Options: DENY`);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff", `${path} must deliver nosniff`);
    assert.equal(res.headers.get("referrer-policy"), "no-referrer", `${path} must deliver no-referrer`);
  }

  // Path traversal attempt must never escape distDir.
  const traversal = await fetch(`${baseUrl}/../package.json`);
  assert.equal(traversal.status, 404);
  assert.equal(traversal.headers.get("x-frame-options"), "DENY");

  // Runtime defense-in-depth frame guard: top-level passes, cross-window or throwing top fails closed.
  const topWin = {};
  assert.equal(detectEmbeddedFrame({ self: topWin, top: topWin }), false);
  assert.equal(detectEmbeddedFrame({ self: topWin, top: {} }), true);
  assert.equal(
    detectEmbeddedFrame({
      self: topWin,
      get top() {
        throw new Error("Blocked a frame with origin from accessing a cross-origin frame.");
      },
    }),
    true,
  );

  // Production /app subpath OAuth callback normalization matches GoTrue URI allowlist.
  assert.equal(
    resolveWebOAuthCallbackUrl({ origin: "https://commonswarm.com", pathname: "/app" }, "/app/"),
    "https://commonswarm.com/app",
  );
  assert.equal(
    resolveWebOAuthCallbackUrl({ origin: "https://commonswarm.com", pathname: "/app/" }, "/app/"),
    "https://commonswarm.com/app",
  );
  assert.equal(
    resolveWebOAuthCallbackUrl({ origin: "https://commonswarm.com", pathname: "/app/index.html" }, "/app/"),
    "https://commonswarm.com/app",
  );
  for (const route of ["/company/channels", "/company/todos"]) {
    assert.equal(
      resolveWebOAuthCallbackUrl({ origin: "https://shell.example.invalid", pathname: route }, "/"),
      "https://shell.example.invalid/",
    );
  }
  assert.equal(
    resolveWebOAuthCallbackUrl({ origin: "https://shell.example.invalid", pathname: "/" }, "/"),
    "https://shell.example.invalid/",
  );
});
