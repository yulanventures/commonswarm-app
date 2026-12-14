import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { transformSync } from "esbuild";
// @ts-expect-error plain ESM scripts without type declarations
import { applyBrandRewrites, compileBrandRewriteRules } from "../scripts/brand-rewrites.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { parseStyleTokens, renderTokensCss } from "../scripts/build-style-tokens.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { verifyGeneratedOrchestration } from "../scripts/build-upstream-orchestration.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { summarizeUpstreamComparison } from "../scripts/check-upstream-sync.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { gitBlobSha, localPathFor, syncMirror, updatePinMetadata, verifyMirror } from "../scripts/upstream-mirror.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import {
  REVIEWED_HTML_SINK_FILES,
  htmlSinks,
  isReviewedHtmlSinkLocalPath,
  isReviewedHtmlSinkMirrorPath,
} from "../scripts/web-source-security.mjs";
import { upstreamOverlayPlugin } from "../apps/web/vite/upstream-overlay.ts";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const WEB = join(SHELL_ROOT, "apps/web");
const MOBILE = join(SHELL_ROOT, "apps/mobile");
const ORCH_PKG = join(SHELL_ROOT, "packages/upstream-orchestration");

function walk(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

function tempShell(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-mirror-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const file of ["UPSTREAM_PIN.json", "UPSTREAM_MIRROR.json", "THIRD_PARTY_NOTICES.md"]) {
    cpSync(join(SHELL_ROOT, file), join(dir, file));
  }
  cpSync(join(WEB, "upstream"), join(dir, "apps/web/upstream"), { recursive: true });
  cpSync(join(WEB, "src/upstream-shims"), join(dir, "apps/web/src/upstream-shims"), { recursive: true });
  cpSync(join(WEB, "src/company-routes"), join(dir, "apps/web/src/company-routes"), { recursive: true });
  cpSync(join(MOBILE, "upstream"), join(dir, "apps/mobile/upstream"), { recursive: true });
  cpSync(join(MOBILE, "src/upstream-shims"), join(dir, "apps/mobile/src/upstream-shims"), { recursive: true });
  for (const folder of ["upstream", "src/upstream-shims"]) {
    cpSync(join(SHELL_ROOT, "apps/desktop", folder), join(dir, "apps/desktop", folder), { recursive: true });
  }
  cpSync(join(ORCH_PKG, "upstream"), join(dir, "packages/upstream-orchestration/upstream"), { recursive: true });
  cpSync(join(ORCH_PKG, "src/shims"), join(dir, "packages/upstream-orchestration/src/shims"), { recursive: true });
  return dir;
}

test("fork boundary: every mirrored file is byte-identical to its recorded upstream blob and generated orchestration modules are current", () => {
  const result = verifyMirror(SHELL_ROOT);
  assert.deepEqual(result.problems, []);
  assert.ok(result.mirrored >= 80, "expected the Slice 1 + Option 2 OrchestrationV2 mirror set");

  const generated = verifyGeneratedOrchestration(SHELL_ROOT);
  assert.deepEqual(generated.problems, []);
  assert.ok(generated.count >= 35, "expected generated OrchestrationV2 contracts + reducers");

  // The blob id is git's own, so manifest entries compare directly with `git ls-tree` upstream.
  assert.equal(gitBlobSha(Buffer.from("hello\n")), "ce013625030ba8dba906f756967f9e9ca394464a");
});

test("fork boundary: an edited mirror file, a stray file and a path that is both mirrored and shimmed all fail", (t) => {
  const dir = tempShell(t);
  assert.equal(verifyMirror(dir).ok, true);

  const manifest = JSON.parse(readFileSync(join(dir, "UPSTREAM_MIRROR.json"), "utf8"));
  const button = join(dir, localPathFor(manifest, "apps/web/src/components/ui/button.tsx"));
  writeFileSync(button, `${readFileSync(button, "utf8")}\n// local edit\n`);
  writeFileSync(join(dir, "apps/web/upstream/src/stray.ts"), "export {};\n");
  manifest.shimmed["apps/web/src/components/ui/input.tsx"] = { upstreamBlob: "0".repeat(40), why: "overlap for the test" };
  mkdirSync(join(dir, "apps/web/src/upstream-shims/components/ui"), { recursive: true });
  writeFileSync(join(dir, "apps/web/src/upstream-shims/components/ui/input.tsx"), "export {};\n");
  writeFileSync(join(dir, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));

  const problems: string[] = verifyMirror(dir).problems;
  assert.ok(problems.some((p) => p.startsWith("edited mirrored file: apps/web/upstream/src/components/ui/button.tsx")));
  assert.ok(problems.some((p) => p === "file in mirror root is not in the manifest: apps/web/upstream/src/stray.ts"));
  assert.ok(problems.some((p) => p === "path is both mirrored and shimmed: apps/web/src/components/ui/input.tsx"));
});

test("fork boundary: the manifest cannot move or widen the mirror root", (t) => {
  const dir = tempShell(t);
  const manifest = JSON.parse(readFileSync(join(dir, "UPSTREAM_MIRROR.json"), "utf8"));
  for (const local of ["", "apps/web/src/", "apps/web/upstream/"]) {
    manifest.roots = [{ ...manifest.roots[0], local }];
    writeFileSync(join(dir, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));
    assert.throws(() => verifyMirror(dir), /roots must be exactly/);
  }
});

test("fork boundary: the pin, the mirror manifest and the tsconfig overlay agree", () => {
  const pin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8"));
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  assert.equal(manifest.pinnedCommit, pin.pinnedCommit);

  const tsconfig = JSON.parse(readFileSync(join(WEB, "tsconfig.json"), "utf8"));
  // The shipping entry stays on the existing primitive and orchestration closure.
  assert.deepEqual(tsconfig.compilerOptions.paths["~/*"], [
    "./src/shipping-overlay/*",
    "./src/upstream-shims/*",
    "./src/upstream-generated/*",
    "./src/upstream-shipping/*",
  ]);
  // Wrapper shims import stock originals through ~upstream/* (skipping shim root).
  assert.deepEqual(tsconfig.compilerOptions.paths["~upstream/*"], [
    "./src/upstream-generated/*",
    "./src/upstream-shipping/*",
  ]);
  assert.deepEqual(tsconfig.compilerOptions.rootDirs, [
    "./src/shipping-overlay",
    "./src/upstream-shims",
    "./src/upstream-generated",
    "./src/upstream-shipping",
  ]);
  assert.deepEqual(tsconfig.compilerOptions.paths["gt-react"], [`./${relative("apps/web", manifest.moduleShims["gt-react"].local)}`]);
});

test("fork boundary: app code reaches mirrored upstream modules only through the kit", () => {
  const offenders: string[] = [];
  for (const file of walk(join(WEB, "src"))) {
    const rel = relative(join(WEB, "src"), file);
    if (
      !/\.tsx?$/.test(rel) ||
      rel.startsWith("kit/") ||
      rel.startsWith("upstream-shims/") ||
      rel.startsWith("upstream-generated/") ||
      rel.startsWith("upstream-shipping/") ||
      rel.startsWith("shipping-overlay/") ||
      rel.startsWith("company-routes/")
    ) {
      continue;
    }
    if (/from\s+["']~(?:upstream)?\//.test(readFileSync(file, "utf8"))) offenders.push(rel);
  }
  assert.deepEqual(offenders, [], "import mirrored modules from src/kit, not through ~/");

  const mobileOffenders: string[] = [];
  for (const file of walk(join(MOBILE, "src"))) {
    const rel = relative(join(MOBILE, "src"), file);
    if (
      !/\.tsx?$/.test(rel) ||
      rel.startsWith("kit/") ||
      rel.startsWith("upstream-shims/") ||
      rel.startsWith("upstream-generated/")
    ) {
      continue;
    }
    if (/from\s+["'][^"']*\/upstream\/src\//.test(readFileSync(file, "utf8"))) {
      mobileOffenders.push(rel);
    }
  }
  assert.deepEqual(
    mobileOffenders,
    [],
    "mobile app code must import mirrored upstream modules through src/kit/upstream-mobile.ts",
  );
});

test("style tokens: tokens.css is generated from style.md and is current", () => {
  const tokens = parseStyleTokens(readFileSync(join(SHELL_ROOT, "style.md"), "utf8"));
  assert.equal(readFileSync(join(SHELL_ROOT, "packages/ui/src/tokens.css"), "utf8"), renderTokensCss(tokens));

  const byName = new Map<string, string>(tokens.map((t: { name: string; value: string }) => [t.name, t.value]));
  assert.equal(byName.get("--cs-color-accent"), "#D6F25C");
  assert.equal(byName.get("--cs-text-md"), "14px");
  assert.equal(byName.get("--cs-text-md--line-height"), "1.45");
  assert.equal(byName.get("--cs-spacing-btn-lg"), "42px");
  assert.equal(byName.get("--cs-spacing-pad-card-y"), "16px");
  assert.equal(byName.get("--cs-avatar-slate-blue-ink"), "#DFE3E9");
});

test("style tokens: the theme sheet maps brand lime to the call-to-action, never to the hover fill, and is dark only", () => {
  const theme = readFileSync(join(WEB, "src/styles/theme.css"), "utf8");
  assert.match(theme, /--primary:\s*var\(--cs-color-accent\)/);
  assert.match(theme, /--ring:\s*var\(--cs-color-accent\)/);
  assert.match(theme, /--accent:\s*var\(--cs-color-subtle\)/);
  // No literal colours: every colour in the override layer comes from a generated token.
  const literals = theme.match(/#[0-9a-fA-F]{3,8}\b|rgba?\(/g) ?? [];
  assert.deepEqual(literals.filter((v) => v !== "#0000"), []);
  // A prefixed backdrop-filter makes the minifier drop the unprefixed one Chromium reads.
  assert.doesNotMatch(theme, /-webkit-backdrop-filter/);

  for (const page of ["index.html", "capture.html"]) {
    assert.match(readFileSync(join(WEB, page), "utf8"), /<html lang="en">/);
  }
  assert.match(theme, /:root:root,\n:root \[data-app-sidebar\] \{/);
  assert.doesNotMatch(theme, /:root\.dark/);
});

test("built output: the capture harness is opt-in, the build runs the output check, and pattern brand rewrites transform mirrored keys while leaving forbidden schemes untouched", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const viteRules = compileBrandRewriteRules(manifest.brandRewriteRules, "vite");
  const localStorageMirror = readFileSync(join(WEB, "upstream/src/hooks/useLocalStorage.ts"), "utf8");
  const transformed = applyBrandRewrites(localStorageMirror, "apps/web/src/hooks/useLocalStorage.ts", {
    fileRewrites: manifest.brandRewrites["apps/web/src/hooks/useLocalStorage.ts"] ?? [],
    patternRules: viteRules,
  });
  assert.equal(transformed.changed, true);
  assert.ok(transformed.code.includes("commonswarm:local_storage_change"));
  assert.ok(!transformed.code.includes(["t3", "code:local_storage_change"].join("")));

  // Forbidden URL schemes (e.g. upstream deep-link protocol) MUST NOT be silently rewritten
  // by global pattern rules so hygiene checks still catch them fail-closed.
  const schemeLiteral = `${["t3", "code"].join("")}://auth`;
  const schemeResult = applyBrandRewrites(`const u = "${schemeLiteral}";`, "synthetic.ts", {
    patternRules: viteRules,
  });
  assert.equal(schemeResult.code.includes(schemeLiteral), true);

  // Per-file fail-closed rewrites still throw if their expected text disappears.
  assert.throws(
    () =>
      applyBrandRewrites("export const ok = 1;\n", "synthetic.ts", {
        fileRewrites: [{ from: "missing-literal", to: "replacement" }],
      }),
    /Stale brand rewrite/,
  );

  // Vite overlay plugin resolves ~upstream/* only from inside shimRoot and transforms mirrors via brandRewriteRules.
  const plugin = upstreamOverlayPlugin(SHELL_ROOT);
  const resolveId = plugin.resolveId as (source: string, importer?: string) => string | null;
  const transform = plugin.transform as (code: string, id: string) => { code: string; map: null } | null;
  const shimImporter = join(WEB, "src/upstream-shims/components/ui/toast.tsx");
  const appImporter = join(WEB, "src/App.tsx");
  const resolvedMirror = resolveId("~upstream/hooks/useLocalStorage.ts", shimImporter);
  assert.equal(resolvedMirror, join(WEB, "upstream/src/hooks/useLocalStorage.ts"));
  const resolvedGenerated = resolveId("~upstream/filePathDisplay.ts", shimImporter);
  assert.equal(resolvedGenerated, join(WEB, "src/upstream-generated/filePathDisplay.ts"));
  assert.throws(() => resolveId("~upstream/hooks/useLocalStorage.ts", appImporter), /restricted to/);
  const viteTransformed = transform(localStorageMirror, join(WEB, "upstream/src/hooks/useLocalStorage.ts"));
  assert.ok(viteTransformed && viteTransformed.code.includes("commonswarm:local_storage_change"));

  const viteConfig = readFileSync(join(WEB, "vite.config.ts"), "utf8");
  assert.match(viteConfig, /process\.env\.SHELL_CAPTURE === "1"/);
});

test("binding a scheduled task uses the root checkout and unbinding restores worktree creation", () => {
  const resolveId = upstreamOverlayPlugin(SHELL_ROOT, { stockEntry: true }).resolveId as
    (source: string, importer: string) => string | null;
  const dialog = join(WEB, "upstream/src/components/settings/ScheduledTasksSettings.tsx");
  const shim = resolveId("./scheduledTasksSettings.logic", dialog);
  assert.equal(shim, join(WEB, "src/upstream-shims/components/settings/scheduledTasksSettings.logic.ts"));

  // Exercise both modules through the stock overlay. Only schema and translation
  // initializers run outside the draft functions in this Node fixture.
  function load(file: string) {
    const { code } = transformSync(readFileSync(file, "utf8"), { loader: "ts", format: "cjs" });
    const module = { exports: {} as {
      moveDraftToThread: (draft: object, thread: object) => object;
      unbindDraftFromThread: (draft: object) => object;
    } };
    const requireModule = (source: string): unknown => {
      if (source.startsWith("~upstream/")) {
        const stock = resolveId(source, file);
        assert.equal(stock, join(WEB, "upstream/src/components/settings/scheduledTasksSettings.logic.ts"));
        return load(stock);
      }
      if (source === "effect/Schema") return { decodeUnknownOption: () => () => {} };
      if (source === "gt-react") return { msg: () => () => "" };
      return {};
    };
    runInNewContext(code, { module, require: requireModule }, { filename: file });
    return module.exports;
  }

  const { moveDraftToThread, unbindDraftFromThread } = load(shim);
  const thread = { id: "thread-a", projectId: "project-a" };
  for (const workspaceMode of ["worktree", "existing_worktree"]) {
    const bound = moveDraftToThread({
      workspaceMode, threadMode: "new_thread", baseRef: "main", existingWorktreePath: "/old",
    }, thread);
    assert.deepEqual({ ...bound }, {
      threadId: thread.id, projectId: thread.projectId, threadMode: "continue",
      workspaceMode: "root", baseRef: "", existingWorktreePath: "",
    });
    assert.deepEqual({ ...unbindDraftFromThread(bound) }, {
      ...bound, threadId: "", workspaceMode: "worktree", startFromOrigin: true,
    });
  }
});

test("fork boundary: wrapped manifest class hash-checks stock originals, requires wrapper shims, and rejects overlaps", (t) => {
  const dir = tempShell(t);
  const manifestPath = join(dir, "UPSTREAM_MIRROR.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));

  const previousWrappedCount = Object.keys(manifest.wrapped).length;

  // Move one mirrored file into wrapped and provide its wrapper shim.
  const wrappedPath = "apps/web/src/components/ui/badge.tsx";
  const originalBlob = manifest.mirrored[wrappedPath];
  assert.ok(originalBlob);
  delete manifest.mirrored[wrappedPath];
  manifest.wrapped[wrappedPath] = {
    upstreamBlob: originalBlob,
    why: "Wraps stock badge to attach harness styling tokens while importing ~upstream original.",
  };
  const wrapperShim = join(dir, localPathFor(manifest, wrappedPath, "shims"));
  mkdirSync(dirname(wrapperShim), { recursive: true });
  writeFileSync(wrapperShim, 'export * from "~upstream/components/ui/badge.tsx";\n');
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  const okRes = verifyMirror(dir);
  assert.deepEqual(okRes.problems, []);
  assert.equal(okRes.wrapped, previousWrappedCount + 1);

  // Editing the wrapped original or removing the wrapper shim or overlapping with shimmed must fail.
  const originalFile = join(dir, localPathFor(manifest, wrappedPath, "local"));
  writeFileSync(originalFile, `${readFileSync(originalFile, "utf8")}\n// bad local edit\n`);
  rmSync(wrapperShim);
  manifest.shimmed[wrappedPath] = { upstreamBlob: originalBlob, why: "illegal overlap test" };
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  const badRes = verifyMirror(dir);
  assert.equal(badRes.ok, false);
  assert.ok(badRes.problems.some((p: string) => p.startsWith("edited wrapped original: apps/web/upstream/src/components/ui/badge.tsx")));
  assert.ok(badRes.problems.some((p: string) => p === "missing wrapper shim: apps/web/src/upstream-shims/components/ui/badge.tsx"));
  assert.ok(badRes.problems.some((p: string) => p === "path is both wrapped and shimmed: apps/web/src/components/ui/badge.tsx"));
});

test("only the generated route tree can omit its shim file", (t) => {
  const dir = tempShell(t);
  const manifestPath = join(dir, "UPSTREAM_MIRROR.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const routeTree = "apps/web/src/routeTree.gen.ts";
  const runtime = "apps/web/src/lib/runtime.ts";
  rmSync(join(dir, localPathFor(manifest, routeTree, "shims")), { force: true });
  assert.equal(verifyMirror(dir).ok, true);

  manifest.shimmed[runtime].generated = true;
  rmSync(join(dir, localPathFor(manifest, runtime, "shims")));
  writeFileSync(manifestPath, JSON.stringify(manifest));
  const result = verifyMirror(dir);
  assert.equal(result.ok, false);
  assert.ok(result.problems.includes(`generated shim exemption is only allowed for ${routeTree}: ${runtime}`));
  assert.ok(result.problems.includes(`missing shim: ${localPathFor(manifest, runtime, "shims")}`));
});

test("syncMirror --advance updates wrapped originals, reports wrapped/shim drift, and updates all pin metadata files in lockstep", (t) => {
  const work = mkdtempSync(join(tmpdir(), "commonswarm-sync-advance-"));
  t.after(() => rmSync(work, { recursive: true, force: true }));

  const fakeRepo = join(work, "repo");
  const fakeShell = join(fakeRepo, "shell");
  const fakeUpstream = join(work, "upstream");
  mkdirSync(join(fakeShell, "packages/contracts/src"), { recursive: true });
  mkdirSync(join(fakeShell, "apps/web/upstream/src/components/ui"), { recursive: true });
  mkdirSync(join(fakeShell, "apps/web/src/upstream-shims/components/ui"), { recursive: true });
  mkdirSync(join(fakeRepo, "deploy/host-engine"), { recursive: true });
  mkdirSync(join(fakeRepo, "scripts"), { recursive: true });

  // Copy real pin metadata templates into synthetic repo.
  for (const file of ["UPSTREAM_PIN.json", "THIRD_PARTY_NOTICES.md", "packages/contracts/src/attribution.ts"]) {
    cpSync(join(SHELL_ROOT, file), join(fakeShell, file));
  }
  const realPin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8"));
  const enginePinSrc = join(SHELL_ROOT, "../deploy/host-engine/engine-pin.json");
  if (existsSync(enginePinSrc)) {
    cpSync(enginePinSrc, join(fakeRepo, "deploy/host-engine/engine-pin.json"));
  } else {
    writeFileSync(
      join(fakeRepo, "deploy/host-engine/engine-pin.json"),
      `${JSON.stringify(
        {
          pinnedCommit: realPin.pinnedCommit,
          pinnedDate: realPin.pinnedDate ?? "2026-12-08",
          providerMcpOverlayCommit: realPin.pinnedCommit,
        },
        null,
        2,
      )}\n`,
    );
  }
  const engineBuildSrc = join(SHELL_ROOT, "../scripts/build-commonswarm-engine.mjs");
  if (existsSync(engineBuildSrc)) {
    cpSync(engineBuildSrc, join(fakeRepo, "scripts/build-commonswarm-engine.mjs"));
  } else {
    writeFileSync(
      join(fakeRepo, "scripts/build-commonswarm-engine.mjs"),
      `// Mirror upstream \`scripts/lib/cli-external-packages.ts\` (pinned \`${realPin.pinnedCommit}\`).\n`,
    );
  }

  // Build synthetic upstream git repository with LICENSE + 1 mirrored + 1 wrapped + 1 shimmed file.
  mkdirSync(join(fakeUpstream, "apps/web/src/components/ui"), { recursive: true });
  const noticesText = readFileSync(join(SHELL_ROOT, "THIRD_PARTY_NOTICES.md"), "utf8");
  const licenseStart = noticesText.indexOf("MIT License\n");
  assert.ok(licenseStart >= 0);
  const licenseText = `${noticesText.slice(licenseStart).split("\n\n---")[0]!}\n`;
  // Seed UPSTREAM_PIN.json's upstreamLicenseBlob to match our synthetic LICENSE file.
  const synthLicenseBlob = gitBlobSha(Buffer.from(licenseText));
  realPin.upstreamLicenseBlob = synthLicenseBlob;
  writeFileSync(join(fakeShell, "UPSTREAM_PIN.json"), `${JSON.stringify(realPin, null, 2)}\n`);
  writeFileSync(join(fakeUpstream, "LICENSE"), licenseText);
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/a.ts"), "export const a = 1;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/wrap.ts"), "export const wrap = 1;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/shim.ts"), "export const shim = 1;\n");

  const runGit = (args: string[], envExtra: Record<string, string> = {}) =>
    execFileSync("git", ["-C", fakeUpstream, ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: "Upstream",
        GIT_AUTHOR_EMAIL: "upstream@example.com",
        GIT_COMMITTER_NAME: "Upstream",
        GIT_COMMITTER_EMAIL: "upstream@example.com",
        GIT_AUTHOR_DATE: "2026-12-09T12:00:00Z",
        GIT_COMMITTER_DATE: "2026-12-09T12:00:00Z",
        ...envExtra,
      },
    }).trim();

  runGit(["init", "-b", "main", "-q"]);
  runGit(["add", "-A"]);
  runGit(["-c", "commit.gpgsign=false", "commit", "-qm", "v1"]);
  const v1Head = runGit(["rev-parse", "HEAD"]);
  const v1A = gitBlobSha(Buffer.from("export const a = 1;\n"));
  const v1Wrap = gitBlobSha(Buffer.from("export const wrap = 1;\n"));
  const v1Shim = gitBlobSha(Buffer.from("export const shim = 1;\n"));

  // Seed manifest & files at v1.
  const baseManifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const synthManifest = {
    upstreamRepository: baseManifest.upstreamRepository,
    pinnedCommit: v1Head,
    roots: baseManifest.roots,
    mirrored: { "apps/web/src/components/ui/a.ts": v1A },
    wrapped: {
      "apps/web/src/components/ui/wrap.ts": {
        upstreamBlob: v1Wrap,
        why: "Wrapper shim importing stock original via ~upstream.",
      },
    },
    shimmed: {
      "apps/web/src/components/ui/shim.ts": {
        upstreamBlob: v1Shim,
        why: "Full shim replacement for test.",
      },
    },
    moduleShims: {},
  };
  writeFileSync(join(fakeShell, "UPSTREAM_MIRROR.json"), `${JSON.stringify(synthManifest, null, 2)}\n`);
  updatePinMetadata(fakeShell, { pinnedCommit: v1Head, pinnedDate: "2026-12-09", upstreamLicenseBlob: synthLicenseBlob });
  writeFileSync(join(fakeShell, "apps/web/upstream/src/components/ui/a.ts"), "export const a = 1;\n");
  writeFileSync(join(fakeShell, "apps/web/upstream/src/components/ui/wrap.ts"), "export const wrap = 1;\n");
  writeFileSync(join(fakeShell, "apps/web/src/upstream-shims/components/ui/wrap.ts"), 'export * from "~upstream/components/ui/wrap.ts";\n');
  writeFileSync(join(fakeShell, "apps/web/src/upstream-shims/components/ui/shim.ts"), "export const shim = 99;\n");
  assert.deepEqual(verifyMirror(fakeShell).problems, []);

  // Advance upstream to v2, changing all three files and adding a stock file and a test.
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/a.ts"), "export const a = 2;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/wrap.ts"), "export const wrap = 2;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/shim.ts"), "export const shim = 2;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/new.ts"), "export const added = true;\n");
  writeFileSync(join(fakeUpstream, "apps/web/src/components/ui/new.test.ts"), "export {};\n");
  runGit(["add", "-A"]);
  runGit(["-c", "commit.gpgsign=false", "commit", "-qm", "v2"], {
    GIT_AUTHOR_DATE: "2026-12-10T12:00:00Z",
    GIT_COMMITTER_DATE: "2026-12-10T12:00:00Z",
  });
  const v2Head = runGit(["rev-parse", "HEAD"]);

  // Without --advance, sync refuses.
  assert.throws(() => syncMirror(fakeShell, { from: fakeUpstream, advance: false }), /pass --advance/);

  // With --advance, sync updates mirrored, wrapped, shimmed blobs AND all 5 pin metadata files.
  const syncRes = syncMirror(fakeShell, { from: fakeUpstream, advance: true });
  assert.equal(syncRes.pinnedCommit, v2Head);
  assert.deepEqual(syncRes.changed, ["apps/web/src/components/ui/a.ts", "apps/web/src/components/ui/new.ts"]);
  assert.deepEqual(syncRes.wrappedDrift, ["apps/web/src/components/ui/wrap.ts"]);
  assert.deepEqual(syncRes.shimDrift, ["apps/web/src/components/ui/shim.ts"]);
  assert.deepEqual(syncRes.pinUpdatedFiles, [
    "shell/UPSTREAM_PIN.json",
    "shell/THIRD_PARTY_NOTICES.md",
    "shell/packages/contracts/src/attribution.ts",
    "deploy/host-engine/engine-pin.json",
    "scripts/build-commonswarm-engine.mjs",
  ]);
  assert.equal(syncRes.missingOverlayPatch, `deploy/host-engine/${v2Head}.patch`);
  assert.deepEqual(verifyMirror(fakeShell).problems, []);
  assert.equal(readFileSync(join(fakeShell, "apps/web/upstream/src/components/ui/wrap.ts"), "utf8"), "export const wrap = 2;\n");
  assert.match(readFileSync(join(fakeShell, "THIRD_PARTY_NOTICES.md"), "utf8"), new RegExp(`commit \`${v2Head}\`, 2026-12-10`));
  assert.match(readFileSync(join(fakeShell, "packages/contracts/src/attribution.ts"), "utf8"), new RegExp(`upstreamPinnedCommit: "${v2Head}"`));
  assert.match(readFileSync(join(fakeShell, "packages/contracts/src/attribution.ts"), "utf8"), new RegExp(`pinned at ${v2Head}`));
  const updatedEnginePin = JSON.parse(readFileSync(join(fakeRepo, "deploy/host-engine/engine-pin.json"), "utf8"));
  assert.equal(updatedEnginePin.pinnedCommit, v2Head);
  assert.equal(updatedEnginePin.pinnedDate, "2026-12-10");
  assert.equal(updatedEnginePin.providerMcpOverlayCommit, v2Head);
  assert.match(readFileSync(join(fakeRepo, "scripts/build-commonswarm-engine.mjs"), "utf8"), new RegExp(`pinned \`${v2Head}\``));

  const unsafeFile = join(fakeUpstream, "apps/web/src/components/ui/new.ts");
  writeFileSync(unsafeFile, `import "@${"clerk"}/sdk";\nnode["outer" + "HTML"] = input;\nnode.insertAdjacentHTML("beforeend", input);\n`);
  runGit(["add", "-A"]);
  runGit(["-c", "commit.gpgsign=false", "commit", "-qm", "unreviewed code"]);
  assert.throws(() => syncMirror(fakeShell, { from: fakeUpstream, advance: true }), (error: Error) => {
    assert.match(error.message, /unreviewed denied-module import/);
    assert.match(error.message, /unreviewed HTML sink/);
    return true;
  });
  assert.deepEqual(verifyMirror(fakeShell).problems, []);
  writeFileSync(unsafeFile, "export const added = true;\n");

  // If upstream LICENSE changes, sync --advance fails closed.
  writeFileSync(join(fakeUpstream, "LICENSE"), "Modified license\n");
  runGit(["add", "LICENSE", "apps/web/src/components/ui/new.ts"]);
  runGit(["-c", "commit.gpgsign=false", "commit", "-qm", "license change"]);
  assert.throws(() => syncMirror(fakeShell, { from: fakeUpstream, advance: true }), /LICENSE blob changed/);
});

test("upstream sync report names mirrored files to re-sync, wrapped files to review, and shimmed files to review", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const pin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8"));
  const { ["apps/web/src/components/AppSidebarLayout.tsx"]: _, ...mirrored } = manifest.mirrored;
  const manifestWithWrapped = {
    ...manifest,
    mirrored,
    wrapped: {
      "apps/web/src/components/AppSidebarLayout.tsx": {
        upstreamBlob: "a".repeat(40),
        why: "Wrapped layout test entry",
      },
    },
  };
  const report = summarizeUpstreamComparison(
    pin,
    {
      ahead_by: 3,
      status: "ahead",
      commits: [],
      files: [
        { filename: "apps/web/src/components/ui/button.tsx" },
        { filename: "apps/web/src/components/AppSidebarLayout.tsx" },
        { filename: "apps/web/src/lib/syntaxHighlighting.ts" },
        { filename: "apps/server/src/main.ts" },
      ],
    },
    manifestWithWrapped,
  );
  assert.deepEqual(report.mirroredChanged, ["apps/web/src/components/ui/button.tsx"]);
  assert.deepEqual(report.wrappedChanged, ["apps/web/src/components/AppSidebarLayout.tsx"]);
  assert.deepEqual(report.shimmedChanged, ["apps/web/src/lib/syntaxHighlighting.ts"]);
});

test("reviewed HTML sink allowlist stays narrow, audited, and fail-closed for non-mirrored files", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const expectedAllowlist = [
    "apps/web/src/components/chat/MermaidDiagram.tsx",
    "apps/web/src/components/files/DocumentPages.tsx",
    "apps/web/src/components/files/EpubViewer.tsx",
    "apps/web/src/components/files/FontViewer.tsx",
  ];
  assert.deepEqual([...REVIEWED_HTML_SINK_FILES].sort(), expectedAllowlist);

  // All 8 viewer stub shims are deleted and mirrored verbatim from upstream.
  for (const upstreamPath of [
    "apps/web/src/components/chat/MermaidDiagram.tsx",
    "apps/web/src/components/files/PdfViewer.tsx",
    "apps/web/src/components/files/pdfDocument.ts",
    "apps/web/src/components/files/OfficeFilePreview.tsx",
    "apps/web/src/components/files/EpubViewer.tsx",
    "apps/web/src/components/files/FontViewer.tsx",
    "apps/web/src/components/files/BinaryViewer.tsx",
    "apps/web/src/components/files/binaryPreview.worker.ts",
    "apps/web/src/components/files/BrowserDocumentFrame.tsx",
    "apps/web/src/components/files/DocumentPages.tsx",
  ]) {
    assert.ok(Object.hasOwn(manifest.mirrored, upstreamPath), `${upstreamPath} must be mirrored`);
    assert.equal(Object.hasOwn(manifest.shimmed, upstreamPath), false, `${upstreamPath} must not be shimmed`);
    assert.equal(
      existsSync(join(SHELL_ROOT, localPathFor(manifest, upstreamPath, "shims"))),
      false,
      `viewer stub shim must be deleted for ${upstreamPath}`,
    );
  }

  // Every allowlisted HTML sink file must actually match HTML_SINK and use DOMPurify or a safe sandboxed iframe
  // without combining allow-same-origin and allow-scripts.
  for (const upstreamPath of REVIEWED_HTML_SINK_FILES) {
    assert.equal(isReviewedHtmlSinkMirrorPath(upstreamPath), true);
    const localRel = localPathFor(manifest, upstreamPath);
    assert.equal(isReviewedHtmlSinkLocalPath(localRel), true);
    const source = readFileSync(join(SHELL_ROOT, localRel), "utf8");
    assert.ok(htmlSinks(source).length > 0, `${upstreamPath} is allowlisted but has no HTML sink`);
    const usesDomPurify = /DOMPurify/.test(source);
    const usesSandboxedIframe = /<iframe\b[\s\S]*?\bsandbox=/.test(source);
    assert.ok(
      usesDomPurify || usesSandboxedIframe,
      `${upstreamPath} must sanitize via DOMPurify or render inside a sandboxed iframe`,
    );
    const sandboxAttrs = [...source.matchAll(/\bsandbox=(?:"([^"]*)"|'([^']*)'|\{([^}]*)\})/g)].map(
      (match) => match[1] ?? match[2] ?? match[3] ?? "",
    );
    for (const value of sandboxAttrs) {
      assert.equal(
        /allow-same-origin/.test(value) && /allow-scripts/.test(value),
        false,
        `${upstreamPath} must never combine allow-same-origin with allow-scripts in sandbox (${value})`,
      );
    }
  }

  // BrowserDocumentFrame.tsx sandboxed frames must also never combine allow-same-origin with allow-scripts.
  const browserFrameSource = readFileSync(
    join(WEB, "upstream/src/components/files/BrowserDocumentFrame.tsx"),
    "utf8",
  );
  for (const match of browserFrameSource.matchAll(/\bsandbox=(?:"([^"]*)"|'([^']*)'|\{([^}]*)\})/g)) {
    const value = match[1] ?? match[2] ?? match[3] ?? "";
    assert.equal(
      /allow-same-origin/.test(value) && /allow-scripts/.test(value),
      false,
      `BrowserDocumentFrame.tsx must never combine allow-same-origin with allow-scripts (${value})`,
    );
  }

  // First-party files and shims sharing the same filename must NEVER inherit the mirror allowlist.
  assert.equal(isReviewedHtmlSinkLocalPath("apps/web/src/components/chat/MermaidDiagram.tsx"), false);
  assert.equal(isReviewedHtmlSinkLocalPath("apps/web/src/upstream-shims/components/chat/MermaidDiagram.tsx"), false);
  assert.equal(isReviewedHtmlSinkMirrorPath("apps/web/src/components/chat/Other.tsx"), false);

  const stockPlugin = upstreamOverlayPlugin(SHELL_ROOT, { stockEntry: true });
  const transform = stockPlugin.transform as (code: string, id: string) => { code: string; map: null } | null;
  assert.throws(
    () =>
      transform(
        "export const x = (el: HTMLElement) => { el.innerHTML = '<img onerror=1>'; };",
        join(WEB, "src/components/chat/MermaidDiagram.tsx"),
      ),
    /Unreviewed HTML sink/,
  );
  assert.throws(
    () =>
      transform(
        "export const x = (el: HTMLElement) => { el.innerHTML = '<img onerror=1>'; };",
        join(WEB, "upstream/src/components/ui/button.tsx"),
      ),
    /Unreviewed HTML sink/,
  );

  // pdfDocument.ts asset glob depth is adjusted from apps/web/upstream/src/components/files/ to apps/web/node_modules/.
  const pdfDocPath = join(WEB, "upstream/src/components/files/pdfDocument.ts");
  const pdfDocTransformed = transform(readFileSync(pdfDocPath, "utf8"), pdfDocPath);
  assert.ok(pdfDocTransformed, "pdfDocument.ts should transform asset glob depth");
  assert.equal(pdfDocTransformed.code.includes('"../../../node_modules/pdfjs-dist/'), false);
  assert.equal(pdfDocTransformed.code.includes("'../../../node_modules/pdfjs-dist/"), false);
  assert.equal(
    pdfDocTransformed.code.split("../../../../node_modules/pdfjs-dist/").length - 1,
    4,
  );
});
