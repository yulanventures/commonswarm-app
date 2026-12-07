import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
// @ts-expect-error plain ESM scripts without type declarations
import { parseStyleTokens, renderTokensCss } from "../scripts/build-style-tokens.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { verifyGeneratedOrchestration } from "../scripts/build-upstream-orchestration.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { summarizeUpstreamComparison } from "../scripts/check-upstream-sync.mjs";
// @ts-expect-error plain ESM scripts without type declarations
import { gitBlobSha, localPathFor, verifyMirror } from "../scripts/upstream-mirror.mjs";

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
  cpSync(join(MOBILE, "upstream"), join(dir, "apps/mobile/upstream"), { recursive: true });
  cpSync(join(MOBILE, "src/upstream-shims"), join(dir, "apps/mobile/src/upstream-shims"), { recursive: true });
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
  // Shims are tried before generated workspace-rewritten mirrors, then raw mirrors.
  assert.deepEqual(tsconfig.compilerOptions.paths["~/*"], [
    "./src/upstream-shims/*",
    "./src/upstream-generated/*",
    "./upstream/src/*",
  ]);
  assert.deepEqual(tsconfig.compilerOptions.rootDirs, [
    "./src/upstream-shims",
    "./src/upstream-generated",
    "./upstream/src",
  ]);
  for (const [specifier, shim] of Object.entries(manifest.moduleShims as Record<string, { local: string }>)) {
    assert.deepEqual(tsconfig.compilerOptions.paths[specifier], [`./${relative("apps/web", shim.local)}`]);
  }
});

test("fork boundary: app code reaches mirrored upstream modules only through the kit", () => {
  const offenders: string[] = [];
  for (const file of walk(join(WEB, "src"))) {
    const rel = relative(join(WEB, "src"), file);
    if (
      !/\.tsx?$/.test(rel) ||
      rel.startsWith("kit/") ||
      rel.startsWith("upstream-shims/") ||
      rel.startsWith("upstream-generated/")
    ) {
      continue;
    }
    if (/from\s+["']~\//.test(readFileSync(file, "utf8"))) offenders.push(rel);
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

  // The release validator pins the exact root tag, so the dark class is set by the entry
  // module before render, and the theme variables do not depend on it.
  for (const page of ["index.html", "capture.html"]) {
    assert.match(readFileSync(join(WEB, page), "utf8"), /<html lang="en">/);
  }
  for (const entry of ["src/main.tsx", "src/capture/main.tsx"]) {
    // The first import of each entry, so the class exists before any component module runs.
    const firstImport = /^import .*$/m.exec(readFileSync(join(WEB, entry), "utf8"))?.[0] ?? "";
    assert.match(firstImport, /^import "\.{1,2}\/dark\.ts";$/);
  }
  assert.match(theme, /:root:root,\n:root \[data-app-sidebar\] \{/);
  assert.doesNotMatch(theme, /:root\.dark/);
});

test("built output: the capture harness is opt-in, the build runs the output check, and the storage event rewrite is declared", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const rewrite = manifest.brandRewrites["apps/web/src/hooks/useLocalStorage.ts"][0];
  assert.ok(readFileSync(join(WEB, "upstream/src/hooks/useLocalStorage.ts"), "utf8").includes(rewrite.from));
  assert.equal(rewrite.to, "commonswarm:local_storage_change");

  const viteConfig = readFileSync(join(WEB, "vite.config.ts"), "utf8");
  assert.match(viteConfig, /process\.env\.SHELL_CAPTURE === "1"/);
  assert.match(JSON.parse(readFileSync(join(WEB, "package.json"), "utf8")).scripts.build, /check-built-output\.mjs dist$/);
});

test("upstream sync report names mirrored files to re-sync and shimmed files to review", () => {
  const manifest = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_MIRROR.json"), "utf8"));
  const pin = JSON.parse(readFileSync(join(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8"));
  const report = summarizeUpstreamComparison(
    pin,
    {
      ahead_by: 2,
      status: "ahead",
      commits: [],
      files: [
        { filename: "apps/web/src/components/ui/button.tsx" },
        { filename: "apps/web/src/lib/utils.ts" },
        { filename: "apps/server/src/main.ts" },
      ],
    },
    manifest,
  );
  assert.deepEqual(report.mirroredChanged, ["apps/web/src/components/ui/button.tsx"]);
  assert.deepEqual(report.shimmedChanged, ["apps/web/src/lib/utils.ts"]);
});
