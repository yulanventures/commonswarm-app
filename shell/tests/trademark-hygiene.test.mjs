import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { attributionStrings } from "../scripts/check-built-output.mjs";
import {
  checkBuiltOutputHygiene,
  checkShellTrademarkHygiene,
  DEFAULT_SHELL_ROOT,
} from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = DEFAULT_SHELL_ROOT;

function makeTempShellCopy() {
  const dir = mkdtempSync(join(tmpdir(), "cs-shell-hygiene-"));
  cpSync(DEFAULT_SHELL_ROOT, dir, {
    recursive: true,
    filter: (src) => !src.includes("node_modules") && !src.includes(".git"),
  });
  return dir;
}

test("Milestone A0: check-trademark-hygiene passes cleanly on real shell/ workspace", () => {
  const res = checkShellTrademarkHygiene(DEFAULT_SHELL_ROOT);
  assert.equal(res.ok, true, `Unexpected hygiene violations: ${JSON.stringify(res.violations)}`);
  assert.ok(res.scannedFiles >= 10, `expected >= 10 files scanned, got ${res.scannedFiles}`);
});

test("Milestone A0: hygiene guard fails closed on T3 marks, Clerk deps, relay symbols, service_role JWTs, and broken attribution", () => {
  const cases = [
    {
      name: "T3 Code brand leak",
      mutate: (dir) => writeFileSync(join(dir, "packages/ui/src/leak.ts"), 'export const title = "T3 Code";\n'),
      expectRule: /T3 Code brand/,
    },
    {
      name: "@clerk dependency in package.json",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/ui/package.json"),
          JSON.stringify({ name: "@commonswarm/shell-ui", dependencies: { "@clerk/react": "5.0.0" } }),
        ),
      expectRule: /forbidden dependency @clerk\/react/,
    },
    {
      name: "@t3tools dependency in package.json",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/ui/package.json"),
          JSON.stringify({ name: "@commonswarm/shell-ui", dependencies: { "@t3tools/contracts": "0.1.0" } }),
        ),
      expectRule: /forbidden dependency @t3tools\/contracts/,
    },
    {
      name: "t3code:// scheme leak",
      mutate: (dir) => writeFileSync(join(dir, "packages/runtime/src/leak.ts"), 'export const u = "t3code://auth";\n'),
      expectRule: /t3code:\/\/ scheme/,
    },
    {
      name: "managedRelay symbol leak",
      mutate: (dir) => writeFileSync(join(dir, "packages/runtime/src/leak.ts"), "export const managedRelayLayer = {};\n"),
      expectRule: /managedRelay symbol/,
    },
    {
      name: "service_role JWT marker in shipped client code",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/cloud-transport/src/leak.ts"),
          'export const bad = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig";\n',
        ),
      expectRule: /service_role/,
    },
    {
      name: "attribution file missing mandatory non-affiliation disclaimer",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/contracts/src/attribution.ts"),
          'export const SHELL_OPEN_SOURCE_ATTRIBUTION = { statement: "Built on pingdotgg/t3code" };\n',
        ),
      expectRule: /mandatory non-affiliation disclaimer/,
    },
    {
      name: "attribution file containing forbidden domain",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/contracts/src/attribution.ts"),
          'export const X = "not affiliated with, endorsed by, or maintained by T3 Tools, Inc. https://t3.codes";\n',
        ),
      expectRule: /t3\.codes domain/,
    },
    {
      name: "missing THIRD_PARTY_NOTICES.md",
      mutate: (dir) => rmSync(join(dir, "THIRD_PARTY_NOTICES.md")),
      expectRule: /missing required THIRD_PARTY_NOTICES\.md/,
    },
    {
      name: "non-OSS relative import into site/ from shell code",
      mutate: (dir) =>
        writeFileSync(
          join(dir, "packages/contracts/src/site-leak.ts"),
          'export { canPreviewChatImage } from "../../../../site/src/lib/chat-image-preview.ts";\n',
        ),
      expectRule: /forbidden non-OSS site\/ import \(site\/src\/lib\/chat-image-preview\.ts\)/,
    },
  ];

  for (const tc of cases) {
    const dir = makeTempShellCopy();
    try {
      tc.mutate(dir);
      const res = checkShellTrademarkHygiene(dir);
      assert.equal(res.ok, false, `${tc.name} must fail hygiene check`);
      assert.ok(
        res.violations.some((v) => tc.expectRule.test(v.rule)),
        `${tc.name} expected violation matching ${tc.expectRule}, got ${JSON.stringify(res.violations)}`,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("mirror exemption covers upstream's own names in mirrored source and provenance docs, and nothing else", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-mirror-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const file of ["UPSTREAM_PIN.json", "UPSTREAM_MIRROR.json", "THIRD_PARTY_NOTICES.md"]) {
    cpSync(join(SHELL_ROOT, file), join(dir, file));
  }
  cpSync(join(SHELL_ROOT, "apps/web/upstream"), join(dir, "apps/web/upstream"), { recursive: true });
  mkdirSync(join(dir, "packages/contracts/src"), { recursive: true });
  cpSync(join(SHELL_ROOT, "packages/contracts/src/attribution.ts"), join(dir, "packages/contracts/src/attribution.ts"));
  assert.deepEqual(checkShellTrademarkHygiene(dir).violations, []);

  writeFileSync(join(dir, "apps/web/upstream/src/env.ts"), 'import "@clerk/clerk-js";\nexport const site = "https://t3.codes";\n');
  mkdirSync(join(dir, "apps/web/src"), { recursive: true });
  writeFileSync(join(dir, "apps/web/src/own.ts"), 'export const key = "t3code:thing";\n');
  mkdirSync(join(dir, "docs"), { recursive: true });
  writeFileSync(join(dir, "docs/ok.md"), "Forked from pingdotgg/t3code (T3 Code).\n");
  writeFileSync(join(dir, "docs/bad.md"), "See t3.codes for the wordmark.\n");

  const rules = checkShellTrademarkHygiene(dir).violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(rules.includes("apps/web/upstream/src/env.ts: @clerk dependency"));
  assert.ok(rules.includes("apps/web/upstream/src/env.ts: t3.codes domain"));
  assert.ok(rules.includes("apps/web/src/own.ts: t3code identifier"));
  assert.ok(rules.includes("docs/bad.md: t3.codes domain"));
  assert.ok(!rules.some((r) => r.startsWith("docs/ok.md")));

  // The exemption belongs to verified files, not to a folder: an edited mirror file and an
  // undeclared file under the root both get the full rule set.
  const tooltip = join(dir, "apps/web/upstream/src/components/ui/tooltip.tsx");
  writeFileSync(tooltip, `${readFileSync(tooltip, "utf8")}\n// edited locally\n`);
  writeFileSync(join(dir, "apps/web/upstream/src/undeclared.ts"), "// from pingdotgg/t3code\nexport {};\n");
  const afterEdit = checkShellTrademarkHygiene(dir).violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(afterEdit.includes("apps/web/upstream/src/components/ui/tooltip.tsx: t3code identifier"));
  assert.ok(afterEdit.includes("apps/web/upstream/src/undeclared.ts: t3code identifier"));
  // An untouched mirror file with the same kind of comment stays exempt.
  assert.ok(!afterEdit.some((r) => r.startsWith("apps/web/upstream/src/components/ui/open-popups.tsx")));

  // The root is fixed in the checker. A manifest that claims a wider root exempts nothing more.
  const manifest = JSON.parse(readFileSync(join(dir, "UPSTREAM_MIRROR.json"), "utf8"));
  for (const widened of ["", "apps/web/src/", "apps/"]) {
    manifest.roots = [{ upstream: "apps/web/src/", local: widened, shims: "apps/web/src/upstream-shims/" }];
    writeFileSync(join(dir, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));
    const widenedRules = checkShellTrademarkHygiene(dir).violations.map((v) => `${v.file}: ${v.rule}`);
    assert.ok(widenedRules.includes("apps/web/src/own.ts: t3code identifier"), `root ${JSON.stringify(widened)} must not exempt app code`);
  }
});

test("mirror exemption covers hash-verified wrapped originals but never wrapper shims or generated files", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-wrapped-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const file of ["UPSTREAM_PIN.json", "UPSTREAM_MIRROR.json", "THIRD_PARTY_NOTICES.md"]) {
    cpSync(join(SHELL_ROOT, file), join(dir, file));
  }
  mkdirSync(join(dir, "packages/contracts/src"), { recursive: true });
  cpSync(join(SHELL_ROOT, "packages/contracts/src/attribution.ts"), join(dir, "packages/contracts/src/attribution.ts"));
  mkdirSync(join(dir, "apps/web/upstream/src/components/ui"), { recursive: true });
  mkdirSync(join(dir, "apps/web/src/upstream-shims/components/ui"), { recursive: true });
  mkdirSync(join(dir, "packages/upstream-orchestration/src/generated/contracts"), { recursive: true });

  const stockOriginalPath = join(SHELL_ROOT, "apps/web/upstream/src/components/ui/open-popups.tsx");
  const stockBytes = readFileSync(stockOriginalPath);
  const manifest = JSON.parse(readFileSync(join(dir, "UPSTREAM_MIRROR.json"), "utf8"));
  const originalBlob = manifest.mirrored["apps/web/src/components/ui/open-popups.tsx"];
  delete manifest.mirrored["apps/web/src/components/ui/open-popups.tsx"];
  manifest.wrapped["apps/web/src/components/ui/open-popups.tsx"] = {
    upstreamBlob: originalBlob,
    why: "Test wrapped original hygiene exemption.",
  };
  writeFileSync(join(dir, "UPSTREAM_MIRROR.json"), JSON.stringify(manifest));
  writeFileSync(join(dir, "apps/web/upstream/src/components/ui/open-popups.tsx"), stockBytes);
  writeFileSync(
    join(dir, "apps/web/src/upstream-shims/components/ui/open-popups.tsx"),
    'export * from "~upstream/components/ui/open-popups.tsx";\n',
  );
  assert.deepEqual(checkShellTrademarkHygiene(dir).violations, []);

  // A wrapper shim or generated file with upstream env/brand tokens MUST fail closed.
  writeFileSync(
    join(dir, "apps/web/src/upstream-shims/components/ui/open-popups.tsx"),
    'export const leaked = "T3CODE_FEATURE_FLAGS";\n',
  );
  writeFileSync(
    join(dir, "packages/upstream-orchestration/src/generated/contracts/leaked.ts"),
    'export const leaked = "T3CODE_TELEMETRY_ENABLED";\n',
  );
  const rules = checkShellTrademarkHygiene(dir).violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(rules.includes("apps/web/src/upstream-shims/components/ui/open-popups.tsx: T3CODE_ env prefix"));
  assert.ok(rules.includes("packages/upstream-orchestration/src/generated/contracts/leaked.ts: T3CODE_ env prefix"));
});

test("built output may carry the attribution text and no other upstream name, and never the capture harness", (t) => {
  const dist = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-dist-"));
  t.after(() => rmSync(dist, { recursive: true, force: true }));
  const allowed = attributionStrings(SHELL_ROOT);
  mkdirSync(join(dist, "assets"));
  writeFileSync(join(dist, "assets/app.js"), `const a=${JSON.stringify(allowed[0])};`);
  assert.equal(checkBuiltOutputHygiene(dist, allowed).ok, true);
  // Without the attribution allowance the same file fails: the scanner does see the names.
  assert.equal(checkBuiltOutputHygiene(dist, []).ok, false);

  writeFileSync(join(dist, "assets/leak.js"), 'const e="t3code:local_storage_change";');
  writeFileSync(join(dist, "capture.html"), "<html></html>");
  const rules = checkBuiltOutputHygiene(dist, allowed).violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(rules.includes("assets/leak.js: t3code identifier"));
  assert.ok(rules.includes("capture.html: capture harness in a release build"));

  // A service-role key is caught by decoding the JWT, before any attribution text is removed,
  // and neither the result nor the command output repeats it.
  const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const secret = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ iss: "supabase", role: "service_role", iat: 1700000000 })}.c2lnbmF0dXJlLXZhbHVl`;
  const leaky = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-secret-"));
  t.after(() => rmSync(leaky, { recursive: true, force: true }));
  writeFileSync(join(leaky, "app.js"), `const k="${secret}";const a=${JSON.stringify(allowed[0])};`);
  const found = checkBuiltOutputHygiene(leaky, allowed).violations;
  assert.ok(found.some((v) => v.rule === "embedded service_role JWT" && v.credential === true));
  assert.ok(!JSON.stringify(found).includes(secret));
  const run = spawnSync(process.execPath, [join(SHELL_ROOT, "scripts/check-built-output.mjs"), leaky], { encoding: "utf8" });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /app\.js: embedded service_role JWT/);
  assert.ok(!`${run.stdout}${run.stderr}`.includes(secret), "the command must not print the detected credential");
  assert.ok(!`${run.stdout}${run.stderr}`.includes(secret.split(".")[1]), "nor its payload");

  // Mixed findings: the credential sits right beside a brand name and inside a CSS url(), the two
  // places a quoted match used to be cut from. Nothing from the file may reach the result or the log.
  const mixed = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-mixed-"));
  t.after(() => rmSync(mixed, { recursive: true, force: true }));
  writeFileSync(join(mixed, "app.js"), `const k="${secret}";const brand="t3code:${secret}";`);
  writeFileSync(join(mixed, "app.css"), `a{background:url(/missing/t3code-${secret}.png)}`);
  const mixedResult = checkBuiltOutputHygiene(mixed, allowed);
  const mixedRules = mixedResult.violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(mixedRules.includes("app.js: embedded service_role JWT"));
  assert.ok(mixedRules.includes("app.js: t3code identifier"));
  assert.ok(mixedRules.includes("app.css: CSS url() with no matching built file"));
  for (const v of mixedResult.violations) {
    assert.deepEqual(Object.keys(v).filter((k) => !["file", "rule", "index", "credential"].includes(k)), [], "a finding carries no text from the file");
  }
  const mixedRun = spawnSync(process.execPath, [join(SHELL_ROOT, "scripts/check-built-output.mjs"), mixed], { encoding: "utf8" });
  const mixedLog = `${mixedRun.stdout}${mixedRun.stderr}`;
  assert.equal(mixedRun.status, 1);
  assert.match(mixedLog, /app\.js: t3code identifier \(index \d+\)/);
  for (const part of [secret, ...secret.split(".")]) {
    assert.ok(!JSON.stringify(mixedResult).includes(part), "result must not contain credential bytes");
    assert.ok(!mixedLog.includes(part), "log must not contain credential bytes");
  }

  // The release validator reads a url() nested in a data URI as a missing asset.
  writeFileSync(join(dist, "assets/font.woff2"), "x");
  writeFileSync(join(dist, "assets/ok.css"), "a{src:url(/app/assets/font.woff2)}b{background:url(\"data:image/png;base64,AAAA\")}");
  writeFileSync(join(dist, "assets/nested.css"), "a{--g:url(\"data:image/svg+xml,%3Csvg filter='url(%23n)'/%3E\")}");
  const cssRules = checkBuiltOutputHygiene(dist, allowed).violations.map((v) => `${v.file}: ${v.rule}`);
  assert.ok(cssRules.includes("assets/nested.css: CSS url() with no matching built file"));
  assert.ok(!cssRules.some((r) => r.startsWith("assets/ok.css")));
});

test("built output hygiene catches bare t3 CLI strings without false positives on internal identifiers", (t) => {
  const allowed = attributionStrings(SHELL_ROOT);
  const badCases = [
    { name: "npx t3 browser setup", snippet: 'const cmd="sudo npx t3 browser setup";', expectRule: "npx t3 CLI command" },
    { name: "npx t3 triage", snippet: 'const cmd="npx t3 triage";', expectRule: "npx t3 CLI command" },
    { name: "t3@ release spec", snippet: 'const msg="Reconnected on t3@1.2.3.";', expectRule: "t3@ package reference" },
    { name: "Could not install t3", snippet: 'const a="Could not install t3";', expectRule: "bare t3 CLI copy" },
    { name: "Could not remove t3", snippet: 'const a="Could not remove t3";', expectRule: "bare t3 CLI copy" },
    { name: "Could not add t3 to PATH", snippet: 'const a="Could not add t3 to PATH";', expectRule: "bare t3 CLI copy" },
    { name: "Another t3 at path", snippet: 'const a=`Another t3 at ${p} runs first.`;', expectRule: "bare t3 CLI copy" },
    { name: "backticked t3 in double quotes", snippet: 'const a="Run CommonSwarm CLI as `t3` from any terminal.";', expectRule: "backticked t3 CLI copy" },
    { name: "escaped backticked t3 in template", snippet: 'const a=`Add folder to PATH to run \\`t3\\`.`;', expectRule: "backticked t3 CLI copy" },
    { name: "t3 command label", snippet: 'const a="t3 command";', expectRule: "bare t3 CLI copy" },
    { name: "t3 update instruction", snippet: 'const a=`t3 update --channel stable`;', expectRule: "bare t3 CLI copy" },
  ];

  for (const tc of badCases) {
    const dir = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-cli-bad-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    mkdirSync(join(dir, "assets"));
    writeFileSync(join(dir, "assets/chunk.js"), tc.snippet);
    const res = checkBuiltOutputHygiene(dir, allowed);
    assert.equal(res.ok, false, `${tc.name} must fail built-output hygiene`);
    assert.ok(
      res.violations.some((v) => v.rule === tc.expectRule),
      `${tc.name} expected rule ${tc.expectRule}, got ${JSON.stringify(res.violations)}`,
    );
  }

  // Legitimate identifiers, routes, CSS highlight names, and attribution strings must NOT false-positive.
  const okDir = mkdtempSync(join(tmpdir(), "commonswarm-hygiene-cli-ok-"));
  t.after(() => rmSync(okDir, { recursive: true, force: true }));
  mkdirSync(join(okDir, "assets"));
  writeFileSync(
    join(okDir, "assets/clean.js"),
    [
      'const server="t3-code-direct";',
      'const route="/.well-known/t3/bootstrap";',
      'const obj={primarySource:"t3"};',
      'const alt={primarySource:`t3`};',
      'const fn=(x)=>{switch(x){case `t3`:return "t3";default:return "cswarm";}};',
      'const cssName="t3-thread-find";',
      `const attr=${JSON.stringify(allowed[0])};`,
    ].join("\n"),
  );
  writeFileSync(
    join(okDir, "assets/clean.css"),
    "::highlight(t3-thread-find),::highlight(t3-thread-find-active){color:inherit}",
  );
  const okRes = checkBuiltOutputHygiene(okDir, allowed);
  assert.deepEqual(okRes.violations, [], `Expected zero false positives, got ${JSON.stringify(okRes.violations)}`);
});
