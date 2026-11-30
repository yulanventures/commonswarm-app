import assert from "node:assert/strict";
import { cpSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { checkShellTrademarkHygiene, DEFAULT_SHELL_ROOT } from "../scripts/check-trademark-hygiene.mjs";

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
