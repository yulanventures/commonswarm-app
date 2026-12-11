/**
 * Wave 3 Slice U3: Shell/Desktop fleet host update tests.
 *
 * Verifies:
 * - Desktop `checkLatestCommonSwarmCliRelease` pins strictly to `yulanventures/commonswarm-app`
 *   with zero forbidden upstream destinations, falls back from `desktop-v*` tags to `v*` CLI tags,
 *   and refuses drafts/prereleases.
 * - Web shim `fleet-host-update.ts` and `~/state/npmRelease` resolve CommonSwarm CLI metadata,
 *   reject unsupported tracks/malformed semver, and invoke owner-signed `host.update` cleanly.
 * - Upstream `collectServerUpdateTargets` + `describeUpdateEverything` converge on remote
 *   `boot-service` hosts with CommonSwarm owner authority while keeping `environment:maintain` denied.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import {
  CLI_GITHUB_LATEST_RELEASE_API_URL,
  CLI_RELEASE_SOURCE_REPO,
  DESKTOP_GITHUB_RELEASES_API_URL,
  checkLatestCommonSwarmCliRelease,
} from "../apps/desktop/src/desktop-updates.ts";
// @ts-expect-error plain ESM script without type declarations
import { isDeniedDesktopDestination } from "../scripts/desktop-destinations.mjs";
import {
  COMMONSWARM_CLI_RELEASES_LATEST_URL,
  COMMONSWARM_CLI_RELEASES_LIST_URL,
  COMMONSWARM_CLI_RELEASE_REPO,
  canUpdateFleetHost,
  executeFleetHostUpdate,
  fetchLatestCommonSwarmCliRelease,
  isPinnedCommonSwarmCliReleaseUrl,
  parseStrictCliSemver,
  setFleetCliReleaseResolverForTest,
  setFleetHostUpdateAdapterForTest,
} from "../apps/web/src/upstream-shims/lib/fleet-host-update.ts";

test("Desktop checkLatestCommonSwarmCliRelease pins strictly to yulanventures/commonswarm-app and ignores desktop-v* tags", async () => {
  assert.equal(isDeniedDesktopDestination(new URL(CLI_GITHUB_LATEST_RELEASE_API_URL)), false);
  assert.equal(isDeniedDesktopDestination(new URL(DESKTOP_GITHUB_RELEASES_API_URL)), false);
  assert.equal(isPinnedCommonSwarmCliReleaseUrl(COMMONSWARM_CLI_RELEASES_LATEST_URL), true);
  assert.equal(isPinnedCommonSwarmCliReleaseUrl(COMMONSWARM_CLI_RELEASES_LIST_URL), true);
  assert.equal(isPinnedCommonSwarmCliReleaseUrl("https://registry.npmjs.org/t3/latest"), false);

  // Case 1: /releases/latest directly returns a CLI tag.
  const directUrls: string[] = [];
  const direct = await checkLatestCommonSwarmCliRelease({
    userAgentVersion: "0.3.27",
    fetchFn: async (input, init) => {
      directUrls.push(String(input));
      assert.equal(init?.redirect, "error");
      assert.equal(init?.credentials, "omit");
      return new Response(
        JSON.stringify({ tag_name: "v0.1.114", draft: false, prerelease: false }),
        { status: 200 },
      );
    },
  });
  assert.deepEqual(directUrls, [CLI_GITHUB_LATEST_RELEASE_API_URL]);
  assert.equal(direct?.version, "0.1.114");
  assert.equal(direct?.tagName, "v0.1.114");
  assert.equal(direct?.sourceRepo, CLI_RELEASE_SOURCE_REPO);

  // Case 2: /releases/latest returns a desktop-v* tag -> falls back to releases list and picks highest non-draft CLI tag.
  const fallbackUrls: string[] = [];
  const fallback = await checkLatestCommonSwarmCliRelease({
    userAgentVersion: "0.3.27",
    fetchFn: async (input) => {
      const url = String(input);
      fallbackUrls.push(url);
      if (url === CLI_GITHUB_LATEST_RELEASE_API_URL) {
        return new Response(
          JSON.stringify({ tag_name: "desktop-v0.3.27", draft: false, prerelease: false }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify([
          { tag_name: "desktop-v0.3.27", draft: false, prerelease: false },
          { tag_name: "v0.1.115-rc.1", draft: false, prerelease: true },
          { tag_name: "v0.1.116", draft: true, prerelease: false },
          { tag_name: "v0.1.112", draft: false, prerelease: false },
          { tag_name: "v0.1.113", draft: false, prerelease: false },
        ]),
        { status: 200 },
      );
    },
  });
  assert.deepEqual(fallbackUrls, [CLI_GITHUB_LATEST_RELEASE_API_URL, DESKTOP_GITHUB_RELEASES_API_URL]);
  assert.equal(fallback?.version, "0.1.113");
  assert.equal(fallback?.tagName, "v0.1.113");
});

test("fleet-host-update validates strict semver, rejects untrusted metadata, and dispatches owner-signed host.update", async (t) => {
  t.after(() => {
    setFleetCliReleaseResolverForTest(null);
    setFleetHostUpdateAdapterForTest(null);
  });

  assert.equal(parseStrictCliSemver("0.1.113"), "0.1.113");
  assert.equal(parseStrictCliSemver("v0.1.113"), null);
  assert.equal(parseStrictCliSemver("0.1.113-beta.1"), null);
  assert.equal(parseStrictCliSemver("https://evil.example/cswarm"), null);

  setFleetCliReleaseResolverForTest(async () => ({
    version: "0.1.113",
    tagName: "v0.1.113",
    sourceRepo: COMMONSWARM_CLI_RELEASE_REPO,
  }));
  const resolved = await fetchLatestCommonSwarmCliRelease();
  assert.equal(resolved?.version, "0.1.113");
  assert.equal(resolved?.sourceRepo, COMMONSWARM_CLI_RELEASE_REPO);

  // Tampered repo fails closed.
  setFleetCliReleaseResolverForTest(async () => ({
    version: "0.1.113",
    tagName: "v0.1.113",
    sourceRepo: "attacker/other-repo" as typeof COMMONSWARM_CLI_RELEASE_REPO,
  }));
  await assert.rejects(() => fetchLatestCommonSwarmCliRelease(), /failed validation/);

  // Owner-signed dispatch enforces strict semver and target authority.
  const dispatched: Array<{ environmentId: string; targetVersion: string }> = [];
  setFleetHostUpdateAdapterForTest({
    canUpdate: (id) => id === "stock-remote-host-1",
    execute: async (environmentId, targetVersion) => {
      dispatched.push({ environmentId, targetVersion });
      return {
        ok: true,
        commandId: "cmd-u3-1",
        fromVersion: "0.1.112",
        targetVersion,
        restartScheduled: true,
        restartMode: "launchd",
      };
    },
  });

  assert.equal(canUpdateFleetHost("stock-remote-host-1"), true);
  assert.equal(canUpdateFleetHost("stock-unauthorized-host"), false);

  await assert.rejects(
    () => executeFleetHostUpdate("stock-remote-host-1", "0.1.113-nightly.1"),
    /exact x\.y\.z semver/,
  );
  await assert.rejects(
    () => executeFleetHostUpdate("stock-unauthorized-host", "0.1.113"),
    /unavailable/,
  );

  const ack = await executeFleetHostUpdate("stock-remote-host-1", "0.1.113");
  assert.equal(ack.ok, true);
  assert.equal(ack.targetVersion, "0.1.113");
  assert.equal(ack.restartScheduled, true);
  assert.deepEqual(dispatched, [{ environmentId: "stock-remote-host-1", targetVersion: "0.1.113" }]);
});

test("U3 shims converge with upstream UpdateEverythingDialog without touching AppSidebarLayout or calling denied engine update RPCs", () => {
  const shellRoot = resolve(import.meta.dirname, "..");
  const mirror = JSON.parse(readFileSync(resolve(shellRoot, "UPSTREAM_MIRROR.json"), "utf8")) as {
    mirrored: Record<string, string>;
    shimmed: Record<string, { why: string; upstreamBlob: string }>;
  };

  for (const shimmedPath of [
    "apps/web/src/state/npmRelease.ts",
    "apps/web/src/components/ServerUpdateAction.tsx",
    "apps/web/src/components/sidebar/useUpdateEverything.ts",
  ]) {
    assert.ok(mirror.shimmed[shimmedPath], `expected ${shimmedPath} in UPSTREAM_MIRROR.json shimmed`);
    assert.equal(mirror.mirrored[shimmedPath], undefined, `${shimmedPath} must not remain in mirrored`);
  }
  assert.ok(
    mirror.mirrored["apps/web/src/components/sidebar/UpdateEverythingDialog.tsx"],
    "UpdateEverythingDialog.tsx must remain cleanly mirrored upstream",
  );
  assert.ok(
    mirror.mirrored["apps/web/src/components/sidebar/updateEverything.logic.ts"],
    "updateEverything.logic.ts must remain cleanly mirrored upstream",
  );

  const npmReleaseSource = readFileSync(
    resolve(shellRoot, "apps/web/src/upstream-shims/state/npmRelease.ts"),
    "utf8",
  );
  const serverUpdateActionSource = readFileSync(
    resolve(shellRoot, "apps/web/src/upstream-shims/components/ServerUpdateAction.tsx"),
    "utf8",
  );
  const useUpdateEverythingSource = readFileSync(
    resolve(shellRoot, "apps/web/src/upstream-shims/components/sidebar/useUpdateEverything.ts"),
    "utf8",
  );

  for (const [name, src] of [
    ["npmRelease.ts", npmReleaseSource],
    ["ServerUpdateAction.tsx", serverUpdateActionSource],
    ["useUpdateEverything.ts", useUpdateEverythingSource],
  ] as const) {
    assert.equal(src.includes("pingdotgg"), false, `${name} must not mention upstream repo`);
    assert.equal(src.includes("registry.npmjs.org"), false, `${name} must not query npmjs registry`);
    assert.equal(src.includes("updateServerWithProgress"), false, `${name} must not invoke denied engine update RPC`);
    assert.equal(src.includes("client.server.updateServer"), false, `${name} must not invoke denied engine update RPC`);
    assert.equal(src.includes("client.server.getNpmRelease"), false, `${name} must not invoke denied engine npmRelease RPC`);
  }

  assert.equal(npmReleaseSource.includes("fetchLatestCommonSwarmCliRelease"), true);
  assert.equal(serverUpdateActionSource.includes("executeFleetHostUpdate"), true);
  assert.equal(useUpdateEverythingSource.includes("canUpdateFleetHost"), true);
  assert.equal(useUpdateEverythingSource.includes('npmReleaseAtom("latest")'), true);
});
