/**
 * Which local agent thread is on stage, apart from which local registration is alive.
 *
 * Opening Settings or Usage takes the thread off the stage and must keep the registration, so
 * Scheduled tasks and Providers can read the live local environment the moment they open.
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";
import {
  EMPTY_STOCK_SEAT_STAGE,
  reduceStockSeatStage,
  isStockSourceControlRoute,
  routeKeepsStockRegistration,
  sameStockSeat,
  type StockSeatRef,
  type StockSeatStage,
} from "../apps/web/src/shell/stock-seat-stage.ts";

const SCOUT: StockSeatRef = { seatId: "seat-scout", threadId: "thread-scout" };
const BUILDER: StockSeatRef = { seatId: "seat-builder", threadId: "thread-builder" };

function opened(seat: StockSeatRef): StockSeatStage {
  return reduceStockSeatStage<StockSeatRef>(EMPTY_STOCK_SEAT_STAGE, { kind: "open", seat }).stage;
}

test("opening a seat registers it and puts its thread on stage", () => {
  const step = reduceStockSeatStage<StockSeatRef>(EMPTY_STOCK_SEAT_STAGE, { kind: "open", seat: SCOUT });
  assert.deepEqual(step.stage, { live: SCOUT, staged: SCOUT });
  assert.equal(step.release, false, "nothing was registered before");
  assert.equal(step.register, SCOUT);
});

test("Settings and Usage park the thread and keep the registration", () => {
  const step = reduceStockSeatStage(opened(SCOUT), { kind: "park" });
  assert.deepEqual(step.stage, { live: SCOUT, staged: null });
  assert.equal(step.release, false);
  assert.equal(step.register, null);

  // Parking twice, or with nothing open, changes nothing and releases nothing.
  const again = reduceStockSeatStage(step.stage, { kind: "park" });
  assert.deepEqual(again.stage, { live: SCOUT, staged: null });
  assert.equal(again.release, false);
  const idle = reduceStockSeatStage<StockSeatRef>(EMPTY_STOCK_SEAT_STAGE, { kind: "park" });
  assert.deepEqual(idle.stage, { live: null, staged: null });
  assert.equal(idle.release, false);
});

test("coming back from Settings to the same seat does not release its registration", () => {
  const parked = reduceStockSeatStage(opened(SCOUT), { kind: "park" }).stage;
  const step = reduceStockSeatStage(parked, { kind: "open", seat: { ...SCOUT } });
  assert.equal(step.release, false);
  assert.deepEqual(step.stage, { live: SCOUT, staged: SCOUT });
  assert.deepEqual(step.register, SCOUT);
});

test("opening another seat releases the one that was registered, parked or not", () => {
  const direct = reduceStockSeatStage(opened(SCOUT), { kind: "open", seat: BUILDER });
  assert.equal(direct.release, true);
  assert.deepEqual(direct.stage, { live: BUILDER, staged: BUILDER });

  const parked = reduceStockSeatStage(opened(SCOUT), { kind: "park" }).stage;
  const fromParked = reduceStockSeatStage(parked, { kind: "open", seat: BUILDER });
  assert.equal(fromParked.release, true);
  assert.equal(fromParked.register, BUILDER);

  // The same seat on a new thread is another registration.
  const rebound = reduceStockSeatStage(opened(SCOUT), { kind: "open", seat: { ...SCOUT, threadId: "thread-2" } });
  assert.equal(rebound.release, true);
});

test("a channel, a direct message, another workspace or account, and sign out all release", () => {
  for (const stage of [opened(SCOUT), reduceStockSeatStage(opened(SCOUT), { kind: "park" }).stage]) {
    const step = reduceStockSeatStage(stage, { kind: "leave" });
    assert.deepEqual(step.stage, { live: null, staged: null });
    assert.equal(step.release, true);
    assert.equal(step.register, null);
  }
});

test("a seat that is no longer the account's to open here loses its registration", () => {
  const stage = opened(SCOUT);
  const kept = reduceStockSeatStage(stage, { kind: "seats", seats: [BUILDER, { ...SCOUT }] });
  assert.equal(kept.release, false);
  assert.equal(kept.stage, stage, "an unchanged stage keeps its identity");

  const gone = reduceStockSeatStage(stage, { kind: "seats", seats: [BUILDER] });
  assert.equal(gone.release, true);
  assert.deepEqual(gone.stage, { live: null, staged: null });

  // A parked seat is held to the same rule: it is still registered.
  const parked = reduceStockSeatStage(stage, { kind: "park" }).stage;
  assert.equal(reduceStockSeatStage(parked, { kind: "seats", seats: [] }).release, true);

  // With nothing registered there is nothing to release.
  const idle = reduceStockSeatStage<StockSeatRef>(EMPTY_STOCK_SEAT_STAGE, { kind: "seats", seats: [] });
  assert.equal(idle.release, false);
});

test("sameStockSeat needs both the seat and its thread", () => {
  assert.equal(sameStockSeat(SCOUT, { ...SCOUT }), true);
  assert.equal(sameStockSeat(SCOUT, { ...SCOUT, threadId: "other" }), false);
  assert.equal(sameStockSeat(SCOUT, BUILDER), false);
  assert.equal(sameStockSeat(SCOUT, null), false);
  assert.equal(sameStockSeat(null, null), false);
});

test("only Settings, Usage, pull request and issue routes keep the registration", () => {
  for (const path of [
    "/usage", "/settings", "/settings/workspace", "/settings/hosts", "/settings/providers", "/settings/source-control",
    "/pull-requests", "/issues",
  ]) {
    assert.equal(routeKeepsStockRegistration(path), true, path);
  }
  for (const path of [
    "/", "/company/roster", "/company/brain", "/usagex", "/settingsx", "/env-1/thread-1", "",
    "/pull-requestsx", "/issuesx", "/company/pull-requests", "/env-1/issues",
  ]) {
    assert.equal(routeKeepsStockRegistration(path), false, path);
  }
  assert.equal(isStockSourceControlRoute("/pull-requests"), true);
  assert.equal(isStockSourceControlRoute("/issues"), true);
  assert.equal(isStockSourceControlRoute("/settings/source-control"), false);
  assert.equal(isStockSourceControlRoute("/usage"), false);
});

test("the sidebar derives source control from live local capabilities independently of which seat is on stage", async () => {
  const source = await readFile(
    resolve(import.meta.dirname, "../apps/web/src/upstream-shims/components/AppSidebarLayout.tsx"),
    "utf8",
  );
  assert.match(source, /const isLocalSourceControlRoute = isStockSourceControlRoute\(pathname\) &&/);
  assert.match(source, /entry.kind === "seat" && entry.scopeKey === contextScopeKey &&\s*seats.some\(\(seat\) => !seat.channelWakeOnly && sameStockSeat\(seat, entry\)\)/);
  assert.match(source, /serverConfigs.get\(EnvironmentId.make\(entry.environmentId\)\)\?\.environment.capabilities\[capability\] === true/);
  assert.match(source, /const showPage = [^;]*isLocalSourceControlRoute/);
  assert.match(source, /const rawStage = [^;]*isLocalSourceControlRoute/);
  assert.match(source, /const localPullRequests = localSupports\("pullRequests"\);/);
  assert.match(source, /const localIssues = localSupports\("issues"\);/);
  assert.match(source, /\.\.\.\(localPullRequests \? \[\{\s+key: "pull-requests",/);
  assert.match(source, /\.\.\.\(localIssues \? \[\{\s+key: "issues",/);
  // Each new row parks the thread before it navigates, like Settings and Usage.
  assert.match(source, /parkStockSeat\(\);\s+void navigate\(\{ to: "\/pull-requests", search: readPullRequestListPreferences\(\) \}\);/);
  assert.match(source, /parkStockSeat\(\);\s+void navigate\(\{ to: "\/issues", search: readIssueListPreferences\(\) \}\);/);

  const nav = await readFile(
    resolve(import.meta.dirname, "../apps/web/src/upstream-shims/components/settings/SettingsSidebarNav.tsx"),
    "utf8",
  );
  assert.match(nav, /"\/settings\/tools", title: "Tools" \},\s+\{ to: "\/settings\/source-control", title: "Source control & issues" \},/);
});

test("the sidebar parks on Settings and Usage and never releases a seat outside the stage", async () => {
  const source = await readFile(
    resolve(import.meta.dirname, "../apps/web/src/upstream-shims/components/AppSidebarLayout.tsx"),
    "utf8",
  );
  // The registration ends in two places only: where a stage step says so, and on unmount.
  const releases = source.match(/releaseStockSeat\(\)/g) ?? [];
  assert.equal(releases.length, 2, "releaseStockSeat() is called by a stage step and on unmount only");
  assert.match(source, /if \(step\.release\) releaseStockSeat\(\);/);
  assert.match(source, /useEffect\(\(\) => \(\) => releaseStockSeat\(\), \[\]\);/);
  assert.match(source, /reduceStockSeatStage\(/);
  assert.match(source, /routeKeepsStockRegistration\(/);

  // Each way into Settings or Usage parks the thread before it navigates.
  assert.match(source, /if \(section === "settings"\) \{\s+parkStockSeat\(\);\s+void navigate\(\{ to: "\/settings\/workspace" \}\);/);
  assert.match(source, /openUsage: \(\) => \{\s+parkStockSeat\(\);\s+void navigate\(\{ to: "\/usage" \}\);/);
  assert.match(source, /\} else \{\s+parkStockSeat\(\);\s+\}\s+void navigate\(\{ to: "\/settings\/workspace" \}\);/);
  assert.match(source, /const openSettingsSection = useCallback\(\s+\([^)]*\) => \{\s+parkStockSeat\(\);/);
  // Nothing navigates to Settings or Usage right after leaving the seat in the same workspace.
  assert.doesNotMatch(source, /clearStockSeatSelection\(\);\s+void navigate\(\{ to: "\/(?:usage|settings)/);
});
