import assert from "node:assert/strict";
import { test } from "node:test";
import { UPDATE_NOTICE_TEXT, buildAssets, createUpdateWatcher, isAppPage } from "../apps/web/src/shell/app-update.ts";

const page = (js: string, css = "index-A.css", base = "/app/") =>
  `<!doctype html><html><head><script type="module" crossorigin src="${base}assets/${js}"></script>` +
  `<link rel="stylesheet" crossorigin href="${base}assets/${css}"><link rel="icon" href="/favicon.svg"></head>` +
  `<body><div id="root"></div></body></html>`;
const RUNNING = buildAssets(page("index-1.js"), "/app/");

function harness(answers: Array<string | null | Error>, storage: Map<string, string> | null = new Map()) {
  const shows: boolean[] = [];
  let resolveNext: ((v: string | null) => void) | null = null;
  const manual = answers.length === 0;
  const store = storage ? { getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => void storage.set(k, v) } : null;
  let fetches = 0;
  const w = createUpdateWatcher({
    base: "/app/",
    running: RUNNING,
    fetchPage: () => {
      fetches += 1;
      if (manual) return new Promise((r) => (resolveNext = r));
      const next = answers.shift();
      return next instanceof Error ? Promise.reject(next) : Promise.resolve(next ?? null);
    },
    storage: store,
    onChange: (s) => shows.push(s),
  });
  return { w, shows, fetches: () => fetches, answer: (v: string | null) => { const r = resolveNext; resolveNext = null; r?.(v); } };
}

test("a build is the sorted hashed assets in the app's own folder", () => {
  assert.equal(buildAssets(page("index-1.js", "index-A.css"), "/app/"), "/app/assets/index-1.js\n/app/assets/index-A.css");
  assert.equal(buildAssets(page("index-1.js", "index-A.css", "/"), "/"), "/assets/index-1.js\n/assets/index-A.css");
  assert.equal(buildAssets(page("x.js", "y.css", "/other/"), "/app/"), "", "another app's assets are not ours");
  assert.ok(isAppPage(page("index-1.js"), "/app/"));
  assert.ok(!isAppPage("<html><body>Sign in</body></html>", "/app/"), "a sign-in wall is not this app");
  assert.ok(!isAppPage(page("index-1.js").replace('<div id="root"></div>', ""), "/app/"));
  assert.equal(UPDATE_NOTICE_TEXT, "CommonSwarm was updated", "the old app's words: updated, never new version");
});

test("a different served build shows the notice; the same build, a failure or another page shows nothing", async () => {
  const same = harness([page("index-1.js")]);
  await same.w.check();
  assert.deepEqual(same.shows, []);
  for (const silent of [null, new Error("offline"), "<html>Sign in</html>"]) {
    const h = harness([silent]);
    await h.w.check();
    assert.deepEqual(h.shows, [], String(silent));
  }
  const changed = harness([page("index-2.js")]);
  await changed.w.check();
  assert.deepEqual(changed.shows, [true]);
  const css = harness([page("index-1.js", "index-B.css")]);
  await css.w.check();
  assert.deepEqual(css.shows, [true], "a stylesheet change is a change");
});

test("a rollback to the running build hides the notice again", async () => {
  const h = harness([page("index-2.js"), page("index-1.js")]);
  await h.w.check();
  await h.w.check();
  assert.deepEqual(h.shows, [true, false]);
});

test("Not now holds for that build, also across a reload of this tab, and a later build asks again", async () => {
  const storage = new Map<string, string>();
  const h = harness([page("index-2.js"), page("index-2.js"), page("index-3.js")], storage);
  await h.w.check();
  h.w.dismiss();
  await h.w.check();
  assert.deepEqual(h.shows, [true, false], "dismissed build stays quiet");
  await h.w.check();
  assert.deepEqual(h.shows, [true, false, true], "another build asks again");
  const reloaded = harness([page("index-2.js")], storage);
  await reloaded.w.check();
  assert.deepEqual(reloaded.shows, [], "the dismissal is kept for the session");
  const noStorage = harness([page("index-2.js"), page("index-2.js")], null);
  await noStorage.w.check();
  noStorage.w.dismiss();
  await noStorage.w.check();
  assert.deepEqual(noStorage.shows, [true, false], "dismissal works in memory without storage");
});

test("one probe at a time: a request while one is open runs once after it", async () => {
  const h = harness([]);
  const first = h.w.check();
  void h.w.check();
  void h.w.check();
  assert.equal(h.fetches(), 1, "the second and third wait");
  h.answer(page("index-1.js"));
  await first;
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(h.fetches(), 2, "exactly one queued probe runs");
  h.answer(page("index-1.js"));
});

test("a probe already out when the person dismisses cannot bring the notice back", async () => {
  const h = harness([]);
  const first = h.w.check();
  h.answer(page("index-2.js"));
  await first;
  assert.deepEqual(h.shows, [true]);
  const late = h.w.check();
  h.w.dismiss();
  // It went out before the click, so even news of another build waits for the next probe.
  h.answer(page("index-3.js"));
  await late;
  assert.deepEqual(h.shows, [true, false], "the late answer is dropped");
  const next = h.w.check();
  h.answer(page("index-3.js"));
  await next;
  assert.deepEqual(h.shows, [true, false, true], "the next probe asks about the other build");
});
