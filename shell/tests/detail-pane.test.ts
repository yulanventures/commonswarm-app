import assert from "node:assert/strict";
import { test } from "node:test";
import {
  DETAIL_PANE_DEFAULT_WIDTH,
  DETAIL_PANE_MAX_WIDTH,
  DETAIL_PANE_MIN_WIDTH,
  DETAIL_PANE_SIBLING_MIN_WIDTH,
  DETAIL_PANE_WIDTH_STEP,
  clampDetailPaneWidth,
  clearDetailPaneWidth,
  detailPaneBounds,
  keyedDetailPaneWidth,
  parseStoredDetailPaneWidth,
  readDetailPaneWidth,
  resolveDetailPaneConfig,
  storeDetailPaneWidth,
} from "../apps/web/src/kit/detail-pane-width.ts";

function memoryStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    removeItem(key: string) {
      map.delete(key);
    },
    snapshot() {
      return Object.fromEntries(map.entries());
    },
  };
}

test("resolveDetailPaneConfig supplies style.md defaults and normalizes invalid bounds", () => {
  assert.deepEqual(resolveDetailPaneConfig(), {
    minWidth: DETAIL_PANE_MIN_WIDTH,
    maxWidth: DETAIL_PANE_MAX_WIDTH,
    defaultWidth: DETAIL_PANE_DEFAULT_WIDTH,
    siblingMinWidth: DETAIL_PANE_SIBLING_MIN_WIDTH,
    step: DETAIL_PANE_WIDTH_STEP,
  });

  // Waiting to-do detail uses defaultWidth 360 inside [300, 720].
  assert.deepEqual(resolveDetailPaneConfig({ defaultWidth: 360 }), {
    minWidth: 300,
    maxWidth: 720,
    defaultWidth: 360,
    siblingMinWidth: 360,
    step: 16,
  });

  // Malformed or inverted bounds normalize cleanly instead of producing NaN or max < min.
  assert.deepEqual(
    resolveDetailPaneConfig({
      minWidth: 320,
      maxWidth: 200,
      defaultWidth: 9999,
      siblingMinWidth: -10,
      step: 0,
    }),
    {
      minWidth: 320,
      maxWidth: 720,
      defaultWidth: 720,
      siblingMinWidth: 360,
      step: 16,
    },
  );
  assert.deepEqual(
    resolveDetailPaneConfig({
      minWidth: Number.NaN,
      maxWidth: Number.POSITIVE_INFINITY,
      defaultWidth: Number.NaN,
      siblingMinWidth: Number.NaN,
      step: Number.NaN,
    }),
    {
      minWidth: 300,
      maxWidth: 720,
      defaultWidth: 300,
      siblingMinWidth: 360,
      step: 16,
    },
  );
});

test("detailPaneBounds clamps against center-stage sibling minimum and viewport width", () => {
  const waitingCfg = { defaultWidth: 360, minWidth: 300, maxWidth: 720, siblingMinWidth: 360 };
  // Desktop 1440 - 336 sidebar = 1104 stage -> 1104 - 360 = 744 -> capped at 720.
  assert.deepEqual(detailPaneBounds(1104, waitingCfg), { min: 300, max: 720 });
  // Laptop 1024 - 336 sidebar = 688 stage -> 688 - 360 = 328 -> center stage keeps 360px.
  assert.deepEqual(detailPaneBounds(688, waitingCfg), { min: 300, max: 328 });
  // Narrow stage where room < minWidth -> max never drops below min.
  assert.deepEqual(detailPaneBounds(520, waitingCfg), { min: 300, max: 300 });
  // Fractional shared width floors room so sibling never loses a subpixel.
  assert.deepEqual(detailPaneBounds(700.9, waitingCfg), { min: 300, max: 340 });
  // Unmeasured stage falls back to static [min, max].
  assert.deepEqual(detailPaneBounds(Number.NaN, waitingCfg), { min: 300, max: 720 });
});

test("clampDetailPaneWidth rounds whole pixels and guards non-finite values", () => {
  const bounds = { min: 300, max: 540 };
  assert.equal(clampDetailPaneWidth(120, bounds), 300);
  assert.equal(clampDetailPaneWidth(900, bounds), 540);
  assert.equal(clampDetailPaneWidth(412.6, bounds), 413);
  assert.equal(clampDetailPaneWidth(Number.NaN, bounds), 300);
  assert.equal(clampDetailPaneWidth(Number.POSITIVE_INFINITY, bounds), 300);
  assert.equal(clampDetailPaneWidth(Number.NEGATIVE_INFINITY, bounds), 300);
});

test("keyedDetailPaneWidth supports ArrowLeft, ArrowRight, Home, End, and ignores other keys", () => {
  const bounds = { min: 300, max: 540 };
  assert.equal(keyedDetailPaneWidth("ArrowLeft", 360, bounds), 376);
  assert.equal(keyedDetailPaneWidth("ArrowRight", 360, bounds), 344);
  assert.equal(keyedDetailPaneWidth("ArrowLeft", 536, bounds), 540);
  assert.equal(keyedDetailPaneWidth("ArrowRight", 308, bounds), 300);
  assert.equal(keyedDetailPaneWidth("Home", 440, bounds), 300);
  assert.equal(keyedDetailPaneWidth("End", 360, bounds), 540);
  assert.equal(keyedDetailPaneWidth("ArrowLeft", 360, bounds, 24), 384);
  for (const key of ["ArrowUp", "ArrowDown", "Enter", " ", "Escape", "Tab", "a"]) {
    assert.equal(keyedDetailPaneWidth(key, 360, bounds), null, `key ${key}`);
  }
});

test("parseStoredDetailPaneWidth rejects malformed, non-finite, and non-positive values while clamping valid widths", () => {
  const bounds = { minWidth: 300, maxWidth: 720 };
  assert.equal(parseStoredDetailPaneWidth("480", bounds), 480);
  assert.equal(parseStoredDetailPaneWidth(" 412.6 ", bounds), 413);
  assert.equal(parseStoredDetailPaneWidth("120", bounds), 300);
  assert.equal(parseStoredDetailPaneWidth("9999", bounds), 720);

  for (const malformed of [
    null,
    undefined,
    "",
    "   ",
    "not-json",
    "NaN",
    "Infinity",
    "-Infinity",
    "0",
    "-400",
    '"480"',
    "true",
    "false",
    "null",
    "{}",
    "[480]",
    '{"width":480}',
  ]) {
    assert.equal(parseStoredDetailPaneWidth(malformed, bounds), null, `should reject ${String(malformed)}`);
  }
});

test("read/store/clear persist independent validated widths and tolerate storage errors", () => {
  const storage = memoryStorage();
  const bounds = { minWidth: 300, maxWidth: 720 };
  const threadKey = "commonswarm:shell:v1:thread-width";
  const waitingKey = "commonswarm:shell:v1:waiting-detail-width";

  assert.equal(readDetailPaneWidth(threadKey, bounds, storage), null);
  assert.equal(storeDetailPaneWidth(threadKey, 488.4, bounds, storage), 488);
  assert.equal(storeDetailPaneWidth(waitingKey, 316, bounds, storage), 316);
  assert.equal(readDetailPaneWidth(threadKey, bounds, storage), 488);
  assert.equal(readDetailPaneWidth(waitingKey, bounds, storage), 316);

  // Storing out-of-range values clamps before persisting; non-finite values are ignored.
  assert.equal(storeDetailPaneWidth(waitingKey, 99999, bounds, storage), 720);
  assert.equal(readDetailPaneWidth(waitingKey, bounds, storage), 720);
  assert.equal(storeDetailPaneWidth(waitingKey, Number.NaN, bounds, storage), null);
  assert.equal(readDetailPaneWidth(waitingKey, bounds, storage), 720);

  // Double-click reset clears stored width cleanly without affecting sibling pane keys.
  clearDetailPaneWidth(waitingKey, storage);
  assert.equal(readDetailPaneWidth(waitingKey, bounds, storage), null);
  assert.equal(readDetailPaneWidth(threadKey, bounds, storage), 488);

  // Corrupt localStorage payload safely returns null.
  storage.setItem(waitingKey, "{corrupt");
  assert.equal(readDetailPaneWidth(waitingKey, bounds, storage), null);

  // Throwing storage (private mode / quota full) never throws.
  const broken = {
    getItem() {
      throw new Error("denied");
    },
    setItem() {
      throw new Error("quota");
    },
    removeItem() {
      throw new Error("denied");
    },
  };
  assert.equal(readDetailPaneWidth(waitingKey, bounds, broken), null);
  assert.equal(storeDetailPaneWidth(waitingKey, 420, bounds, broken), 420);
  assert.doesNotThrow(() => clearDetailPaneWidth(waitingKey, broken));
});
