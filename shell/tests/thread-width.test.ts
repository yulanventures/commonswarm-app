import assert from "node:assert/strict";
import { test } from "node:test";
import {
  clampThreadWidth,
  FEED_MIN_WIDTH,
  keyedThreadWidth,
  THREAD_MAX_WIDTH,
  THREAD_MIN_WIDTH,
  THREAD_WIDTH_STEP,
  threadBounds,
} from "../apps/web/src/chat/thread-width.ts";

test("the thread is 300px to 720px wide, and the messages beside it keep 360px", () => {
  assert.equal(THREAD_MIN_WIDTH, 300, "style.md --spacing-details");
  assert.equal(FEED_MIN_WIDTH, 360);
  assert.deepEqual(threadBounds(1440 - 336), { min: 300, max: 720 }, "a wide stage: the readable measure is the limit");
  assert.deepEqual(threadBounds(900), { min: 300, max: 540 }, "a narrower stage: the messages keep 360px");
  assert.deepEqual(threadBounds(500), { min: 300, max: 300 }, "no room to widen: it stays at the default");
  assert.deepEqual(threadBounds(Number.NaN), { min: 300, max: THREAD_MAX_WIDTH }, "unmeasured: the fixed limits");
});

test("a width is clamped and whole", () => {
  const bounds = { min: 300, max: 540 };
  assert.equal(clampThreadWidth(120, bounds), 300);
  assert.equal(clampThreadWidth(900, bounds), 540);
  assert.equal(clampThreadWidth(412.6, bounds), 413);
});

test("keys: left widens, right narrows, Home and End go to the ends, anything else does nothing", () => {
  const bounds = { min: 300, max: 540 };
  assert.equal(THREAD_WIDTH_STEP, 16);
  assert.equal(keyedThreadWidth("ArrowLeft", 400, bounds), 416, "the edge is on the left, so left is wider");
  assert.equal(keyedThreadWidth("ArrowRight", 400, bounds), 384);
  assert.equal(keyedThreadWidth("ArrowLeft", 536, bounds), 540, "never past the limit");
  assert.equal(keyedThreadWidth("ArrowRight", 310, bounds), 300, "never under the default");
  assert.equal(keyedThreadWidth("Home", 400, bounds), 300);
  assert.equal(keyedThreadWidth("End", 400, bounds), 540);
  for (const key of ["ArrowUp", "ArrowDown", "Enter", " ", "a"]) assert.equal(keyedThreadWidth(key, 400, bounds), null, key);
});
