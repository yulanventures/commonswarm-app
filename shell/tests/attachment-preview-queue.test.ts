import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createAttachmentPreviewScheduler,
  type LoadAttachmentPreviewFn,
  type PreviewAttachmentRequest,
} from "../apps/web/src/chat/attachment-preview-queue.ts";

function makeAttachment(fileId: string, versionN = 1): PreviewAttachmentRequest {
  return {
    fileId,
    versionN,
    name: `${fileId}.png`,
    contentType: "image/png",
    sizeBytes: 1024,
    purpose: "preview",
  };
}

test("attachment preview scheduler bounds concurrent fetches and drains queued items in order", async () => {
  const scheduler = createAttachmentPreviewScheduler(4);
  let active = 0;
  let peakActive = 0;
  let totalStarted = 0;
  const resolvers: Array<() => void> = [];

  const loader: LoadAttachmentPreviewFn = (req) => {
    active += 1;
    totalStarted += 1;
    peakActive = Math.max(peakActive, active);
    return new Promise((resolve) => {
      resolvers.push(() => {
        active -= 1;
        resolve({ url: `https://cdn.example/${req.fileId}`, contentType: "image/png" });
      });
    });
  };

  const promises = Array.from({ length: 16 }, (_, idx) =>
    scheduler.load(loader, makeAttachment(`file-${idx}`)),
  );
  await new Promise<void>((r) => setImmediate(r));

  assert.equal(peakActive, 4, "must never exceed maxConcurrent=4 in-flight fetches");
  assert.equal(totalStarted, 4);
  assert.deepEqual(scheduler.stats(), { active: 4, queued: 12 });

  while (resolvers.length > 0) {
    resolvers.shift()!();
    await new Promise<void>((r) => setImmediate(r));
    assert.ok(peakActive <= 4, `peak concurrency exceeded bound: ${peakActive}`);
  }

  const results = await Promise.all(promises);
  assert.equal(results.length, 16);
  assert.equal(totalStarted, 16);
  assert.equal(peakActive, 4);
  assert.deepEqual(scheduler.stats(), { active: 0, queued: 0 });
});

test("attachment preview scheduler deduplicates in-flight requests per loader scope and respects forceFresh", async () => {
  const scheduler = createAttachmentPreviewScheduler(4);
  let loaderACalls = 0;
  let loaderBCalls = 0;
  const pendingA: Array<() => void> = [];
  const pendingB: Array<() => void> = [];

  const loaderA: LoadAttachmentPreviewFn = (req) => {
    loaderACalls += 1;
    return new Promise((resolve) => {
      pendingA.push(() => resolve({ url: `https://a.example/${req.fileId}`, contentType: "image/png" }));
    });
  };
  const loaderB: LoadAttachmentPreviewFn = (req) => {
    loaderBCalls += 1;
    return new Promise((resolve) => {
      pendingB.push(() => resolve({ url: `https://b.example/${req.fileId}`, contentType: "image/png" }));
    });
  };

  // 5 concurrent preview requests for the same attachment on loaderA coalesce into 1 fetch.
  const sameScope = Array.from({ length: 5 }, () => scheduler.load(loaderA, makeAttachment("shared-1")));
  // Different loader closure (different workspace/account) never shares in-flight responses.
  const otherScope = scheduler.load(loaderB, makeAttachment("shared-1"));
  // forceFresh bypasses deduplication.
  const freshRetry = scheduler.load(loaderA, { ...makeAttachment("shared-1"), forceFresh: true });

  await new Promise<void>((r) => setImmediate(r));
  assert.equal(loaderACalls, 2, "5 shared requests = 1 fetch, plus 1 forceFresh fetch");
  assert.equal(loaderBCalls, 1, "separate loader closure must stay isolated");

  for (const fn of [...pendingA, ...pendingB]) fn();
  const [resSame, resOther, resFresh] = await Promise.all([Promise.all(sameScope), otherScope, freshRetry]);
  assert.ok(resSame.every((r) => r.url === "https://a.example/shared-1"));
  assert.equal(resOther.url, "https://b.example/shared-1");
  assert.equal(resFresh.url, "https://a.example/shared-1");
});

test("attachment preview scheduler skips aborted queued items and only aborts shared flights when all waiters cancel", async () => {
  const scheduler = createAttachmentPreviewScheduler(1);
  const started: string[] = [];
  const signals = new Map<string, AbortSignal | undefined>();
  const finish = new Map<string, () => void>();

  const loader: LoadAttachmentPreviewFn = (req, signal) => {
    started.push(req.fileId);
    signals.set(req.fileId, signal);
    return new Promise((resolve, reject) => {
      signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      finish.set(req.fileId, () => resolve({ url: `https://cdn.example/${req.fileId}`, contentType: "image/png" }));
    });
  };

  const ctrlA1 = new AbortController();
  const ctrlA2 = new AbortController();
  const ctrlQueued = new AbortController();

  const pA1 = scheduler.load(loader, makeAttachment("f-active"), ctrlA1.signal);
  const pA2 = scheduler.load(loader, makeAttachment("f-active"), ctrlA2.signal);
  const pQueued = scheduler.load(loader, makeAttachment("f-queued"), ctrlQueued.signal);
  const pThird = scheduler.load(loader, makeAttachment("f-third"));

  await new Promise<void>((r) => setImmediate(r));
  assert.deepEqual(started, ["f-active"]);

  // Abort queued item before it starts -> must NEVER hit loader.
  ctrlQueued.abort();
  await assert.rejects(() => pQueued, /aborted/i);

  // Abort only one of two shared waiters -> underlying fetch stays alive.
  ctrlA1.abort();
  await assert.rejects(() => pA1, /aborted/i);
  assert.equal(signals.get("f-active")?.aborted, false);

  // Finish active item -> second waiter resolves and f-third starts (f-queued skipped).
  finish.get("f-active")!();
  const resA2 = await pA2;
  assert.equal(resA2.url, "https://cdn.example/f-active");

  await new Promise<void>((r) => setImmediate(r));
  assert.deepEqual(started, ["f-active", "f-third"]);
  finish.get("f-third")!();
  assert.equal((await pThird).url, "https://cdn.example/f-third");

  // Aborting the sole waiter on an in-flight request aborts the underlying signal.
  const ctrlLast = new AbortController();
  const pLast = scheduler.load(loader, makeAttachment("f-last"), ctrlLast.signal);
  await new Promise<void>((r) => setImmediate(r));
  ctrlLast.abort();
  await assert.rejects(() => pLast, /aborted/i);
  assert.equal(signals.get("f-last")?.aborted, true);
});
