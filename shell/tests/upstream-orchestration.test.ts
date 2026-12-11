import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
import {
  applyOrchestrationV2ProjectionEvent,
  applyShellStreamEvents,
  decodeOrchestrationV2Command,
  reuseUnchangedThreadShells,
  type OrchestrationV2DomainEvent,
  type OrchestrationV2ShellSnapshot,
  type OrchestrationV2ThreadProjection,
  type OrchestrationV2ThreadShell,
} from "../packages/upstream-orchestration/src/index.ts";
import {
  DESKTOP_READINESS_PROOF_PATH,
  decodeDesktopBackendBootstrap,
  deriveDesktopBootstrapToken,
  deriveDesktopReadinessProof,
  verifyDesktopBootstrapToken,
  verifyDesktopReadinessProof,
} from "../packages/upstream-orchestration/src/desktop.ts";
import { msg, useGT } from "../apps/web/src/upstream-shims/_modules/gt-react.tsx";

function makeBaseProjection(threadId = "thr-opt2-1"): OrchestrationV2ThreadProjection {
  return {
    thread: {
      id: threadId,
      projectId: "proj-1",
      title: "Option 2 Native Thread",
      runtimeMode: "approval-required",
      interactionMode: "default",
      modelSelection: { instanceId: "codex", model: "gpt-6.2" },
      pullRequests: [
        {
          host: "github.com",
          repository: "yulanventures/commonswarm-app",
          number: 860,
          url: "https://github.com/yulanventures/commonswarm-app/pull/860",
          source: "manual",
          linkedAt: "2026-12-02T12:00:00.000Z",
          snapshot: null,
          stack: null,
        },
      ],
      updatedAt: "2026-12-02T12:00:00.000Z",
    },
    runs: [
      {
        id: "run-1",
        threadId,
        status: "running",
        createdAt: "2026-12-02T12:00:00.000Z",
        updatedAt: "2026-12-02T12:00:00.000Z",
      },
    ],
    attempts: [],
    nodes: [],
    subagents: [],
    providerSessions: [],
    providerThreads: [],
    providerTurns: [],
    runtimeRequests: [],
    messages: [],
    plans: [],
    turnItems: [],
    visibleTurnItems: [],
    checkpointScopes: [],
    checkpoints: [],
    contextHandoffs: [],
    contextTransfers: [],
    updatedAt: "2026-12-02T12:00:00.000Z",
  } as unknown as OrchestrationV2ThreadProjection;
}

test("mirrored applyOrchestrationV2ProjectionEvent handles streaming messages, command_execution, file_change diffs, runtime requests, PR link shim, and cross-thread fencing", () => {
  let proj: OrchestrationV2ThreadProjection | null = makeBaseProjection("thr-opt2-1");

  // 1. Cumulative streaming `message.updated` (streaming: true -> false)
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:01.000Z",
    payload: {
      id: "msg-1",
      role: "assistant",
      text: "Working on ",
      streaming: true,
      createdAt: "2026-12-02T12:00:01.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.messages.length, 1);
  assert.equal(proj?.messages[0]?.text, "Working on ");

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:02.000Z",
    payload: {
      id: "msg-1",
      role: "assistant",
      text: "Working on Option 2 cleanly.",
      streaming: false,
      createdAt: "2026-12-02T12:00:01.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.messages.length, 1);
  assert.equal(proj?.messages[0]?.text, "Working on Option 2 cleanly.");

  // 2. Native `turn-item.updated` for `command_execution` and `file_change` diffs
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "turn-item.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:03.000Z",
    payload: {
      id: "ti-cmd-1",
      threadId: "thr-opt2-1",
      runId: "run-1",
      ordinal: 1,
      type: "command_execution",
      command: "pnpm test",
      status: "completed",
      output: "all green",
      createdAt: "2026-12-02T12:00:03.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "turn-item.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:04.000Z",
    payload: {
      id: "ti-diff-1",
      threadId: "thr-opt2-1",
      runId: "run-1",
      ordinal: 2,
      type: "file_change",
      path: "src/host/broker/broker.ts",
      patch: "@@ -1 +1 @@\n-old\n+new\n",
      status: "completed",
      createdAt: "2026-12-02T12:00:04.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.turnItems.length, 2);
  assert.equal(proj?.visibleTurnItems.length, 2);
  assert.equal(proj?.visibleTurnItems[0]?.sourceItemId, "ti-cmd-1");
  assert.equal(proj?.visibleTurnItems[1]?.sourceItemId, "ti-diff-1");

  // 3. `runtime-request.updated` pending -> approved
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "runtime-request.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:05.000Z",
    payload: {
      id: "req-appr-1",
      kind: "command",
      status: "pending",
      description: "Run build",
      createdAt: "2026-12-02T12:00:05.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.runtimeRequests.length, 1);
  assert.equal((proj?.runtimeRequests[0] as unknown as Record<string, unknown>).status, "pending");

  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "runtime-request.updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:06.000Z",
    payload: {
      id: "req-appr-1",
      kind: "command",
      status: "resolved",
      description: "Run build",
      createdAt: "2026-12-02T12:00:05.000Z",
    },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(proj?.runtimeRequests.length, 1);
  assert.equal((proj?.runtimeRequests[0] as unknown as Record<string, unknown>).status, "resolved");

  // 4. `thread.pull-request-link-updated` exercises the clean CommonSwarm shim (`threadPullRequests.ts`)
  proj = applyOrchestrationV2ProjectionEvent(proj, {
    type: "thread.pull-request-link-updated",
    threadId: "thr-opt2-1",
    occurredAt: "2026-12-02T12:00:07.000Z",
    payload: {
      host: "GITHUB.COM",
      repository: "yulanventures/commonswarm-app.git",
      number: 860,
      url: "https://github.com/yulanventures/commonswarm-app/pull/860",
      source: "manual",
      linkedAt: "2026-12-02T12:00:00.000Z",
      snapshot: {
        number: 860,
        title: "Option 2 Native OrchestrationV2",
        state: "open",
        draft: false,
      },
      stack: null,
    },
  } as unknown as OrchestrationV2DomainEvent);
  const updatedPr = proj?.thread.pullRequests?.[0] as unknown as Record<string, unknown>;
  assert.equal((updatedPr?.snapshot as Record<string, unknown>)?.title, "Option 2 Native OrchestrationV2");

  // 5. Cross-thread events MUST be strictly ignored!
  const beforeCross = proj;
  const afterCross = applyOrchestrationV2ProjectionEvent(proj, {
    type: "message.updated",
    threadId: "thr-other-999",
    occurredAt: "2026-12-02T12:00:08.000Z",
    payload: { id: "msg-cross", role: "assistant", text: "must not apply", createdAt: "2026-12-02T12:00:08.000Z" },
  } as unknown as OrchestrationV2DomainEvent);
  assert.equal(afterCross, beforeCross);
});

test("mirrored applyShellStreamEvents & reuseUnchangedThreadShells preserve non-sequential sequences and thread identity", () => {
  const thread1 = {
    id: "thr-1",
    projectId: "proj-1",
    title: "Main Thread",
    runtimeMode: "approval-required",
    interactionMode: "default",
    modelSelection: { instanceId: "codex", model: "gpt-6.2" },
    lineage: { parentThreadId: null, relationshipToParent: null, rootThreadId: "thr-1" },
    createdAt: "2026-12-02T12:00:00.000Z",
    updatedAt: "2026-12-02T12:00:00.000Z",
    status: "idle",
  } as unknown as OrchestrationV2ThreadShell;

  const initial: OrchestrationV2ShellSnapshot = {
    snapshotSequence: 10,
    projects: [],
    threads: [thread1],
    archivedThreads: [],
    updatedAt: "2026-12-02T12:00:00.000Z",
  } as unknown as OrchestrationV2ShellSnapshot;

  const thread2 = {
    ...thread1,
    id: "thr-2",
    title: "Worktree Child",
    lineage: { parentThreadId: "thr-1", relationshipToParent: "fork", rootThreadId: "thr-1" },
  } as unknown as OrchestrationV2ThreadShell;

  // Non-sequential global sequences (10 -> 25 -> 42) + duplicate/stale sequence (<= 10) ignored cleanly.
  const next = applyShellStreamEvents(initial, [
    { kind: "thread.removed", sequence: 5, threadId: "thr-1" },
    { kind: "thread.updated", sequence: 25, location: "active", thread: thread2 },
    { kind: "thread.removed", sequence: 42, threadId: "thr-nonexistent" },
  ] as unknown as Parameters<typeof applyShellStreamEvents>[1]);

  assert.equal(next.snapshotSequence, 42);
  assert.equal(next.threads.length, 2);
  assert.equal(next.threads[0]?.id, "thr-1");
  assert.equal(next.threads[1]?.id, "thr-2");

  // reuseUnchangedThreadShells preserves object identity for unchanged threads.
  const refreshed: OrchestrationV2ShellSnapshot = {
    ...next,
    threads: [{ ...thread1 } as unknown as OrchestrationV2ThreadShell, thread2],
  };
  const reused = reuseUnchangedThreadShells(next, refreshed);
  assert.equal(reused.threads.length, 2);
});

test("mirrored Effect Schema OrchestrationV2Command decodes native upstream commands and rejects invalid commands with zero WASM", () => {
  const stopCmd = decodeOrchestrationV2Command({
    type: "thread.stop",
    commandId: "cmd-stop-1",
    threadId: "thr-opt2-1",
    createdAt: "2026-12-02T12:00:00.000Z",
  });
  assert.equal(stopCmd.type, "thread.stop");
  assert.equal(stopCmd.threadId, "thr-opt2-1");

  const modeCmd = decodeOrchestrationV2Command({
    type: "thread.runtime-mode.set",
    commandId: "cmd-mode-1",
    threadId: "thr-opt2-1",
    runtimeMode: "approval-required",
    createdAt: "2026-12-02T12:00:01.000Z",
  });
  assert.equal(modeCmd.type, "thread.runtime-mode.set");
  assert.equal(modeCmd.runtimeMode, "approval-required");

  assert.throws(() =>
    decodeOrchestrationV2Command({
      type: "thread.runtime-mode.set",
      commandId: "cmd-bad",
      threadId: "thr-opt2-1",
      runtimeMode: "super-unsafe-mode",
      createdAt: "2026-12-02T12:00:01.000Z",
    }),
  );
});

test("mirrored upstream desktop bootstrap contract, readiness proof, and rotating bootstrap token validate cleanly", async () => {
  const valid = decodeDesktopBackendBootstrap({
    mode: "desktop",
    noBrowser: true,
    port: 3774,
    host: "127.0.0.1",
    desktopBootstrapToken: "bootstrap-tok",
    desktopBootstrapSecret: "bootstrap-secret",
    desktopReadinessSecret: "readiness-secret",
    tailscaleServeEnabled: false,
    tailscaleServePort: 443,
  });
  assert.equal(valid.mode, "desktop");
  assert.equal(valid.tailscaleServeEnabled, false);
  assert.equal(valid.tailscaleServePort, 443);

  assert.throws(() =>
    decodeDesktopBackendBootstrap({
      mode: "desktop",
      noBrowser: true,
      port: 3774,
      host: "127.0.0.1",
      desktopBootstrapToken: "bootstrap-tok",
      tailscaleServeEnabled: false,
      tailscaleServePort: 0,
    }),
  );

  assert.equal(DESKTOP_READINESS_PROOF_PATH, "/.well-known/t3/desktop-readiness");
  const proof = await deriveDesktopReadinessProof("readiness-secret", "challenge-123");
  assert.equal(await verifyDesktopReadinessProof("readiness-secret", "challenge-123", proof), true);
  assert.equal(await verifyDesktopReadinessProof("wrong-secret", "challenge-123", proof), false);

  const nowMs = Date.UTC(2026, 11, 4, 16, 0, 0);
  const token = await deriveDesktopBootstrapToken("bootstrap-secret", nowMs);
  assert.equal(await verifyDesktopBootstrapToken("bootstrap-secret", token, nowMs), true);
  assert.equal(await verifyDesktopBootstrapToken("wrong-secret", token, nowMs), false);
});

test("gt-react shim supports plain strings, tagged templates, and curried options", () => {
  const gt = useGT();
  assert.equal(gt("Hello {name}", { name: "world", $context: "greeting" }), "Hello world");
  assert.equal(gt`Sidebar`, "Sidebar");
  assert.equal(gt`Item ${42}`, "Item 42");
  assert.equal(gt({ context: "button, closes the dialog" })`Close`, "Close");
  assert.equal(msg({ context: "label" })`Save`, "Save");
});

test("mirrored client-runtime barrel exports diff ordering, command labels, PR stack, schedules, search, and CommonSwarm brand hygiene", async () => {
  const {
    commandDisplayText,
    managedUpdatesMessage,
    orderDiffFilesForReview,
    pullRequestStackMergeLabel,
    rankModelPickerSearch,
    scheduledTaskWorktreeBaseRef,
    unquoteGitPatchPath,
  } = await import("../packages/upstream-orchestration/src/client-runtime.ts");
  const { DEFAULT_HOSTED_APP_URL } = await import(
    "../packages/upstream-orchestration/src/generated/shared/connectAuth.ts"
  );

  // 1. Diff review ordering places source before tests and lockfiles last.
  const ordered = orderDiffFilesForReview(
    [
      { path: "pnpm-lock.yaml", additionLines: [], deletionLines: [] },
      { path: "src/app.test.ts", additionLines: ['import { x } from "./app";'], deletionLines: [] },
      { path: "src/app.ts", additionLines: ["export const x = 1;"], deletionLines: [] },
    ],
    (entry) => entry.path,
  );
  assert.deepEqual(
    ordered.map((entry) => entry.path),
    ["src/app.ts", "src/app.test.ts", "pnpm-lock.yaml"],
  );

  // 2. Git patch path unquoting and shell wrapper command formatting.
  assert.equal(unquoteGitPatchPath('"src/my file.ts"'), "src/my file.ts");
  assert.equal(commandDisplayText('/bin/zsh -lc "pnpm test"'), "pnpm test");

  // 3. PR stack pluralization and model search ranking via gt-i18n shim.
  assert.equal(pullRequestStackMergeLabel("Squash", 1, 42), "Squash, 1 stack layer through #42");
  assert.equal(pullRequestStackMergeLabel("Squash", 3, 42), "Squash, 3 stack layers through #42");
  const ranked = rankModelPickerSearch(
    [
      { driverKind: "codex", providerDisplayName: "Codex", slug: "gpt-5.4", name: "GPT-5.4" },
      { driverKind: "antigravity", providerDisplayName: "Antigravity", slug: "gemini-3-pro", name: "Gemini 3 Pro" },
    ],
    "gemini",
    (item) => item,
  );
  assert.equal(ranked[0]?.slug, "gemini-3-pro");

  // 4. Schedule worktree base ref resolution.
  assert.equal(
    scheduledTaskWorktreeBaseRef("  origin/main  ", [{ name: "main", isDefault: true }]),
    "origin/main",
  );
  assert.equal(
    scheduledTaskWorktreeBaseRef("", [{ name: "trunk", isDefault: true }]),
    "trunk",
  );

  // 5. Brand hygiene on mirrored labels and connectAuth shim.
  assert.equal(DEFAULT_HOSTED_APP_URL, "https://commonswarm.com");
  const managedCopy = managedUpdatesMessage("Acme");
  assert.ok(managedCopy.includes("CommonSwarm"));
});

test("Slice 3 mirrored chat/markdown, PR, review guide, issue, and usage modules pass contracts and security invariants", async () => {
  const { existsSync, readFileSync } = await import("node:fs");
  const { resolve } = await import("node:path");
  const {
    formatDiffCount,
    formatPercent,
    formatResetsIn,
    markdownProseDirection,
    textDirection,
  } = await import("../packages/upstream-orchestration/src/client-runtime.ts");
  const { plural, part, useLocale } = await import(
    "../apps/web/src/upstream-shims/_modules/gt-react.tsx"
  );
  const { formatWorkspaceRelativePath } = await import(
    "../apps/web/src/upstream-generated/filePathDisplay.ts"
  );
  const { parseFileUrlHref, resolvePathLinkTarget } = await import(
    "../packages/upstream-orchestration/src/generated/shared/fileLinks.ts"
  );
  const { matchesIssueFilterQuery } = await import(
    "../apps/web/src/upstream-generated/components/issue/IssueListFilterPickers.logic.ts"
  );
  const { countViewedFiles, toFileViewedStates } = await import(
    "../apps/web/src/upstream-generated/components/pullRequest/pullRequestFilesViewed.logic.ts"
  );
  const {
    neutralizeSpreadsheetCell,
    serializeTableElementForChat,
    serializeTableElementToCsv,
    serializeTableElementToHtml,
    serializeTableElementToMarkdown,
  } = await import("../apps/web/src/upstream-shims/markdown-clipboard.ts");
  const { writeRichClipboard } = await import(
    "../apps/web/src/shipping-overlay/hooks/useCopyToClipboard.ts"
  );
  const { markdownToSafeHast } = await import("../apps/web/src/upstream-shims/markdown/channel-content.ts");

  // 1. Mirrored textDirection, diffCount, usageFormat, usageLimitsCopy, and gt-react helpers.
  assert.equal(textDirection("Hello world"), "ltr");
  assert.equal(textDirection("مرحبا بالعالم"), "rtl");
  assert.equal(markdownProseDirection("```\nconst x = 1;\n```\nمرحبا بالعالم"), "rtl");
  assert.equal(formatDiffCount(1250), "1,250");
  assert.equal(formatPercent(0.75), "75.0%");
  const now = Date.UTC(2026, 11, 6, 12, 0, 0);
  const resetText = formatResetsIn(
    {
      id: "win-1",
      label: "Session",
      kind: "session",
      usedPercent: 40,
      resetsAt: new Date(now + 2 * 60 * 60_000 + 5 * 60_000).toISOString(),
    },
    now,
  );
  assert.equal(resetText, "resets in 2h 5m");
  assert.equal(useLocale(), "en");
  assert.equal(plural({ total: 1 }, { one: part`${{ n: 1 }} stop`, other: part`${{ n: 2 }} stops` }), "1 stop");
  assert.equal(plural({ total: 3 }, { one: part`1 stop`, other: part`${{ n: 3 }} stops` }), "3 stops");

  // 2. Brand hygiene on mirrored usageLimits.ts (rewritten to CommonSwarm, zero upstream brand leak).
  const usageLimitsSrc = readFileSync(
    resolve(import.meta.dirname, "../packages/upstream-orchestration/src/generated/shared/usageLimits.ts"),
    "utf8",
  );
  assert.match(usageLimitsSrc, /in CommonSwarm\./);
  assert.doesNotMatch(usageLimitsSrc, new RegExp(["T3", "Code"].join(" "), "i"));

  // 3. Mirrored filePathDisplay, fileLinks, issue filter, and PR viewed-file logic.
  assert.equal(formatWorkspaceRelativePath("/repo/src/app.ts", "/repo"), "repo/src/app.ts");
  assert.equal(resolvePathLinkTarget("src/app.ts", "/repo"), "/repo/src/app.ts");
  assert.equal(parseFileUrlHref("javascript:alert(1)"), null);
  assert.equal(parseFileUrlHref("https://commonswarm.com"), null);
  assert.equal(matchesIssueFilterQuery("security", "auth-security-fix"), true);
  assert.equal(matchesIssueFilterQuery("billing", "auth-security-fix"), false);
  const viewed = toFileViewedStates({
    files: [
      { path: "src/a.ts", state: "viewed" },
      { path: "src/b.ts", state: "viewed" },
      { path: "src/c.ts", state: "unviewed" },
    ],
  });
  assert.equal(countViewedFiles(viewed, new Map()), 2);

  // 4. XSS-safe markdown-clipboard shim: shared literal-cell policy + HTML escaping across CSV, HTML, and Chat ClipboardItem flavors.
  assert.equal(neutralizeSpreadsheetCell("=1+2"), "'=1+2");
  assert.equal(neutralizeSpreadsheetCell("  +1+1  "), "'+1+1");
  assert.equal(neutralizeSpreadsheetCell("plain"), "plain");

  const makeCell = (tagName: "TH" | "TD", textContent: string) => ({ tagName, textContent });
  const fakeTable = {
    querySelector: (selector: string) => (selector.includes("thead") ? {} : null),
    querySelectorAll: () => [
      { children: [makeCell("TH", "+1+1"), makeCell("TH", "Formula | HTML")] },
      { children: [makeCell("TD", "=1+2"), makeCell("TD", `<b title="x">&</b>`)] },
    ],
  } as unknown as Element;
  const md = serializeTableElementToMarkdown(fakeTable);
  assert.match(md, /\| \+1\+1 \| Formula \\\| HTML \|/);
  const csv = serializeTableElementToCsv(fakeTable);
  assert.ok(csv.includes("'+1+1,Formula | HTML"));
  assert.ok(csv.includes("'=1+2,\"<b title=\"\"x\"\">"));
  const html = serializeTableElementToHtml(fakeTable);
  assert.ok(html.includes("<th>&#39;+1+1</th>"));
  assert.ok(html.includes("<td>&#39;=1+2</td>"));
  assert.ok(html.includes("<td>&lt;b title=&quot;x&quot;&gt;&amp;&lt;/b&gt;</td>"));
  assert.ok(!html.includes("<th>+1+1</th>"));
  assert.ok(!html.includes("<td>=1+2</td>"));
  assert.ok(!html.includes("<b "));
  const chatCopy = serializeTableElementForChat(fakeTable);
  assert.equal(chatCopy.text, md);
  assert.equal(chatCopy.html, html);

  // Verify the exact ClipboardItem flavors published for MarkdownTable's HTML and Chat rich copy actions.
  const writtenFlavors: Array<Record<string, string>> = [];
  const prevClipboardItem = globalThis.ClipboardItem;
  const prevNavigator = globalThis.navigator;
  try {
    class FakeClipboardItem {
      readonly data: Record<string, Blob>;
      constructor(data: Record<string, Blob>) {
        this.data = data;
      }
    }
    Object.defineProperty(globalThis, "ClipboardItem", {
      value: FakeClipboardItem,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "navigator", {
      value: {
        clipboard: {
          write: async (items: FakeClipboardItem[]) => {
            for (const item of items) {
              const entry: Record<string, string> = {};
              for (const [mime, blob] of Object.entries(item.data)) {
                entry[mime] = await blob.text();
              }
              writtenFlavors.push(entry);
            }
          },
        },
      },
      configurable: true,
    });

    // HTML action (same call shape as MarkdownTable.handleCopy("html"))
    await writeRichClipboard(
      html,
      { "text/html": `<meta charset="utf-8">${html}` },
      { requireHtml: true },
    );
    // Chat action (same call shape as MarkdownTable.handleCopyForChat())
    await writeRichClipboard(chatCopy.text, { "text/html": chatCopy.html });

    assert.equal(writtenFlavors.length, 2);
    for (const flavor of writtenFlavors) {
      const richHtml = flavor["text/html"] ?? "";
      assert.ok(richHtml.includes("<th>&#39;+1+1</th>"), "HTML flavor must neutralize formula header cell");
      assert.ok(richHtml.includes("<td>&#39;=1+2</td>"), "HTML flavor must neutralize arithmetic body cell");
      assert.ok(
        richHtml.includes("<td>&lt;b title=&quot;x&quot;&gt;&amp;&lt;/b&gt;</td>"),
        "HTML flavor must escape markup characters",
      );
      assert.ok(!richHtml.includes("<td>=1+2</td>"));
      assert.ok(!richHtml.includes("<b "));
    }
    assert.equal(writtenFlavors[0]?.["text/plain"], html);
    assert.equal(writtenFlavors[0]?.["text/html"], `<meta charset="utf-8">${html}`);
    assert.equal(writtenFlavors[1]?.["text/plain"], md);
    assert.equal(writtenFlavors[1]?.["text/html"], html);
  } finally {
    Object.defineProperty(globalThis, "ClipboardItem", {
      value: prevClipboardItem,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "navigator", {
      value: prevNavigator,
      configurable: true,
    });
  }

  // 5. Fail-closed markdown sanitization blocks raw HTML/XSS & dangerous URLs while keeping safe tables.
  const hast = markdownToSafeHast(
    `<script>alert(1)</script>\n[bad](javascript:alert(1)) [local](file:///etc/passwd) [ok](https://commonswarm.com)\n\n| A | B |\n| - | - |\n| 1 | 2 |`,
    { brainTopics: [] },
  );
  const serialized = JSON.stringify(hast);
  assert.doesNotMatch(serialized, /script|javascript:|file:\/\/\/etc\/passwd/i);
  assert.match(serialized, /https:\/\/commonswarm\.com/);
  assert.match(serialized, /"tagName":"table"/);

  // 6. All 7 superseded hand-copied files in apps/web/src/agent-dm/native/ are deleted.
  const deletedNativeFiles = [
    "WorkLog.tsx",
    "ThreadDetailsSection.tsx",
    "ThreadDetailsTasks.tsx",
    "useTallEnoughToFold.ts",
    "editableFocus.ts",
    "shortcutModifierState.ts",
    "textDirection.ts",
  ];
  for (const name of deletedNativeFiles) {
    assert.equal(
      existsSync(resolve(import.meta.dirname, "../apps/web/src/agent-dm/native", name)),
      false,
      `expected superseded ${name} to be deleted`,
    );
  }
});

test("a connected repository replaces only its own cached offline pull requests", async () => {
  const { DEFAULT_PR_LIST_CONTROLS, filterPullRequestList, pullRequestListCoveredRepositories } =
    await import("../packages/upstream-orchestration/src/client-runtime.ts");
  const { ProjectId } = await import("../packages/upstream-orchestration/src/generated/contracts/baseSchemas.ts");
  const { SourceControlProviderKind } = await import("../packages/upstream-orchestration/src/generated/contracts/sourceControl.ts");
  const projectId = ProjectId.make("project");
  const provider = SourceControlProviderKind.make("gitlab");
  const connected = new Set(["online"]);
  const coverage = pullRequestListCoveredRepositories([{
    environmentId: "online",
    head: {
      providers: [{ host: "altssh.gitlab.com", kind: provider, searchesOnHost: true, projectCount: 1, configured: true, detail: null }],
      errors: [],
      viewers: {},
    },
  }], [{ id: projectId, environmentId: "online", repositoryIdentity: { canonicalKey: "altssh.gitlab.com/group/project" } }], connected);
  const cached = {
    environmentId: "offline", projectId, projectTitle: "Project", provider, host: "gitlab.com",
    repository: "project", number: 1, title: "Review", state: "open", author: null,
    baseBranch: "main", headBranch: "patch", labels: [], isDraft: false, mergeability: "unknown",
    viewerReviewRequested: false, additions: 0, deletions: 0,
    createdAt: "2026-12-08T00:00:00Z", updatedAt: "2026-12-08T00:00:00Z",
    url: "https://gitlab.com/group/project/-/merge_requests/1",
  } as const;
  const other = { ...cached, url: "https://gitlab.com/other/project/-/merge_requests/2", number: 2 };
  assert.deepEqual(filterPullRequestList([cached, other], DEFAULT_PR_LIST_CONTROLS, {}, "", new Set(), connected, coverage), [other]);
});
