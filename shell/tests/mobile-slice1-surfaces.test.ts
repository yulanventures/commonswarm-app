import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  BRAIN_SLUG_SEPARATORS,
  FILE_CONTENT_WARNING,
} from "../packages/contracts/src/index.ts";
import {
  buildMobileContextFenceKey,
  classifyMobileFilePreview,
  createPreviewMobileHost,
  deriveMobileShellLayout,
  filterBrainTopics,
  filterChannels,
  filterConversations,
  filterWorkspaceFiles,
  formatCompactTimestamp,
  formatFileSize,
  formatInitials,
  formatSelectedFileKey,
  loadFencedFilePreview,
  parseMarkdownBlocks,
  resolveAvatarColors,
  resolveColorScheme,
  resolveFencedFileDownload,
  resolveMobilePalette,
  selectChannelRootSignals,
  selectThreadReplies,
  shouldEnablePreviewFixture,
  splitBrainTextSegments,
} from "../apps/mobile/src/index.ts";

const MOBILE_SRC = resolve(import.meta.dirname, "../apps/mobile/src");

function collectTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      collectTsFiles(full, out);
    } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
      out.push(full);
    }
  }
  return out;
}

test("Mobile Slice 1 adaptive layout & Alloy theme tokens", () => {
  const phone = deriveMobileShellLayout(393);
  assert.equal(phone.mode, "phone");
  assert.equal(phone.isTablet, false);
  assert.equal(phone.sidebarWidth, 0);

  const ipadPortrait = deriveMobileShellLayout(768);
  assert.equal(ipadPortrait.mode, "tablet");
  assert.equal(ipadPortrait.isTablet, true);
  assert.equal(ipadPortrait.sidebarWidth, 280);

  const ipadLandscape = deriveMobileShellLayout(1194);
  assert.equal(ipadLandscape.mode, "tablet");
  assert.equal(ipadLandscape.sidebarWidth, 312);

  assert.equal(resolveColorScheme("system", "dark"), "dark");
  assert.equal(resolveColorScheme("system", "light"), "light");
  assert.equal(resolveColorScheme("system", null), "dark");
  assert.equal(resolveColorScheme("dark", "light"), "dark");
  assert.equal(resolveColorScheme("light", "dark"), "light");

  const dark = resolveMobilePalette("dark");
  assert.equal(dark.canvas, "#0B0C0F");
  assert.equal(dark.accent, "#D6F25C");
  assert.equal(dark.onAccent, "#151B0A");

  const light = resolveMobilePalette("light");
  assert.equal(light.canvas, "#FAF9F6");
  assert.equal(light.ink, "#16171A");

  const avatarA = resolveAvatarColors("agent-1", "dark");
  const avatarB = resolveAvatarColors("agent-1", "dark");
  assert.deepEqual(avatarA, avatarB);
  assert.match(avatarA.bg, /^#[0-9A-F]{6}$/i);
});

test("Mobile Slice 1 formatting, filtering, and Brain markdown parsing", () => {
  assert.equal(formatInitials("Swarm Lead"), "SL");
  assert.equal(formatInitials("#mobile-shell"), "MS");
  assert.equal(formatInitials("ops"), "OP");

  const now = Date.parse("2026-12-05T12:00:00Z");
  assert.equal(formatCompactTimestamp("2026-12-05T11:59:40Z", now), "now");
  assert.equal(formatCompactTimestamp("2026-12-05T11:45:00Z", now), "15m");
  assert.equal(formatCompactTimestamp("2026-12-05T09:00:00Z", now), "3h");
  assert.equal(formatCompactTimestamp("2026-12-03T12:00:00Z", now), "2d");

  assert.equal(formatFileSize(0), "0 B");
  assert.equal(formatFileSize(512), "512 B");
  assert.equal(formatFileSize(1536), "1.5 KB");
  assert.equal(formatFileSize(2 * 1024 * 1024), "2.0 MB");

  const sortedChannels = filterChannels(
    [
      {
        channelId: "2",
        conversationId: "2",
        name: "releases",
        slug: "releases",
        isGeneral: false,
        isPrivate: false,
        unreadCount: 0,
        archivedAt: null,
      },
      {
        channelId: "1",
        conversationId: "1",
        name: "general",
        slug: "general",
        isGeneral: true,
        isPrivate: false,
        unreadCount: 0,
        archivedAt: null,
      },
    ],
    "",
  );
  assert.equal(sortedChannels[0]!.name, "general");
  assert.equal(filterChannels(sortedChannels, "rel").length, 1);

  const md = [
    "# Mobile Architecture",
    "",
    "Paragraph line.",
    "",
    "> Quoted note",
    "",
    "- First item",
    "1. Numbered item",
    "",
    "```ts",
    "const ok = true;",
    "```",
  ].join("\n");
  const blocks = parseMarkdownBlocks(md);
  assert.deepEqual(
    blocks.map((b) => b.kind),
    ["heading", "paragraph", "quote", "list_item", "list_item", "code"],
  );
  assert.equal(blocks[5]!.kind === "code" ? blocks[5]!.language : "", "ts");

  const topic = `architecture${BRAIN_SLUG_SEPARATORS[0]}mobile-shell`;
  const segs = splitBrainTextSegments(`Read ${topic} now`, [topic]);
  assert.ok(segs.some((s) => s.topic === topic));
});

test("Mobile Slice 1 preview fixture guard fails closed outside __DEV__", () => {
  assert.equal(shouldEnablePreviewFixture(false, { EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE: "1" }), false);
  assert.equal(
    shouldEnablePreviewFixture(true, {
      NODE_ENV: "production",
      EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE: "1",
    }),
    false,
  );
  assert.equal(shouldEnablePreviewFixture(true, {}), false);
  assert.equal(shouldEnablePreviewFixture(true, { EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE: "0" }), false);
  assert.equal(shouldEnablePreviewFixture(true, { EXPO_PUBLIC_MOBILE_PREVIEW_FIXTURE: "1" }), true);
});

test("Mobile Slice 1 end-to-end interactive workspace surfaces via preview host", async (t) => {
  const host = await createPreviewMobileHost();
  t.after(() => host.destroy());

  const initial = host.controller.getState();
  assert.ok(initial.channels.length >= 4);
  assert.ok(initial.conversations.length >= 3);
  assert.ok(initial.brainTopics.length >= 3);
  assert.ok(initial.files.length >= 3);
  assert.ok(initial.roster.length >= 2);
  assert.ok(initial.waitingAsks.length >= 1);
  assert.ok(initial.waitingTodos.length >= 1);

  // Select #general, inspect root messages and thread replies, post a new message.
  const general = initial.channels.find((c) => c.isGeneral)!;
  await host.controller.selectFeed({ kind: "channel", channelId: general.channelId });
  const afterFeed = host.controller.getState();
  const roots = selectChannelRootSignals(afterFeed.signals);
  assert.ok(roots.length >= 2);
  const threadedRoot = roots.find((s) => s.replyCount > 0)!;
  const replies = selectThreadReplies(afterFeed.signals, threadedRoot.id);
  assert.equal(replies.length, 2);

  await host.controller.postSignal({ body: "Slice 1 interactive post verified" });
  const afterPost = host.controller.getState();
  assert.ok(afterPost.signals.some((s) => s.body.includes("Slice 1 interactive post verified")));

  // Open Brain topic and verify markdown content loads cleanly.
  const brainTopic = afterPost.brainTopics.find((b) => b.topic === "mobile-shell")!;
  const detail = await host.controller.openBrainTopic({ fileId: brainTopic.fileId });
  assert.ok(detail);
  assert.match(detail.body, /Mobile Shell Architecture/);

  // Filter conversations, topics, and files.
  assert.equal(filterConversations(afterPost.conversations, "Swarm").length, 1);
  assert.equal(filterBrainTopics(afterPost.brainTopics, "release").length, 1);
  assert.equal(filterWorkspaceFiles(afterPost.files, "svg").length, 1);

  // Files retain untrusted warning and safe classification.
  const svg = afterPost.files.find((f) => f.name.endsWith(".svg"))!;
  assert.equal(svg.contentWarning, FILE_CONTENT_WARNING);
  const decision = classifyMobileFilePreview({ name: svg.name, declaredMimeType: svg.contentType });
  assert.equal(decision.mode, "os-share-sheet");

  // Waiting ask answer & approval decision both commit cleanly.
  const ask = afterPost.waitingAsks[0]!;
  const choice = afterPost.waitingAskChoices[ask.signal_id.toLowerCase()];
  assert.ok(choice && choice.options.length > 0);
  const answerRes = await host.controller.answerChoice(ask.signal_id, choice.multi, {
    optionIds: [choice.options[0]!.id],
    otherText: null,
  });
  assert.equal(answerRes.ok, true);

  const approval = afterPost.waitingTodos.find((w) => w.kind === "approval")!;
  const decideRes = await host.controller.decideApprovalEntry(
    {
      todoId: approval.todo_id,
      version: approval.version ?? 1,
      notesTruncated: approval.notes_truncated,
    },
    "approve",
  );
  assert.equal(decideRes.status, "committed");
});

test("Mobile Slice 1 static source hygiene: zero node:*, Buffer, or AsyncStorage secrets in new mobile UI", () => {
  const files = collectTsFiles(MOBILE_SRC);
  assert.ok(files.length >= 20);
  for (const file of files) {
    const src = readFileSync(file, "utf8");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:/, `Forbidden node:* import in ${file}`);
    assert.doesNotMatch(codeOnly, /\bBuffer\b/, `Forbidden Buffer reference in ${file}`);
    assert.doesNotMatch(codeOnly, /AsyncStorage|localStorage/, `Forbidden plaintext storage in ${file}`);
  }

  // Native CSPRNG polyfill is backed by OS SecRandomCopyBytes / SecureRandom and NEVER calls Math.random().
  const polyfillSrc = readFileSync(join(MOBILE_SRC, "lib/install-crypto-polyfill.ts"), "utf8");
  const polyfillCode = polyfillSrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(polyfillCode, /\bMath\.random\b/, "Crypto polyfill must never call Math.random()");
  assert.match(polyfillSrc, /getRandomBytes/);
  assert.match(polyfillSrc, /Blob\.prototype/);

  const swiftSrc = readFileSync(
    resolve(MOBILE_SRC, "../modules/commonswarm-control-key/ios/CommonSwarmControlKeyModule.swift"),
    "utf8",
  );
  assert.match(swiftSrc, /SecRandomCopyBytes/);

  const kotlinSrc = readFileSync(
    resolve(
      MOBILE_SRC,
      "../modules/commonswarm-control-key/android/src/main/java/com/commonswarm/controlkey/CommonSwarmControlKeyModule.kt",
    ),
    "utf8",
  );
  assert.match(kotlinSrc, /SecureRandom\(\)/);

  // Structural view-fencing checks across App.tsx and FilesScreen.tsx.
  const appSrc = readFileSync(join(MOBILE_SRC, "App.tsx"), "utf8");
  assert.match(appSrc, /<MobileNavigator[\s\S]*?key=\{contextFenceKey\}/);
  const filesSrc = readFileSync(join(MOBILE_SRC, "screens/FilesScreen.tsx"), "utf8");
  assert.match(filesSrc, /loadFencedFilePreview/);
  assert.match(filesSrc, /resolveFencedFileDownload/);
  assert.match(filesSrc, /clearInspector/);
  assert.match(filesSrc, /\[contextFenceKey,\s*clearInspector\]/);
});

test("Mobile Slice 1 file inspector fencing: workspace switch and file supersession drop in-flight preview and download completions", async (t) => {
  const host = await createPreviewMobileHost();
  t.after(() => host.destroy());

  const initialState = host.controller.getState();
  assert.ok(initialState.workspaces.length >= 2);
  const wsB = initialState.workspaces.find(
    (w) => w.workspaceId !== host.accounts.getActiveWorkspaceId(),
  )!;
  const textFile = initialState.files.find((f) => f.name === "release-notes.md")!;
  assert.ok(textFile);

  let currentFenceKey = buildMobileContextFenceKey(host.getAuthStateSnapshot());
  let currentSeq = 1;
  let selectedFileKey: string | null = formatSelectedFileKey(
    textFile.fileId,
    textFile.currentVersion,
  );
  const mounted = true;

  // 1. Workspace switch while file preview blob is in flight MUST drop stale text.
  let releasePreviewBlob!: (value: { readonly blob: Blob }) => void;
  const pendingBlob = new Promise<{ readonly blob: Blob }>((resolve) => {
    releasePreviewBlob = resolve;
  });

  const pinnedWsA = host.accounts.pinContext();
  const previewPromise = loadFencedFilePreview({
    file: textFile,
    fence: {
      pinned: pinnedWsA,
      fenceKey: currentFenceKey,
      seq: currentSeq,
      fileId: textFile.fileId,
      versionN: textFile.currentVersion ?? null,
      getCurrentFenceKey: () => currentFenceKey,
      getCurrentSeq: () => currentSeq,
      getSelectedFileKey: () => selectedFileKey,
      isMounted: () => mounted,
    },
    loadAttachmentBlob: () => pendingBlob,
  });

  // Switch workspace while preview is still pending (simulating user switching workspaces).
  await host.selectWorkspace(wsB.workspaceId);
  currentFenceKey = buildMobileContextFenceKey(host.getAuthStateSnapshot());
  selectedFileKey = null;
  currentSeq += 1;

  // Resolve Workspace A's slow blob AFTER workspace switched to B.
  releasePreviewBlob({
    blob: new Blob(["CONFIDENTIAL WORKSPACE A SECRET"], { type: "text/markdown" }),
  });

  const previewResult = await previewPromise;
  assert.deepEqual(
    previewResult,
    { status: "stale" },
    "Stale Workspace A preview must NEVER resolve into Workspace B",
  );

  // 2. Workspace switch while download URL resolution is in flight MUST drop stale URL.
  let releaseDownloadUrl!: (value: { readonly url: string } | null) => void;
  const pendingDownload = new Promise<{ readonly url: string } | null>((resolve) => {
    releaseDownloadUrl = resolve;
  });

  const pinnedWsB = host.accounts.pinContext();
  const downloadSeq = ++currentSeq;
  selectedFileKey = formatSelectedFileKey(textFile.fileId, textFile.currentVersion);
  const downloadPromise = resolveFencedFileDownload({
    file: { ...textFile, downloadUrl: null },
    fence: {
      pinned: pinnedWsB,
      fenceKey: currentFenceKey,
      seq: downloadSeq,
      fileId: textFile.fileId,
      versionN: textFile.currentVersion ?? null,
      getCurrentFenceKey: () => currentFenceKey,
      getCurrentSeq: () => currentSeq,
      getSelectedFileKey: () => selectedFileKey,
      isMounted: () => mounted,
    },
    resolveAttachmentDownloadUrl: () => pendingDownload,
  });

  // Switch back to Workspace A while Workspace B's download URL is pending.
  const wsA = initialState.workspaces[0]!;
  await host.selectWorkspace(wsA.workspaceId);
  currentFenceKey = buildMobileContextFenceKey(host.getAuthStateSnapshot());
  selectedFileKey = null;
  currentSeq += 1;

  releaseDownloadUrl({ url: "https://api.commonswarm.com/storage/v1/object/sign/ws-b-file" });
  const downloadResult = await downloadPromise;
  assert.deepEqual(
    downloadResult,
    { status: "stale" },
    "Stale Workspace B download URL must NEVER open after switching back to Workspace A",
  );

  // 3. Selecting a different file/version in the same workspace supersedes an earlier pending preview.
  let releaseOldFileBlob!: (value: { readonly blob: Blob }) => void;
  const oldFileBlob = new Promise<{ readonly blob: Blob }>((resolve) => {
    releaseOldFileBlob = resolve;
  });

  const pinnedSameWs = host.accounts.pinContext();
  const oldSeq = ++currentSeq;
  selectedFileKey = formatSelectedFileKey(textFile.fileId, 1);
  const oldPreviewPromise = loadFencedFilePreview({
    file: { ...textFile, currentVersion: 1 },
    fence: {
      pinned: pinnedSameWs,
      fenceKey: currentFenceKey,
      seq: oldSeq,
      fileId: textFile.fileId,
      versionN: 1,
      getCurrentFenceKey: () => currentFenceKey,
      getCurrentSeq: () => currentSeq,
      getSelectedFileKey: () => selectedFileKey,
      isMounted: () => mounted,
    },
    loadAttachmentBlob: () => oldFileBlob,
  });

  // User taps version 2 before version 1 finishes loading.
  currentSeq += 1;
  selectedFileKey = formatSelectedFileKey(textFile.fileId, 2);

  releaseOldFileBlob({ blob: new Blob(["old v1 text"], { type: "text/markdown" }) });
  assert.deepEqual(await oldPreviewPromise, { status: "stale" });

  // Active current request still succeeds cleanly.
  const freshResult = await loadFencedFilePreview({
    file: { ...textFile, currentVersion: 2 },
    fence: {
      pinned: pinnedSameWs,
      fenceKey: currentFenceKey,
      seq: currentSeq,
      fileId: textFile.fileId,
      versionN: 2,
      getCurrentFenceKey: () => currentFenceKey,
      getCurrentSeq: () => currentSeq,
      getSelectedFileKey: () => selectedFileKey,
      isMounted: () => mounted,
    },
    loadAttachmentBlob: async () => ({
      blob: new Blob(["fresh v2 text"], { type: "text/markdown" }),
    }),
  });
  assert.deepEqual(freshResult, { status: "ready", text: "fresh v2 text" });
});
