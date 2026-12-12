import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import type { Element, ElementContent, Root } from "hast";
import { channelMentionPicker, checkMentionPicks, draftMentionPicks, mentionMatches, mentionQueryAt } from "../apps/web/src/chat/mention-query.ts";
import { channelMentions, type ChannelMentionInput } from "../packages/runtime/src/channel-mentions.ts";
import { authoredMentionTargets } from "../packages/runtime/src/chat-wire.ts";
import type { SignalRecord } from "../packages/contracts/src/index.ts";
import { markdownToSafeHast, sanitizeChannelContent } from "../apps/web/src/upstream-shims/markdown/channel-content.ts";
import {
  EXTERNAL_LINK_REL,
  EXTERNAL_LINK_TARGET,
  getDesktopOpenExternal,
  handleExternalLinkClick,
  isSafeDesktopExternalHttpsUrl,
} from "../apps/web/src/shell/external-link.ts";
import { splitMarkdownBlocks } from "../apps/web/upstream/src/components/chat/markdownStreamBlocks.ts";
import {
  JUMP_PILL_THRESHOLD,
  buildTimeline,
  dayLabel,
  firstIncomingUnreadId,
  jumpPillKind,
  newlyRepliedThreadRoots,
} from "../apps/web/src/chat/timeline-model.ts";

const context = { brainTopics: ["launch-plan"] };

function tags(node: Root | ElementContent, out: string[] = []): string[] {
  if (node.type === "element") out.push(node.tagName);
  if ("children" in node) for (const child of node.children as ElementContent[]) tags(child, out);
  return out;
}
function find(node: Root | ElementContent, tagName: string, out: Element[] = []): Element[] {
  if (node.type === "element" && node.tagName === tagName) out.push(node);
  if ("children" in node) for (const child of node.children as ElementContent[]) find(child, tagName, out);
  return out;
}
const text = (node: Root | ElementContent): string =>
  node.type === "text" ? node.value : "children" in node ? (node.children as ElementContent[]).map(text).join("") : "";

test("message markdown: untrusted input cannot produce script, handlers, unsafe URLs or ids", () => {
  const hostile = [
    "<script>alert(1)</script>",
    '<img src=x onerror="alert(1)">',
    "[click](javascript:alert(1))",
    "[data](data:text/html;base64,PHNjcmlwdD4=)",
    '<a href="https://ok.example" onclick="x()" id="root">link</a>',
    "<iframe src=https://evil.example></iframe>",
    '<div style="position:fixed">x</div>',
  ].join("\n\n");
  const tree = markdownToSafeHast(hostile, context);
  const names = tags(tree);
  for (const banned of ["script", "iframe", "style", "object", "embed", "form"]) {
    assert.equal(names.includes(banned), false, `${banned} must not survive`);
  }
  const serialized = JSON.stringify(tree);
  assert.doesNotMatch(serialized, /"on[a-z]+":/i, "no event handler properties");
  assert.doesNotMatch(serialized, /"(href|src)":"(javascript|data|vbscript):/i, "no script or data URLs");
  assert.doesNotMatch(serialized, /"(id|name|style)":/, "no ids, names or inline styles");
  for (const link of find(tree, "a")) {
    assert.match(String(link.properties.href ?? ""), /^(https?:\/\/|mailto:)/);
  }
});

test("message markdown: only absolute http(s) and mailto links survive; the rest keep their text", () => {
  const tree = markdownToSafeHast(
    [
      "[callback](/app?code=abc&state=xyz)",
      "[protocol-relative](//evil.example/x)",
      "[fragment](#top)",
      "[relative](docs/readme.md)",
      "[empty]()",
      "[good](https://example.com/a?b=1)",
      "[mail](mailto:sam@example.com)",
      "![pic](/local.png)",
      "![remote](https://example.com/p.png)",
    ].join("\n\n"),
    context,
  );
  assert.deepEqual(
    find(tree, "a").map((a) => a.properties.href),
    ["https://example.com/a?b=1", "mailto:sam@example.com"],
  );
  // The text of a dropped link is still there to read.
  for (const label of ["callback", "protocol-relative", "fragment", "relative", "empty", "pic"]) {
    assert.ok(text(tree).includes(label), `${label} text kept`);
  }
  assert.equal(find(tree, "img").length, 0);
  assert.deepEqual(find(tree, "cs-image-link").map((image) => image.properties.dataHref), ["https://example.com/p.png"]);
});

test("message markdown: normalizes uppercase allowed schemes, rejects invisible/control chars, and avoids URL.parse", () => {
  const origUrlParse = (URL as unknown as { parse?: unknown }).parse;
  (URL as unknown as { parse?: unknown }).parse = undefined;
  try {
    const tree = markdownToSafeHast(
      [
        "[upper-https](HTTPS://example.com/UpperPath)",
        "[upper-mail](MAILTO:Upper@example.com)",
        "[upper-js](JAVASCRIPT:alert(1))",
        "![upper-img](HTTPS://example.com/u.png)",
        "[zwsp](https://e\u200Bvil.test/x)",
        "https://e\u200Bvil.test/autolink",
        "[zwsp-enc](https://e%E2%80%8Bvil.test/z)",
        "[rtl](https://example.com/\u202Efoo)",
      ].join("\n\n"),
      context,
    );
    assert.deepEqual(
      find(tree, "a").map((a) => a.properties.href),
      ["https://example.com/UpperPath", "mailto:Upper@example.com"],
    );
    assert.deepEqual(
      find(tree, "cs-image-link").map((image) => image.properties.dataHref),
      ["https://example.com/u.png"],
    );
    for (const label of ["upper-js", "zwsp", "zwsp-enc", "rtl"]) {
      assert.ok(text(tree).includes(label), `${label} text kept when link dropped`);
    }

    // Raw HAST input with unencoded invisible format characters must also be rejected before URL parsing.
    const rawTree = sanitizeChannelContent(
      {
        type: "root",
        children: [
          {
            type: "element",
            tagName: "a",
            properties: { href: "https://e\u200Bvil.test/raw" },
            children: [{ type: "text", value: "raw-zwsp" }],
          },
        ],
      },
      context,
      null,
    );
    assert.deepEqual(find(rawTree, "a"), []);
    assert.ok(text(rawTree).includes("raw-zwsp"));
  } finally {
    (URL as unknown as { parse?: unknown }).parse = origUrlParse;
  }
});

test("message markdown: a single line break is a line break, inside paragraphs and list items", () => {
  const tree = markdownToSafeHast("Line one\nLine two\n\n- item a\n  still a", context);
  assert.equal(find(tree, "br").length, 2);
  // Code keeps its own newlines and gains no breaks.
  assert.equal(find(markdownToSafeHast("```\na\nb\n```", context), "br").length, 0);
});

test("upstream block splitter: block-by-block parsing equals whole-message parsing under this parser", () => {
  const shape = (node: Root | ElementContent): unknown =>
    node.type === "text" ? node.value : "children" in node ? { t: node.type === "element" ? node.tagName : "root", p: node.type === "element" ? node.properties : null, c: (node.children as ElementContent[]).map(shape) } : null;
  const meaningful = (tree: Root) => (tree.children as ElementContent[]).filter((n) => n.type !== "text" || n.value.trim() !== "").map(shape);
  const cases: Record<string, string> = {
    "fenced block with blank lines": "Before\n\n```js\nconst a = 1;\n\nconst b = 2;\n```\n\nAfter",
    "loose list": "- one\n\n- two\n\n- three\n\nend",
    "ordered list resumed": "1. a\n2. b\n\ntext\n\n3. c",
    blockquote: "> a\n>\n> b\n\nafter",
    table: "| a | b |\n|---|---|\n| 1 | 2 |\n\nafter",
    "tilde fence": "~~~\nx\n\ny\n~~~\n\ntail",
    "nested list": "- a\n\n  - b\n\n  - c\n\n- d\n\ntail",
  };
  for (const [name, source] of Object.entries(cases)) {
    const blocks = splitMarkdownBlocks(source);
    assert.ok(blocks !== null, `${name}: expected a split`);
    assert.deepEqual(blocks.flatMap((block) => meaningful(markdownToSafeHast(block, context))), meaningful(markdownToSafeHast(source, context)), name);
  }
  // A reference link needs its definition, which may sit in another block: the splitter declines.
  assert.equal(splitMarkdownBlocks("See [the plan][1] now.\n\nMore.\n\n[1]: https://example.com/plan"), null);
});

test("message markdown: GFM structure survives (lists, tables, code with language, strikethrough)", () => {
  const tree = markdownToSafeHast("- [x] done\n- [ ] todo\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```ts\nconst x = 1;\n```\n\n~~old~~ **new**", context);
  const names = tags(tree);
  for (const expected of ["ul", "li", "input", "table", "th", "td", "pre", "code", "del", "strong"]) {
    assert.ok(names.includes(expected), `${expected} expected`);
  }
  assert.deepEqual(find(tree, "code")[0]!.properties.className, ["language-ts"]);
});

test("brain links: a topic in prose and an exact inline code span both link", () => {
  const tree = markdownToSafeHast("See [[launch-plan]] and `launch-plan` but not `launch-plan-old`.", context);
  const links = find(tree, "cs-brain-link");
  assert.equal(links.length, 2);
  assert.ok(links.every((l) => l.properties.dataTopic === "launch-plan"));
  // The wiki brackets are link syntax and go with the chip.
  assert.doesNotMatch(text(tree), /\[\[|\]\]/);
});

function signal(id: string, authorId: string, minute: number, extra: Partial<SignalRecord> = {}): SignalRecord {
  return {
    id,
    workspaceId: "w",
    channelId: "c",
    conversationId: null,
    parentSignalId: null,
    kind: "note",
    body: id,
    author: { kind: "user", id: authorId, displayName: authorId },
    createdAt: new Date(2026, 10, 30, 9, minute).toISOString(),
    replyCount: 0,
    attachmentFileIds: [],
    ...extra,
  };
}

test("timeline: runs group by author within five minutes; questions, threads and new days start a header", () => {
  const items = buildTimeline([
    signal("a1", "ann", 0),
    signal("a2", "ann", 2),
    signal("a3", "ann", 9),
    signal("b1", "bob", 10),
    signal("b2", "bob", 11, { kind: "ask" }),
    signal("b3", "bob", 12, { replyCount: 1 }),
    signal("r1", "ann", 13, { parentSignalId: "b3" }),
    signal("b4", "bob", 13),
    signal("n1", "bob", 14, { createdAt: new Date(2026, 11, 1, 9, 0).toISOString() }),
  ]);
  const shape = items.map((i) => (i.type === "day" ? "day" : `${i.signal.id}${i.compact ? ":compact" : ""}`));
  assert.deepEqual(shape, ["day", "a1", "a2:compact", "a3", "b1", "b2", "b3", "b4", "day", "n1"]);
  const b3 = items.find((i) => i.type === "message" && i.signal.id === "b3");
  assert.deepEqual(b3?.type === "message" ? b3.replies.map((r) => r.id) : null, ["r1"]);
});

test("timeline: orphan thread replies stay visible in order, and broadcast replies appear in both thread and channel", () => {
  const items = buildTimeline([
    signal("orphan", "ann", 0, { parentSignalId: "older-root-not-loaded" }),
    signal("a1", "ann", 1),
    signal("root1", "bob", 2, { replyCount: 2 }),
    signal("r-normal", "ann", 3, { parentSignalId: "root1" }),
    signal("r-bcast", "ann", 4, { parentSignalId: "root1", broadcastToChannel: true }),
    signal("a2", "ann", 5),
  ]);
  const messages = items.filter((item) => item.type === "message");
  assert.deepEqual(
    messages.map((m) => ({
      id: m.signal.id,
      compact: m.compact,
      replyTo: m.threadReplyTo ?? null,
      openParent: m.canOpenParentThread ?? null,
      replies: m.replies.map((r) => r.id),
    })),
    [
      { id: "orphan", compact: false, replyTo: "older-root-not-loaded", openParent: false, replies: [] },
      { id: "a1", compact: false, replyTo: null, openParent: null, replies: [] },
      { id: "root1", compact: false, replyTo: null, openParent: null, replies: ["r-normal", "r-bcast"] },
      { id: "r-bcast", compact: false, replyTo: "root1", openParent: true, replies: [] },
      { id: "a2", compact: false, replyTo: null, openParent: null, replies: [] },
    ],
  );
});

test("timeline: newlyRepliedThreadRoots flags closed-thread replies from others while ignoring history, viewer, open thread, and broadcast replies", () => {
  const base = [
    signal("root1", "owner", 0),
    signal("root2", "owner", 1),
    signal("root3", "owner", 2),
    signal("old-reply", "agent", 3, { parentSignalId: "root1", author: { kind: "agent", id: "a1", displayName: "Lead" } }),
  ];
  const seen = new Set(["old-reply"]);
  const next = [
    ...base,
    // Closed thread reply from an agent -> flagged!
    signal("new-agent-reply", "a1", 4, { parentSignalId: "root1", author: { kind: "agent", id: "a1", displayName: "Lead" } }),
    // Viewer's own reply -> NOT flagged.
    signal("own-reply", "owner", 5, { parentSignalId: "root2" }),
    // Reply to the currently open thread -> NOT flagged.
    signal("open-thread-reply", "a1", 6, { parentSignalId: "root3", author: { kind: "agent", id: "a1", displayName: "Lead" } }),
    // Broadcast reply -> NOT flagged (already shown directly in channel timeline).
    signal("bcast-reply", "a1", 7, { parentSignalId: "root2", broadcastToChannel: true, author: { kind: "agent", id: "a1", displayName: "Lead" } }),
    // Orphan reply (root not loaded) -> NOT flagged (already shown directly in channel timeline).
    signal("orphan-reply", "a1", 8, { parentSignalId: "unloaded-root", author: { kind: "agent", id: "a1", displayName: "Lead" } }),
  ];

  assert.deepEqual(
    newlyRepliedThreadRoots({
      seenReplyIds: seen,
      signals: next,
      activeThreadRootId: "root3",
      viewerUserId: "owner",
      isOlderPagePrepend: false,
    }),
    ["root1"],
  );
  // Prepending an older history page never flags historical replies as unread.
  assert.deepEqual(
    newlyRepliedThreadRoots({
      seenReplyIds: seen,
      signals: next,
      activeThreadRootId: null,
      viewerUserId: "owner",
      isOlderPagePrepend: true,
    }),
    [],
  );
});

test("timeline: day labels", () => {
  const now = new Date(2026, 10, 30, 12);
  assert.equal(dayLabel(new Date(2026, 10, 30, 1), now), "Today");
  assert.equal(dayLabel(new Date(2026, 10, 29, 23), now), "Yesterday");
  assert.notEqual(dayLabel(new Date(2026, 10, 20), now), "Today");
});

test("timeline: unread divider renders directly before firstUnreadSignalId and starts a full author header", () => {
  // a1 and a2 are by the same author 1 minute apart; normally a2 would be compact,
  // but placing the unread divider before a2 must un-compact a2 so it never sits orphaned.
  const items = buildTimeline(
    [signal("a1", "ann", 0), signal("a2", "ann", 1), signal("a3", "ann", 2)],
    { firstUnreadSignalId: "a2" },
  );
  const shape = items.map((item) =>
    item.type === "day" ? "day" : item.type === "unread" ? "unread" : `${item.signal.id}${item.compact ? ":compact" : ""}`,
  );
  assert.deepEqual(shape, ["day", "a1", "unread", "a2", "a3:compact"]);

  // Unknown or null firstUnreadSignalId produces zero unread dividers.
  assert.equal(
    buildTimeline([signal("a1", "ann", 0)], { firstUnreadSignalId: "missing" }).some((i) => i.type === "unread"),
    false,
  );
});

test("timeline: firstIncomingUnreadId finds first non-viewer newly appended message only", () => {
  const base = [signal("m1", "dev", 0), signal("m2", "maya", 1), signal("m3", "dev", 2), signal("m4", "dev", 3)];
  // m2 is viewer-authored -> skips m2 and returns m3.
  assert.equal(firstIncomingUnreadId({ prevNewestId: "m1", visibleSignals: base, viewerUserId: "maya" }), "m3");
  // Only viewer message arrived -> returns null.
  assert.equal(
    firstIncomingUnreadId({ prevNewestId: "m1", visibleSignals: [signal("m1", "dev", 0), signal("m2", "maya", 1)], viewerUserId: "maya" }),
    null,
  );
  // Missing prevNewestId fails closed to null.
  assert.equal(firstIncomingUnreadId({ prevNewestId: "gone", visibleSignals: base, viewerUserId: "maya" }), null);
});

test("timeline: jumpPillKind separates live arrivals from calm scrolled-up threshold", () => {
  assert.equal(jumpPillKind({ distanceFromBottom: 0, hasNewBelow: false }), null);
  assert.equal(jumpPillKind({ distanceFromBottom: JUMP_PILL_THRESHOLD - 1, hasNewBelow: false }), null);
  assert.equal(jumpPillKind({ distanceFromBottom: JUMP_PILL_THRESHOLD, hasNewBelow: false }), "jump");
  assert.equal(jumpPillKind({ distanceFromBottom: 60, hasNewBelow: true }), "new");
  assert.equal(jumpPillKind({ distanceFromBottom: Number.NaN, hasNewBelow: false }), null);
});

// --- Mentions in a message body ---

const person = (id: string, name: string, label = name) => ({ entity: { kind: "person" as const, id }, name, label });
const agent = (id: string, name: string, label = name) => ({ entity: { kind: "agent" as const, id }, name, label });
const mentionsOf = (targets: ReturnType<typeof person>[], viewerIds: string[] = []) => ({
  targets,
  isViewer: (entity: { kind: string; id: string }) => viewerIds.includes(entity.id),
});

test("mentions: a chip is drawn only for someone the message is known to mention, where the body spells the name", () => {
  const known = mentionsOf([person("u-dev", "Dev Raman"), agent("a-builder", "Builder")], ["a-builder"]);
  const tree = markdownToSafeHast("@Dev Raman and @Builder, and @Priya Nair who is not mentioned, and @nobody.", context, known);
  const chips = find(tree, "cs-mention");
  assert.deepEqual(chips.map(text), ["@Dev Raman", "@Builder"]);
  assert.deepEqual(chips.map((chip) => chip.properties.dataKind), ["person", "agent"]);
  assert.deepEqual(chips.map((chip) => chip.properties.dataViewer), [undefined, ""], "a mention of the reader's own agent is marked");
  // Nothing is lost: the words that are not mentions are still there as text.
  assert.equal(text(tree), "@Dev Raman and @Builder, and @Priya Nair who is not mentioned, and @nobody.");
});

test("mentions: without stored mentions no word is a chip, however it is written", () => {
  assert.equal(find(markdownToSafeHast("@Dev Raman @Builder", context), "cs-mention").length, 0);
  assert.equal(find(markdownToSafeHast("@Dev Raman @Builder", context, mentionsOf([])), "cs-mention").length, 0);
});

test("mentions: code and links are left alone, and a name is matched whole", () => {
  const known = mentionsOf([person("u-dev", "Dev")]);
  const tree = markdownToSafeHast("`@Dev` and [@Dev](https://example.test/x) and\n\n```\n@Dev\n```\n\n@Devon is someone else. Ask (@Dev) instead.", context, known);
  const chips = find(tree, "cs-mention");
  assert.deepEqual(chips.map(text), ["@Dev"], "only the one in prose (in brackets), and not the start of @Devon");
  assert.equal(find(tree, "a").length, 1);
  assert.equal(find(tree, "code").length, 2);
});

test("mentions: a name is text and never markup, whatever it contains", () => {
  const hostileName = '<img src=x onerror="alert(1)">';
  const known = mentionsOf([person("u-x", hostileName)]);
  const tree = markdownToSafeHast(`hello @${hostileName} there`, context, known);
  assert.equal(tags(tree).some((tag) => tag === "img" || tag === "script"), false);
  for (const chip of find(tree, "cs-mention")) {
    assert.deepEqual(chip.children.map((child) => child.type), ["text"]);
    assert.deepEqual(Object.keys(chip.properties).sort().filter((key) => key !== "dataViewer"), ["dataKind"]);
  }
});

test("mentions: two people who share a name are told apart by their labels", () => {
  const known = mentionsOf([person("u-1", "Sam", "Sam · 11111111"), person("u-2", "Sam", "Sam · 22222222")]);
  const tree = markdownToSafeHast("@Sam · 22222222 please look. @Sam alone names neither.", context, known);
  assert.deepEqual(find(tree, "cs-mention").map(text), ["@Sam · 22222222"]);
});

test("external links: desktop bridge intercepts safe https clicks once with preventDefault and falls back cleanly in browser/PWA", () => {
  assert.equal(EXTERNAL_LINK_TARGET, "_blank");
  assert.equal(EXTERNAL_LINK_REL, "noopener noreferrer");

  // Browser / PWA / legacy desktop wrapper (no commonswarmDesktop.openExternal): native target="_blank" runs untouched
  for (const win of [undefined, {}, { commonswarmDesktop: {} }]) {
    assert.equal(getDesktopOpenExternal(win), null);
    let prevented = false;
    const handled = handleExternalLinkClick(
      { button: 0, isTrusted: true, preventDefault: () => { prevented = true; } },
      "https://commonswarm.com/download",
      { win },
    );
    assert.equal(handled, false);
    assert.equal(prevented, false);
  }

  // CommonSwarm Desktop bridge: trusted primary click on safe https URL calls preventDefault() and openExternal() strictly ONCE
  const opened: string[] = [];
  const desktopWin = {
    location: { href: "app://commonswarm/index.html" },
    commonswarmDesktop: {
      openExternal: async (url: string) => {
        opened.push(url);
        return { ok: true, data: { opened: true } };
      },
    },
  };
  assert.equal(typeof getDesktopOpenExternal(desktopWin), "function");

  for (const [href, expected] of [
    ["https://commonswarm.com", "https://commonswarm.com/"],
    ["https://commonswarm.com/download", "https://commonswarm.com/download"],
    ["https://example.com/docs?ref=chat#top", "https://example.com/docs?ref=chat#top"],
  ] as const) {
    opened.length = 0;
    let prevented = false;
    const handled = handleExternalLinkClick(
      { button: 0, isTrusted: true, preventDefault: () => { prevented = true; } },
      href,
      { win: desktopWin },
    );
    assert.equal(handled, true, `desktop bridge must handle ${href}`);
    assert.equal(prevented, true, `desktop bridge must preventDefault for ${href}`);
    assert.deepEqual(opened, [expected]);
  }

  // Unsafe schemes, credentials, and non-primary clicks never invoke openExternal
  for (const badHref of [
    "http://example.com",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "data:text/html,hi",
    "mailto:sam@example.com",
    "https://user:pass@example.com",
    "cursor://anysphere.cursor-deeplink/mcp/install",
    "",
    undefined,
  ]) {
    assert.equal(isSafeDesktopExternalHttpsUrl(badHref, "app://commonswarm/index.html"), null);
    opened.length = 0;
    let prevented = false;
    const handled = handleExternalLinkClick(
      { button: 0, isTrusted: true, preventDefault: () => { prevented = true; } },
      badHref,
      { win: desktopWin },
    );
    assert.equal(handled, false);
    assert.equal(prevented, false);
    assert.deepEqual(opened, []);
  }

  // Non-primary, already-prevented, or untrusted synthetic clicks are ignored with zero external launches
  for (const ignoredEvent of [
    { button: 1, isTrusted: true },
    { button: 0, isTrusted: false },
    { button: 0 },
    { button: 0, isTrusted: true, nativeEvent: { isTrusted: false } },
    { button: 0, isTrusted: true, defaultPrevented: true },
  ]) {
    opened.length = 0;
    let prevented = false;
    assert.equal(
      handleExternalLinkClick(
        { ...ignoredEvent, preventDefault: () => { prevented = true; } },
        "https://example.com",
        { win: desktopWin },
      ),
      false,
    );
    assert.equal(prevented, false);
    assert.deepEqual(opened, []);
  }

  // Audit every external anchor source in web shell: target="_blank", rel="noopener noreferrer", and desktop handler
  const webRoot = resolve(import.meta.dirname, "../apps/web/src");
  for (const relPath of [
    "chat/Markdown.tsx",
    "agents/ConnectAgentView.tsx",
  ]) {
    const src = readFileSync(resolve(webRoot, relPath), "utf8");
    assert.match(src, /target=\{EXTERNAL_LINK_TARGET\}/, `${relPath} must set EXTERNAL_LINK_TARGET`);
    assert.match(src, /rel=\{EXTERNAL_LINK_REL\}/, `${relPath} must set EXTERNAL_LINK_REL`);
    assert.match(src, /handleExternalLinkClick/, `${relPath} must wire handleExternalLinkClick`);
  }
  // Custom-scheme app link in ConnectAgentView stays intact without forcing target="_blank"
  const connectSrc = readFileSync(resolve(webRoot, "agents/ConnectAgentView.tsx"), "utf8");
  assert.match(connectSrc, /<a href=\{step\.link\.href\} rel="noopener noreferrer" data-slot="connect-link" data-app-link="">/);
});

const mentionInput: ChannelMentionInput = {
  channel: {
    channelId: "launch", conversationId: "launch", name: "launch", slug: "launch", isGeneral: false,
    isPrivate: false, archivedAt: null, unreadCount: 0,
  },
  members: [
    { userId: "manager", displayName: "Manager", role: "admin", email: null, revokedAt: null },
    { userId: "member", displayName: "Member", role: "member", email: null, revokedAt: null },
    { userId: "former", displayName: "Former", role: "member", email: null, revokedAt: "yesterday" },
  ],
  agents: [
    { principalId: "11111111-a", name: "Builder", ownerUserId: "manager", transport: "local", model: null },
    { principalId: "22222222-b", name: "Builder", ownerUserId: "member", transport: "local", model: null },
  ],
  channelMembers: [
    { channelId: "launch", id: "11111111-a", kind: "agent", isManager: false, createdAt: null },
    { channelId: "other", id: "22222222-b", kind: "agent", isManager: false, createdAt: null },
    { channelId: "launch", id: "manager", kind: "user", isManager: false, createdAt: null },
  ],
  viewerUserId: "manager",
};

test("bare @ offers only reachable identities, and admission checks the current viewer", () => {
  const admit = async () => { throw new Error("No admission without confirmation"); };
  const picker = channelMentionPicker(mentionInput, undefined, admit);
  assert.deepEqual(mentionMatches(picker.candidates, "").map((row) => row.name), ["Builder", "Manager", "Member"]);
  assert.deepEqual(channelMentions(mentionInput).resolve("@Builder"), {
    ok: true, mentions: [{ kind: "agent", id: "11111111-a" }],
  });
  assert.equal(picker.candidates.some((row) => row.id === "22222222-b"), false);
  assert.deepEqual(mentionMatches(picker.candidates, "Buil").map((row) => row.id), ["11111111-a"]);
  const restricted = channelMentionPicker({ ...mentionInput, viewerUserId: "member" }, undefined, admit);
  assert.equal(mentionMatches(restricted.candidates, "Buil").find((row) => row.id === "22222222-b")?.admission, "unavailable");
  const privateInput = { ...mentionInput, channel: { ...mentionInput.channel, isPrivate: true } };
  const hidden = channelMentionPicker(privateInput, undefined, admit);
  assert.deepEqual(mentionMatches(hidden.candidates, "").map((row) => row.name), ["Builder", "Manager"]);
  assert.equal(channelMentions(privateInput).resolve("@Member").ok, false);
  const general = channelMentionPicker({ ...mentionInput, channel: { ...mentionInput.channel, isGeneral: true } }, undefined, admit);
  assert.equal(general.candidates.some((row) => row.admission), false);
  assert.deepEqual(mentionMatches(general.candidates, "").filter((row) => row.kind === "agent").map((row) => row.id), ["11111111-a"]);
  assert.equal(general.people.targets.filter((row) => row.entity.kind === "agent").length, 2);
});

test("only owned agents are offered, and a stale pick with the same identity becomes plain text", () => {
  const before = channelMentionPicker(mentionInput);
  const pick = mentionMatches(before.candidates, "Buil")[0]!;
  const input = { ...mentionInput, agents: [{ ...mentionInput.agents[0]!, ownerUserId: "member" }] };
  const after = channelMentionPicker(input);
  assert.deepEqual(mentionMatches(after.candidates, "Buil"), []);
  const body = "@Builder do X";
  checkMentionPicks(body, [pick], after.candidates);
  assert.deepEqual(channelMentions(input).resolve(body), { ok: true, mentions: [] });
  assert.deepEqual(channelMentions({ ...mentionInput, viewerUserId: null }).resolve(body), { ok: true, mentions: [] });
});

test("other owners' names stay literal without consuming slots or retargeting a shorter name", () => {
  const others = Array.from({ length: 9 }, (_, i) => ({
    ...mentionInput.agents[1]!, name: `Builder ${i}`, principalId: `other-${i}`,
  }));
  const agents = [mentionInput.agents[0]!, ...others];
  for (const isGeneral of [true, false]) {
    const scope = channelMentions({ ...mentionInput, agents, channel: { ...mentionInput.channel, isGeneral } });
    assert.deepEqual(scope.resolve(others.map((agent) => `@${agent.name}`).join(" ") + " @Member @Builder"), {
      ok: true, mentions: [{ kind: "user", id: "member" }, { kind: "agent", id: "11111111-a" }],
    });
  }
});

test("a typed tag keeps the original agent through edits and refuses a namesake after removal", () => {
  const before = channelMentionPicker(mentionInput).candidates;
  const after = channelMentionPicker({
    ...mentionInput, channelMembers: [
      { channelId: "launch", id: "22222222-b", kind: "agent", isManager: false, createdAt: null },
    ],
  }).candidates;
  const picked = draftMentionPicks("@Builder", [], before);
  assert.deepEqual(picked, [{ name: "Builder", kind: "agent", id: "11111111-a" }]);
  const edited = draftMentionPicks("Ask @Builder again", picked, after);
  assert.throws(() => checkMentionPicks("Ask @Builder again", edited, after), /no longer available/);
  assert.deepEqual(draftMentionPicks("Ask again", edited, after), []);
});

test("duplicate handles, host choices, stored chips and wire identities agree after admission", async () => {
  const host = (id: string) => id === "11111111-a" ? "Studio" : "Laptop";
  const members = [...mentionInput.channelMembers, {
    channelId: "launch", id: "22222222-b", kind: "agent" as const, isManager: false, createdAt: null,
  }];
  let calls = 0;
  const owned = { ...mentionInput, agents: mentionInput.agents.map((agent) => ({ ...agent, ownerUserId: "manager" })) };
  const before = channelMentionPicker(owned, host, async (channelId, rows) => {
    calls++;
    assert.equal(channelId, "launch");
    assert.deepEqual(rows, [{ kind: "agent", id: "22222222-b" }]);
    return { ok: true, members };
  });
  const admission = mentionMatches(before.candidates, "Laptop")[0]?.admission;
  assert.ok(admission && admission !== "unavailable");
  assert.equal(calls, 0);
  const added = await admission.confirm(() => true);
  assert.equal(calls, 1);
  assert.equal(added.name, "Builder · 22222222");
  const input = { ...owned, channelMembers: members };
  const picker = channelMentionPicker(input, host);
  const scope = channelMentions(input);
  assert.equal(scope.resolve("@Builder").ok, false);
  for (const [label, hostLabel, id] of [
    ["Builder · 11111111", "Studio", "11111111-a"],
    ["Builder · 22222222", "Laptop", "22222222-b"],
  ] as const) {
    const pick = mentionMatches(picker.candidates, hostLabel)[0]!;
    assert.equal(pick.name, label);
    assert.equal(pick.id, id);
    const body = `@${pick.name} check`;
    const wire = scope.resolve(body);
    assert.ok(wire.ok);
    assert.deepEqual(wire.mentions, [{ kind: "agent", id }]);
    const stored = wire.mentions.map((row) => ({ ...row, source: "author" }));
    const targets = authoredMentionTargets(stored, picker.people.targets);
    assert.deepEqual(targets.map((row) => row.entity.id), [id]);
    const tree = markdownToSafeHast(body, context, { ...picker.people, targets });
    assert.deepEqual(find(tree, "cs-mention").map(text), [`@${label}`]);
  }
  assert.equal(channelMentions(owned).resolve(`@${added.name}`).ok, false);
  const mixed = channelMentions({ ...mentionInput, channelMembers: members });
  assert.deepEqual(mixed.resolve(`@${added.name} @Builder · 11111111`), {
    ok: true, mentions: [{ kind: "agent", id: "11111111-a" }],
  });
  assert.throws(() => checkMentionPicks("@Builder", [before.candidates.find((row) => row.id === "11111111-a")!],
    [{ id: "22222222-b", kind: "agent", name: "Builder" }]), /no longer available/);
});

for (const [kind, body] of [
  ["inline code", "Read `run @Builder now` here"],
  ["backtick fence", "```text\n@Builder\n```"],
  ["tilde fence", "~~~\n@Builder\n~~~"],
  ["email", "Write to support@Builder.test"],
  ["federated handle", "@Builder@example.test"],
  ["pasted logs", "[INFO] ping @Builder\n2026-12-11T05:49:00Z received @Builder"],
] as const) {
  test(`${kind} stays literal in the picker, display and channel command`, () => {
    const scope = channelMentions(mentionInput);
    assert.equal(mentionQueryAt(body, body.indexOf("@Builder") + 8), null);
    assert.deepEqual(scope.resolve(body), { ok: true, mentions: [] });
    const mixed = `${body}\n\n@Builder check`;
    assert.deepEqual(scope.resolve(mixed), { ok: true, mentions: [{ kind: "agent", id: "11111111-a" }] });
    const tree = markdownToSafeHast(mixed, context, channelMentionPicker(mentionInput).people);
    assert.deepEqual(find(tree, "cs-mention").map(text), ["@Builder"]);
  });
}
