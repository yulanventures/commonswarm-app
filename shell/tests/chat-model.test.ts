import assert from "node:assert/strict";
import { test } from "node:test";
import type { Element, ElementContent, Root } from "hast";
import type { SignalRecord } from "../packages/contracts/src/index.ts";
import { markdownToSafeHast } from "../apps/web/src/chat/markdown-pipeline.ts";
import { splitMarkdownBlocks } from "../apps/web/upstream/src/components/chat/markdownStreamBlocks.ts";
import { buildTimeline, dayLabel } from "../apps/web/src/chat/timeline-model.ts";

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
  assert.deepEqual(find(tree, "img").map((i) => i.properties.src), ["https://example.com/p.png"]);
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

test("timeline: day labels", () => {
  const now = new Date(2026, 10, 30, 12);
  assert.equal(dayLabel(new Date(2026, 10, 30, 1), now), "Today");
  assert.equal(dayLabel(new Date(2026, 10, 29, 23), now), "Yesterday");
  assert.notEqual(dayLabel(new Date(2026, 10, 20), now), "Today");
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
