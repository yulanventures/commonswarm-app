import assert from "node:assert/strict";
import test from "node:test";
import { copyTextToClipboard } from "../apps/web/src/shell/clipboard.ts";

test("copyTextToClipboard uses navigator.clipboard.writeText when available and permitted", async () => {
  const writes: string[] = [];
  let execCalls = 0;

  const ok = await copyTextToClipboard("hello world", {
    navigator: {
      clipboard: {
        writeText: async (text) => {
          writes.push(text);
        },
      },
    },
    document: {
      body: {
        appendChild() {},
      },
      createElement() {
        throw new Error("should not create fallback textarea");
      },
      execCommand() {
        execCalls += 1;
        return true;
      },
    },
  });

  assert.equal(ok, true);
  assert.deepEqual(writes, ["hello world"]);
  assert.equal(execCalls, 0);
});

test("copyTextToClipboard falls back to execCommand('copy') when navigator.clipboard.writeText rejects (Electron permission denial)", async () => {
  const appended: unknown[] = [];
  let removed = false;
  let focused = false;
  let selected = false;
  let selectionRange: [number, number] | null = null;
  let restoredFocus = false;
  const savedRange = { id: "range-1" };
  let removedRanges = false;
  const readdedRanges: unknown[] = [];
  let copiedText = "";

  const textarea = {
    value: "",
    readOnly: false,
    style: {} as Record<string, string>,
    setAttribute() {},
    focus() {
      focused = true;
    },
    select() {
      selected = true;
    },
    setSelectionRange(start: number, end: number) {
      selectionRange = [start, end];
    },
    remove() {
      removed = true;
    },
  };

  const ok = await copyTextToClipboard("cswarm status", {
    navigator: {
      clipboard: {
        writeText: async () => {
          throw new Error("NotAllowedError: Write permission denied.");
        },
      },
    },
    document: {
      activeElement: {
        focus() {
          restoredFocus = true;
        },
      },
      body: {
        appendChild(node) {
          appended.push(node);
        },
      },
      createElement(tagName) {
        assert.equal(tagName, "textarea");
        return textarea;
      },
      execCommand(commandId) {
        assert.equal(commandId, "copy");
        copiedText = textarea.value;
        return true;
      },
    },
    window: {
      getSelection() {
        return {
          rangeCount: 1,
          getRangeAt: () => savedRange,
          removeAllRanges() {
            removedRanges = true;
          },
          addRange(range) {
            readdedRanges.push(range);
          },
        };
      },
    },
  });

  assert.equal(ok, true);
  assert.equal(copiedText, "cswarm status");
  assert.equal(appended.length, 1);
  assert.equal(textarea.readOnly, true);
  assert.equal(focused, true);
  assert.equal(selected, true);
  assert.deepEqual(selectionRange, [0, "cswarm status".length]);
  assert.equal(removed, true);
  assert.equal(removedRanges, true);
  assert.deepEqual(readdedRanges, [savedRange]);
  assert.equal(restoredFocus, true);
});

test("copyTextToClipboard returns false when both async clipboard and execCommand fail", async () => {
  let removed = false;
  const textarea = {
    value: "",
    readOnly: false,
    style: {} as Record<string, string>,
    setAttribute() {},
    focus() {},
    select() {},
    remove() {
      removed = true;
    },
  };

  const ok = await copyTextToClipboard("secret", {
    navigator: {
      clipboard: {
        writeText: async () => {
          throw new Error("NotAllowedError");
        },
      },
    },
    document: {
      body: {
        appendChild() {},
      },
      createElement: () => textarea,
      execCommand: () => false,
    },
  });

  assert.equal(ok, false);
  assert.equal(removed, true);
});
