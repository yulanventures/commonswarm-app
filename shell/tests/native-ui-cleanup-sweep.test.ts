import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";

const SHELL_DIR = resolve(import.meta.dirname, "..");

const SWEPT_FORM_FILES = [
  "apps/web/src/chat/ChannelContextPane.tsx",
  "apps/web/src/components/BrainView.tsx",
  "apps/web/src/settings/DesktopPermissionsSection.tsx",
  "apps/web/src/waiting/WaitingView.tsx",
] as const;

test("all swept form/dialog/settings views contain zero raw <select> or <textarea> elements and import mirrored primitives only via kit", async () => {
  for (const relPath of SWEPT_FORM_FILES) {
    const src = await readFile(resolve(SHELL_DIR, relPath), "utf8");
    assert.equal(/<select\b/.test(src), false, `${relPath} must use mirrored Select, never raw <select>`);
    assert.equal(/<textarea\b/.test(src), false, `${relPath} must use mirrored Textarea, never raw <textarea>`);
    assert.equal(/from\s+["']~\//.test(src), false, `${relPath} must import mirrored UI primitives via kit/index.ts`);
  }
});
