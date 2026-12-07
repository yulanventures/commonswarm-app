import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test } from "node:test";

const SHELL_DIR = resolve(import.meta.dirname, "..");

const SWEPT_FORM_FILES = [
  "apps/web/src/agent-dm/native/ThreadChanges.tsx",
  "apps/web/src/agents/HostSchedulesSection.tsx",
  "apps/web/src/chat/ChannelContextPane.tsx",
  "apps/web/src/components/BrainView.tsx",
  "apps/web/src/components/LocalExecutionPane.tsx",
  "apps/web/src/settings/DesktopPermissionsSection.tsx",
  "apps/web/src/settings/ProjectProviderSection.tsx",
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

test("mirrored native structures are adopted across CommandPalette, SettingsView, DesktopPermissionsSection, and kit/index.ts", async () => {
  const [kitSrc, paletteSrc, settingsSrc, permissionsSrc, waitingSrc, schedulesSrc, brainSrc] = await Promise.all([
    readFile(resolve(SHELL_DIR, "apps/web/src/kit/index.ts"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/palette/CommandPalette.tsx"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/settings/SettingsView.tsx"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/settings/DesktopPermissionsSection.tsx"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/waiting/WaitingView.tsx"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/agents/HostSchedulesSection.tsx"), "utf8"),
    readFile(resolve(SHELL_DIR, "apps/web/src/components/BrainView.tsx"), "utf8"),
  ]);

  // kit/index.ts re-exports mirrored native structures.
  for (const symbol of ["CommandDialog", "CommandDialogPopup", "RightPanelResizeHandle", "McpServerIcon", "SettingsGroup", "AlertDialog", "Select", "Textarea"]) {
    assert.equal(kitSrc.includes(symbol), true, `kit/index.ts must export ${symbol}`);
  }

  // CommandPalette adopts mirrored CommandDialog / CommandDialogPopup.
  assert.equal(paletteSrc.includes("<CommandDialog"), true);
  assert.equal(paletteSrc.includes("<CommandDialogPopup"), true);
  assert.equal(paletteSrc.includes("style={{"), false);
  assert.equal(/from\s+["']~\//.test(paletteSrc), false);

  // SettingsView adopts mirrored AlertDialog for sign-out confirmation and SettingsGroup for Appearance.
  assert.equal(settingsSrc.includes("<AlertDialog"), true);
  assert.equal(settingsSrc.includes("<AlertDialogPopup"), true);
  assert.equal(settingsSrc.includes("data-settings-confirm-signout-all="), true);
  assert.equal(settingsSrc.includes("data-account-confirm-signout="), true);
  assert.equal(settingsSrc.includes("<SettingsGroup>"), true);
  assert.equal(settingsSrc.includes("style={{"), false);
  assert.equal(/from\s+["']~\//.test(settingsSrc), false);

  // DesktopPermissionsSection adopts mirrored SettingsGroup + Select.
  assert.equal(permissionsSrc.includes("<SettingsGroup>"), true);
  assert.equal(permissionsSrc.includes("<SelectTrigger"), true);

  // WaitingView, HostSchedulesSection, and BrainView adopt mirrored Select + Textarea.
  assert.equal(waitingSrc.includes("<SelectGroup>"), true);
  assert.equal(waitingSrc.includes("<Textarea"), true);
  assert.equal(schedulesSrc.includes("<SelectTrigger"), true);
  assert.equal(schedulesSrc.includes("<Textarea"), true);
  assert.equal(brainSrc.includes("<SelectTrigger"), true);
  assert.equal(brainSrc.includes("<Textarea"), true);
});
