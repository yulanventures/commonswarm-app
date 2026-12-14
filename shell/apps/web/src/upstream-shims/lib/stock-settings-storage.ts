const values = new Map<string, string>();
const listeners = new Set<(sameView: boolean) => void>();
let scope: string | undefined;
let viewScope: string | undefined;
let generation = 0;

// Only the outline belongs to the workspace. Other settings can contain paths,
// typed prompts and host preferences and must still turn over with the seat.
const SIDEBAR_PREFERENCES = new Set([
  "sidebar:working-expanded",
  "sidebar:snoozed-expanded",
  "sidebar:settled-expanded",
  "sidebar:collapsed-groups",
]);

function isSidebarPreference(key: string): boolean {
  return (key.startsWith("commonswarm:") || (key.startsWith("t3") && key.startsWith("code:", 2))) &&
    SIDEBAR_PREFERENCES.has(key.slice(key.indexOf(":") + 1));
}

// Match only explicit stock UI storage prefixes (never a wildcard `commonswarm:` catch-all),
// so same-origin `site/` and `shared/browser-session/` keys (`commonswarm:auth:v1:`,
// `commonswarm:accounts:v1:`, `commonswarm:invite-resume:`, `commonswarm:add-agent:`,
// `commonswarm:composer-draft:`, etc.) and `commonswarm:shell:v1:` keys are never touched.
const REWRITTEN_UPSTREAM_COLON_PREFIXES = [
  "commonswarm:browser-favicons:",
  "commonswarm:browser-history:",
  "commonswarm:chunk-load-reloaded",
  "commonswarm:client-settings:",
  "commonswarm:closed-views:",
  "commonswarm:composer-drafts:",
  "commonswarm:connection-runtime",
  "commonswarm:default-appearance-applied:",
  "commonswarm:default-theme-applied:",
  "commonswarm:diff-file-tree-width",
  "commonswarm:diff-panel-state:",
  "commonswarm:dismissed-app-modal-entries",
  "commonswarm:environment-themes:",
  "commonswarm:fallback-notice-dismissed:",
  "commonswarm:focus-composer",
  "commonswarm:github-routing-changed",
  "commonswarm:github-routing:",
  "commonswarm:github-star-prompt:",
  "commonswarm:host-pressure-dismissals",
  "commonswarm:issue-panel-width",
  "commonswarm:last-editor",
  "commonswarm:last-enabled-project-grouping-mode",
  "commonswarm:last-invoked-script-by-project",
  "commonswarm:last-used-project:",
  "commonswarm:local_storage_change",
  "commonswarm:permission-update:",
  "commonswarm:preview-action",
  "commonswarm:preview-panel-width",
  "commonswarm:project-favicons",
  "commonswarm:prompt-link-opener",
  "commonswarm:pull-request-comment-filter:",
  "commonswarm:pull-request-panel-width",
  "commonswarm:remote-open-hint-seen",
  "commonswarm:renderer-state:",
  "commonswarm:resume-compaction-dismissed:",
  "commonswarm:right-panel-state:",
  "commonswarm:sidebar:",
  "commonswarm:snap-shot-setup-resume:",
  "commonswarm:stock:",
  "commonswarm:terminal-state:",
  "commonswarm:theme",
  "commonswarm:themes:",
  "commonswarm:thread-details-expanded:",
  "commonswarm:typography-advanced",
  "commonswarm:ui-state:",
  "commonswarm:update-everything-result:",
  "commonswarm:usage-page-preferences:",
  "commonswarm:version-mismatch-dismissals:",
  "commonswarm:voice-audio-grant:",
  "commonswarm:voice-cleanup-grant:",
  "commonswarm:welcome-import-selection:",
  "commonswarm:worktree-repository-choices:",
] as const;

export function isStockUiLocalStorageKey(key: string): boolean {
  if (key.startsWith("commonswarm:shell:v1:")) return false;
  if (key.startsWith("t3") && (key.startsWith("code:", 2) || key.startsWith("code.", 2))) {
    return true;
  }
  if (key.startsWith("t3.") || key.startsWith("commonswarm.") || key.startsWith("codething:")) {
    return true;
  }
  return REWRITTEN_UPSTREAM_COLON_PREFIXES.some((prefix) => key.startsWith(prefix));
}

export function clearStockUiLocalStorage(
  storage?: Pick<Storage, "length" | "key" | "removeItem"> | null,
): void {
  let target = storage;
  if (target === undefined) {
    try {
      target = typeof window !== "undefined" ? window.localStorage : null;
    } catch {
      target = null;
    }
  }
  if (!target) return;
  const toRemove: string[] = [];
  for (let index = 0; index < target.length; index++) {
    const key = target.key(index);
    if (key && isStockUiLocalStorageKey(key)) {
      toRemove.push(key);
    }
  }
  for (const key of toRemove) {
    try {
      target.removeItem(key);
    } catch {
      // Ignore browser storage quota or privacy-mode exceptions.
    }
  }
}

export const stockSettingsGeneration = () => generation;

export function subscribeStockSettingsReset(reset: (sameView: boolean) => void): void {
  listeners.add(reset);
}

// Keep the list's layout while the next seat hydrates. Never forward a whole
// client settings object, which can contain paths, commands or model choices.
export function sidebarSettingsForView<T extends object>(defaults: T, previous: T): T {
  const next = { ...defaults };
  for (const key of [
    "sidebarRowLayout",
    "sidebarWorkingShelfEnabled",
    "sidebarProjectGroupingMode",
    "sidebarProjectSortOrder",
    "sidebarThreadSortOrder",
    "boringSidebarEnabled",
    "boringSidebarMultilineRows",
    "timestampFormat",
  ]) {
    if (Object.hasOwn(defaults, key) && Object.hasOwn(previous, key)) {
      next[key as keyof T] = previous[key as keyof T];
    }
  }
  return next;
}

export function setStockSettingsScope(draftScope: string | undefined, nextView: string | undefined): void {
  const next = nextView ? draftScope : undefined;
  if (next === scope && nextView === viewScope) return;
  const sameView = Boolean(nextView) && nextView === viewScope;
  viewScope = nextView;
  scope = next;
  generation++;
  const removed: string[] = [];
  if (sameView) {
    for (const key of values.keys()) {
      if (isSidebarPreference(key)) continue;
      values.delete(key);
      removed.push(key);
    }
  } else {
    values.clear();
    clearStockUiLocalStorage();
  }
  for (const reset of listeners) reset(sameView);
  if (typeof window !== "undefined" && typeof StorageEvent === "function") {
    // A global clear also wakes account reconciliation and re-applies the
    // theme. A seat switch invalidates just the keys it actually removed.
    for (const key of sameView ? removed : [null]) {
      window.dispatchEvent(new StorageEvent("storage", { key }));
    }
  }
}

export const stockSettingsStorage: Pick<Storage, "getItem" | "setItem" | "removeItem"> = {
  getItem: key => values.get(key) ?? null,
  setItem: (key, value) => {
    if (scope || (viewScope && isSidebarPreference(key))) values.set(key, value);
  },
  removeItem: key => { values.delete(key); },
};
