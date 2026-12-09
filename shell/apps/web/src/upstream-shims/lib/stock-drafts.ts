import { createJSONStorage } from "zustand/middleware";

import { useComposerDraftStore } from "../composerDraftStore";
import { resetPullRequestReviewStore } from "../components/pullRequest/pullRequestReviewStore";
import { resetThreadTriageOutboxStore } from "../connection/threadTriageOutboxStore";
import { createMemoryStorage } from "../lib/storage";
import { resetPromptStashStore } from "../promptStashStore";
import { resetSearchQueryHistoryStore } from "../searchQueryHistoryStore";
import { setStockSettingsScope } from "./stock-settings-storage";

const persist = useComposerDraftStore.persist;
const initial = useComposerDraftStore.getInitialState();
const memory = createMemoryStorage();
const memoryStorage = createJSONStorage(() => memory);
const noopStorage = createJSONStorage(() => ({
  getItem: () => null,
  setItem: () => {},
  removeItem: () => {},
}));

let active: string | undefined;

// Detach composer drafts from global localStorage immediately on module load.
if (memoryStorage && noopStorage) {
  persist.setOptions({ name: "commonswarm:stock:draft:inactive", storage: noopStorage });
  useComposerDraftStore.setState(initial, true);
}

export function resetScopedStockUserStores(): void {
  resetPromptStashStore();
  resetSearchQueryHistoryStore();
  resetPullRequestReviewStore();
  resetThreadTriageOutboxStore();
}

export function setStockDraftScope(scopeKey: string | undefined): void {
  if (active === scopeKey) return;
  const previous = active;
  active = scopeKey;
  if (previous) {
    memory.removeItem(`commonswarm:stock:draft:${previous}`);
  }
  resetScopedStockUserStores();
  setStockSettingsScope(scopeKey);
  if (!memoryStorage || !noopStorage) return;
  const name = scopeKey ? `commonswarm:stock:draft:${scopeKey}` : "commonswarm:stock:draft:inactive";
  persist.setOptions({ name, storage: noopStorage });
  useComposerDraftStore.setState(initial, true);
  if (scopeKey) {
    persist.setOptions({ name, storage: memoryStorage });
    void persist.rehydrate();
  }
}
