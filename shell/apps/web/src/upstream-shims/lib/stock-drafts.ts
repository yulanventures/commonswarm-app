import { createJSONStorage } from "zustand/middleware";

import { useClosedViewStore } from "../closedViewStore";
import { useComposerDraftStore } from "../composerDraftStore";
import { resetPullRequestReviewStore } from "../components/pullRequest/pullRequestReviewStore";
import { resetThreadTriageOutboxStore } from "../connection/threadTriageOutboxStore";
import { useDiffPanelStore } from "../diffPanelStore";
import { createMemoryStorage } from "../lib/storage";
import { resetPromptStashStore } from "../promptStashStore";
import { useRightPanelStore } from "../rightPanelStore";
import { resetSearchQueryHistoryStore } from "../searchQueryHistoryStore";
import { useTerminalUiStateStore } from "../terminalUiStateStore";
import { useUiStateStore } from "../uiStateStore";
import { setStockSettingsScope } from "./stock-settings-storage";

const persist = useComposerDraftStore.persist;
const initial = useComposerDraftStore.getInitialState();
const initialRightPanel = useRightPanelStore.getInitialState();
const initialClosedView = useClosedViewStore.getInitialState();
const initialTerminalUi = useTerminalUiStateStore.getInitialState();
const initialUiState = useUiStateStore.getInitialState();
const initialDiffPanel = useDiffPanelStore.getInitialState();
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
  useRightPanelStore.setState(initialRightPanel, true);
  useClosedViewStore.setState(initialClosedView, true);
  useTerminalUiStateStore.setState(initialTerminalUi, true);
  useUiStateStore.setState(initialUiState, true);
  useDiffPanelStore.setState(initialDiffPanel, true);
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
