import { createJSONStorage } from "zustand/middleware";
import { shallow } from "zustand/vanilla/shallow";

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
let activeView: string | undefined;

// Detach composer drafts from global localStorage immediately on module load.
if (memoryStorage && noopStorage) {
  persist.setOptions({ name: "commonswarm:stock:draft:inactive", storage: noopStorage });
  useComposerDraftStore.setState(initial, true);
}

export function resetScopedStockUserStores(keepSidebar = false): void {
  resetPromptStashStore();
  resetSearchQueryHistoryStore();
  resetPullRequestReviewStore();
  resetThreadTriageOutboxStore();
  useRightPanelStore.setState(initialRightPanel, true);
  useClosedViewStore.setState(initialClosedView, true);
  useTerminalUiStateStore.setState(initialTerminalUi, true);
  if (keepSidebar) {
    // These fields describe the full sidebar. Visited times include the
    // environment in their key. Never carry endpoint or PR preferences over.
    const ui = useUiStateStore.getState();
    const next = {
      ...initialUiState,
      projectExpandedById: ui.projectExpandedById,
      projectOrder: ui.projectOrder,
      sidebarProjectScopeKeys: ui.sidebarProjectScopeKeys,
      threadLastVisitedAtById: ui.threadLastVisitedAtById,
    };
    if (!shallow(ui, next)) useUiStateStore.setState(next, true);
  } else {
    useUiStateStore.setState(initialUiState, true);
  }
  useDiffPanelStore.setState(initialDiffPanel, true);
}

export function setStockDraftScope(draftScope: string | undefined, viewScope: string | undefined): void {
  const scopeKey = viewScope ? draftScope : undefined;
  if (active === scopeKey && activeView === viewScope) return;
  const keepSidebar = Boolean(viewScope) && activeView === viewScope;
  const previous = active;
  active = scopeKey;
  activeView = viewScope;
  if (previous) {
    memory.removeItem(`commonswarm:stock:draft:${previous}`);
  }
  resetScopedStockUserStores(keepSidebar);
  setStockSettingsScope(scopeKey, viewScope);
  if (!memoryStorage || !noopStorage) return;
  const name = scopeKey ? `commonswarm:stock:draft:${scopeKey}` : "commonswarm:stock:draft:inactive";
  persist.setOptions({ name, storage: noopStorage });
  useComposerDraftStore.setState(initial, true);
  if (scopeKey) {
    persist.setOptions({ name, storage: memoryStorage });
    void persist.rehydrate();
  }
}
