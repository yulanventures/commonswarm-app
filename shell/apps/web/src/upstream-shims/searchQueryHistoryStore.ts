import { create } from "zustand";
import { rememberSearchQuery } from "@stock/client-runtime/search-query-history";

/** Memory-only thread search query history cleared on account, workspace, or scope change. */
export const useSearchQueryHistoryStore = create<{
  readonly queries: ReadonlyArray<string>;
  readonly remember: (query: string) => void;
  readonly clear: () => void;
}>()((set, get) => ({
  queries: [],
  remember: (query) => set({ queries: rememberSearchQuery(get().queries, query) }),
  clear: () => set({ queries: [] }),
}));

export function resetSearchQueryHistoryStore(): void {
  useSearchQueryHistoryStore.setState({ queries: [] });
}
