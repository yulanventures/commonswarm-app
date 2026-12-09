import "~/index.css";
import { createRoot } from "react-dom/client";
import { createBrowserHistory, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { CommandId, EnvironmentId, ThreadId } from "@stock/contracts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { prepareCompanyLocation } from "../../src/company/callback.ts";
import { routeTree } from "~/routeTree.gen";
import { setStockDraftScope } from "~/lib/stock-drafts";
import { useComposerDraftStore } from "~/composerDraftStore";
import { usePromptStashStore } from "~/promptStashStore";
import { useSearchQueryHistoryStore } from "~/searchQueryHistoryStore";
import { usePullRequestReviewStore } from "~/components/pullRequest/pullRequestReviewStore";
import { browserThreadTriageOutboxStore } from "~/connection/threadTriageOutboxStore";

// The engine sign-in and first-run gate sit above S1 routes. Supply their authenticated result.
prepareCompanyLocation();
routeTree.update({
  beforeLoad: () => ({ authGateState: { status: "authenticated" } }),
  component: Outlet,
});
const router = createRouter({ routeTree, history: createBrowserHistory() });
Object.assign(window, {
  matchRoute: (path: string) => router.matchRoutes(path).at(-1)?.routeId,
  stockStores: {
    setStockDraftScope,
    useComposerDraftStore,
    usePromptStashStore,
    useSearchQueryHistoryStore,
    usePullRequestReviewStore,
    writeTriageOutbox: (envId: string, threadId: string) =>
      Effect.runSync(
        browserThreadTriageOutboxStore.update((stored) => [
          ...stored,
          {
            environmentId: EnvironmentId.make(envId),
            threadId: ThreadId.make(threadId),
            commandId: CommandId.make("cmd-triage-1"),
            action: { type: "settle" as const },
            queuedAt: DateTime.nowUnsafe(),
            seen: "seen-1",
          },
        ]),
      ).length,
    readTriageOutboxCount: () =>
      Effect.runSync(browserThreadTriageOutboxStore.update((stored) => stored)).length,
  },
});
createRoot(document.getElementById("root")!).render(<RouterProvider router={router} />);
