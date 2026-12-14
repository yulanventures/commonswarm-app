import { installStockThemeSync } from "../../src/dark.ts";
import "../../src/styles/index.css";
import { installMacOSInset } from "../../src/shell/macos-inset.ts";
import { useLayoutEffect } from "react";
import { useOptionalOwnerHostDirectory } from "../../src/company/host-directory-context.tsx";
import { createRoot } from "react-dom/client";
import { createBrowserHistory, createRouter, Outlet, RouterProvider } from "@tanstack/react-router";
import { CommandId, EnvironmentId, ThreadId } from "@stock/contracts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { prepareCompanyLocation } from "../../src/company/callback.ts";
import { routeTree } from "~/routeTree.gen";
import { AppSidebarLayout } from "~/components/AppSidebarLayout";
import { dispatchCommandPalette } from "~/commandPaletteStore";
import { useComposerDraftStore } from "~/composerDraftStore";
import { usePromptStashStore } from "~/promptStashStore";
import { useSearchQueryHistoryStore } from "~/searchQueryHistoryStore";
import { usePullRequestReviewStore } from "~/components/pullRequest/pullRequestReviewStore";
import { browserThreadTriageOutboxStore } from "~/connection/threadTriageOutboxStore";

// Exercise the same explicit refresh used by host settings without changing routes.
function FixtureOutlet() {
  const directory = useOptionalOwnerHostDirectory();
  useLayoutEffect(() => {
    Object.assign(window, {
      refreshFixtureDirectory: directory?.refresh,
      fixtureDirectoryReady: directory?.snapshot.directoryLoaded === true,
    });
  }, [directory]);
  return <Outlet />;
}

// Supply the authenticated engine gate and mount the real desktop workspace lifecycle.
installStockThemeSync();
installMacOSInset();
prepareCompanyLocation();
routeTree.update({
  beforeLoad: () => ({ authGateState: { status: "authenticated" } }),
  component: () => (
    <AppSidebarLayout><FixtureOutlet /></AppSidebarLayout>
  ),
});
const router = createRouter({ routeTree, history: createBrowserHistory() });
function writeTriageOutbox() {
  Effect.runSync(
    browserThreadTriageOutboxStore.update((stored) => [
      ...stored,
      {
        environmentId: EnvironmentId.make("env-a"),
        threadId: ThreadId.make("thr-a"),
        commandId: CommandId.make("cmd-triage-1"),
        action: { type: "settle" as const },
        queuedAt: DateTime.nowUnsafe(),
        seen: "seen-1",
      },
    ]),
  );
}

function inspectStockStores() {
  return [
    usePromptStashStore.getState().entries.length,
    useSearchQueryHistoryStore.getState().queries.length,
    Object.keys(usePullRequestReviewStore.getState().commentBodies).length,
    Object.keys(usePullRequestReviewStore.getState().summaries).length,
    Object.keys(useComposerDraftStore.getState().draftsByThreadKey).length,
    Effect.runSync(browserThreadTriageOutboxStore.update((stored) => stored)).length,
  ];
}

Object.assign(window, {
  openPalette: () => dispatchCommandPalette({ _tag: "SetOpen", open: true }),
  matchRoute: (path: string) => router.matchRoutes(path).at(-1)?.routeId,
  navigateTo: (path: string) => router.history.push(path),
  inspectStockStores,
  populateStockStores() {
    usePromptStashStore.getState().stashEntry({
      id: "stash-a", createdAt: "2026-12-08T00:00:00.000Z", prompt: "scope-canary stash",
      attachments: [], droppedImageNames: [],
    });
    useSearchQueryHistoryStore.getState().remember("scope-canary query");
    usePullRequestReviewStore.getState().setCommentBody("pr-a", "scope-canary body");
    usePullRequestReviewStore.getState().setSummary("pr-a", "scope-canary summary");
    useComposerDraftStore.getState().setPrompt(
      { kind: "thread", environmentId: "env-a", threadId: "thr-a" }, "scope-canary draft",
    );
    writeTriageOutbox();
    return inspectStockStores();
  },
});
createRoot(document.getElementById("root")!).render(<RouterProvider router={router} />);
