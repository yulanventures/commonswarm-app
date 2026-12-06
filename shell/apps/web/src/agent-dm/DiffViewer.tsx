import { type CodeViewDiffItem } from "@pierre/diffs";
import { memo, useMemo, useState } from "react";
import type { DiffHunk } from "../../../../packages/session-client/src/index.ts";
import { orderDiffFilesForReview } from "../../../../packages/upstream-orchestration/src/client-runtime.ts";
import {
  Button,
  DiffFilePathCopyButton,
  DiffPanelShell,
  DiffStatLabel,
  Input,
  StyledDiffCodeView,
  getDiffLineStat,
  getRenderablePatch,
  useHideTestFiles,
} from "../kit/index.ts";

export interface DiffViewerProps {
  readonly diffHunks: readonly DiffHunk[];
  readonly workspaceRoot?: string;
}

const TEST_FILE_PATTERN = /(?:^|\/)(?:__tests__\/|tests?\/)|(?:\.(?:test|spec)\.[^./]+$)/i;

function normalizeHunkPatch(hunk: DiffHunk): string {
  const raw = hunk.patch.trim();
  if (!raw) return "";
  if (raw.startsWith("diff --git ") || raw.startsWith("--- ")) return hunk.patch;
  const safePath = hunk.filePath || "file";
  return `--- a/${safePath}\n+++ b/${safePath}\n${hunk.patch}`;
}

/**
 * Worker-pooled unified/split diff viewer backed by mirrored upstream `DiffPanelShell`,
 * `StyledDiffCodeView` (`DiffWorkerPoolProvider` + CSP-safe CSSOM styles), `DiffStatLabel`,
 * `DiffFilePathCopyButton`, and `useHideTestFiles`.
 */
export const DiffViewer = memo(function DiffViewer({ diffHunks, workspaceRoot }: DiffViewerProps) {
  const [query, setQuery] = useState("");
  const [split, setSplit] = useState(false);
  const [hideTestFiles, setHideTestFiles] = useHideTestFiles();

  const { allItems, fallbackHunks } = useMemo(() => {
    const items: CodeViewDiffItem[] = [];
    const fallbacks: DiffHunk[] = [];
    diffHunks.forEach((hunk, idx) => {
      const normalized = normalizeHunkPatch(hunk);
      const rendered = getRenderablePatch(normalized, `inspector-diff:${idx}:${hunk.filePath}`);
      if (rendered?.kind === "files" && rendered.files.length > 0) {
        rendered.files.forEach((fileDiff, fileIndex) => {
          items.push({ id: `${idx}/${fileIndex}/${fileDiff.name}`, type: "diff", fileDiff });
        });
      } else if (hunk.patch.trim()) {
        fallbacks.push(hunk);
      }
    });
    const ordered = orderDiffFilesForReview(
      items.map((item) => ({
        path: item.fileDiff.name,
        additionLines: item.fileDiff.additionLines,
        deletionLines: item.fileDiff.deletionLines,
        item,
      })),
      (entry) => entry.path,
    ).map((entry) => entry.item);
    return { allItems: ordered, fallbackHunks: fallbacks };
  }, [diffHunks]);

  const hiddenTestCount = useMemo(
    () => allItems.filter((item) => TEST_FILE_PATTERN.test(item.fileDiff.name)).length,
    [allItems],
  );

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allItems.filter((item) => {
      if (hideTestFiles && TEST_FILE_PATTERN.test(item.fileDiff.name)) return false;
      if (q && !item.fileDiff.name.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [allItems, hideTestFiles, query]);

  const filteredFallbacks = useMemo(() => {
    const q = query.trim().toLowerCase();
    return fallbackHunks.filter((hunk) => {
      if (hideTestFiles && TEST_FILE_PATTERN.test(hunk.filePath)) return false;
      if (q && !hunk.filePath.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [fallbackHunks, hideTestFiles, query]);

  const totals = useMemo(() => getDiffLineStat(filteredItems.map((item) => item.fileDiff)), [filteredItems]);
  const totalCount = allItems.length + fallbackHunks.length;

  if (totalCount === 0) {
    return <p data-slot="agent-inspector-empty">No changes</p>;
  }

  return (
    <div data-slot="agent-diff-list">
      <DiffPanelShell
        mode="embedded"
        header={
          <div data-slot="agent-diff-summary" className="flex min-w-0 flex-1 items-center justify-between gap-2">
            <span data-slot="agent-diff-summary-meta" className="flex items-center gap-2 text-xs">
              <span>
                {filteredItems.length + filteredFallbacks.length}{" "}
                {filteredItems.length + filteredFallbacks.length === 1 ? "file" : "files"}
              </span>
              {filteredItems.length > 0 ? (
                <DiffStatLabel layout="inline" additions={totals.additions} deletions={totals.deletions} />
              ) : null}
            </span>
            <div className="flex shrink-0 items-center gap-1">
              {hiddenTestCount > 0 ? (
                <Button
                  tone="quiet"
                  size="xs"
                  type="button"
                  aria-pressed={hideTestFiles}
                  onClick={() => setHideTestFiles((prev) => !prev)}
                >
                  {hideTestFiles ? `Show tests (${hiddenTestCount})` : "Hide tests"}
                </Button>
              ) : null}
              {filteredItems.length > 0 ? (
                <Button
                  tone="quiet"
                  size="xs"
                  type="button"
                  aria-pressed={split}
                  onClick={() => setSplit((prev) => !prev)}
                >
                  {split ? "Unified" : "Split"}
                </Button>
              ) : null}
            </div>
          </div>
        }
      >
        {totalCount >= 4 ? (
          <div className="border-b border-border/60 p-2">
            <Input
              aria-label="Filter changed files"
              placeholder="Filter files…"
              value={query}
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
          </div>
        ) : null}

        {filteredItems.length === 0 && filteredFallbacks.length === 0 ? (
          <p data-slot="agent-inspector-empty">No matching files</p>
        ) : (
          <div className="min-h-0 flex-1 overflow-auto">
            {filteredItems.length > 0 ? (
              <StyledDiffCodeView
                items={filteredItems}
                className="inspector-diff-code-view"
                options={{
                  diffStyle: split ? "split" : "unified",
                  diffIndicators: "bars",
                  overflow: "wrap",
                  stickyHeaders: true,
                }}
              />
            ) : null}

            {filteredFallbacks.map((hunk, idx) => (
              <section key={`${hunk.filePath}:${idx}`} data-slot="agent-diff-file">
                <div data-slot="agent-diff-file-head" className="flex items-center justify-between gap-2 px-2 py-1">
                  <span data-slot="agent-diff-path" title={hunk.filePath}>
                    {hunk.filePath}
                  </span>
                  <DiffFilePathCopyButton filePath={hunk.filePath} workspaceRoot={workspaceRoot} />
                </div>
                <pre data-slot="agent-worklog-output">{hunk.patch}</pre>
              </section>
            ))}
          </div>
        )}
      </DiffPanelShell>
    </div>
  );
});
