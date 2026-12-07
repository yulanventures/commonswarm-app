import { useEffect, useMemo, useState } from "react";
import { type CodeViewDiffItem, parseDiffFromFile } from "@pierre/diffs";
import { FolderTreeIcon } from "lucide-react";
import type { OrchestrationV2ThreadProjection } from "../../../../../packages/upstream-orchestration/src/index.ts";
import { orderDiffFilesForReview } from "../../../../../packages/upstream-orchestration/src/client-runtime.ts";
import license from "./pierre-LICENSE.txt?url&no-inline";
import {
  Button,
  DiffFilePathCopyButton,
  DiffPanelLoadingState,
  DiffPanelShell,
  DiffStatLabel,
  FileExplorerPane,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  StyledDiffCodeView,
  getDiffLineStat,
  getRenderablePatch,
  useCodeViewFileReveal,
  useHideTestFiles,
} from "../../kit/index.ts";

export type ReadCheckpointDiff = NonNullable<
  ReturnType<typeof import("./use-bound-composer.ts").useBoundComposer>["actions"]
>["readDiff"];

const TEST_FILE_PATTERN = /(?:^|\/)(?:__tests__\/|tests?\/)|(?:\.(?:test|spec)\.[^./]+$)/i;

function isTestDiffPath(filePath: string): boolean {
  return TEST_FILE_PATTERN.test(filePath);
}

export default function ThreadChanges({
  projection,
  readDiff,
  initialOrdinal,
}: {
  initialOrdinal?: number;
  projection: OrchestrationV2ThreadProjection;
  readDiff: ReadCheckpointDiff;
}) {
  const ordinals = [
    ...new Set(
      projection.checkpoints.flatMap((cp) =>
        cp.appRunOrdinal && cp.status === "ready" ? [cp.appRunOrdinal] : [],
      ),
    ),
  ].sort((a, b) => b - a);
  const [selected, setSelected] = useState(initialOrdinal);
  const ordinal = selected && ordinals.includes(selected) ? selected : ordinals[0];
  const [response, setResponse] = useState<{
    ordinal: number;
    read: ReadCheckpointDiff;
    patches?: readonly string[];
    error?: string;
  }>();

  useEffect(() => {
    if (!ordinal) return;
    let active = true;
    void readDiff(ordinal - 1, ordinal).then(
      (result) => {
        if (active) {
          setResponse({
            ordinal,
            read: readDiff,
            patches: [result.diff, ...(result.repositories ?? []).map((repo) => repo.diff)],
          });
        }
      },
      () => {
        if (active) setResponse({ ordinal, read: readDiff, error: "Checkpoint diff is unavailable." });
      },
    );
    return () => {
      active = false;
    };
  }, [ordinal, readDiff]);

  const checkpoint = response?.ordinal === ordinal && response?.read === readDiff ? response : undefined;
  const [split, setSplit] = useState(false);
  const [hideTestFiles, setHideTestFiles] = useHideTestFiles();
  const [treeOpen, setTreeOpen] = useState(false);
  const reveal = useCodeViewFileReveal();

  const { allFiles, unavailable } = useMemo(() => {
    const items: CodeViewDiffItem[] = [];
    const unavailableList: string[] = [];
    if (ordinal) {
      for (const patch of checkpoint?.patches ?? []) {
        const rendered = getRenderablePatch(patch, `checkpoint:${ordinal}`);
        if (!rendered) continue;
        if (rendered.kind === "raw") {
          unavailableList.push("Checkpoint patch");
          continue;
        }
        for (const fileDiff of rendered.files) {
          items.push({ id: `${ordinal}/${items.length}`, type: "diff", fileDiff });
        }
      }
      const ordered = orderDiffFilesForReview(
        items.map((item) => ({
          path: item.fileDiff.name,
          additionLines: item.fileDiff.additionLines,
          deletionLines: item.fileDiff.deletionLines,
          item,
        })),
        (entry) => entry.path,
      ).map((entry) => entry.item);
      return { allFiles: ordered, unavailable: unavailableList };
    }

    for (const item of projection.turnItems) {
      if (item.type !== "file_change") continue;
      try {
        const rawPatch = item.diffStr
          ? item.diffStr.startsWith("@@")
            ? `--- a/${item.fileName}\n+++ b/${item.fileName}\n${item.diffStr}`
            : item.diffStr
          : undefined;
        const rendered = rawPatch ? getRenderablePatch(rawPatch, `turn-item:${item.id}`) : null;
        const metadata =
          rendered?.kind === "files"
            ? rendered.files
            : item.oldStr !== undefined || item.newStr !== undefined
              ? [
                  parseDiffFromFile(
                    { name: item.fileName, contents: item.oldStr ?? "" },
                    { name: item.fileName, contents: item.newStr ?? "" },
                  ),
                ]
              : [];
        if (!metadata.length) unavailableList.push(item.fileName);
        metadata.forEach((fileDiff, index) =>
          items.push({ id: `${item.id}/${index}`, type: "diff", fileDiff }),
        );
      } catch {
        unavailableList.push(item.fileName);
      }
    }
    const ordered = orderDiffFilesForReview(
      items.map((item) => ({
        path: item.fileDiff.name,
        additionLines: item.fileDiff.additionLines,
        deletionLines: item.fileDiff.deletionLines,
        item,
      })),
      (entry) => entry.path,
    ).map((entry) => entry.item);
    return { allFiles: ordered, unavailable: unavailableList };
  }, [projection.turnItems, ordinal, checkpoint]);

  const hiddenTestCount = useMemo(
    () => allFiles.filter((item) => isTestDiffPath(item.fileDiff.name)).length,
    [allFiles],
  );
  const files = useMemo(
    () => (hideTestFiles ? allFiles.filter((item) => !isTestDiffPath(item.fileDiff.name)) : allFiles),
    [allFiles, hideTestFiles],
  );
  const stats = useMemo(() => getDiffLineStat(files.map((item) => item.fileDiff)), [files]);
  const loadingCheckpoint = Boolean(ordinal && !checkpoint);
  const showFileTree = treeOpen && files.length >= 2;

  return (
    <DiffPanelShell
      mode="embedded"
      header={
        <div className="flex min-w-0 flex-1 items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            {files.length >= 2 ? (
              <Button
                iconOnly
                size="xs"
                tone="quiet"
                type="button"
                aria-label={showFileTree ? "Hide changed files" : "Show changed files"}
                aria-pressed={showFileTree}
                onClick={() => setTreeOpen((open) => !open)}
              >
                <FolderTreeIcon className="size-3.5" aria-hidden="true" />
              </Button>
            ) : null}
            <strong className="text-xs font-medium">Changes</strong>
            {files.length > 0 ? (
              <DiffStatLabel layout="inline" additions={stats.additions} deletions={stats.deletions} />
            ) : null}
            {ordinal ? (
              <Select
                value={String(ordinal)}
                onValueChange={(next) => {
                  if (typeof next === "string" && next.length > 0) {
                    setSelected(Number(next));
                  }
                }}
              >
                <SelectTrigger size="sm" aria-label="Checkpoint" className="w-auto min-w-24">
                  <SelectValue>{`Run #${ordinal}`}</SelectValue>
                </SelectTrigger>
                <SelectPopup>
                  {ordinals.map((n) => (
                    <SelectItem key={n} value={String(n)}>
                      Run #{n}
                    </SelectItem>
                  ))}
                </SelectPopup>
              </Select>
            ) : null}
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            {hiddenTestCount > 0 ? (
              <Button
                size="xs"
                tone="quiet"
                type="button"
                aria-pressed={hideTestFiles}
                onClick={() => setHideTestFiles((prev) => !prev)}
              >
                {hideTestFiles ? `Show tests (${hiddenTestCount})` : "Hide tests"}
              </Button>
            ) : null}
            {files.length > 0 ? (
              <Button
                size="xs"
                tone="quiet"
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
      <link rel="license" href={license} />
      {unavailable.map((path, i) => (
        <p key={i} className="px-3 py-1.5 text-xs text-muted-foreground">
          {path} · Patch unavailable
        </p>
      ))}
      {loadingCheckpoint ? (
        <DiffPanelLoadingState label="Loading checkpoint changes" />
      ) : files.length > 0 ? (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {showFileTree ? (
            <FileExplorerPane
              resizable
              storageKey="commonswarm.threadChangesTreeWidth"
              defaultWidth={210}
              minWidth={150}
              resizeLabel="Resize changed files list"
            >
              <ul className="flex flex-col gap-0.5 overflow-y-auto p-1.5 text-xs" aria-label="Changed files">
                {files.map((item) => (
                  <li key={item.id} className="flex items-center justify-between gap-1 rounded px-1.5 py-1 hover:bg-accent/50">
                    <button
                      type="button"
                      className="min-w-0 flex-1 truncate text-left font-mono text-[11px]"
                      title={item.fileDiff.name}
                      onClick={() => reveal.request(item.id)}
                    >
                      {item.fileDiff.name}
                    </button>
                    <DiffFilePathCopyButton filePath={item.fileDiff.name} workspaceRoot={undefined} />
                  </li>
                ))}
              </ul>
            </FileExplorerPane>
          ) : null}
          <div className="min-h-0 min-w-0 flex-1 overflow-auto">
            <StyledDiffCodeView
              viewerRef={reveal.attach}
              items={files}
              className="native-thread-changes"
              options={{
                diffStyle: split ? "split" : "unified",
                diffIndicators: "bars",
                overflow: "wrap",
                stickyHeaders: true,
                onPostRender: reveal.flush,
              }}
            />
          </div>
        </div>
      ) : !unavailable.length ? (
        <p className="p-3 text-xs text-muted-foreground">
          {checkpoint?.error ?? (hideTestFiles && allFiles.length > 0 ? "All changed files are hidden test files" : "No file changes")}
        </p>
      ) : null}
    </DiffPanelShell>
  );
}
