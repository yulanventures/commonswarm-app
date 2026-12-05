import { useEffect, useMemo, useState } from "react";
import { type CodeViewDiffItem, parseDiffFromFile, parsePatchFiles } from "@pierre/diffs";
import type { OrchestrationV2ThreadProjection } from "../../../../../packages/upstream-orchestration/src/index.ts";
import license from "./pierre-LICENSE.txt?url&no-inline";
import { DiffPanelShell } from "./DiffPanelShell.tsx";
import { StyledDiffCodeView } from "./StyledDiffCodeView.tsx";

export type ReadCheckpointDiff = NonNullable<
  ReturnType<typeof import("./use-bound-composer.ts").useBoundComposer>["actions"]
>["readDiff"];

export default function ThreadChanges(
  { projection, readDiff, initialOrdinal }: {
    initialOrdinal?: number;
    projection: OrchestrationV2ThreadProjection;
    readDiff: ReadCheckpointDiff;
  },
) {
  const ordinals = [
    ...new Set(
      projection.checkpoints.flatMap((cp) =>
        cp.appRunOrdinal && cp.status === "ready" ? [cp.appRunOrdinal] : []
      ),
    ),
  ].sort((a, b) => b - a);
  const [selected, setSelected] = useState(initialOrdinal);
  const ordinal = selected && ordinals.includes(selected) ? selected : ordinals[0];
  const [response, setResponse] = useState<
    { ordinal: number; read: ReadCheckpointDiff; patches?: readonly string[]; error?: string }
  >();
  useEffect(() => {
    if (!ordinal) return;
    let active = true;
    void readDiff(ordinal - 1, ordinal).then((result) => {
      if (active) {
        setResponse({
          ordinal,
          read: readDiff,
          patches: [result.diff, ...(result.repositories ?? []).map((repo) => repo.diff)],
        });
      }
    }, () => {
      if (active) setResponse({ ordinal, read: readDiff, error: "Checkpoint diff is unavailable." });
    });
    return () => {
      active = false;
    };
  }, [ordinal, readDiff]);
  const checkpoint = response?.ordinal === ordinal && response?.read === readDiff ? response : undefined;
  const [split, setSplit] = useState(false);
  const { files, unavailable } = useMemo(() => {
    const files: CodeViewDiffItem[] = [];
    const unavailable: string[] = [];
    if (ordinal) {
      for (const patch of checkpoint?.patches ?? []) {
        try {
          for (const block of parsePatchFiles(patch)) {
            for (const fileDiff of block.files) {
              files.push({ id: ordinal + "/" + files.length, type: "diff", fileDiff });
            }
          }
        } catch {
          unavailable.push("Checkpoint patch");
        }
      }
      return { files, unavailable };
    }
    for (const item of projection.turnItems) {
      if (item.type !== "file_change") continue;
      try {
        const metadata = item.diffStr
          ? parsePatchFiles(
            item.diffStr.startsWith("@@")
              ? `--- a/${item.fileName}\n+++ b/${item.fileName}\n${item.diffStr}`
              : item.diffStr,
          ).flatMap((patch) => patch.files)
          : item.oldStr !== undefined || item.newStr !== undefined
          ? [parseDiffFromFile(
            { name: item.fileName, contents: item.oldStr ?? "" },
            { name: item.fileName, contents: item.newStr ?? "" },
          )]
          : [];
        if (!metadata.length) unavailable.push(item.fileName);
        metadata.forEach((fileDiff, index) =>
          files.push({ id: item.id + "/" + index, type: "diff", fileDiff })
        );
      } catch {
        unavailable.push(item.fileName);
      }
    }
    return { files, unavailable };
  }, [projection.turnItems, ordinal, checkpoint]);
  return (
    <DiffPanelShell
      header={
        <>
          <strong>Changes</strong>
          {ordinal && (
            <select
              aria-label="Checkpoint"
              value={ordinal}
              onChange={(event) => setSelected(Number(event.target.value))}
            >
              {ordinals.map((n) => <option key={n} value={n}>Run #{n}</option>)}
            </select>
          )}
          {files.length > 0 && (
            <button
              type="button"
              aria-pressed={split}
              onClick={() => setSplit(!split)}
            >
              Split view
            </button>
          )}
        </>
      }
    >
      <link rel="license" href={license} />
      {unavailable.map((path, i) => <p key={i}>{path} · Patch unavailable</p>)}
      {files.length
        ? (
          <StyledDiffCodeView
            items={files}
            className="native-thread-changes"
            options={{
              diffStyle: split ? "split" : "unified",
              diffIndicators: "bars",
              overflow: "wrap",
              stickyHeaders: true,
            }}
          />
        )
        : !unavailable.length && (
          <p className="p-3">
            {checkpoint?.error ?? (ordinal && !checkpoint ? "Loading checkpoint…" : "No file changes")}
          </p>
        )}
    </DiffPanelShell>
  );
}
