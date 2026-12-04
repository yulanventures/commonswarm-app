import { ChevronDownIcon, ChevronRightIcon, FileDiffIcon } from "lucide-react";
import { memo, useMemo, useState } from "react";
import type { DiffHunk } from "../../../../packages/session-client/src/index.ts";
import { Button, Input } from "../kit/index.ts";
import { parseUnifiedDiffHunks, type ParsedDiffFile } from "./model.ts";

function DiffFileCard({
  file,
  open,
  onToggle,
}: {
  readonly file: ParsedDiffFile;
  readonly open: boolean;
  readonly onToggle: () => void;
}) {
  return (
    <section data-slot="agent-diff-file" data-open={open ? "" : undefined}>
      <button
        type="button"
        data-slot="agent-diff-file-head"
        aria-expanded={open}
        onClick={onToggle}
      >
        {open ? (
          <ChevronDownIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
        ) : (
          <ChevronRightIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
        )}
        <FileDiffIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
        <span data-slot="agent-diff-path" title={file.filePath}>
          {file.filePath}
        </span>
        <span data-slot="agent-diff-stats">
          {file.additions > 0 ? <span data-slot="agent-diff-added">+{file.additions}</span> : null}
          {file.deletions > 0 ? <span data-slot="agent-diff-removed">-{file.deletions}</span> : null}
        </span>
      </button>

      {open ? (
        <div data-slot="agent-diff-body" role="region" aria-label={`Diff for ${file.filePath}`}>
          <table data-slot="agent-diff-table">
            <tbody>
              {file.lines.map((line, idx) => (
                <tr key={idx} data-slot="agent-diff-row" data-diff-kind={line.kind}>
                  <td data-slot="agent-diff-ln" aria-hidden="true">
                    {line.oldLine ?? ""}
                  </td>
                  <td data-slot="agent-diff-ln" aria-hidden="true">
                    {line.newLine ?? ""}
                  </td>
                  <td data-slot="agent-diff-sign" aria-hidden="true">
                    {line.prefix}
                  </td>
                  <td data-slot="agent-diff-code">
                    <code>{line.text}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {file.truncatedCount > 0 ? (
            <div data-slot="agent-diff-truncated">+{file.truncatedCount} more lines</div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

export interface DiffViewerProps {
  readonly diffHunks: readonly DiffHunk[];
}

/**
 * Pure-TS unified diff hunk renderer styled on `style.md` tokens.
 * Zero WASM, zero external diff dependency, zero HTML injection.
 */
export const DiffViewer = memo(function DiffViewer({ diffHunks }: DiffViewerProps) {
  const files = useMemo(() => parseUnifiedDiffHunks(diffHunks), [diffHunks]);
  const [query, setQuery] = useState("");
  const [overrideOpen, setOverrideOpen] = useState<Readonly<Record<string, boolean>>>({});

  const totals = useMemo(() => {
    let additions = 0;
    let deletions = 0;
    for (const file of files) {
      additions += file.additions;
      deletions += file.deletions;
    }
    return { additions, deletions };
  }, [files]);

  const filteredFiles = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return files;
    return files.filter((file) => file.filePath.toLowerCase().includes(q));
  }, [files, query]);

  if (files.length === 0) {
    return <p data-slot="agent-inspector-empty">No changes</p>;
  }

  const isFileOpen = (filePath: string, index: number) =>
    filePath in overrideOpen ? Boolean(overrideOpen[filePath]) : index < 3;

  const allExpanded = filteredFiles.every((file, idx) => isFileOpen(file.filePath, idx));

  const toggleAll = () => {
    const nextState = !allExpanded;
    const next: Record<string, boolean> = {};
    for (const file of filteredFiles) {
      next[file.filePath] = nextState;
    }
    setOverrideOpen(next);
  };

  return (
    <div data-slot="agent-diff-list">
      <div data-slot="agent-diff-summary">
        <span data-slot="agent-diff-summary-meta">
          <span>
            {files.length} {files.length === 1 ? "file" : "files"}
          </span>
          <span data-slot="agent-diff-stats">
            {totals.additions > 0 ? <span data-slot="agent-diff-added">+{totals.additions}</span> : null}
            {totals.deletions > 0 ? <span data-slot="agent-diff-removed">-{totals.deletions}</span> : null}
          </span>
        </span>
        {filteredFiles.length > 1 ? (
          <Button tone="quiet" size="xs" type="button" onClick={toggleAll}>
            {allExpanded ? "Collapse all" : "Expand all"}
          </Button>
        ) : null}
      </div>

      {files.length >= 4 ? (
        <Input
          aria-label="Filter changed files"
          placeholder="Filter files…"
          value={query}
          onChange={(event) => setQuery(event.currentTarget.value)}
        />
      ) : null}

      {filteredFiles.length === 0 ? (
        <p data-slot="agent-inspector-empty">No matching files</p>
      ) : (
        filteredFiles.map((file, idx) => (
          <DiffFileCard
            key={file.filePath}
            file={file}
            open={isFileOpen(file.filePath, idx)}
            onToggle={() =>
              setOverrideOpen((prev) => ({
                ...prev,
                [file.filePath]: !isFileOpen(file.filePath, idx),
              }))
            }
          />
        ))
      )}
    </div>
  );
});
