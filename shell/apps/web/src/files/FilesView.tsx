import {
  DownloadIcon,
  EyeIcon,
  FileArchiveIcon,
  FileIcon,
  FileTextIcon,
  HashIcon,
  ImageIcon,
  InfoIcon,
  LockIcon,
  RefreshCwIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type MutableRefObject } from "react";
import {
  FILE_CONTENT_WARNING,
  type AgentSeatRecord,
  type ChannelRecord,
  type WorkspaceFileRecord,
  type WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  CHAT_ATTACHMENT_ACCEPT,
  canPreviewWorkspaceFile,
  fileActionErrorMessage,
  filterWorkspaceFiles,
  formatAttachmentBytes,
  formatWorkspaceFileAge,
  resolveWorkspaceFileUploader,
  sortWorkspaceFiles,
  truncateWorkspaceFileName,
  type AttachmentMediaResult,
  type WorkspaceFileRemoveResult,
  type WorkspaceFileScopeFilter,
  type WorkspaceFileUploadResult,
} from "../../../../packages/runtime/src/index.ts";
import { startDesktopAttachmentDownload, resolveAttachmentPreviewSrc, triggerAttachmentDownload } from "../chat/attachment-media.ts";
import { ImageLightbox } from "../chat/ImageLightbox.tsx";
import { ScopeBadge } from "../components/ScopeBadge.tsx";
import { Button, Input } from "../kit/index.ts";
import { copySanitizedDebugLog, recordRendererError } from "../lib/debug-log.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";

export type LoadWorkspaceFileBlob = (
  input: {
    readonly fileId: string;
    readonly versionN?: number | null;
    readonly sizeBytes?: number;
    readonly purpose?: "preview" | "download";
    readonly forceFresh?: boolean;
  },
  signal?: AbortSignal,
) => Promise<AttachmentMediaResult>;

export interface FilesViewProps {
  readonly files: readonly WorkspaceFileRecord[];
  readonly channels?: readonly ChannelRecord[];
  readonly members: readonly WorkspaceMemberRecord[];
  readonly agents: readonly AgentSeatRecord[];
  readonly onRefresh: () => Promise<void>;
  readonly onLoadFileBlob: LoadWorkspaceFileBlob;
  readonly onUploadFile?: (
    file: File,
    options?: { readonly onProgress?: (status: string) => void },
  ) => Promise<WorkspaceFileUploadResult>;
  readonly onRemoveFile?: (fileId: string) => Promise<WorkspaceFileRemoveResult>;
  /** Populated synchronously so the stage header's Upload button opens the file picker under user activation. */
  readonly uploadOpenerRef?: MutableRefObject<(() => void) | null>;
  /** Notifies the stage header when an upload is in progress so the header button can reflect busy state. */
  readonly onUploadingChange?: (uploading: boolean) => void;
}

const CLOCK_TICK_MS = 30_000;

function fileIconFor(file: WorkspaceFileRecord) {
  if (canPreviewWorkspaceFile(file)) {
    return <ImageIcon data-slot="file-glyph" aria-hidden="true" />;
  }
  const lowerType = file.contentType.toLowerCase();
  if (lowerType === "application/zip" || lowerType === "application/gzip" || lowerType === "application/x-gzip") {
    return <FileArchiveIcon data-slot="file-glyph" aria-hidden="true" />;
  }
  if (
    lowerType.startsWith("text/") ||
    lowerType === "application/pdf" ||
    lowerType === "application/json" ||
    lowerType === "application/yaml" ||
    lowerType === "application/x-yaml" ||
    lowerType.startsWith("application/vnd.openxmlformats-officedocument.")
  ) {
    return <FileTextIcon data-slot="file-glyph" aria-hidden="true" />;
  }
  return <FileIcon data-slot="file-glyph" aria-hidden="true" />;
}

interface PreviewState {
  readonly fileId: string;
  readonly versionN: number | null;
  readonly name: string;
  readonly url: string;
  readonly media: AttachmentMediaResult;
}

interface FileRowErrorState {
  readonly action: "download" | "preview" | "remove";
  readonly message: string;
  readonly retryable: boolean;
}

/**
 * Workspace files surface built on style.md tokens and kit primitives.
 *
 * Security invariants:
 * - Untrusted bytes are never executed or rendered inline as HTML/SVG.
 * - Inline preview (`ImageLightbox`) is strictly restricted to PNG, JPEG, GIF, and WebP <= 25 MiB.
 * - Downloads always mint a fresh same-origin `/storage/v1/` signed download path via `onLoadFileBlob`.
 * - Every filename and uploader label renders strictly as a React text node.
 */
export function FilesView({
  files,
  channels = [],
  members,
  agents,
  onRefresh,
  onLoadFileBlob,
  onUploadFile,
  onRemoveFile,
  uploadOpenerRef,
  onUploadingChange,
}: FilesViewProps) {
  const pageRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const keepButtonRef = useRef<HTMLButtonElement>(null);
  const removeTriggerRefs = useRef<Map<string, HTMLButtonElement>>(new Map());

  const previewAbortRef = useRef<AbortController | null>(null);
  const previewReqIdRef = useRef(0);
  const previewRevokeRef = useRef<(() => void) | null>(null);

  const [query, setQuery] = useState("");
  const [scopeFilter, setScopeFilter] = useState<WorkspaceFileScopeFilter>({ kind: "all" });
  const [refreshing, setRefreshing] = useState(false);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);
  const [downloadingIds, setDownloadingIds] = useState<ReadonlySet<string>>(() => new Set());
  const [previewingId, setPreviewingId] = useState<string | null>(null);
  const [preview, setPreview] = useState<PreviewState | null>(null);
  const [confirmingFileId, setConfirmingFileId] = useState<string | null>(null);
  const [removingFileId, setRemovingFileId] = useState<string | null>(null);
  const [rowErrors, setRowErrors] = useState<Readonly<Record<string, FileRowErrorState>>>({});
  const [copiedDebugKey, setCopiedDebugKey] = useState<string | null>(null);
  const copyDebugTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [, setClockTick] = useState(0);

  useEffect(() => {
    return () => {
      if (copyDebugTimerRef.current) clearTimeout(copyDebugTimerRef.current);
    };
  }, []);

  const handleCopyDebugLog = useCallback(async (key: string) => {
    const res = await copySanitizedDebugLog();
    if (!res.copied) return;
    setCopiedDebugKey(key);
    if (copyDebugTimerRef.current) clearTimeout(copyDebugTimerRef.current);
    copyDebugTimerRef.current = setTimeout(() => {
      setCopiedDebugKey((current) => (current === key ? null : current));
      copyDebugTimerRef.current = null;
    }, 2_000);
  }, []);

  const uploading = uploadStatus !== null;

  useEffect(() => {
    onUploadingChange?.(uploading);
    return () => {
      onUploadingChange?.(false);
    };
  }, [uploading, onUploadingChange]);

  useEffect(() => {
    const timer = window.setInterval(() => setClockTick((tick) => tick + 1), CLOCK_TICK_MS);
    return () => window.clearInterval(timer);
  }, []);

  const openFilePicker = useCallback(() => {
    if (!onUploadFile || uploadStatus !== null) return;
    fileInputRef.current?.click();
  }, [onUploadFile, uploadStatus]);

  useEffect(() => {
    if (!uploadOpenerRef) return;
    uploadOpenerRef.current = openFilePicker;
    return () => {
      if (uploadOpenerRef.current === openFilePicker) {
        uploadOpenerRef.current = null;
      }
    };
  }, [uploadOpenerRef, openFilePicker]);

  const closePreview = useCallback(() => {
    previewReqIdRef.current += 1;
    previewAbortRef.current?.abort();
    previewAbortRef.current = null;
    setPreviewingId(null);
    if (previewRevokeRef.current) {
      previewRevokeRef.current();
      previewRevokeRef.current = null;
    }
    setPreview(null);
  }, []);

  useEffect(() => {
    return () => {
      previewAbortRef.current?.abort();
      previewAbortRef.current = null;
      if (previewRevokeRef.current) {
        previewRevokeRef.current();
        previewRevokeRef.current = null;
      }
    };
  }, []);

  // If the file being confirmed disappears from the list, close confirmation cleanly.
  useEffect(() => {
    if (confirmingFileId && !files.some((file) => file.fileId === confirmingFileId)) {
      setConfirmingFileId(null);
    }
  }, [confirmingFileId, files]);

  // Move keyboard focus to the safe "Keep" button when inline removal confirmation opens.
  useEffect(() => {
    if (confirmingFileId) {
      keepButtonRef.current?.focus();
    }
  }, [confirmingFileId]);

  const channelById = useMemo(() => {
    const map = new Map<string, ChannelRecord>();
    for (const channel of channels) {
      map.set(channel.channelId.toLowerCase(), channel);
    }
    return map;
  }, [channels]);

  const channelScopeOptions = useMemo(() => {
    const seen = new Map<string, { readonly channelId: string; readonly slug: string; readonly isPrivate: boolean }>();
    for (const file of files) {
      if (file.scope !== "channel" || !file.channelId) continue;
      const key = file.channelId.toLowerCase();
      if (seen.has(key)) continue;
      const ch = channelById.get(key);
      seen.set(key, {
        channelId: key,
        slug: file.channelSlug ?? ch?.slug ?? "channel",
        isPrivate: Boolean(ch?.isPrivate),
      });
    }
    return [...seen.values()].sort((a, b) => a.slug.localeCompare(b.slug));
  }, [files, channelById]);

  // If the selected channel no longer has any files, return cleanly to All.
  const activeScopeFilter: WorkspaceFileScopeFilter =
    scopeFilter.kind === "channel" &&
    !channelScopeOptions.some((opt) => opt.channelId === scopeFilter.channelId.toLowerCase())
      ? { kind: "all" }
      : scopeFilter;

  const sortedFiles = useMemo(() => sortWorkspaceFiles(files), [files]);
  const visibleFiles = useMemo(
    () => filterWorkspaceFiles(sortedFiles, query, activeScopeFilter),
    [sortedFiles, query, activeScopeFilter],
  );
  const now = Date.now();

  const setRowError = useCallback((fileId: string, nextError: FileRowErrorState | null) => {
    setRowErrors((current) => {
      if (nextError === null) {
        if (!(fileId in current)) return current;
        const next = { ...current };
        delete next[fileId];
        return next;
      }
      return { ...current, [fileId]: nextError };
    });
  }, []);

  const handleRefresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    setBannerError(null);
    try {
      await onRefresh();
    } catch (error) {
      recordRendererError("storage", "refresh_files", error);
      setBannerError(fileActionErrorMessage(error, "refresh"));
    } finally {
      setRefreshing(false);
    }
  };

  const handleFileSelected = async (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0] ?? null;
    event.target.value = "";
    if (!selected || !onUploadFile || uploading) return;
    setBannerError(null);
    setUploadStatus(`Preparing ${selected.name}…`);
    try {
      const result = await onUploadFile(selected, {
        onProgress: (status) => setUploadStatus(status),
      });
      if (result.status === "refused") {
        setBannerError(result.message);
      }
    } catch (error) {
      recordRendererError("storage", "upload_storage", error);
      setBannerError(fileActionErrorMessage(error, "upload"));
    } finally {
      setUploadStatus(null);
    }
  };

  const handleDownload = async (file: WorkspaceFileRecord) => {
    if (downloadingIds.has(file.fileId)) return;
    setRowError(file.fileId, null);
    setDownloadingIds((current) => new Set(current).add(file.fileId));
    try {
      const desktop = startDesktopAttachmentDownload({
        fileId: file.fileId, versionN: file.currentVersion, filename: file.name,
      });
      if (desktop) {
        await desktop;
        return;
      }
      const media = await onLoadFileBlob({
        fileId: file.fileId,
        versionN: file.currentVersion ?? null,
        sizeBytes: file.sizeBytes,
        purpose: "download",
        forceFresh: true,
      });
      triggerAttachmentDownload(media, file.name);
    } catch (error) {
      const name = error instanceof Error ? error.name : "";
      if (name !== "StaleContextError" && name !== "AbortError") {
        recordRendererError("storage", "download_storage", error);
        setRowError(file.fileId, {
          action: "download",
          message: fileActionErrorMessage(error, "download"),
          retryable: true,
        });
      }
    } finally {
      setDownloadingIds((current) => {
        if (!current.has(file.fileId)) return current;
        const next = new Set(current);
        next.delete(file.fileId);
        return next;
      });
    }
  };

  const handlePreview = async (file: WorkspaceFileRecord) => {
    if (!canPreviewWorkspaceFile(file)) return;
    setRowError(file.fileId, null);
    previewAbortRef.current?.abort();
    const controller = new AbortController();
    previewAbortRef.current = controller;
    const reqId = ++previewReqIdRef.current;
    setPreviewingId(file.fileId);
    try {
      const media = await onLoadFileBlob(
        {
          fileId: file.fileId,
          versionN: file.currentVersion ?? null,
          sizeBytes: file.sizeBytes,
          purpose: "preview",
        },
        controller.signal,
      );
      if (controller.signal.aborted || reqId !== previewReqIdRef.current) return;
      const resolved = resolveAttachmentPreviewSrc(media);
      if (!resolved) {
        throw new Error("No preview media returned.");
      }
      if (previewRevokeRef.current) {
        previewRevokeRef.current();
      }
      previewRevokeRef.current = resolved.revoke;
      setPreview({ fileId: file.fileId, versionN: file.currentVersion ?? null, name: file.name, url: resolved.src, media });
    } catch (error) {
      if (controller.signal.aborted || reqId !== previewReqIdRef.current) return;
      const name = error instanceof Error ? error.name : "";
      if (name !== "StaleContextError" && name !== "AbortError") {
        recordRendererError("storage", "preview_storage", error);
        setRowError(file.fileId, {
          action: "preview",
          message: fileActionErrorMessage(error, "preview"),
          retryable: true,
        });
      }
    } finally {
      if (reqId === previewReqIdRef.current) {
        setPreviewingId(null);
      }
    }
  };

  const cancelConfirm = (fileId: string) => {
    if (removingFileId === fileId) return;
    setConfirmingFileId(null);
    requestAnimationFrame(() => removeTriggerRefs.current.get(fileId)?.focus());
  };

  const confirmRemove = async (file: WorkspaceFileRecord) => {
    if (!onRemoveFile || removingFileId !== null) return;
    setRemovingFileId(file.fileId);
    setRowError(file.fileId, null);
    try {
      const result = await onRemoveFile(file.fileId);
      if (result.status === "removed") {
        setConfirmingFileId(null);
        if (preview?.fileId === file.fileId) closePreview();
        requestAnimationFrame(() => pageRef.current?.focus());
      } else if (result.status === "refused") {
        setConfirmingFileId(null);
        setRowError(file.fileId, { action: "remove", message: result.message, retryable: false });
      } else {
        setConfirmingFileId(null);
      }
    } catch (error) {
      setConfirmingFileId(null);
      recordRendererError("storage", "remove_file", error);
      setRowError(file.fileId, {
        action: "remove",
        message: fileActionErrorMessage(error, "remove"),
        retryable: false,
      });
    } finally {
      setRemovingFileId(null);
    }
  };

  const hiddenPicker = onUploadFile ? (
    <input
      ref={fileInputRef}
      type="file"
      accept={CHAT_ATTACHMENT_ACCEPT}
      className="sr-only"
      aria-label="Choose a file to upload"
      tabIndex={-1}
      onChange={(event) => void handleFileSelected(event)}
    />
  ) : null;

  const feedbackStrip =
    uploadStatus || bannerError ? (
      <div
        role={bannerError ? "alert" : "status"}
        data-slot="files-feedback"
        data-kind={bannerError ? "error" : "progress"}
      >
        <span>{bannerError ?? uploadStatus}</span>
        {bannerError ? (
          <div data-slot="files-feedback-actions">
            <Button
              tone="quiet"
              size="xs"
              type="button"
              data-files-banner-copy-debug-log=""
              onClick={() => void handleCopyDebugLog("banner")}
            >
              {copiedDebugKey === "banner" ? "Copied" : "Copy debug log"}
            </Button>
            <Button
              tone="quiet"
              size="xs"
              iconOnly
              aria-label="Dismiss error"
              onClick={() => setBannerError(null)}
            >
              <XIcon className="size-3.5" aria-hidden="true" />
            </Button>
          </div>
        ) : null}
      </div>
    ) : null;

  if (files.length === 0) {
    return (
      <div ref={pageRef} tabIndex={-1} data-slot="files" className="outline-none">
        {hiddenPicker}
        {feedbackStrip ? <div data-slot="files-empty-feedback">{feedbackStrip}</div> : null}
        <StageNotice
          title="No files shared yet"
          action={
            onUploadFile && !uploadOpenerRef
              ? {
                  label: uploading ? "Uploading…" : "Upload file",
                  onSelect: openFilePicker,
                }
              : undefined
          }
        />
      </div>
    );
  }

  const isFiltered = Boolean(query.trim()) || activeScopeFilter.kind !== "all";
  const countLabel = isFiltered
    ? `${visibleFiles.length} of ${files.length}`
    : `${files.length} ${files.length === 1 ? "file" : "files"}`;

  return (
    <>
      <div ref={pageRef} tabIndex={-1} data-slot="files" className="outline-none">
        {hiddenPicker}
        <div data-slot="files-inner">
          <div data-slot="files-toolbar">
            <div data-slot="files-filter">
              <Input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Filter files…"
                aria-label="Filter files"
                data-files-filter=""
              />
            </div>
            <div data-slot="files-toolbar-meta">
              <span data-slot="files-count">{countLabel}</span>
              <Button
                tone="secondary"
                size="sm"
                disabled={refreshing}
                onClick={() => void handleRefresh()}
                data-files-refresh=""
              >
                <RefreshCwIcon className="size-3.5" aria-hidden="true" />
                {refreshing ? "Refreshing…" : "Refresh"}
              </Button>
            </div>
          </div>

          {channelScopeOptions.length > 0 ? (
            <div data-slot="scope-filter" role="group" aria-label="Filter by scope">
              <button
                type="button"
                data-slot="scope-filter-chip"
                data-scope-option="all"
                aria-pressed={activeScopeFilter.kind === "all"}
                onClick={() => setScopeFilter({ kind: "all" })}
              >
                All
              </button>
              <button
                type="button"
                data-slot="scope-filter-chip"
                data-scope-option="workspace"
                aria-pressed={activeScopeFilter.kind === "workspace"}
                onClick={() => setScopeFilter({ kind: "workspace" })}
              >
                Workspace
              </button>
              {channelScopeOptions.map((option) => {
                const selected =
                  activeScopeFilter.kind === "channel" &&
                  activeScopeFilter.channelId.toLowerCase() === option.channelId;
                const Glyph = option.isPrivate ? LockIcon : HashIcon;
                return (
                  <button
                    key={option.channelId}
                    type="button"
                    data-slot="scope-filter-chip"
                    data-scope-option={`channel:${option.slug}`}
                    aria-pressed={selected}
                    onClick={() => setScopeFilter({ kind: "channel", channelId: option.channelId })}
                  >
                    <Glyph data-slot="scope-badge-icon" aria-hidden="true" />
                    <span>{option.slug}</span>
                  </button>
                );
              })}
            </div>
          ) : null}

          {feedbackStrip}

          <p role="note" data-slot="files-warning">
            <InfoIcon data-slot="files-warning-icon" aria-hidden="true" />
            <span>{FILE_CONTENT_WARNING}</span>
          </p>

          {visibleFiles.length === 0 ? (
            <div data-slot="files-no-matches">
              <span>{query.trim() ? `No files match “${query.trim()}”.` : "No files in this scope."}</span>
              <Button
                tone="secondary"
                size="xs"
                onClick={() => {
                  setQuery("");
                  setScopeFilter({ kind: "all" });
                }}
              >
                Clear filter
              </Button>
            </div>
          ) : (
            <ul data-slot="file-rows" aria-label="Workspace files">
              {visibleFiles.map((file) => {
                const canPreview = canPreviewWorkspaceFile(file);
                const isDownloading = downloadingIds.has(file.fileId);
                const isPreviewing = previewingId === file.fileId;
                const isConfirming = confirmingFileId === file.fileId;
                const isRemoving = removingFileId === file.fileId;
                const uploader = resolveWorkspaceFileUploader(file, members, agents);
                const age = formatWorkspaceFileAge(file.uploadedAt, now);
                const rowError = rowErrors[file.fileId] ?? null;
                const displayName = truncateWorkspaceFileName(file.name, 64);
                const showVersion = typeof file.currentVersion === "number" && file.currentVersion > 1;
                const scopeChannel = file.channelId ? channelById.get(file.channelId.toLowerCase()) : null;

                return (
                  <li
                    key={file.fileId}
                    data-slot="file-row"
                    data-file-id={file.fileId}
                    data-file-scope={file.scope}
                    data-confirming={isConfirming ? "" : undefined}
                  >
                    <div data-slot="file-main">
                      {fileIconFor(file)}
                      <div data-slot="file-body">
                        <div data-slot="file-head">
                          <span data-slot="file-name" title={file.name}>
                            {displayName}
                          </span>
                          {showVersion ? (
                            <span data-slot="file-version" aria-label={`Version ${file.currentVersion}`}>
                              v{file.currentVersion}
                            </span>
                          ) : null}
                          <ScopeBadge
                            scope={file.scope}
                            channelSlug={file.channelSlug ?? scopeChannel?.slug ?? null}
                            isPrivate={Boolean(scopeChannel?.isPrivate)}
                          />
                        </div>
                        <div data-slot="file-meta">
                          <span data-slot="file-size">{formatAttachmentBytes(file.sizeBytes) || "0 B"}</span>
                          <span data-slot="file-sep" aria-hidden="true">·</span>
                          <span data-slot="file-mime">{file.contentType}</span>
                          {uploader ? (
                            <>
                              <span data-slot="file-sep" aria-hidden="true">·</span>
                              <span data-slot="file-uploader">{uploader}</span>
                            </>
                          ) : null}
                          {age.relative ? (
                            <>
                              <span data-slot="file-sep" aria-hidden="true">·</span>
                              <time dateTime={file.uploadedAt ?? undefined} title={age.absolute} data-slot="file-age">
                                {age.relative}
                              </time>
                            </>
                          ) : null}
                        </div>
                      </div>
                    </div>

                    <div data-slot="file-actions">
                      {canPreview ? (
                        <Button
                          tone="quiet"
                          size="xs"
                          iconOnly
                          disabled={isPreviewing || isRemoving}
                          aria-label={`Preview ${file.name}`}
                          data-file-preview=""
                          onClick={() => void handlePreview(file)}
                        >
                          <EyeIcon className="size-3.5" aria-hidden="true" />
                        </Button>
                      ) : null}
                      <Button
                        tone="secondary"
                        size="xs"
                        disabled={isDownloading || isRemoving}
                        aria-label={`Download ${file.name}`}
                        data-file-download=""
                        onClick={() => void handleDownload(file)}
                      >
                        <DownloadIcon className="size-3.5" aria-hidden="true" />
                        {isDownloading ? "Downloading…" : "Download"}
                      </Button>
                      {onRemoveFile ? (
                        <Button
                          ref={(node) => {
                            if (node) removeTriggerRefs.current.set(file.fileId, node);
                            else removeTriggerRefs.current.delete(file.fileId);
                          }}
                          tone="quiet"
                          size="xs"
                          iconOnly
                          disabled={isRemoving}
                          aria-label={`Remove ${file.name}`}
                          aria-expanded={isConfirming}
                          data-file-remove=""
                          onClick={() => {
                            setRowError(file.fileId, null);
                            setConfirmingFileId((current) => (current === file.fileId ? null : file.fileId));
                          }}
                        >
                          <Trash2Icon className="size-3.5" aria-hidden="true" />
                        </Button>
                      ) : null}
                    </div>

                    {isConfirming ? (
                      <div
                        data-slot="file-confirm"
                        role="group"
                        aria-label={`Confirm removing ${file.name}`}
                        onKeyDown={(event) => {
                          if (event.key === "Escape") {
                            event.preventDefault();
                            cancelConfirm(file.fileId);
                          }
                        }}
                      >
                        <span data-slot="file-confirm-text">
                          Remove {truncateWorkspaceFileName(file.name, 40)}? Restorable for 30 days.
                        </span>
                        <div data-slot="file-confirm-actions">
                          <Button
                            ref={keepButtonRef}
                            tone="secondary"
                            size="xs"
                            disabled={isRemoving}
                            onClick={() => cancelConfirm(file.fileId)}
                          >
                            Keep
                          </Button>
                          <Button
                            tone="danger"
                            size="xs"
                            disabled={isRemoving}
                            data-file-confirm-remove=""
                            onClick={() => void confirmRemove(file)}
                          >
                            {isRemoving ? "Removing…" : "Remove"}
                          </Button>
                        </div>
                      </div>
                    ) : null}

                    {rowError ? (
                      <div role="alert" data-slot="file-row-error" data-file-error-action={rowError.action}>
                        <span>{rowError.message}</span>
                        <div data-slot="file-row-error-actions">
                          {rowError.retryable ? (
                            <Button
                              tone="secondary"
                              size="xs"
                              type="button"
                              disabled={isDownloading || isPreviewing || isRemoving}
                              data-file-error-retry={file.fileId}
                              onClick={() => {
                                if (rowError.action === "preview") {
                                  void handlePreview(file);
                                } else {
                                  void handleDownload(file);
                                }
                              }}
                            >
                              Retry
                            </Button>
                          ) : null}
                          <Button
                            tone="quiet"
                            size="xs"
                            type="button"
                            data-file-error-copy-debug-log={file.fileId}
                            onClick={() => void handleCopyDebugLog(file.fileId)}
                          >
                            {copiedDebugKey === file.fileId ? "Copied" : "Copy debug log"}
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>

      {preview ? (
        <ImageLightbox
          images={[
            {
              id: preview.fileId,
              name: preview.name,
              src: preview.url,
              onDownload: () => {
                const desktop = startDesktopAttachmentDownload({
                  fileId: preview.fileId, versionN: preview.versionN, filename: preview.name,
                });
                if (desktop) void desktop.catch(() => {});
                else triggerAttachmentDownload(preview.media, preview.name);
              },
            },
          ]}
          initialIndex={0}
          onClose={closePreview}
        />
      ) : null}
    </>
  );
}
