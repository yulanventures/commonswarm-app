import { ArrowUpIcon, AtSignIcon, CheckIcon, FileIcon, FolderOpenIcon, ImageIcon, Loader2Icon, PaperclipIcon, XIcon } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type ClipboardEvent, type DragEvent } from "react";
import {
  CHAT_ATTACHMENT_MAX,
  isBlankWhitespace,
  type ChannelRecord,
  type WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  CHAT_ATTACHMENT_ACCEPT,
  formatAttachmentBytes,
  isUncertainPostDeliveryError,
  prepareStagedAttachments,
  type AgentStatusIndicator,
  type ComposerDraftScope,
  type ComposerDraftStore,
  type StagedChatAttachment,
} from "../../../../packages/runtime/src/index.ts";
import { ScopeBadge } from "../components/ScopeBadge.tsx";
import {
  AgentStatusMark,
  Avatar,
  Button,
  ComposerSurface,
  Kbd,
  Popover,
  PopoverPopup,
  PopoverTrigger,
  Tooltip,
  TooltipPopup,
  TooltipTrigger,
  cn,
} from "../kit/index.ts";
import { copySanitizedDebugLog, recordRendererError } from "../lib/debug-log.ts";
import { ImageLightbox, type LightboxImageItem } from "./ImageLightbox.tsx";
import { applyMention, mentionMatches, mentionQueryAt, type MentionCandidate } from "./mention-query.ts";
import { formatSendFailureMessage } from "./send-error.ts";

export { formatSendFailureMessage } from "./send-error.ts";

export interface ComposerExistingAttachment {
  readonly fileId: string;
  readonly versionN: number;
  readonly name: string;
  readonly contentType: string;
  readonly sizeBytes: number;
  readonly channelId: string | null;
}

export interface ComposerSendOptions {
  /** Stable per-attempt idempotency key retained across uncertain-delivery retries until edited or accepted. */
  readonly commandId?: string;
  readonly attachments?: readonly StagedChatAttachment[];
  readonly existingAttachments?: readonly ComposerExistingAttachment[];
  readonly onProgress?: (status: string) => void;
}

export interface ComposerProps {
  /** Accessible name and placeholder, for example "Message #launch-plan". */
  readonly label: string;
  /** Fallback key when rendered without a `draftStore`. */
  readonly draftKey: string;
  /** Persistent per-account/workspace/surface draft store (text persisted; staged files memory-only). */
  readonly draftStore?: ComposerDraftStore;
  /** Explicit `(loginId, workspaceId, surfaceKey)` scope for `draftStore`. */
  readonly draftScope?: ComposerDraftScope | null;
  /** Rejects when the message was not sent; the text and staged files then stay in the field. */
  readonly onSend: (body: string, options?: ComposerSendOptions) => Promise<void>;
  /** Who can be mentioned here. Omitted where a message carries no mentions (a direct message). */
  readonly people?: readonly MentionCandidate[];
  /** Resolves live status for agent candidates in the @mention menu. */
  readonly agentStatusFor?: (principalId: string) => AgentStatusIndicator | null;
  /** True in unarchived open, private, and #general channels; false in DMs and archived channels. */
  readonly attachmentsEnabled?: boolean;
  /** Shown if the person drops or pastes files where attachments are not allowed. */
  readonly attachmentsDisabledReason?: string;
  /** Committed files eligible for attachment here (exact channel files + workspace base files). */
  readonly attachableFiles?: readonly WorkspaceFileRecord[];
  /** Channels lookup so ScopeBadge renders lock glyphs on private channels cleanly. */
  readonly channels?: readonly ChannelRecord[];
  /** Tighter chrome for the thread panel. */
  readonly compact?: boolean;
  /** Optional fingerprint of external send modifiers (e.g. thread broadcast toggle); resets idempotency key when changed. */
  readonly attemptFingerprint?: string;
}

const fallbackDrafts = new Map<string, string>();
const fallbackStagedDrafts = new Map<string, readonly StagedChatAttachment[]>();
const coarsePointer = () => typeof window !== "undefined" && window.matchMedia("(pointer: coarse)").matches;

function ComposerImageThumb({
  src,
  name,
  onExpand,
}: {
  readonly src: string | null;
  readonly name: string;
  readonly onExpand: () => void;
}) {
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [src]);

  if (!src || failed) {
    return (
      <span data-slot="composer-image-fallback" role="img" aria-label={name}>
        <ImageIcon className="size-4 text-ink-muted" aria-hidden="true" />
      </span>
    );
  }
  return (
    <button
      type="button"
      data-slot="composer-image-preview-btn"
      aria-label={`Preview ${name}`}
      onClick={onExpand}
    >
      <img
        src={src}
        alt={name}
        data-slot="composer-image-img"
        onError={() => setFailed(true)}
      />
    </button>
  );
}

function filesFromDataTransfer(dt: DataTransfer | null | undefined): File[] {
  if (!dt) return [];
  const out: File[] = [];
  if (dt.files && dt.files.length > 0) {
    for (let i = 0; i < dt.files.length; i += 1) {
      const f = dt.files.item(i);
      if (f) out.push(f);
    }
    return out;
  }
  if (dt.items && dt.items.length > 0) {
    for (let i = 0; i < dt.items.length; i += 1) {
      const item = dt.items[i];
      if (item && item.kind === "file") {
        const f = item.getAsFile();
        if (f) out.push(f);
      }
    }
  }
  return out;
}

function hasDraggedFiles(dt: DataTransfer | null | undefined): boolean {
  if (!dt) return false;
  return Array.from(dt.types ?? []).includes("Files");
}

/**
 * Message composer on the upstream composer surface with attachment strip
 * (thumbnails + file list, drag-and-drop, clipboard paste, and file picker).
 * Return sends, Shift+Return adds a line; on touch Return adds a line and the button sends.
 * Cmd or Ctrl+Return sends everywhere. While the mention list is open, Return picks from it.
 */
export function Composer({
  label,
  draftKey,
  draftStore,
  draftScope = null,
  onSend,
  people,
  agentStatusFor,
  attachmentsEnabled = false,
  attachmentsDisabledReason,
  attachableFiles = [],
  channels = [],
  compact = false,
  attemptFingerprint,
}: ComposerProps) {
  const fieldRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const dragDepthRef = useRef(0);
  const pendingCommandIdRef = useRef<string | null>(null);
  const listId = useId();
  const readInitialDraft = () => (draftStore ? draftStore.getDraft(draftScope) : (fallbackDrafts.get(draftKey) ?? ""));
  const readInitialStaged = () => (draftStore ? draftStore.getStaged(draftScope) : (fallbackStagedDrafts.get(draftKey) ?? []));
  const [draft, setDraft] = useState(readInitialDraft);
  const [staged, setStaged] = useState<readonly StagedChatAttachment[]>(readInitialStaged);
  const [selectedFileIds, setSelectedFileIds] = useState<readonly string[]>([]);
  const [caret, setCaret] = useState(() => readInitialDraft().length);
  /** The at sign whose list was closed with Escape; it stays closed until another is typed. */
  const [dismissedAt, setDismissedAt] = useState<number | null>(null);
  const [activeIndex, setActiveIndex] = useState(0);
  const [sending, setSending] = useState(false);
  const [progress, setProgress] = useState<string | null>(null);
  /** Why the last send or attachment staging did not go, or null. */
  const [failed, setFailed] = useState<string | null>(null);
  const [copiedDebugLog, setCopiedDebugLog] = useState(false);
  const copyDebugTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  /** The list belongs to typing: it is open only while the field has focus. */
  const [focused, setFocused] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [lightbox, setLightbox] = useState<{ readonly images: readonly LightboxImageItem[]; readonly index: number } | null>(null);

  const attachableById = useMemo(() => {
    const map = new Map<string, WorkspaceFileRecord>();
    for (const file of attachableFiles) {
      map.set(file.fileId.toLowerCase(), file);
    }
    return map;
  }, [attachableFiles]);

  const channelById = useMemo(() => {
    const map = new Map<string, ChannelRecord>();
    for (const ch of channels) {
      map.set(ch.channelId.toLowerCase(), ch);
    }
    return map;
  }, [channels]);

  const selectedExistingFiles = useMemo(
    () =>
      selectedFileIds
        .map((id) => attachableById.get(id.toLowerCase()) ?? null)
        .filter((file): file is WorkspaceFileRecord => file !== null),
    [selectedFileIds, attachableById],
  );

  const blank = isBlankWhitespace(draft);
  const canSend = (!blank || staged.length > 0 || selectedExistingFiles.length > 0) && !sending;

  const query = useMemo(() => (people ? mentionQueryAt(draft, caret) : null), [people, draft, caret]);
  const matches = useMemo(
    () => (people && query && query.start !== dismissedAt ? mentionMatches(people, query.query) : []),
    [people, query, dismissedAt],
  );
  // Without this a saved draft ending in "@bu" would greet the reader with an open list, and a
  // list would stay up after the reader had moved on to something else.
  const menuOpen = focused && matches.length > 0;
  const active = Math.min(activeIndex, Math.max(0, matches.length - 1));

  const stagedImages = useMemo(() => staged.filter((item) => item.isImage), [staged]);
  const stagedFiles = useMemo(() => staged.filter((item) => !item.isImage), [staged]);
  const stagedUrlsRef = useRef<Map<string, string>>(new Map());
  const [stagedUrls, setStagedUrls] = useState<ReadonlyMap<string, string>>(() => new Map());

  useEffect(() => {
    const activeIds = new Set(stagedImages.map((item) => item.id));
    let changed = false;
    for (const [id, url] of stagedUrlsRef.current.entries()) {
      if (!activeIds.has(id)) {
        URL.revokeObjectURL(url);
        stagedUrlsRef.current.delete(id);
        changed = true;
      }
    }
    for (const item of stagedImages) {
      if (!stagedUrlsRef.current.has(item.id)) {
        stagedUrlsRef.current.set(item.id, URL.createObjectURL(item.file));
        changed = true;
      }
    }
    if (changed) {
      setStagedUrls(new Map(stagedUrlsRef.current));
    }
  }, [stagedImages]);

  useEffect(() => {
    pendingCommandIdRef.current = null;
  }, [draftKey, draftScope?.loginId, draftScope?.workspaceId, draftScope?.surfaceKey, attemptFingerprint]);

  useEffect(() => {
    return () => {
      for (const url of stagedUrlsRef.current.values()) {
        URL.revokeObjectURL(url);
      }
      stagedUrlsRef.current.clear();
    };
  }, []);

  const write = (value: string) => {
    pendingCommandIdRef.current = null;
    setDraft(value);
    if (draftStore) {
      if (value) draftStore.setDraft(draftScope, value);
      else draftStore.clearDraft(draftScope);
    } else if (value) {
      fallbackDrafts.set(draftKey, value);
    } else {
      fallbackDrafts.delete(draftKey);
    }
  };

  const writeStaged = (next: readonly StagedChatAttachment[]) => {
    pendingCommandIdRef.current = null;
    setStaged(next);
    if (draftStore) {
      if (next.length > 0) draftStore.setStaged(draftScope, next);
      else draftStore.clearStaged(draftScope);
    } else if (next.length > 0) {
      fallbackStagedDrafts.set(draftKey, next);
    } else {
      fallbackStagedDrafts.delete(draftKey);
    }
  };

  const addFiles = (files: readonly File[]) => {
    if (files.length === 0) return;
    if (!attachmentsEnabled) {
      setFailed(attachmentsDisabledReason ?? "Attachments aren't available here.");
      return;
    }
    if (staged.length + selectedExistingFiles.length + files.length > CHAT_ATTACHMENT_MAX) {
      setFailed(`You can attach up to ${CHAT_ATTACHMENT_MAX} files to one message.`);
      return;
    }
    try {
      const prepared = prepareStagedAttachments(files, staged);
      writeStaged([...staged, ...prepared]);
      setFailed(null);
    } catch (error) {
      setFailed(error instanceof Error ? error.message : "Could not attach those files.");
    }
  };

  const toggleExistingFile = (fileId: string) => {
    if (sending || !attachmentsEnabled) return;
    pendingCommandIdRef.current = null;
    const normalized = fileId.toLowerCase();
    setSelectedFileIds((current) => {
      if (current.some((id) => id.toLowerCase() === normalized)) {
        return current.filter((id) => id.toLowerCase() !== normalized);
      }
      if (staged.length + current.length >= CHAT_ATTACHMENT_MAX) {
        setFailed(`You can attach up to ${CHAT_ATTACHMENT_MAX} files to one message.`);
        return current;
      }
      setFailed(null);
      return [...current, normalized];
    });
  };

  const removeStaged = (id: string) => {
    if (sending) return;
    writeStaged(staged.filter((item) => item.id !== id));
    if (failed) setFailed(null);
  };

  /** Set the text and put the caret somewhere in it, keeping focus in the field. */
  const place = (value: string, position: number) => {
    write(value);
    setCaret(position);
    requestAnimationFrame(() => {
      fieldRef.current?.focus();
      fieldRef.current?.setSelectionRange(position, position);
    });
  };

  const pick = (person: MentionCandidate) => {
    if (!query) return;
    const next = applyMention(draft, caret, query.start, person.name);
    place(next.text, next.caret);
    setActiveIndex(0);
    if (failed) setFailed(null);
  };

  const handleCopyDebugLog = async () => {
    const res = await copySanitizedDebugLog();
    if (!res.copied) return;
    setCopiedDebugLog(true);
    if (copyDebugTimerRef.current) clearTimeout(copyDebugTimerRef.current);
    copyDebugTimerRef.current = setTimeout(() => {
      setCopiedDebugLog(false);
      copyDebugTimerRef.current = null;
    }, 2_000);
  };

  useEffect(() => {
    return () => {
      if (copyDebugTimerRef.current) clearTimeout(copyDebugTimerRef.current);
    };
  }, []);

  const send = async () => {
    if (!canSend) return;
    setSending(true);
    setFailed(null);
    setCopiedDebugLog(false);
    const snapshot = staged;
    setProgress(
      snapshot.length === 1
        ? `Uploading ${snapshot[0]!.name}…`
        : snapshot.length > 1
          ? `Uploading 1 of ${snapshot.length}: ${snapshot[0]!.name}…`
          : "Sending…",
    );
    const existingSnapshot: ComposerExistingAttachment[] = selectedExistingFiles.map((file) => ({
      fileId: file.fileId,
      versionN: file.currentVersion ?? 1,
      name: file.name,
      contentType: file.contentType,
      sizeBytes: file.sizeBytes,
      channelId: file.channelId,
    }));
    const hasAttachments = snapshot.length > 0 || existingSnapshot.length > 0;
    const commandId = pendingCommandIdRef.current ?? globalThis.crypto.randomUUID();
    pendingCommandIdRef.current = commandId;
    try {
      await onSend(draft.trim(), {
        commandId,
        onProgress: (text) => setProgress(text),
        ...(hasAttachments
          ? {
              ...(snapshot.length > 0 ? { attachments: snapshot } : {}),
              ...(existingSnapshot.length > 0 ? { existingAttachments: existingSnapshot } : {}),
            }
          : {}),
      });
      pendingCommandIdRef.current = null;
      write("");
      writeStaged([]);
      setSelectedFileIds([]);
      setCaret(0);
      setDismissedAt(null);
    } catch (error) {
      // Keep the same commandId across uncertain-delivery retries (timeouts / network drops / 5xx)
      // so a manual retry replays the server receipt without duplicating or hitting
      // staged_attachment_not_pending. Reset on definitive refusals so a fresh attempt gets a new id.
      if (!isUncertainPostDeliveryError(error)) {
        pendingCommandIdRef.current = null;
      }
      // Not sent: text and staged attachments stay so nothing typed or staged is lost.
      // Record sanitized error metadata only (never draft text or attachment names/bytes).
      recordRendererError("chat", hasAttachments ? "send_signal_with_attachments" : "send_signal", error);
      setFailed(formatSendFailureMessage(error));
    } finally {
      setSending(false);
      setProgress(null);
      fieldRef.current?.focus();
    }
  };

  const onDragEnter = (event: DragEvent<HTMLFormElement>) => {
    if (!hasDraggedFiles(event.dataTransfer)) return;
    event.preventDefault();
    dragDepthRef.current += 1;
    setDragOver(true);
  };

  const onDragOver = (event: DragEvent<HTMLFormElement>) => {
    if (!hasDraggedFiles(event.dataTransfer)) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = attachmentsEnabled ? "copy" : "none";
    if (!dragOver) setDragOver(true);
  };

  const onDragLeave = (event: DragEvent<HTMLFormElement>) => {
    if (!hasDraggedFiles(event.dataTransfer)) return;
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragOver(false);
  };

  const onDrop = (event: DragEvent<HTMLFormElement>) => {
    dragDepthRef.current = 0;
    setDragOver(false);
    const files = filesFromDataTransfer(event.dataTransfer);
    if (files.length === 0) return;
    event.preventDefault();
    if (!sending) addFiles(files);
  };

  const onPaste = (event: ClipboardEvent<HTMLTextAreaElement>) => {
    const files = filesFromDataTransfer(event.clipboardData);
    if (files.length === 0) return;
    event.preventDefault();
    if (!sending) addFiles(files);
  };

  const openStagedLightbox = (clickedId: string) => {
    const gallery: LightboxImageItem[] = [];
    for (const item of stagedImages) {
      const src = stagedUrlsRef.current.get(item.id);
      if (src) gallery.push({ id: item.id, name: item.name, src });
    }
    if (gallery.length === 0) return;
    const index = Math.max(0, gallery.findIndex((item) => item.id === clickedId));
    setLightbox({ images: gallery, index });
  };

  return (
    <ComposerSurface.Shell data-compact={compact || undefined} className={cn("max-w-none", compact ? "px-3 pb-3" : "px-3 pb-4 md:px-pad-header")}>
      <form
        data-slot="composer"
        className="relative w-full max-w-[calc(var(--spacing-message-max)+48px)]"
        onDragEnter={onDragEnter}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
        onSubmit={(event) => {
          event.preventDefault();
          void send();
        }}
      >
        {attachmentsEnabled ? (
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept={CHAT_ATTACHMENT_ACCEPT}
            tabIndex={-1}
            aria-hidden="true"
            className="hidden"
            onChange={(event) => {
              const files = Array.from(event.currentTarget.files ?? []);
              event.currentTarget.value = "";
              if (!sending) addFiles(files);
              fieldRef.current?.focus();
            }}
          />
        ) : null}

        {menuOpen ? (
          <ul id={listId} role="listbox" aria-label="People and agents" data-slot="mention-menu">
            {matches.map((person, index) => {
              const agentStatus = person.kind === "agent" ? (agentStatusFor?.(person.id) ?? null) : null;
              return (
                <li
                  key={`${person.kind}-${person.id}`}
                  id={`${listId}-${index}`}
                  role="option"
                  aria-selected={index === active}
                  data-active={index === active || undefined}
                  // Keep focus in the text area: pick on pointer down, before blur.
                  onPointerDown={(event) => {
                    event.preventDefault();
                    pick(person);
                  }}
                  onPointerEnter={() => setActiveIndex(index)}
                >
                  <Avatar
                    id={person.id}
                    name={person.name}
                    size="xs"
                    shape={person.kind === "agent" ? "tile" : "round"}
                    status={agentStatus}
                    cutout="raised"
                  />
                  <span className="min-w-0 flex-1 truncate">{person.name}</span>
                  {person.kind === "agent" ? (
                    agentStatus?.inlineLabel ? (
                      <span data-slot="mention-status" data-tone={agentStatus.tone}>
                        <AgentStatusMark status={agentStatus} />
                        <span>{agentStatus.inlineLabel}</span>
                      </span>
                    ) : (
                      <span data-slot="mention-kind">agent</span>
                    )
                  ) : null}
                </li>
              );
            })}
          </ul>
        ) : null}

        <ComposerSurface.Host
          data-drag-over={dragOver && attachmentsEnabled ? "" : undefined}
          data-sending={sending ? "" : undefined}
          aria-busy={sending || undefined}
        >
          {sending ? <div data-slot="composer-progress-bar" aria-hidden="true" /> : null}
          <ComposerSurface.Main className="relative flex flex-col overflow-hidden">
            {stagedImages.length > 0 ? (
              <div data-slot="composer-media-row">
                {stagedImages.map((item) => (
                  <div key={item.id} data-slot="composer-image-tile">
                    <ComposerImageThumb
                      src={stagedUrls.get(item.id) ?? null}
                      name={item.name}
                      onExpand={() => openStagedLightbox(item.id)}
                    />
                    <button
                      type="button"
                      data-slot="composer-tile-remove"
                      disabled={sending}
                      aria-label={`Remove ${item.name}`}
                      onClick={() => removeStaged(item.id)}
                    >
                      <XIcon className="size-3" aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            ) : null}

            {stagedFiles.length > 0 || selectedExistingFiles.length > 0 ? (
              <div data-slot="composer-file-list">
                {selectedExistingFiles.map((file) => {
                  const scopeCh = file.channelId ? channelById.get(file.channelId.toLowerCase()) : null;
                  return (
                    <div key={file.fileId} data-slot="composer-file-row" data-existing-file-id={file.fileId}>
                      <FileIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                      <span data-slot="composer-file-name">{file.name}</span>
                      <ScopeBadge
                        scope={file.scope}
                        channelSlug={file.channelSlug ?? scopeCh?.slug ?? null}
                        isPrivate={Boolean(scopeCh?.isPrivate)}
                      />
                      <span data-slot="composer-file-size">{formatAttachmentBytes(file.sizeBytes)}</span>
                      <Button
                        tone="quiet"
                        size="xs"
                        iconOnly
                        disabled={sending}
                        aria-label={`Remove ${file.name}`}
                        onClick={() => toggleExistingFile(file.fileId)}
                      >
                        <XIcon />
                      </Button>
                    </div>
                  );
                })}
                {stagedFiles.map((item) => (
                  <div key={item.id} data-slot="composer-file-row">
                    <FileIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                    <span data-slot="composer-file-name">{item.name}</span>
                    <span data-slot="composer-file-size">{formatAttachmentBytes(item.sizeBytes)}</span>
                    <Button
                      tone="quiet"
                      size="xs"
                      iconOnly
                      disabled={sending}
                      aria-label={`Remove ${item.name}`}
                      onClick={() => removeStaged(item.id)}
                    >
                      <XIcon />
                    </Button>
                  </div>
                ))}
              </div>
            ) : null}

            <textarea
              ref={fieldRef}
              data-slot="composer-input"
              rows={1}
              readOnly={sending}
              aria-label={label}
              placeholder={label}
              role={people ? "combobox" : undefined}
              aria-autocomplete={people ? "list" : undefined}
              aria-expanded={people ? menuOpen : undefined}
              aria-controls={menuOpen ? listId : undefined}
              aria-activedescendant={menuOpen ? `${listId}-${active}` : undefined}
              value={draft}
              onPaste={onPaste}
              onChange={(event) => {
                const value = event.currentTarget.value;
                const at = event.currentTarget.selectionStart ?? value.length;
                write(value);
                setCaret(at);
                setActiveIndex(0);
                // A list closed with Escape stays closed only for that at sign. Once it is gone, or
                // another is being typed, the next one opens the list again.
                if (dismissedAt !== null && mentionQueryAt(value, at)?.start !== dismissedAt) setDismissedAt(null);
                if (failed) setFailed(null);
              }}
              onSelect={(event) => setCaret(event.currentTarget.selectionStart ?? 0)}
              onFocus={(event) => {
                setFocused(true);
                setCaret(event.currentTarget.selectionStart ?? event.currentTarget.value.length);
              }}
              onBlur={() => setFocused(false)}
              onKeyDown={(event) => {
                // An input method commits its text with Return; Safari reports that as keyCode 229.
                if (event.nativeEvent.isComposing || event.keyCode === 229) return;
                if (menuOpen) {
                  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
                    event.preventDefault();
                    const step = event.key === "ArrowDown" ? 1 : -1;
                    setActiveIndex((active + step + matches.length) % matches.length);
                    return;
                  }
                  // While the list is open Return picks. It never sends: a half-typed name would go out untagged.
                  if (event.key === "Enter" || event.key === "Tab") {
                    event.preventDefault();
                    pick(matches[active]!);
                    return;
                  }
                  if (event.key === "Escape") {
                    event.preventDefault();
                    setDismissedAt(query?.start ?? null);
                    return;
                  }
                }
                if (event.key !== "Enter" || event.shiftKey) return;
                // On touch keyboards Return is the only way to add a line; the button sends.
                if (coarsePointer() && !(event.metaKey || event.ctrlKey)) return;
                event.preventDefault();
                void send();
              }}
            />
            <div data-slot="composer-bar" className={cn("flex items-center justify-between gap-2 pr-1.5 pb-1.5", people || attachmentsEnabled ? "pl-1.5" : "pl-3.5")}>
              <div className="flex min-w-0 items-center gap-1">
                {attachmentsEnabled ? (
                  <Tooltip>
                    <TooltipTrigger
                      render={
                        <Button
                          tone="quiet"
                          size="xs"
                          iconOnly
                          disabled={sending}
                          aria-label="Attach files"
                          onPointerDown={(event) => event.preventDefault()}
                          onClick={() => fileInputRef.current?.click()}
                        />
                      }
                    >
                      <PaperclipIcon className="translate-y-px" />
                    </TooltipTrigger>
                    <TooltipPopup>Attach files</TooltipPopup>
                  </Tooltip>
                ) : null}
                {attachmentsEnabled && attachableFiles.length > 0 ? (
                  <Popover>
                    <PopoverTrigger
                      render={
                        <Button
                          tone="quiet"
                          size="xs"
                          iconOnly
                          disabled={sending}
                          aria-label="Attach existing file"
                          data-composer-attach-existing=""
                        />
                      }
                    >
                      <FolderOpenIcon className="size-3.5" aria-hidden="true" />
                    </PopoverTrigger>
                    <PopoverPopup side="top" align="start">
                      <ul data-slot="composer-existing-picker" aria-label="Attachable files">
                        {attachableFiles.map((file) => {
                          const selected = selectedFileIds.some(
                            (id) => id.toLowerCase() === file.fileId.toLowerCase(),
                          );
                          const scopeCh = file.channelId ? channelById.get(file.channelId.toLowerCase()) : null;
                          return (
                            <li key={file.fileId}>
                              <button
                                type="button"
                                data-slot="composer-existing-option"
                                data-file-id={file.fileId}
                                aria-pressed={selected}
                                onClick={() => toggleExistingFile(file.fileId)}
                              >
                                <span data-slot="composer-existing-name">{file.name}</span>
                                <ScopeBadge
                                  scope={file.scope}
                                  channelSlug={file.channelSlug ?? scopeCh?.slug ?? null}
                                  isPrivate={Boolean(scopeCh?.isPrivate)}
                                />
                                {selected ? <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" /> : null}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </PopoverPopup>
                  </Popover>
                ) : null}
                {people ? (
                  <Button
                    tone="quiet"
                    size="xs"
                    iconOnly
                    disabled={sending}
                    aria-label="Mention someone"
                    onClick={() => {
                      const at = fieldRef.current?.selectionStart ?? draft.length;
                      const needsSpace = at > 0 && !/[\s([]/u.test(draft[at - 1] ?? " ");
                      const inserted = `${needsSpace ? " " : ""}@`;
                      setDismissedAt(null);
                      place(draft.slice(0, at) + inserted + draft.slice(at), at + inserted.length);
                    }}
                  >
                    <AtSignIcon />
                  </Button>
                ) : null}
                {/* Status wraps cleanly: live sending/upload progress with spinner in muted ink, refusals in needs-you ink. */}
                {failed ? (
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5 py-0.5">
                    <span role="alert" data-slot="composer-status" className="min-w-0 text-needs-you-ink text-xs leading-snug">
                      {failed}
                    </span>
                    <Button
                      type="button"
                      tone="quiet"
                      size="xs"
                      data-composer-copy-debug-log=""
                      onClick={() => void handleCopyDebugLog()}
                    >
                      {copiedDebugLog ? "Copied" : "Copy debug log"}
                    </Button>
                  </div>
                ) : progress ? (
                  <span
                    role="status"
                    aria-live="polite"
                    data-slot="composer-status"
                    data-sending-status={sending ? "" : undefined}
                    className="inline-flex min-w-0 items-center gap-1.5 py-0.5 text-ink-muted text-xs leading-snug"
                  >
                    {sending ? <Loader2Icon className="size-3 shrink-0 animate-spin text-accent" aria-hidden="true" /> : null}
                    <span className="truncate">{progress}</span>
                  </span>
                ) : null}
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <Kbd data-composer-hint="">↵</Kbd>
                <Button
                  type="submit"
                  tone="primary"
                  size="sm"
                  iconOnly
                  data-composer-send=""
                  aria-label={sending ? (progress ?? "Sending…") : "Send"}
                  data-sending={sending ? "" : undefined}
                  disabled={!canSend}
                >
                  {sending ? <Loader2Icon className="animate-spin" aria-hidden="true" /> : <ArrowUpIcon />}
                </Button>
              </div>
            </div>
          </ComposerSurface.Main>
        </ComposerSurface.Host>
      </form>

      {lightbox ? (
        <ImageLightbox
          images={lightbox.images}
          initialIndex={lightbox.index}
          onClose={() => setLightbox(null)}
        />
      ) : null}
    </ComposerSurface.Shell>
  );
}
