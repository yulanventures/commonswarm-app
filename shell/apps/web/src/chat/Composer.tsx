import { ArrowUpIcon, AtSignIcon, BookOpenIcon, CheckIcon, FileIcon, FolderOpenIcon, ImageIcon, Loader2Icon, PaperclipIcon, XIcon } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ClipboardEvent } from "react";
import {
  ComposerPromptEditorTiptap,
  type ComposerPromptEditorHandle,
  type ComposerPromptEditorProps,
  EMPTY_COMPOSER_CONTEXT_RECORDS,
  makeWorkspaceFileDropHandlers,
  splitTransferredFiles,
} from "../upstream-shims/channel-stock.js";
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
  AlertDialog,
  AlertDialogClose,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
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
import { applyMention, brainQueryAt, checkMentionPicks, draftMentionPicks, mentionMatches, mentionQueryAt, MENTION_MENU_LIMIT, type MentionCandidate } from "./mention-query.ts";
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
  readonly brainTopics?: readonly string[];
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
  brainTopics = [],
  agentStatusFor,
  attachmentsEnabled = false,
  attachmentsDisabledReason,
  attachableFiles = [],
  channels = [],
  compact = false,
  attemptFingerprint,
}: ComposerProps) {
  const editorRef = useRef<ComposerPromptEditorHandle>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const sendingRef = useRef(false);
  const pendingCommandIdRef = useRef<string | null>(null);
  const listId = useId();
  const [initial] = useState(() => draftStore?.readDraft(draftScope));
  const readInitialStaged = () => (draftStore ? draftStore.getStaged(draftScope) : (fallbackStagedDrafts.get(draftKey) ?? []));
  const [draft, setDraft] = useState(() => draftStore ? initial?.text ?? "" : fallbackDrafts.get(draftKey) ?? "");
  const picks = useRef<readonly MentionCandidate[]>(initial?.mentions ?? []);
  const [pendingAdd, setPendingAdd] = useState<{
    readonly id: string;
    readonly question: string;
    readonly start: number;
    readonly end: number;
  } | null>(null);
  const [adding, setAdding] = useState(false);
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const [staged, setStaged] = useState<readonly StagedChatAttachment[]>(readInitialStaged);
  const [selectedFileIds, setSelectedFileIds] = useState<readonly string[]>([]);
  const [caret, setCaret] = useState(() => draft.length);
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

  const attachableById = useMemo(
    () => new Map(attachableFiles.map((file) => [file.fileId.toLowerCase(), file])),
    [attachableFiles],
  );
  const channelById = useMemo(
    () => new Map(channels.map((channel) => [channel.channelId.toLowerCase(), channel])),
    [channels],
  );
  const selectedExistingFiles = selectedFileIds.flatMap((id) => {
    const file = attachableById.get(id);
    return file ? [file] : [];
  });

  const blank = isBlankWhitespace(draft);
  const canSend = (!blank || staged.length > 0 || selectedExistingFiles.length > 0) && !sending && !pendingAdd;

  const mention = people ? mentionQueryAt(draft, caret) : null;
  const brain = brainTopics.length ? brainQueryAt(draft, caret) : null;
  const query = brain && (!mention || brain.start > mention.start)
    ? { ...brain, kind: "brain" as const }
    : mention && { ...mention, kind: "mention" as const };
  const matches = !query || query.start === dismissedAt ? [] : query.kind === "brain"
    ? brainTopics.filter((topic) => topic.toLowerCase().startsWith(query.query.toLowerCase())).slice(0, MENTION_MENU_LIMIT)
        .map((name) => ({ id: name, name, kind: "brain" as const }))
    : mentionMatches(people ?? [], query.query);
  const menuOpen = focused && !pendingAdd && matches.length > 0;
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
    picks.current = draftMentionPicks(value, picks.current, people ?? []);
    setDraft(value);
    if (draftStore) draftStore.setDraft(draftScope, value, picks.current);
    else if (value) fallbackDrafts.set(draftKey, value);
    else fallbackDrafts.delete(draftKey);
  };

  const writeStaged = (next: readonly StagedChatAttachment[]) => {
    pendingCommandIdRef.current = null;
    setStaged(next);
    if (draftStore) draftStore.setStaged(draftScope, next);
    else if (next.length) fallbackStagedDrafts.set(draftKey, next);
    else fallbackStagedDrafts.delete(draftKey);
  };

  const addFiles = (files: readonly File[]) => {
    if (sendingRef.current || files.length === 0) return;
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
    if (sendingRef.current || !attachmentsEnabled) return;
    pendingCommandIdRef.current = null;
    const normalized = fileId.toLowerCase();
    if (selectedFileIds.includes(normalized)) {
      setSelectedFileIds(selectedFileIds.filter((id) => id !== normalized));
    } else if (staged.length + selectedExistingFiles.length >= CHAT_ATTACHMENT_MAX) {
      setFailed(`You can attach up to ${CHAT_ATTACHMENT_MAX} files to one message.`);
    } else {
      setSelectedFileIds([...selectedFileIds, normalized]);
      setFailed(null);
    }
  };

  const removeStaged = (id: string) => {
    if (sendingRef.current) return;
    writeStaged(staged.filter((item) => item.id !== id));
    if (failed) setFailed(null);
  };

  /** Set the text and put the caret somewhere in it, keeping focus in the field. */
  const place = (value: string, position: number) => {
    write(value);
    setCaret(position);
    requestAnimationFrame(() => editorRef.current?.focusAt(position));
  };

  const insertMention = (candidate: MentionCandidate, start: number, end: number) => {
    const next = applyMention(draft, end, start, candidate.name);
    if (!picks.current.some((row) => row.name === candidate.name)) picks.current = [...picks.current, candidate];
    place(next.text, next.caret);
  };

  const confirmAdd = async () => {
    if (!pendingAdd || adding) return;
    const admission = people?.find((person) => person.kind === "agent" && person.id === pendingAdd.id)?.admission;
    if (!admission || admission === "unavailable" || admission.question !== pendingAdd.question) {
      setPendingAdd(null);
      setFailed("Channel access changed. Pick the agent again.");
      return;
    }
    setAdding(true);
    try {
      const member = await admission.confirm(() => mounted.current);
      // A keyed composer unmounts on a channel, thread, workspace or account switch.
      if (mounted.current) insertMention(member, pendingAdd.start, pendingAdd.end);
    } catch (error) {
      if (mounted.current) setFailed(formatSendFailureMessage(error));
    } finally {
      if (mounted.current) {
        setAdding(false);
        setPendingAdd(null);
      }
    }
  };

  const pick = (candidate: (typeof matches)[number]) => {
    if (!query) return;
    if (candidate.kind === "brain") {
      const suffix = draft.slice(caret);
      const insert = `[[${candidate.name}]] `;
      const rest = query.kind === "brain" && query.wiki && suffix.startsWith("]]") ? suffix.slice(2) : suffix;
      place(draft.slice(0, query.start) + insert + rest, query.start + insert.length);
    } else if (candidate.admission) {
      if (candidate.admission === "unavailable") return;
      setPendingAdd({ id: candidate.id, question: candidate.admission.question, start: query.start, end: caret });
    } else {
      insertMention(candidate, query.start, caret);
    }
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
    if (!canSend || sendingRef.current) return;
    sendingRef.current = true;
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
      checkMentionPicks(draft, picks.current, people ?? []);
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
      sendingRef.current = false;
      setSending(false);
      setProgress(null);
      editorRef.current?.focus();
    }
  };

  const drop = makeWorkspaceFileDropHandlers({
    setDragActive: setDragOver,
    addFiles,
    addFolders: () => setFailed("Attach individual files."),
  });

  const onPaste: ComposerPromptEditorProps["onPaste"] = (event, readClipboard) => {
    const data = event.clipboardData;
    const { files, folders, unreadyImages } = splitTransferredFiles(data);
    if (files.length || folders.length || unreadyImages) {
      event.preventDefault();
      event.stopPropagation();
      if (folders.length) setFailed("Attach individual files.");
      else if (files.length) addFiles(files);
      else setFailed("Clipboard image unavailable.");
      return;
    }
    // ProseMirror parses HTML before invoking its paste handler. Forward only the plain-text flavor.
    const { text } = readClipboard(true);
    if (!text || data.types.includes("text/html")) {
      event.preventDefault();
      event.stopPropagation();
      if (!text) return;
      const plain = new DataTransfer();
      plain.setData("text/plain", text);
      event.target.dispatchEvent(new window.ClipboardEvent("paste", {
        clipboardData: plain, bubbles: true, cancelable: true,
      }));
    }
  };

  const onCommandKeyDown: ComposerPromptEditorProps["onCommandKeyDown"] = (key, event) => {
    if (event.isComposing || event.keyCode === 229) return false;
    if (menuOpen) {
      if (key === "ArrowDown" || key === "ArrowUp") {
        const step = key === "ArrowDown" ? 1 : -1;
        setActiveIndex((active + step + matches.length) % matches.length);
        return true;
      }
      if (key === "Enter" || (key === "Tab" && !event.shiftKey)) {
        pick(matches[active]!);
        return true;
      }
      if (key === "Escape") {
        setDismissedAt(query?.start ?? null);
        return true;
      }
    }
    if (key !== "Enter" || event.shiftKey || (coarsePointer() && !(event.metaKey || event.ctrlKey))) return false;
    void send();
    return true;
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
        onDragEnter={drop.onDragEnter}
        onDragOver={(event) => {
          drop.onDragOver(event);
          if (!attachmentsEnabled || sending) event.dataTransfer.dropEffect = "none";
        }}
        onDragLeave={drop.onDragLeave}
        onDropCapture={(event) => {
          drop.onDrop(event);
          if (event.defaultPrevented || event.dataTransfer.types.includes("text/html")) {
            event.preventDefault();
            event.stopPropagation();
          }
        }}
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
              editorRef.current?.focus();
            }}
          />
        ) : null}

        {menuOpen ? (
          <ul id={listId} role="listbox" aria-label={query?.kind === "brain" ? "Brain topics" : "People and agents"} data-slot="mention-menu">
            {matches.map((person, index) => {
              const admission = person.kind === "agent" ? person.admission : undefined;
              const agentStatus = person.kind === "agent" && person.owned && !admission ? (agentStatusFor?.(person.id) ?? null) : null;
              return (
                <li
                  key={`${person.kind}-${person.id}`}
                  id={`${listId}-${index}`}
                  role="option"
                  aria-selected={index === active}
                  aria-disabled={admission === "unavailable" || undefined}
                  data-active={index === active || undefined}
                  // Keep focus in the text area: pick on pointer down, before blur.
                  onPointerDown={(event) => {
                    event.preventDefault();
                    pick(person);
                  }}
                  onPointerEnter={() => setActiveIndex(index)}
                >
                  {person.kind === "brain" ? <BookOpenIcon className="size-4" aria-hidden="true" /> : (
                    <Avatar
                      id={person.id}
                      name={person.name}
                      size="xs"
                      shape={person.kind === "agent" ? "tile" : "round"}
                      status={agentStatus}
                      cutout="raised"
                    />
                  )}
                  <span className="min-w-0 flex-1 wrap-anywhere">
                    {person.name}
                    {person.kind === "agent" && person.hostLabel ? (
                      <span className="block text-xs text-ink-muted">{person.hostLabel}</span>
                    ) : null}
                  </span>
                  {admission ? (
                    <span className={cn("shrink-0 text-xs", admission === "unavailable" ? "text-ink-muted" : "text-accent-ink")}>
                      {admission === "unavailable" ? "Unavailable" : "Add and mention"}
                    </span>
                  ) : person.kind === "agent" ? (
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
                {[
                  ...selectedExistingFiles.map((file) => ({ id: file.fileId, file, existing: true as const })),
                  ...stagedFiles.map((file) => ({ id: file.id, file, existing: false as const })),
                ].map(({ id, file, existing }) => {
                  const scopeCh = existing && file.channelId ? channelById.get(file.channelId.toLowerCase()) : null;
                  return (
                    <div key={id} data-slot="composer-file-row" data-existing-file-id={existing ? id : undefined}>
                      <FileIcon className="size-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                      <span data-slot="composer-file-name">{file.name}</span>
                      {existing && <ScopeBadge
                        scope={file.scope}
                        channelSlug={file.channelSlug ?? scopeCh?.slug ?? null}
                        isPrivate={Boolean(scopeCh?.isPrivate)}
                      />}
                      <span data-slot="composer-file-size">{formatAttachmentBytes(file.sizeBytes)}</span>
                      <Button
                        tone="quiet"
                        size="xs"
                        iconOnly
                        disabled={sending}
                        aria-label={`Remove ${file.name}`}
                        onClick={() => existing ? toggleExistingFile(id) : removeStaged(id)}
                      >
                        <XIcon />
                      </Button>
                    </div>
                  );
                })}
              </div>
            ) : null}

            <div
              data-slot="composer-input"
              onFocus={() => setFocused(true)}
              onBlur={() => setFocused(false)}
            >
              <ComposerPromptEditorTiptap
                draftKey={draftKey}
                literalText
                value={draft}
                cursor={caret}
                disabled={sending}
                contextRecords={EMPTY_COMPOSER_CONTEXT_RECORDS}
                skills={[]}
                placeholder={label}
                ariaLabel={label}
                className="min-h-[1lh]"
                placeholderClassName="text-ink-muted"
                suggestionListId={menuOpen ? listId : undefined}
                activeSuggestionId={menuOpen ? `${listId}-${active}` : undefined}
                editorRef={editorRef}
                onPaste={onPaste}
                onCommandKeyDown={onCommandKeyDown}
                onChange={(value, at, _expanded, _suppressed, _contextIds, changed) => {
                  setCaret(at);
                  if (!changed || sendingRef.current) return;
                  write(value);
                  setActiveIndex(0);
                  if (dismissedAt !== null && mentionQueryAt(value, at)?.start !== dismissedAt &&
                      brainQueryAt(value, at)?.start !== dismissedAt) setDismissedAt(null);
                  if (failed) setFailed(null);
                }}
              />
            </div>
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
                          const selected = selectedFileIds.includes(file.fileId.toLowerCase());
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
                      const { start: at, end } = editorRef.current?.readSelectionRange() ?? { start: draft.length, end: draft.length };
                      const needsSpace = at > 0 && !/[\s([]/u.test(draft[at - 1] ?? " ");
                      const inserted = `${needsSpace ? " " : ""}@`;
                      setDismissedAt(null);
                      place(draft.slice(0, at) + inserted + draft.slice(end), at + inserted.length);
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

      {pendingAdd ? (
        <AlertDialog open onOpenChange={(open) => {
          if (!open && !adding) {
            setPendingAdd(null);
            editorRef.current?.focusAt(pendingAdd.end);
          }
        }}>
          <AlertDialogPopup>
            <AlertDialogHeader>
              <AlertDialogTitle>{pendingAdd.question}</AlertDialogTitle>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogClose render={<Button type="button" tone="secondary" size="sm" disabled={adding} />}>
                Cancel
              </AlertDialogClose>
              <Button type="button" tone="primary" size="sm" disabled={adding} onClick={() => void confirmAdd()}>
                Add and mention
              </Button>
            </AlertDialogFooter>
          </AlertDialogPopup>
        </AlertDialog>
      ) : null}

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
