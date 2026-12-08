import {
  ChevronDownIcon,
  ShieldIcon,
  ImagePlusIcon,
  XIcon,
} from "lucide-react";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type DragEvent,
} from "react";
import { isBlankWhitespace } from "../../../../packages/contracts/src/index.ts";
import type {
  HostComposerStagedImage,
  HostDeviceDescriptor,
  HostProjectSummary,
  HostThreadSummary,
  ModelSelection,
  OwnerDmImageUploadResult,
  QueuedTurn,
  RunState,
  RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import {
  SharedTooltipProvider, TooltipProvider, isMacPlatform,
  Button, ComposerControl, ComposerControlIcon, ComposerSurface, Input,
  Menu, MenuPopup, MenuRadioGroup, MenuRadioItem, MenuSub, MenuSubPopup, MenuSubTrigger, MenuTrigger,
} from "../kit/index.ts";
import {
  buildNextModelSelection,
  buildProviderSwitcherCatalog,
  formatProviderDisplayName,
  sanitizeDisplayText,
  validateOwnerDmImageBytes,
  type InteractionMode,
} from "./model.ts";

import { ComposerPromptEditorTiptap } from "./native/ComposerPromptEditorTiptap.tsx";
import { ComposerPrimaryActions } from "./native/ComposerPrimaryActions.tsx";
import { ComposerVoiceButton } from "./ComposerVoiceButton.tsx";
import { resolveComposerDispatchMode } from "./native/composer-dispatch.ts";

export type StagedOwnerDmImage = HostComposerStagedImage;

export interface AgentComposerProps {
  /** Destination scope key (`inbox:...` or `host:...`); isolates drafts, staged images, and in-flight uploads per thread. */
  readonly destinationKey: string;
  readonly agentName: string;
  readonly runState: RunState;
  readonly isLive: boolean;
  readonly isOfflineBound: boolean;
  readonly attachmentsAvailable: boolean;
  readonly modelSelection: ModelSelection | null;
  readonly device: HostDeviceDescriptor | null;
  readonly projectCatalog?: Readonly<Record<string, readonly string[]>>;
  readonly hostThreads?: readonly HostThreadSummary[];
  readonly hostProjects?: readonly HostProjectSummary[];
  readonly queuedTurns: readonly QueuedTurn[];
  readonly draft?: string;
  readonly stagedImages?: readonly StagedOwnerDmImage[];
  readonly onDraftChange?: (destinationKey: string, text: string) => void;
  readonly onStageImage?: (destinationKey: string, image: StagedOwnerDmImage) => void;
  readonly onRemoveStagedImage?: (destinationKey: string, uploadId: string) => void;
  readonly onClearDraft?: (destinationKey: string) => void;
  readonly onSendTurn: (
    text: string,
    opts?: {
      readonly attachments?: readonly string[];
      readonly stagedImages?: readonly StagedOwnerDmImage[];
      readonly runtimeMode?: RuntimeMode;
    },
  ) => Promise<void>;
  readonly onSteerTurn: (text: string) => Promise<void>;
  readonly onInterruptTurn: () => Promise<void>;
  readonly onCancelQueuedTurn: (queueId: string) => Promise<void>;
  readonly onEditQueuedTurn?: ((queueId: string, text: string) => Promise<void>) | null;
  readonly onPromoteQueuedTurn?: ((queueId: string) => Promise<void>) | null;
  readonly activeRunId?: string | null;
  readonly hasActiveRun?: boolean;
  readonly onSwitchProvider: (selection: ModelSelection) => Promise<void>;
  readonly onUploadImage: (bytes: Uint8Array, fileName?: string) => Promise<OwnerDmImageUploadResult>;
}

const coarsePointer = () =>
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(pointer: coarse)").matches
    : false;

function formatBytesCompact(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function filesFromTransfer(dt: DataTransfer | null | undefined): File[] {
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

const modeLabels: Record<RuntimeMode, string> = {
  "approval-required": "Ask permission",
  "auto-accept-edits": "Accept edits",
  auto: "Auto",
  "full-access": "Full access",
};

function SettingMenu<T extends string>({ label, value, options, onSelect, formatOption }: {
  label: string;
  value: T;
  options: readonly T[];
  onSelect: (value: T) => void;
  formatOption?: (value: T) => string;
}) {
  if (options.length === 0) return null;
  const format = formatOption ?? ((option: T) => option);
  return (
    <MenuSub>
      <MenuSubTrigger>
        {label}
        <span className="ms-auto ps-4 text-muted-foreground">{format(value)}</span>
      </MenuSubTrigger>
      <MenuSubPopup>
        <MenuRadioGroup value={value} onValueChange={onSelect}>
          {options.map((option) => <MenuRadioItem closeOnClick key={option} value={option}>{format(option)}</MenuRadioItem>)}
        </MenuRadioGroup>
      </MenuSubPopup>
    </MenuSub>
  );
}

export function AgentComposer({
  destinationKey,
  agentName,
  runState,
  isLive,
  isOfflineBound,
  attachmentsAvailable,
  modelSelection,
  device,
  projectCatalog,
  hostThreads,
  hostProjects,
  queuedTurns,
  draft: controlledDraft,
  stagedImages: controlledStagedImages,
  onDraftChange,
  onStageImage,
  onRemoveStagedImage,
  onClearDraft,
  onSendTurn,
  onSteerTurn,
  onInterruptTurn,
  onCancelQueuedTurn,
  onEditQueuedTurn = null,
  onPromoteQueuedTurn = null,
  hasActiveRun = false,
  activeRunId = null,
  onSwitchProvider,
  onUploadImage,
}: AgentComposerProps) {
  const [uncontrolledDraft, setUncontrolledDraft] = useState("");
  const [sending, setSending] = useState(false);
  const [interrupting, setInterrupting] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [uploadingLabel, setUploadingLabel] = useState<string | null>(null);
  const [uncontrolledStagedImages, setUncontrolledStagedImages] = useState<readonly StagedOwnerDmImage[]>([]);
  const [cancellingQueueId, setCancellingQueueId] = useState<string | null>(null);
  const [editingQueueId, setEditingQueueId] = useState<string | null>(null);
  const [editingQueueText, setEditingQueueText] = useState("");
  const [savingQueueId, setSavingQueueId] = useState<string | null>(null);
  const [promotingQueueId, setPromotingQueueId] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const fieldRef = useRef<{ focus(): void }>(null);
  const dragDepthRef = useRef(0);
  const mountedRef = useRef(true);
  const activeDestKeyRef = useRef(destinationKey);
  activeDestKeyRef.current = destinationKey;

  const isControlledDraft = controlledDraft !== undefined;
  const isControlledImages = controlledStagedImages !== undefined;
  const draft = isControlledDraft ? controlledDraft : uncontrolledDraft;
  const stagedImages = isControlledImages ? controlledStagedImages : uncontrolledStagedImages;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Defense-in-depth reset if a caller changes `destinationKey` without remounting `AgentComposer`.
  useEffect(() => {
    setUncontrolledDraft("");
    setUncontrolledStagedImages([]);
    setUploadingLabel(null);
    setEditingQueueId(null);
    setEditingQueueText("");
    setSavingQueueId(null);
    setPromotingQueueId(null);
    setDragOver(false);
    setError(null);
    dragDepthRef.current = 0;
  }, [destinationKey]);

  const updateDraft = (targetDestKey: string, nextText: string) => {
    if (onDraftChange) {
      onDraftChange(targetDestKey, nextText);
    } else if (mountedRef.current && activeDestKeyRef.current === targetDestKey) {
      setUncontrolledDraft(nextText);
    }
  };

  const addStagedImage = (targetDestKey: string, image: StagedOwnerDmImage) => {
    if (onStageImage) {
      onStageImage(targetDestKey, image);
    } else if (mountedRef.current && activeDestKeyRef.current === targetDestKey) {
      setUncontrolledStagedImages((prev) => [...prev, image]);
    }
  };

  const removeStagedImage = (targetDestKey: string, uploadId: string) => {
    if (onRemoveStagedImage) {
      onRemoveStagedImage(targetDestKey, uploadId);
    } else if (mountedRef.current && activeDestKeyRef.current === targetDestKey) {
      setUncontrolledStagedImages((prev) => prev.filter((item) => item.uploadId !== uploadId));
    }
  };

  const clearDraftForDestination = (targetDestKey: string) => {
    if (onClearDraft) {
      onClearDraft(targetDestKey);
    } else if (mountedRef.current && activeDestKeyRef.current === targetDestKey) {
      setUncontrolledDraft("");
      setUncontrolledStagedImages([]);
    }
  };

  const catalog = useMemo(
    () => buildProviderSwitcherCatalog(modelSelection, device, { hostThreads, hostProjects, projectCatalog }),
    [modelSelection, device, hostThreads, hostProjects, projectCatalog],
  );
  const providerModels = catalog.modelsByProvider[catalog.activeProvider] ?? [];

  const modelLabel = catalog.activeModel && catalog.activeModel !== "default"
    ? catalog.activeModel : formatProviderDisplayName(catalog.activeProvider) || "Model";

  const isRunning = runState === "working";
  const blank = isBlankWhitespace(draft);
  const canSubmit = (!blank || stagedImages.length > 0) && !sending && uploadingLabel === null && (isLive || isOfflineBound);

  async function uploadFiles(files: readonly File[]) {
    if (files.length === 0) return;
    if (!attachmentsAvailable) {
      setError("Image attachments are unavailable on this thread.");
      return;
    }
    const uploadDestKey = activeDestKeyRef.current;
    if (!isLive) {
      setError("Host offline. Images require a live connection.");
      return;
    }
    setError(null);
    for (const file of files) {
      if (!mountedRef.current || activeDestKeyRef.current !== uploadDestKey) {
        return;
      }
      let bytes: Uint8Array;
      try {
        const buf = await file.arrayBuffer();
        bytes = new Uint8Array(buf);
      } catch {
        if (mountedRef.current && activeDestKeyRef.current === uploadDestKey) {
          setError(`Could not read ${file.name || "image"}.`);
        }
        continue;
      }

      const validation = validateOwnerDmImageBytes(bytes);
      if (!validation.ok) {
        if (mountedRef.current && activeDestKeyRef.current === uploadDestKey) {
          setError(validation.message);
        }
        continue;
      }

      if (mountedRef.current && activeDestKeyRef.current === uploadDestKey) {
        setUploadingLabel(`Uploading ${file.name || "image"}…`);
      }
      try {
        const uploaded = await onUploadImage(bytes, file.name || undefined);
        // Stage strictly under the origin destination key (never the newly switched thread).
        addStagedImage(uploadDestKey, {
          uploadId: uploaded.uploadId,
          name: file.name || `image.${uploaded.mime.split("/")[1] ?? "png"}`,
          mime: uploaded.mime,
          totalBytes: uploaded.totalBytes,
        });
      } catch (err) {
        if (mountedRef.current && activeDestKeyRef.current === uploadDestKey) {
          setError(err instanceof Error ? err.message : "Image upload failed.");
        }
      } finally {
        if (mountedRef.current && activeDestKeyRef.current === uploadDestKey) {
          setUploadingLabel(null);
        }
      }
    }
  }

  async function submitTurn(mode: "send" | "steer") {
    if (!canSubmit) return;
    const submitDestKey = activeDestKeyRef.current;
    const text = draft.trim();
    const attachmentIds = stagedImages.map((img) => img.uploadId);
    if (text.length === 0 && attachmentIds.length === 0) return;
    setSending(true);
    setError(null);
    try {
      if (mode === "steer" && isLive && isRunning && text.length > 0 && attachmentIds.length === 0) {
        await onSteerTurn(text);
      } else {
        await onSendTurn(text, {
          runtimeMode: catalog.activeRuntimeMode,
          ...(attachmentIds.length > 0
            ? { attachments: attachmentIds, stagedImages: [...stagedImages] }
            : {}),
        });
      }
      clearDraftForDestination(submitDestKey);
      if (mountedRef.current && activeDestKeyRef.current === submitDestKey) {
        fieldRef.current?.focus();
      }
    } catch (err) {
      if (mountedRef.current && activeDestKeyRef.current === submitDestKey) {
        setError(err instanceof Error ? err.message : "Could not send turn.");
      }
    } finally {
      if (mountedRef.current && activeDestKeyRef.current === submitDestKey) {
        setSending(false);
      }
    }
  }

  async function handleInterrupt() {
    if (!isLive || interrupting) return;
    setInterrupting(true);
    setError(null);
    try {
      await onInterruptTurn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not interrupt turn.");
    } finally {
      setInterrupting(false);
    }
  }

  async function handleCancelQueued(queueId: string) {
    if (!isLive || cancellingQueueId) return;
    setCancellingQueueId(queueId);
    setError(null);
    try {
      await onCancelQueuedTurn(queueId);
      if (editingQueueId === queueId) {
        setEditingQueueId(null);
        setEditingQueueText("");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cancel queued turn.");
    } finally {
      setCancellingQueueId(null);
    }
  }

  async function handleSaveEditedQueue(queueId: string) {
    if (!isLive || !onEditQueuedTurn || savingQueueId) return;
    const clean = editingQueueText.trim();
    if (!clean) return;
    setSavingQueueId(queueId);
    setError(null);
    try {
      await onEditQueuedTurn(queueId, clean);
      setEditingQueueId(null);
      setEditingQueueText("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not edit queued turn.");
    } finally {
      setSavingQueueId(null);
    }
  }

  async function handlePromoteQueued(queueId: string) {
    if (!isLive || !onPromoteQueuedTurn || !hasActiveRun || promotingQueueId) return;
    setPromotingQueueId(queueId);
    setError(null);
    try {
      await onPromoteQueuedTurn(queueId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not promote queued turn.");
    } finally {
      setPromotingQueueId(null);
    }
  }

  async function applyModelChange(patch: {
    readonly provider?: string;
    readonly model?: string;
    readonly reasoningEffort?: string;
    readonly runtimeMode?: RuntimeMode;
    readonly interactionMode?: InteractionMode;
  }) {
    if (!isLive || switching) return;
    const next = buildNextModelSelection(modelSelection, patch, catalog);
    if (!next.provider || !next.model) return;
    setSwitching(true);
    setError(null);
    try {
      await onSwitchProvider(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not switch model.");
    } finally {
      setSwitching(false);
    }
  }

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key !== "Enter") return false;
    if (event.metaKey || event.ctrlKey) {
      event.preventDefault();
      void submitTurn(isLive && isRunning && hasActiveRun && !stagedImages.length ? "steer" : "send");
      return true;
    }
    if (!event.shiftKey && !coarsePointer()) {
      event.preventDefault();
      void submitTurn("send");
      return true;
    }
    return false;
  };

  const onPaste = (event: ClipboardEvent<HTMLDivElement>) => {
    const files = filesFromTransfer(event.clipboardData);
    if (files.length === 0) return;
    event.preventDefault();
    void uploadFiles(files);
  };

  const onDragEnter = (event: DragEvent<HTMLDivElement>) => {
    if (!Array.from(event.dataTransfer?.types ?? []).includes("Files")) return;
    event.preventDefault();
    dragDepthRef.current += 1;
    setDragOver(true);
  };

  const onDragLeave = (event: DragEvent<HTMLDivElement>) => {
    if (!Array.from(event.dataTransfer?.types ?? []).includes("Files")) return;
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) setDragOver(false);
  };

  const onDragOver = (event: DragEvent<HTMLDivElement>) => {
    if (!Array.from(event.dataTransfer?.types ?? []).includes("Files")) return;
    event.preventDefault();
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    dragDepthRef.current = 0;
    setDragOver(false);
    const files = filesFromTransfer(event.dataTransfer);
    if (files.length === 0) return;
    event.preventDefault();
    void uploadFiles(files);
  };

  return (
    <div data-slot="agent-composer-wrap">
      {queuedTurns.length > 0 ? (
        <div data-slot="agent-queue-strip" aria-label="Queued turns">
          <div data-slot="agent-queue-head">
            <span>Queued</span>
            <span data-slot="agent-inspector-count">{queuedTurns.length}</span>
          </div>
          <ul data-slot="agent-queue-list">
            {queuedTurns.map((item) => {
              const isEditing = editingQueueId === item.queueId;
              const isBusy =
                cancellingQueueId === item.queueId ||
                savingQueueId === item.queueId ||
                promotingQueueId === item.queueId;
              return (
                <li key={item.queueId} data-slot="agent-queue-row" data-queue-id={item.queueId}>
                  {isEditing ? (
                    <form
                      data-slot="agent-queue-edit-form"
                      onSubmit={(event) => {
                        event.preventDefault();
                        void handleSaveEditedQueue(item.queueId);
                      }}
                    >
                      <Input
                        aria-label="Edit queued turn"
                        autoFocus
                        value={editingQueueText}
                        disabled={isBusy}
                        onChange={(event) => setEditingQueueText(event.currentTarget.value)}
                        onKeyDown={(event) => {
                          if (event.key === "Escape") {
                            setEditingQueueId(null);
                            setEditingQueueText("");
                          }
                        }}
                      />
                      <Button
                        tone="primary"
                        size="xs"
                        type="submit"
                        disabled={!isLive || isBusy || editingQueueText.trim().length === 0}
                        data-save-queue-edit={item.queueId}
                      >
                        Save
                      </Button>
                      <Button
                        tone="quiet"
                        size="xs"
                        type="button"
                        disabled={isBusy}
                        onClick={() => {
                          setEditingQueueId(null);
                          setEditingQueueText("");
                        }}
                      >
                        Cancel
                      </Button>
                    </form>
                  ) : (
                    <>
                      <span data-slot="agent-queue-text">{sanitizeDisplayText(item.text)}</span>
                      <div data-slot="agent-queue-actions">
                        {onEditQueuedTurn ? (
                          <Button
                            tone="quiet"
                            size="xs"
                            type="button"
                            disabled={!isLive || isBusy}
                            data-edit-queue={item.queueId}
                            onClick={() => {
                              setEditingQueueId(item.queueId);
                              setEditingQueueText(item.text);
                            }}
                          >
                            Edit
                          </Button>
                        ) : null}
                        {onPromoteQueuedTurn && isRunning && hasActiveRun ? (
                          <Button
                            tone="quiet"
                            size="xs"
                            type="button"
                            disabled={!isLive || isBusy}
                            data-promote-queue={item.queueId}
                            onClick={() => void handlePromoteQueued(item.queueId)}
                          >
                            Steer
                          </Button>
                        ) : null}
                        <Button
                          tone="quiet"
                          size="xs"
                          type="button"
                          disabled={!isLive || isBusy}
                          data-cancel-queue={item.queueId}
                          onClick={() => void handleCancelQueued(item.queueId)}
                        >
                          Cancel
                        </Button>
                      </div>
                    </>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      <ComposerSurface.Shell
        onDragEnter={onDragEnter}
        onDragLeave={onDragLeave}
        onDragOver={onDragOver}
        onDrop={onDrop}
      >
        <ComposerSurface.Host
          data-drag-over={dragOver ? "" : undefined}
          data-sending={sending ? "" : undefined}
          aria-busy={sending || undefined}
        >
          {sending ? <div data-slot="composer-progress-bar" aria-hidden="true" /> : null}
          <ComposerSurface.Main className="flex flex-col">
            {stagedImages.length > 0 ? (
            <div data-slot="agent-staged-images">
              {stagedImages.map((img) => (
                <span key={img.uploadId} data-slot="agent-staged-image-chip">
                  <span data-slot="agent-staged-image-name">{sanitizeDisplayText(img.name)}</span>
                  <span data-slot="agent-staged-image-size">{formatBytesCompact(img.totalBytes)}</span>
                  <button
                    type="button"
                    data-slot="agent-staged-image-remove"
                    aria-label={`Remove ${img.name}`}
                    disabled={sending}
                    onClick={() => removeStagedImage(destinationKey, img.uploadId)}
                  >
                    <XIcon className="size-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          ) : null}

          <ComposerPromptEditorTiptap
            editorRef={fieldRef}
            draftKey={destinationKey}
            ariaLabel={`Message ${agentName}`}
            placeholder={isOfflineBound ? `Queue message for ${agentName}` : `Message ${agentName}`}
            value={draft}
            disabled={sending}
            onChange={value => updateDraft(destinationKey, value)}
            onKeyDown={onKeyDown}
            onPaste={onPaste}
          />

          <div data-slot="agent-composer-bar">
            <div data-slot="agent-switcher-group" aria-label="Model and execution settings">
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif"
                multiple
                hidden
                onChange={(event) => {
                  const files = Array.from(event.currentTarget.files ?? []);
                  event.currentTarget.value = "";
                  void uploadFiles(files);
                }}
              />
              <Button
                tone="quiet"
                size="xs"
                iconOnly
                type="button"
                aria-label="Attach image"
                title={attachmentsAvailable ? "Attach image" : "Image attachments are unavailable on this thread"}
                disabled={!attachmentsAvailable || !isLive || uploadingLabel !== null || sending}
                data-agent-image-picker=""
                onClick={() => fileInputRef.current?.click()}
              >
                <ImagePlusIcon className="size-4" aria-hidden="true" />
              </Button>

              <Menu>
                <MenuTrigger
                  render={<ComposerControl size="xs" />}
                  aria-label="Model and execution settings"
                  disabled={!isLive || switching || !catalog.activeProvider}
                >
                  <span className="max-w-36 truncate">{modelLabel}</span>
                  <ComposerControlIcon icon={ChevronDownIcon} size="xs" />
                </MenuTrigger>
                <MenuPopup align="start" side="top">
                  <SettingMenu
                    label="Provider"
                    value={catalog.activeProvider}
                    options={catalog.providers}
                    formatOption={formatProviderDisplayName}
                    onSelect={(provider) => void applyModelChange({ provider })}
                  />
                  <SettingMenu
                    label="Model"
                    value={catalog.activeModel}
                    options={providerModels}
                    onSelect={(model) => void applyModelChange({ model })}
                  />
                  <SettingMenu
                    label="Reasoning"
                    value={catalog.activeReasoningEffort}
                    options={catalog.reasoningEfforts}
                    onSelect={(reasoningEffort) => void applyModelChange({ reasoningEffort })}
                  />
                  <SettingMenu
                    label="Interaction mode"
                    value={catalog.activeInteractionMode}
                    options={catalog.interactionModes}
                    onSelect={(interactionMode) => void applyModelChange({ interactionMode })}
                  />
                </MenuPopup>
              </Menu>
              <Menu>
                <MenuTrigger render={<ComposerControl size="xs" />} disabled={!isLive || switching || !catalog.activeProvider} aria-label={`Permissions: ${catalog.activeRuntimeMode}`}>
                  <ComposerControlIcon icon={ShieldIcon} size="xs" />
                  <span>{modeLabels[catalog.activeRuntimeMode]}</span>
                </MenuTrigger>
                <MenuPopup align="start" side="top" aria-label="Permissions">
                  <MenuRadioGroup value={catalog.activeRuntimeMode} onValueChange={(runtimeMode) => void applyModelChange({ runtimeMode })}>
                    {catalog.runtimeModes.map((mode) => <MenuRadioItem closeOnClick key={mode} value={mode}>{modeLabels[mode]}</MenuRadioItem>)}
                  </MenuRadioGroup>
                </MenuPopup>
              </Menu>
            </div>

            <div data-slot="agent-composer-actions">
              <ComposerVoiceButton
                scopeKey={destinationKey}
                disabled={sending || (!isLive && !isOfflineBound)}
                onAppendTranscript={(chunk) => {
                  const nextText = draft.trim().length > 0 ? `${draft.trimEnd()} ${chunk}` : chunk;
                  updateDraft(destinationKey, nextText);
                }}
              />
              <TooltipProvider>
                <SharedTooltipProvider>
                  <ComposerPrimaryActions
                    canOperateThread={(isLive || isOfflineBound) && !interrupting}
                    isRunning={isLive && isRunning}
                    canInterrupt={isLive && isRunning && hasActiveRun}
                    runId={activeRunId}
                    canSteer={hasActiveRun && stagedImages.length === 0}
                    hasSendableContent={!blank || stagedImages.length > 0}
                    isSendBusy={sending || uploadingLabel !== null}
                    offline={isOfflineBound}
                    onSubmitMessage={(event) => {
                      const mode = resolveComposerDispatchMode({
                        running: isLive && isRunning, activeTurnDefault: "queue",
                        canSteer: hasActiveRun && stagedImages.length === 0,
                        alternateModifier: isMacPlatform(navigator.platform) ? event.metaKey : event.ctrlKey,
                      });
                      void submitTurn(mode === "steer" ? "steer" : "send");
                    }}
                    onInterrupt={() => void handleInterrupt()}
                  />
                </SharedTooltipProvider>
              </TooltipProvider>
            </div>
          </div>
          </ComposerSurface.Main>
        </ComposerSurface.Host>
      </ComposerSurface.Shell>

      {uploadingLabel ? (
        <p role="status" data-slot="agent-composer-status">
          {uploadingLabel}
        </p>
      ) : null}
      {error ? (
        <p role="alert" data-slot="agent-request-error">
          {error}
        </p>
      ) : null}
    </div>
  );
}
