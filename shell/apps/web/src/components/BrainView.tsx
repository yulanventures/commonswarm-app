import {
  BookOpenIcon,
  HashIcon,
  LockIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent, type MutableRefObject } from "react";
import type {
  AgentSeatRecord,
  BrainMemoryRecord,
  BrainPageDetail,
  BrainTopicSummary,
  ChannelRecord,
  WorkspaceMemberRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  brainLinkTopicNamesForContext,
  canonicalBrainTopic,
  filterBrainMemories,
  filterBrainTopics,
  formatWorkspaceFileAge,
  resolveBrainLinkTarget,
  type WorkspaceFileScopeFilter,
} from "../../../../packages/runtime/src/index.ts";
import { Markdown } from "../chat/Markdown.tsx";
import {
  Button,
  DetailPane,
  Input,
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
  Textarea,
} from "../kit/index.ts";
import { StageNotice } from "../shell/AuthScreen.tsx";
import { ScopeBadge } from "./ScopeBadge.tsx";

const BRAIN_INSPECTOR_WIDTH_KEY = "commonswarm:shell:v1:brain-inspector-width";

export interface BrainTopicOpenTarget {
  readonly topic?: string;
  readonly fileId?: string | null;
  readonly channelId?: string | null;
}

export interface BrainTopicSaveInput {
  readonly fileId?: string | null;
  readonly topic: string;
  readonly title?: string;
  readonly body: string;
  readonly channelId?: string | null;
  readonly ifVersion?: number | null;
}

export interface BrainViewProps {
  readonly topics: readonly BrainTopicSummary[];
  readonly activePage: BrainPageDetail | null;
  readonly memories?: readonly BrainMemoryRecord[];
  readonly channels?: readonly ChannelRecord[];
  readonly members?: readonly WorkspaceMemberRecord[];
  readonly agents?: readonly AgentSeatRecord[];
  readonly onRefresh?: () => Promise<void>;
  readonly onOpenTopic: (target: BrainTopicOpenTarget) => Promise<BrainPageDetail | null | void>;
  readonly onPrefetchTopic?: (target: BrainTopicOpenTarget) => void;
  readonly onClosePage?: () => void;
  readonly onSaveTopic: (input: BrainTopicSaveInput) => Promise<BrainPageDetail | null | void>;
  /** Populated synchronously so the stage header's New page button opens the page editor. */
  readonly newPageOpenerRef?: MutableRefObject<(() => void) | null>;
}

function resolveAuthorNameFromMaps(
  kind: "user" | "agent" | null | undefined,
  id: string | null,
  memberNamesById: ReadonlyMap<string, string>,
  agentNamesById: ReadonlyMap<string, string>,
): string | null {
  if (!id) return null;
  const lower = id.toLowerCase();
  if (kind === "agent") {
    return agentNamesById.get(lower) ?? id;
  }
  if (kind === "user") {
    return memberNamesById.get(lower) ?? id;
  }
  return memberNamesById.get(lower) ?? agentNamesById.get(lower) ?? id;
}

/**
 * Merged Workspace + Channel Brain view built on style.md tokens and kit primitives.
 *
 * Shows Brain Wiki pages (`brain--<topic>.md`) with Workspace vs `#channel` provenance badges,
 * scope filtering, scoped markdown reading/editing, and optional structured memories strictly
 * when returned by the backend (`SWARM_BRAIN_MEMORY` posture preserved).
 */
export function BrainView({
  topics,
  activePage,
  memories = [],
  channels = [],
  members = [],
  agents = [],
  onRefresh,
  onOpenTopic,
  onPrefetchTopic,
  onClosePage,
  onSaveTopic,
  newPageOpenerRef,
}: BrainViewProps) {
  const [query, setQuery] = useState("");
  const [scopeFilter, setScopeFilter] = useState<WorkspaceFileScopeFilter>({ kind: "all" });
  const [refreshing, setRefreshing] = useState(false);
  const [openingId, setOpeningId] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const [editing, setEditing] = useState(false);
  const [editingExisting, setEditingExisting] = useState(false);
  const [editingFileId, setEditingFileId] = useState<string | null>(null);
  const [topicInput, setTopicInput] = useState("");
  const [bodyInput, setBodyInput] = useState("");
  const [scopeChannelId, setScopeChannelId] = useState<string>("");
  const [editingIfVersion, setEditingIfVersion] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const channelById = useMemo(() => {
    const map = new Map<string, ChannelRecord>();
    for (const channel of channels) {
      map.set(channel.channelId.toLowerCase(), channel);
    }
    return map;
  }, [channels]);

  const memberNamesById = useMemo(() => {
    const map = new Map<string, string>();
    for (const member of members) {
      map.set(member.userId.toLowerCase(), member.displayName);
    }
    return map;
  }, [members]);

  const agentNamesById = useMemo(() => {
    const map = new Map<string, string>();
    for (const agent of agents) {
      map.set(agent.principalId.toLowerCase(), agent.name);
    }
    return map;
  }, [agents]);

  const writableChannels = useMemo(
    () =>
      channels
        .filter((c) => !c.isGeneral && c.archivedAt === null)
        .slice()
        .sort((a, b) => a.slug.localeCompare(b.slug)),
    [channels],
  );

  const channelScopeOptions = useMemo(() => {
    const seen = new Map<string, { readonly channelId: string; readonly slug: string; readonly isPrivate: boolean }>();
    for (const topic of topics) {
      if (topic.scope !== "channel" || !topic.channelId) continue;
      const key = topic.channelId.toLowerCase();
      if (seen.has(key)) continue;
      const ch = channelById.get(key);
      seen.set(key, {
        channelId: key,
        slug: topic.channelSlug ?? ch?.slug ?? "channel",
        isPrivate: Boolean(ch?.isPrivate),
      });
    }
    for (const memory of memories) {
      if (memory.scope !== "channel" || !memory.channelId) continue;
      const key = memory.channelId.toLowerCase();
      if (seen.has(key)) continue;
      const ch = channelById.get(key);
      seen.set(key, {
        channelId: key,
        slug: memory.channelSlug ?? ch?.slug ?? "channel",
        isPrivate: Boolean(ch?.isPrivate),
      });
    }
    return [...seen.values()].sort((a, b) => a.slug.localeCompare(b.slug));
  }, [topics, memories, channelById]);

  const activeScopeFilter: WorkspaceFileScopeFilter =
    scopeFilter.kind === "channel" &&
    !channelScopeOptions.some((opt) => opt.channelId === scopeFilter.channelId.toLowerCase())
      ? { kind: "all" }
      : scopeFilter;

  const visibleTopics = useMemo(
    () => filterBrainTopics(topics, query, activeScopeFilter),
    [topics, query, activeScopeFilter],
  );
  const visibleMemories = useMemo(
    () => filterBrainMemories(memories, query, activeScopeFilter),
    [memories, query, activeScopeFilter],
  );

  const startNewPage = useCallback(() => {
    setFormError(null);
    setEditingExisting(false);
    setEditingFileId(null);
    setTopicInput("");
    setBodyInput("");
    setEditingIfVersion(null);
    setScopeChannelId(
      activeScopeFilter.kind === "channel"
        ? (writableChannels.find((c) => c.channelId.toLowerCase() === activeScopeFilter.channelId.toLowerCase())
            ?.channelId ?? "")
        : "",
    );
    setEditing(true);
  }, [activeScopeFilter, writableChannels]);

  useEffect(() => {
    if (!newPageOpenerRef) return;
    newPageOpenerRef.current = startNewPage;
    return () => {
      if (newPageOpenerRef.current === startNewPage) {
        newPageOpenerRef.current = null;
      }
    };
  }, [newPageOpenerRef, startNewPage]);

  const startEditCurrent = () => {
    if (!activePage) return;
    setFormError(null);
    setEditingExisting(true);
    setEditingFileId(activePage.fileId ?? null);
    setTopicInput(activePage.topic);
    setBodyInput(activePage.body);
    setScopeChannelId(activePage.channelId ?? "");
    setEditingIfVersion(activePage.currentVersion ?? null);
    setEditing(true);
  };

  const handleOpenTopic = useCallback(
    async (target: BrainTopicOpenTarget) => {
      const key = target.fileId ?? `${target.channelId ?? "workspace"}:${target.topic ?? ""}`;
      setOpeningId(key);
      setBannerError(null);
      setEditing(false);
      try {
        await onOpenTopic(target);
      } catch (error) {
        setBannerError(error instanceof Error ? error.message : "Could not open page.");
      } finally {
        setOpeningId((current) => (current === key ? null : current));
      }
    },
    [onOpenTopic],
  );

  const handleOpenMarkdownLink = useCallback(
    (clickedTopic: string) => {
      const contextChannelId = activePage?.channelId ?? null;
      const resolved = resolveBrainLinkTarget(clickedTopic, topics, contextChannelId);
      if (resolved) {
        void handleOpenTopic({
          ...(resolved.fileId ? { fileId: resolved.fileId } : {}),
          topic: resolved.topic,
          channelId: resolved.channelId,
        });
      } else {
        void handleOpenTopic({ topic: clickedTopic, channelId: contextChannelId });
      }
    },
    [activePage?.channelId, topics, handleOpenTopic],
  );

  const handleRefresh = async () => {
    if (!onRefresh || refreshing) return;
    setRefreshing(true);
    setBannerError(null);
    try {
      await onRefresh();
    } catch (error) {
      setBannerError(error instanceof Error ? error.message : "Could not refresh Brain.");
    } finally {
      setRefreshing(false);
    }
  };

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (saving) return;
    setFormError(null);
    let normalizedTopic: string;
    try {
      normalizedTopic = canonicalBrainTopic(topicInput);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : "Invalid topic slug.");
      return;
    }
    setSaving(true);
    try {
      await onSaveTopic({
        ...(editingExisting && editingFileId ? { fileId: editingFileId } : {}),
        topic: normalizedTopic,
        body: bodyInput,
        channelId: scopeChannelId || null,
        ...(editingExisting && editingIfVersion !== null ? { ifVersion: editingIfVersion } : {}),
      });
      setEditing(false);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : "Could not save page.");
    } finally {
      setSaving(false);
    }
  };

  const activePageChannel = activePage?.channelId ? channelById.get(activePage.channelId.toLowerCase()) ?? null : null;
  const activePageReadOnly = Boolean(activePageChannel?.archivedAt);
  const activeMarkdownContext = useMemo(
    () => ({ brainTopics: brainLinkTopicNamesForContext(topics, activePage?.channelId ?? null) }),
    [topics, activePage?.channelId],
  );

  const paneOpen = editing || activePage !== null;
  const now = Date.now();
  const isFiltered = Boolean(query.trim()) || activeScopeFilter.kind !== "all";
  const totalCount = topics.length + memories.length;
  const visibleCount = visibleTopics.length + visibleMemories.length;
  const countLabel = isFiltered
    ? `${visibleCount} of ${totalCount}`
    : `${topics.length} ${topics.length === 1 ? "page" : "pages"}`;

  if (topics.length === 0 && memories.length === 0 && !editing && !activePage) {
    return (
      <div data-slot="brain">
        <div data-slot="brain-list-pane">
          {bannerError ? (
            <div data-slot="brain-inner">
              <p role="alert" data-slot="brain-error">
                {bannerError}
              </p>
            </div>
          ) : null}
          <StageNotice
            title="No Brain pages yet"
            action={
              !newPageOpenerRef
                ? {
                    label: "New page",
                    onSelect: startNewPage,
                  }
                : undefined
            }
          />
        </div>
      </div>
    );
  }

  return (
    <div data-slot="brain" data-pane-open={paneOpen ? "" : undefined}>
      <div data-slot="brain-list-pane">
        <div data-slot="brain-inner">
          <div data-slot="brain-toolbar">
            <div data-slot="brain-filter">
              <Input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Filter Brain…"
                aria-label="Filter Brain"
                data-brain-filter=""
              />
            </div>
            <div data-slot="brain-toolbar-meta">
              <span data-slot="brain-count">{countLabel}</span>
              {onRefresh ? (
                <Button
                  tone="secondary"
                  size="sm"
                  disabled={refreshing}
                  onClick={() => void handleRefresh()}
                  data-brain-refresh=""
                >
                  <RefreshCwIcon className="size-3.5" aria-hidden="true" />
                  {refreshing ? "Refreshing…" : "Refresh"}
                </Button>
              ) : null}
              {!newPageOpenerRef ? (
                <Button tone="primary" size="sm" onClick={startNewPage} data-brain-new="">
                  <PlusIcon className="size-3.5" aria-hidden="true" />
                  New page
                </Button>
              ) : null}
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

          {bannerError ? (
            <p role="alert" data-slot="brain-error">
              {bannerError}
            </p>
          ) : null}

          {visibleTopics.length === 0 && visibleMemories.length === 0 ? (
            <div data-slot="brain-no-matches">
              <span>{query.trim() ? `No Brain pages match “${query.trim()}”.` : "No Brain pages in this scope."}</span>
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
            <>
              {visibleTopics.length > 0 ? (
                <ul data-slot="brain-rows" aria-label="Brain pages">
                  {visibleTopics.map((item) => {
                    const rowKey = item.fileId ?? `${item.channelId ?? "workspace"}:${item.topic}`;
                    const isSelected =
                      !editing &&
                      activePage !== null &&
                      (activePage.fileId && item.fileId
                        ? activePage.fileId.toLowerCase() === item.fileId.toLowerCase()
                        : activePage.topic === item.topic && activePage.channelId === item.channelId);
                    const ch = item.channelId ? channelById.get(item.channelId.toLowerCase()) ?? null : null;
                    const author = resolveAuthorNameFromMaps(item.updatedByKind, item.updatedBy, memberNamesById, agentNamesById);
                    const age = formatWorkspaceFileAge(item.updatedAt, now);
                    const showVersion = typeof item.currentVersion === "number" && item.currentVersion > 1;
                    const isOpening = openingId === rowKey;

                    const target: BrainTopicOpenTarget = {
                      ...(item.fileId ? { fileId: item.fileId } : {}),
                      topic: item.topic,
                      channelId: item.channelId,
                    };
                    return (
                      <li key={rowKey} data-slot="brain-row-item">
                        <button
                          type="button"
                          data-slot="brain-row"
                          data-topic={item.topic}
                          data-brain-scope={item.scope}
                          data-active={isSelected ? "" : undefined}
                          disabled={isOpening}
                          onPointerEnter={() => onPrefetchTopic?.(target)}
                          onFocus={() => onPrefetchTopic?.(target)}
                          onClick={() => void handleOpenTopic(target)}
                        >
                          <BookOpenIcon data-slot="brain-row-glyph" aria-hidden="true" />
                          <span data-slot="brain-row-body">
                            <span data-slot="brain-row-head">
                              <span data-slot="brain-row-title">{item.title}</span>
                              {showVersion ? (
                                <span data-slot="file-version">v{item.currentVersion}</span>
                              ) : null}
                              <ScopeBadge
                                scope={item.scope}
                                channelSlug={item.channelSlug ?? ch?.slug ?? null}
                                isPrivate={Boolean(ch?.isPrivate)}
                              />
                            </span>
                            <span data-slot="brain-row-meta">
                              <span data-slot="brain-row-slug">{item.topic}</span>
                              {author ? (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span>{author}</span>
                                </>
                              ) : null}
                              {age.relative ? (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span>{age.relative}</span>
                                </>
                              ) : null}
                            </span>
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              ) : null}

              {visibleMemories.length > 0 ? (
                <section data-slot="brain-memories" aria-label="Memories">
                  <h3 data-slot="brain-section-heading">Memories</h3>
                  <ul data-slot="brain-memory-rows">
                    {visibleMemories.map((memory) => {
                      const ch = memory.channelId ? channelById.get(memory.channelId.toLowerCase()) ?? null : null;
                      return (
                        <li
                          key={memory.memoryId}
                          data-slot="brain-memory-row"
                          data-memory-id={memory.memoryId}
                          data-memory-scope={memory.scope}
                        >
                          <div data-slot="brain-memory-head">
                            <span data-slot="brain-memory-subject">{memory.subject || memory.kind}</span>
                            <span data-slot="brain-memory-kind">{memory.kind}</span>
                            <ScopeBadge
                              scope={memory.scope}
                              channelSlug={memory.channelSlug ?? ch?.slug ?? null}
                              isPrivate={Boolean(ch?.isPrivate)}
                            />
                          </div>
                          <p data-slot="brain-memory-statement">{memory.statement}</p>
                        </li>
                      );
                    })}
                  </ul>
                </section>
              ) : null}
            </>
          )}
        </div>
      </div>

      {paneOpen ? (
        <DetailPane
          slot="brain-inspector"
          resizeSlot="brain-inspector-resize"
          storageKey={BRAIN_INSPECTOR_WIDTH_KEY}
          aria-label={editing ? "Brain editor" : (activePage?.title ?? "Brain page")}
          resizeLabel="Resize Brain panel"
          defaultWidth={460}
          minWidth={320}
          maxWidth={720}
          mobileMode="overlay"
        >
          {editing ? (
            <form data-slot="brain-editor" onSubmit={(event) => void handleSubmit(event)}>
              <div data-slot="brain-pane-header">
                <h3 data-slot="brain-pane-title">{editingExisting ? activePage?.title ?? topicInput : "New page"}</h3>
                <Button
                  tone="quiet"
                  size="xs"
                  iconOnly
                  aria-label="Close editor"
                  onClick={() => setEditing(false)}
                >
                  <XIcon className="size-3.5" aria-hidden="true" />
                </Button>
              </div>
              <div data-slot="brain-editor-fields">
                {editingExisting ? (
                  <div data-slot="brain-editor-scope-static">
                    <ScopeBadge
                      scope={scopeChannelId ? "channel" : "workspace"}
                      channelSlug={
                        scopeChannelId
                          ? (channelById.get(scopeChannelId.toLowerCase())?.slug ?? activePage?.channelSlug ?? null)
                          : null
                      }
                      isPrivate={Boolean(scopeChannelId && channelById.get(scopeChannelId.toLowerCase())?.isPrivate)}
                    />
                    <span data-slot="brain-row-slug">{topicInput}</span>
                  </div>
                ) : (
                  <>
                    <Select
                      value={scopeChannelId || "__workspace__"}
                      onValueChange={(next) => {
                        if (typeof next === "string") {
                          setScopeChannelId(next === "__workspace__" ? "" : next);
                        }
                      }}
                    >
                      <SelectTrigger size="sm" data-slot="brain-scope-select" aria-label="Page scope">
                        <SelectValue>
                          {scopeChannelId
                            ? `#${writableChannels.find((c) => c.channelId === scopeChannelId)?.slug ?? "channel"}`
                            : "Workspace"}
                        </SelectValue>
                      </SelectTrigger>
                      <SelectPopup>
                        <SelectItem value="__workspace__">Workspace</SelectItem>
                        {writableChannels.map((channel) => (
                          <SelectItem key={channel.channelId} value={channel.channelId}>
                            #{channel.slug}
                          </SelectItem>
                        ))}
                      </SelectPopup>
                    </Select>
                    <Input
                      value={topicInput}
                      onChange={(event) => setTopicInput(event.target.value)}
                      placeholder="topic-slug"
                      aria-label="Topic slug"
                      required
                      data-brain-topic-input=""
                    />
                  </>
                )}
                <Textarea
                  size="sm"
                  data-slot="brain-textarea"
                  rows={16}
                  value={bodyInput}
                  onChange={(event) => setBodyInput(event.target.value)}
                  placeholder="# Heading"
                  aria-label="Page content"
                  data-brain-body-input=""
                />
                {formError ? (
                  <p role="alert" data-slot="brain-error">
                    {formError}
                  </p>
                ) : null}
                <div data-slot="brain-editor-actions">
                  <Button type="submit" tone="primary" size="sm" disabled={saving} data-brain-save="">
                    {saving ? "Saving…" : "Save"}
                  </Button>
                  <Button type="button" tone="secondary" size="sm" disabled={saving} onClick={() => setEditing(false)}>
                    Cancel
                  </Button>
                </div>
              </div>
            </form>
          ) : activePage ? (
            <article data-slot="brain-page">
              <div data-slot="brain-pane-header">
                <div data-slot="brain-pane-title-group">
                  <h3 data-slot="brain-pane-title">{activePage.title}</h3>
                  <div data-slot="brain-pane-badges">
                    <ScopeBadge
                      scope={activePage.scope}
                      channelSlug={activePage.channelSlug ?? activePageChannel?.slug ?? null}
                      isPrivate={Boolean(activePageChannel?.isPrivate)}
                    />
                    {typeof activePage.currentVersion === "number" && activePage.currentVersion > 1 ? (
                      <span data-slot="file-version">v{activePage.currentVersion}</span>
                    ) : null}
                    {activePageReadOnly ? <span data-slot="brain-archived-badge">Archived</span> : null}
                  </div>
                </div>
                <div data-slot="brain-pane-actions">
                  <Button
                    tone="secondary"
                    size="xs"
                    disabled={activePageReadOnly}
                    aria-label="Edit page"
                    data-brain-edit=""
                    onClick={startEditCurrent}
                  >
                    <PencilIcon className="size-3.5" aria-hidden="true" />
                    Edit
                  </Button>
                  {onClosePage ? (
                    <Button
                      tone="quiet"
                      size="xs"
                      iconOnly
                      aria-label="Close page"
                      onClick={onClosePage}
                    >
                      <XIcon className="size-3.5" aria-hidden="true" />
                    </Button>
                  ) : null}
                </div>
              </div>
              <div data-slot="brain-page-meta">
                <span data-slot="brain-row-slug">{activePage.topic}</span>
                {activePage.updatedBy ? (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>{resolveAuthorNameFromMaps(activePage.updatedByKind, activePage.updatedBy, memberNamesById, agentNamesById)}</span>
                  </>
                ) : null}
                {activePage.updatedAt ? (
                  <>
                    <span aria-hidden="true">·</span>
                    <span>{formatWorkspaceFileAge(activePage.updatedAt, now).relative}</span>
                  </>
                ) : null}
              </div>
              <div data-slot="brain-page-body">
                <Markdown
                  text={activePage.body}
                  context={activeMarkdownContext}
                  onOpenTopic={handleOpenMarkdownLink}
                />
              </div>
            </article>
          ) : null}
        </DetailPane>
      ) : null}
    </div>
  );
}
