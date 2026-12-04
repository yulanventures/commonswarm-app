/**
 * Destination-scoped composer draft & staged-image state machine shared by Web/Desktop
 * (`<AgentThreadView>` / `<AgentComposer>`) and Mobile (`<MobileAgentThreadView>`).
 *
 * Security & correctness invariants:
 * - Every draft text and staged image list is strictly keyed by the exact resolved send
 *   destination (`inbox:<binding|conversation|principal>` or `host:<device>:<threadId>`).
 * - Switching threads in the 1:many host switcher (inbox <-> sibling/worktree/fork/launched
 *   thread) immediately switches the active destination key so an unsent draft or staged
 *   image from one thread can NEVER be submitted to a newly selected thread.
 * - Prototype-safe (`Object.prototype.hasOwnProperty.call`) and delimiter-safe
 *   (`encodeURIComponent`), with zero `node:*` or DOM dependencies.
 */

export interface HostComposerStagedImage {
  readonly uploadId: string;
  readonly name: string;
  readonly mime: string;
  readonly totalBytes: number;
}

export interface HostComposerDraftEntry<TImage extends HostComposerStagedImage = HostComposerStagedImage> {
  readonly text: string;
  readonly stagedImages: readonly TImage[];
}

export type HostComposerDraftMap<TImage extends HostComposerStagedImage = HostComposerStagedImage> =
  Readonly<Record<string, HostComposerDraftEntry<TImage>>>;

export interface ResolveAgentComposerDestinationKeyInput {
  readonly bindingId?: string | null;
  readonly conversationId?: string | null;
  readonly principalId?: string | null;
  readonly deviceId?: string | null;
  readonly inboxThreadId?: string | null;
  readonly selectedHostThreadId?: string | null;
}

export interface PreparedScopedComposerSubmission {
  readonly destinationKey: string;
  readonly text: string;
  readonly attachmentIds: readonly string[];
}

export interface HostThreadNavigationToken {
  readonly storeRef: unknown;
  readonly hostShellStoreRef: unknown;
  readonly destinationKey: string;
  readonly selectionGen: number;
  readonly hostSelectionGen?: number;
}

/**
 * Guard automatic post-await thread navigation (after `forkThread`, `archiveThread`, or
 * `launchThread`) against late ACKs overriding a newer explicit thread switch, store/account
 * swap, or component unmount.
 */
export function canCommitPostActionNavigation(
  captured: HostThreadNavigationToken,
  current: HostThreadNavigationToken & { readonly mounted: boolean },
): boolean {
  if (!current.mounted) return false;
  if (captured.storeRef !== current.storeRef) return false;
  if (captured.hostShellStoreRef !== current.hostShellStoreRef) return false;
  if (captured.destinationKey !== current.destinationKey) return false;
  if (captured.selectionGen !== current.selectionGen) return false;
  if (
    captured.hostSelectionGen !== undefined &&
    current.hostSelectionGen !== undefined &&
    captured.hostSelectionGen !== current.hostSelectionGen
  ) {
    return false;
  }
  return true;
}

const EMPTY_IMAGES: readonly never[] = Object.freeze([]);
const EMPTY_ENTRY: HostComposerDraftEntry<never> = Object.freeze({
  text: "",
  stagedImages: EMPTY_IMAGES,
});

function hasOwn(record: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(record, key);
}

/**
 * Compute an unambiguous, delimiter-safe composer destination key.
 *
 * - Returns `host:<deviceId>:<selectedHostThreadId>` whenever an external host thread
 *   (distinct from `inboxThreadId`) is selected.
 * - Returns `inbox:<bindingId|conversationId|principalId>` for the bound seat inbox
 *   (or async fallback conversation), remaining stable as `inboxThreadId` hydrates from
 *   `null` on initial snapshot delivery.
 */
export function resolveAgentComposerDestinationKey(
  input: ResolveAgentComposerDestinationKeyInput,
): string {
  const selected =
    typeof input.selectedHostThreadId === "string" && input.selectedHostThreadId.length > 0
      ? input.selectedHostThreadId
      : null;
  const inbox =
    typeof input.inboxThreadId === "string" && input.inboxThreadId.length > 0
      ? input.inboxThreadId
      : null;

  if (selected !== null && selected !== inbox) {
    const dev =
      typeof input.deviceId === "string" && input.deviceId.length > 0
        ? input.deviceId.toLowerCase()
        : "device";
    return `host:${encodeURIComponent(dev)}:${encodeURIComponent(selected)}`;
  }

  const baseId =
    (typeof input.bindingId === "string" && input.bindingId.length > 0
      ? `binding:${input.bindingId.toLowerCase()}`
      : null) ??
    (typeof input.conversationId === "string" && input.conversationId.length > 0
      ? `conversation:${input.conversationId}`
      : null) ??
    (typeof input.principalId === "string" && input.principalId.length > 0
      ? `principal:${input.principalId.toLowerCase()}`
      : null) ??
    "default";

  return `inbox:${encodeURIComponent(baseId)}`;
}

export function createEmptyHostComposerDraftMap<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(): HostComposerDraftMap<TImage> {
  return Object.freeze(Object.create(null) as Record<string, HostComposerDraftEntry<TImage>>);
}

export function getScopedComposerDraft<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
): HostComposerDraftEntry<TImage> {
  if (!destinationKey || !hasOwn(map as Record<string, unknown>, destinationKey)) {
    return EMPTY_ENTRY;
  }
  return map[destinationKey] ?? EMPTY_ENTRY;
}

export function setScopedComposerDraftText<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
  text: string,
): HostComposerDraftMap<TImage> {
  if (!destinationKey) return map;
  const current = getScopedComposerDraft(map, destinationKey);
  if (current.text === text) return map;
  const next = Object.assign(Object.create(null), map) as Record<string, HostComposerDraftEntry<TImage>>;
  if (text.length === 0 && current.stagedImages.length === 0) {
    delete next[destinationKey];
  } else {
    next[destinationKey] = Object.freeze({
      text,
      stagedImages: current.stagedImages,
    });
  }
  return Object.freeze(next);
}

export function appendScopedComposerStagedImage<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
  image: TImage,
): HostComposerDraftMap<TImage> {
  if (!destinationKey) return map;
  const current = getScopedComposerDraft(map, destinationKey);
  if (current.stagedImages.some((existing) => existing.uploadId === image.uploadId)) {
    return map;
  }
  const next = Object.assign(Object.create(null), map) as Record<string, HostComposerDraftEntry<TImage>>;
  next[destinationKey] = Object.freeze({
    text: current.text,
    stagedImages: Object.freeze([...current.stagedImages, Object.freeze({ ...image })]),
  });
  return Object.freeze(next);
}

export function removeScopedComposerStagedImage<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
  uploadId: string,
): HostComposerDraftMap<TImage> {
  if (!destinationKey || !hasOwn(map as Record<string, unknown>, destinationKey)) {
    return map;
  }
  const current = getScopedComposerDraft(map, destinationKey);
  const filtered = current.stagedImages.filter((item) => item.uploadId !== uploadId);
  if (filtered.length === current.stagedImages.length) {
    return map;
  }
  const next = Object.assign(Object.create(null), map) as Record<string, HostComposerDraftEntry<TImage>>;
  if (current.text.length === 0 && filtered.length === 0) {
    delete next[destinationKey];
  } else {
    next[destinationKey] = Object.freeze({
      text: current.text,
      stagedImages: Object.freeze(filtered),
    });
  }
  return Object.freeze(next);
}

export function clearScopedComposerDraft<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
): HostComposerDraftMap<TImage> {
  if (!destinationKey || !hasOwn(map as Record<string, unknown>, destinationKey)) {
    return map;
  }
  const next = Object.assign(Object.create(null), map) as Record<string, HostComposerDraftEntry<TImage>>;
  delete next[destinationKey];
  return Object.freeze(next);
}

/**
 * Prepare a send payload strictly from `destinationKey`'s own draft & staged images.
 * Returns `null` if the active destination has neither non-blank text nor staged images,
 * ensuring a newly switched thread can never accidentally transmit another thread's draft.
 */
export function prepareScopedComposerSubmission<
  TImage extends HostComposerStagedImage = HostComposerStagedImage,
>(
  map: HostComposerDraftMap<TImage>,
  destinationKey: string,
): PreparedScopedComposerSubmission | null {
  const entry = getScopedComposerDraft(map, destinationKey);
  const trimmed = entry.text.trim();
  const attachmentIds = entry.stagedImages.map((img) => img.uploadId);
  if (trimmed.length === 0 && attachmentIds.length === 0) {
    return null;
  }
  return Object.freeze({
    destinationKey,
    text: trimmed,
    attachmentIds: Object.freeze(attachmentIds),
  });
}

/**
 * Return `true` only when the view's selected external host thread matches the
 * `HostDeviceShellStore`'s currently active projection (`activeThreadId`).
 * Always returns `true` for the bound inbox (`expectedThreadId === null`).
 */
export function isHostThreadDestinationAligned(
  hostShellState: { readonly activeThreadId: string | null } | null,
  expectedThreadId: string | null,
): boolean {
  if (expectedThreadId === null) return true;
  return hostShellState !== null && hostShellState.activeThreadId === expectedThreadId;
}
