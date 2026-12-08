/**
 * Pure Mobile 2.5 preferences, thread-row customization, and model-picker catalog logic
 * backed by verbatim mirrored upstream modules via `../kit/upstream-mobile.ts`:
 * - Configurable text & monospace fonts (`appearancePreferences.ts` + `typography.ts`)
 * - Desktop-aligned thread row layout, density, details, and shelves (`threadRowLayout.ts`)
 * - Decomposed-accent model search, "Show more" legacy folding, and immediate selection
 *   without an extra Done button (`modelSearch.ts` + `thread-settings-sheet-state.ts`)
 *
 * Pure JS/TS: zero `react-native`, zero `node:*`, zero `Buffer`.
 */
import type { ConversationRecord } from "../../../../packages/contracts/src/index.ts";
import type {
  AgentStatusBeacon,
  ModelSelection,
  RuntimeMode,
} from "../../../../packages/session-client/src/index.ts";
import type { MobileModelPickerChoices } from "../agent-dm-model.ts";
import {
  DEFAULT_BASE_FONT_SIZE,
  DEFAULT_SIDEBAR_ROW_LAYOUT,
  MAX_BASE_FONT_SIZE,
  MAX_CODE_FONT_SIZE,
  MIN_BASE_FONT_SIZE,
  MIN_CODE_FONT_SIZE,
  MOBILE_DEFAULT_STORED_LAYOUT,
  MOBILE_TYPOGRAPHY,
  SIDEBAR_ROW_ITEMS,
  modelFavoriteKey,
  pendingModelAfterPress,
  canCommitPendingModel,
  moveSidebarRowToken,
  normalizeBaseFontSize,
  rankModelPickerSearch,
  resolveAppearance,
  resolveAppearancePreferences,
  resolveMobileCodeSurface,
  resolveScaledTextRole,
  resolveSidebarRowLayout,
  resolveSidebarRowLines,
  setSidebarRowLineKept,
  storedSidebarRowLayout,
  visibleCatalogModels,
  type AppearancePreferences,
  type ModelOption,
  type ProviderGroup,
  type ResolvedAppearance,
  type ResolvedMobileCodeSurface,
  type SidebarRowItemId,
  type SidebarRowLayout,
  type SidebarRowLine,
  type SidebarRowToken,
  type SidebarRowVisibleLine,
  type StoredSidebarRowLayout,
} from "../kit/upstream-mobile.ts";

/* ---------------- Configurable Text & Monospace Fonts ---------------- */

export type MobileTextFontId = "system" | "dm-sans" | "serif";
export type MobileMonoFontId = "system" | "meslo" | "menlo";
export type MobilePlatformKind = "ios" | "android" | "web";

export const MOBILE_TEXT_FONT_OPTIONS: readonly {
  readonly id: MobileTextFontId;
  readonly label: string;
}[] = Object.freeze([
  { id: "system", label: "System" },
  { id: "dm-sans", label: "DM Sans" },
  { id: "serif", label: "Serif" },
]);

export const MOBILE_MONO_FONT_OPTIONS: readonly {
  readonly id: MobileMonoFontId;
  readonly label: string;
}[] = Object.freeze([
  { id: "system", label: "System" },
  { id: "meslo", label: "Meslo" },
  { id: "menlo", label: "Menlo" },
]);

const ALLOWED_TEXT_FONTS = new Set<string>(["system", "dm-sans", "serif"]);
const ALLOWED_MONO_FONTS = new Set<string>(["system", "meslo", "menlo"]);

export const DEFAULT_TEXT_FONT_ID: MobileTextFontId = "system";
export const DEFAULT_MONO_FONT_ID: MobileMonoFontId = "system";

export function isAllowedMobileTextFontId(value: unknown): value is MobileTextFontId {
  return typeof value === "string" && ALLOWED_TEXT_FONTS.has(value);
}

export function isAllowedMobileMonoFontId(value: unknown): value is MobileMonoFontId {
  return typeof value === "string" && ALLOWED_MONO_FONTS.has(value);
}

export function normalizeMobileTextFontId(value: unknown): MobileTextFontId {
  return isAllowedMobileTextFontId(value) ? value : DEFAULT_TEXT_FONT_ID;
}

export function normalizeMobileMonoFontId(value: unknown): MobileMonoFontId {
  return isAllowedMobileMonoFontId(value) ? value : DEFAULT_MONO_FONT_ID;
}

export interface MobileFontResolution {
  readonly textFontId: MobileTextFontId;
  readonly monoFontId: MobileMonoFontId;
  readonly textFontFamily: string;
  readonly monoFontFamily: string;
}

export function resolveMobileTextFontFamily(
  fontId: MobileTextFontId,
  platform: MobilePlatformKind = "ios",
): string {
  if (fontId === "dm-sans") {
    return platform === "web" ? '"DM Sans", "Avenir Next", sans-serif' : "DMSans-Regular";
  }
  if (fontId === "serif") {
    return platform === "ios"
      ? "Georgia"
      : platform === "android"
        ? "serif"
        : 'Georgia, "Times New Roman", serif';
  }
  // SF / System default on iOS, platform system sans elsewhere
  return platform === "ios"
    ? "System"
    : platform === "android"
      ? "sans-serif"
      : '-apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif';
}

export function resolveMobileMonoFontFamily(
  monoFontId: MobileMonoFontId,
  platform: MobilePlatformKind = "ios",
): string {
  if (monoFontId === "meslo") {
    return platform === "web"
      ? '"MesloLGS NF", "JetBrains Mono", monospace'
      : "MesloLGS-NF-Regular";
  }
  if (monoFontId === "menlo") {
    return platform === "ios"
      ? "Menlo"
      : platform === "android"
        ? "monospace"
        : 'Menlo, Consolas, monospace';
  }
  return platform === "ios"
    ? "ui-monospace"
    : platform === "android"
      ? "monospace"
      : 'ui-monospace, SFMono-Regular, Menlo, monospace';
}

export interface MobileAppearanceSettings {
  readonly textFont: MobileTextFontId;
  readonly monoFont: MobileMonoFontId;
  readonly baseFontSize: number;
  readonly codeFontSize: number | null;
  readonly codeWordBreak: boolean;
}

export const DEFAULT_MOBILE_APPEARANCE_SETTINGS: MobileAppearanceSettings = Object.freeze({
  textFont: DEFAULT_TEXT_FONT_ID,
  monoFont: DEFAULT_MONO_FONT_ID,
  baseFontSize: DEFAULT_BASE_FONT_SIZE,
  codeFontSize: null,
  codeWordBreak: false,
});

export function normalizeMobileAppearanceSettings(
  raw: Partial<MobileAppearanceSettings> | Partial<Record<string, unknown>> | null | undefined,
): MobileAppearanceSettings {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Partial<Record<string, unknown>>)
    : {};
  const resolved = resolveAppearancePreferences({
    baseFontSize: typeof obj.baseFontSize === "number" ? obj.baseFontSize : undefined,
    codeFontSize:
      typeof obj.codeFontSize === "number"
        ? obj.codeFontSize
        : obj.codeFontSize === null
          ? null
          : undefined,
    codeWordBreak: typeof obj.codeWordBreak === "boolean" ? obj.codeWordBreak : undefined,
  });
  return Object.freeze({
    textFont: normalizeMobileTextFontId(obj.textFont),
    monoFont: normalizeMobileMonoFontId(obj.monoFont),
    baseFontSize: resolved.baseFontSize,
    codeFontSize: resolved.codeFontSize,
    codeWordBreak: resolved.codeWordBreak,
  });
}

export interface ResolvedMobileTypographyState {
  readonly settings: MobileAppearanceSettings;
  readonly appearance: ResolvedAppearance;
  readonly codeSurface: ResolvedMobileCodeSurface;
  readonly fonts: MobileFontResolution;
}

export function resolveMobileTypographyState(
  settings: MobileAppearanceSettings,
  platform: MobilePlatformKind = "ios",
): ResolvedMobileTypographyState {
  const appearancePrefs: AppearancePreferences = {
    baseFontSize: settings.baseFontSize,
    terminalFontSize: null,
    codeFontSize: settings.codeFontSize,
    codeWordBreak: settings.codeWordBreak,
  };
  const appearance = resolveAppearance(appearancePrefs);
  const codeSurface = resolveMobileCodeSurface(appearance.codeFontSize);
  const fonts: MobileFontResolution = Object.freeze({
    textFontId: settings.textFont,
    monoFontId: settings.monoFont,
    textFontFamily: resolveMobileTextFontFamily(settings.textFont, platform),
    monoFontFamily: resolveMobileMonoFontFamily(settings.monoFont, platform),
  });
  return Object.freeze({
    settings,
    appearance,
    codeSurface,
    fonts,
  });
}

export type MobileScaledTextRole = keyof typeof MOBILE_TYPOGRAPHY;

export function resolveScaledMobileTextStyle(
  role: MobileScaledTextRole,
  baseFontSize: number,
): { readonly fontSize: number; readonly lineHeight: number } {
  return resolveScaledTextRole(role, baseFontSize);
}

export {
  DEFAULT_BASE_FONT_SIZE,
  MAX_BASE_FONT_SIZE,
  MAX_CODE_FONT_SIZE,
  MIN_BASE_FONT_SIZE,
  MIN_CODE_FONT_SIZE,
};

/* ---------------- Desktop-Aligned Thread Row Customizations ---------------- */

export type MobileThreadRowDensity = "comfortable" | "compact";

const ALLOWED_ROW_DENSITIES = new Set<string>(["comfortable", "compact"]);
const ALLOWED_ROW_LINES = new Set<string>(["top", "middle", "bottom", "hidden"]);
const ALLOWED_ROW_ITEM_IDS = new Set<string>(SIDEBAR_ROW_ITEMS.map((item) => item.id));
const ALLOWED_ROW_FORMS = new Set<string>(["wide", "compact", "truncate", "wrap"]);

export interface MobileThreadRowPreferences {
  readonly density: MobileThreadRowDensity;
  readonly showStatus: boolean;
  readonly showBranch: boolean;
  readonly showTimestamp: boolean;
  readonly showShelves: boolean;
  readonly rowLayout: StoredSidebarRowLayout;
}

export const DEFAULT_MOBILE_THREAD_ROW_PREFERENCES: MobileThreadRowPreferences = Object.freeze({
  density: "comfortable",
  showStatus: true,
  showBranch: true,
  showTimestamp: true,
  showShelves: true,
  rowLayout: storedSidebarRowLayout(
    buildMobileRowLayoutFromToggles({
      showStatus: true,
      showBranch: true,
      showTimestamp: true,
    }),
  ),
});

export function isAllowedMobileThreadRowDensity(value: unknown): value is MobileThreadRowDensity {
  return typeof value === "string" && ALLOWED_ROW_DENSITIES.has(value);
}

/**
 * Strictly validate a persisted `StoredSidebarRowLayout` against the mirrored `SIDEBAR_ROW_ITEMS`
 * allowlist and line/form enums. Unknown keys, unknown tokens, or oversized arrays are dropped.
 */
export function sanitizeStoredSidebarRowLayout(
  raw: unknown,
): StoredSidebarRowLayout | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const source = raw as Record<string, unknown>;
  const cleaned: Record<string, readonly string[]> = {};
  let sawValidLine = false;

  for (const key of Object.keys(source)) {
    if (key === "keep") {
      const keepRaw = source[key];
      if (!Array.isArray(keepRaw)) continue;
      const validKeep = keepRaw.filter(
        (v): v is "middle" | "bottom" => v === "middle" || v === "bottom",
      );
      if (validKeep.length > 0) {
        cleaned.keep = [...new Set(validKeep)];
        sawValidLine = true;
      }
      continue;
    }
    if (!ALLOWED_ROW_LINES.has(key)) continue;
    const entries = source[key];
    if (!Array.isArray(entries)) continue;
    const tokens: string[] = [];
    for (const entry of entries.slice(0, 24)) {
      if (typeof entry !== "string") continue;
      const parts = entry.split(":");
      const itemId = parts[0] ?? "";
      const form = parts[1];
      if (!ALLOWED_ROW_ITEM_IDS.has(itemId)) continue;
      if (parts.length > 2) continue;
      if (form !== undefined && !ALLOWED_ROW_FORMS.has(form)) continue;
      tokens.push(form !== undefined ? `${itemId}:${form}` : itemId);
    }
    cleaned[key] = tokens;
    sawValidLine = true;
  }

  return sawValidLine ? Object.freeze(cleaned) : null;
}

export function buildMobileRowLayoutFromToggles(input: {
  readonly baseLayout?: SidebarRowLayout;
  readonly showStatus: boolean;
  readonly showBranch: boolean;
  readonly showTimestamp: boolean;
}): SidebarRowLayout {
  let layout = input.baseLayout ?? resolveSidebarRowLayout(MOBILE_DEFAULT_STORED_LAYOUT);
  layout = moveSidebarRowToken(
    layout,
    "branch",
    input.showBranch ? "middle" : "hidden",
    0,
  );
  layout = moveSidebarRowToken(
    layout,
    "time",
    input.showTimestamp || input.showStatus ? "top" : "hidden",
    Number.POSITIVE_INFINITY,
  );
  layout = setSidebarRowLineKept(layout, "middle", input.showBranch);
  return layout;
}

export function normalizeMobileThreadRowPreferences(
  raw: Partial<MobileThreadRowPreferences> | Partial<Record<string, unknown>> | null | undefined,
): MobileThreadRowPreferences {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Partial<Record<string, unknown>>)
    : {};
  const density: MobileThreadRowDensity = isAllowedMobileThreadRowDensity(obj.density)
    ? obj.density
    : "comfortable";
  const showStatus = typeof obj.showStatus === "boolean" ? obj.showStatus : true;
  const showBranch = typeof obj.showBranch === "boolean" ? obj.showBranch : true;
  const showTimestamp = typeof obj.showTimestamp === "boolean" ? obj.showTimestamp : true;
  const showShelves = typeof obj.showShelves === "boolean" ? obj.showShelves : true;
  const sanitizedLayout = sanitizeStoredSidebarRowLayout(obj.rowLayout);
  const resolvedBase = sanitizedLayout
    ? resolveSidebarRowLayout(sanitizedLayout)
    : resolveSidebarRowLayout(MOBILE_DEFAULT_STORED_LAYOUT);
  const synchronizedLayout = buildMobileRowLayoutFromToggles({
    baseLayout: resolvedBase,
    showStatus,
    showBranch,
    showTimestamp,
  });
  return Object.freeze({
    density,
    showStatus,
    showBranch,
    showTimestamp,
    showShelves,
    rowLayout: storedSidebarRowLayout(synchronizedLayout),
  });
}

export interface MobileThreadRowPresentation {
  readonly density: MobileThreadRowDensity;
  readonly minHeight: number;
  readonly paddingVertical: number;
  readonly showStatusBadge: boolean;
  readonly showBranchBadge: boolean;
  readonly showTimestamp: boolean;
  readonly lines: Readonly<Record<SidebarRowVisibleLine, ReadonlyArray<SidebarRowToken> | null>>;
}

export function resolveMobileThreadRowPresentation(
  prefs: MobileThreadRowPreferences,
  input: {
    readonly hasBranch?: boolean;
    readonly hasStatus?: boolean;
    readonly hasTimestamp?: boolean;
    readonly hasProvider?: boolean;
  } = {},
): MobileThreadRowPresentation {
  const layout = resolveSidebarRowLayout(prefs.rowLayout);
  const titleLine: SidebarRowVisibleLine = layout.middle.some((t) => t.id === "title")
    ? "middle"
    : layout.bottom.some((t) => t.id === "title")
      ? "bottom"
      : "top";

  const present = new Set<SidebarRowItemId>(["title"]);
  if (prefs.showBranch && input.hasBranch) present.add("branch");
  if ((prefs.showTimestamp && input.hasTimestamp) || (prefs.showStatus && input.hasStatus)) {
    present.add("time");
  }
  if (input.hasProvider) present.add("agents");

  const lines = resolveSidebarRowLines({
    lines: {
      top: layout.top,
      middle: layout.middle,
      bottom: layout.bottom,
    },
    titleLine,
    keepLines: layout.keepLines,
    hasContent: (tok) => present.has(tok.id),
  });

  const visibleTokens = new Set<SidebarRowItemId>();
  for (const line of [lines.top, lines.middle, lines.bottom]) {
    if (!line) continue;
    for (const token of line) {
      visibleTokens.add(token.id);
    }
  }

  return Object.freeze({
    density: prefs.density,
    minHeight: prefs.density === "compact" ? 42 : 52,
    paddingVertical: prefs.density === "compact" ? 6 : 10,
    showStatusBadge: prefs.showStatus && visibleTokens.has("time"),
    showBranchBadge: prefs.showBranch && Boolean(input.hasBranch) && visibleTokens.has("branch"),
    showTimestamp: prefs.showTimestamp && Boolean(input.hasTimestamp) && visibleTokens.has("time"),
    lines,
  });
}

export type MobileConversationShelfId = "waiting" | "active" | "recent";

export interface MobileConversationShelf {
  readonly id: MobileConversationShelfId;
  readonly title: string;
  readonly items: readonly ConversationRecord[];
}

export function partitionMobileConversationShelves(
  conversations: readonly ConversationRecord[],
  beaconsByPrincipal: Readonly<Record<string, AgentStatusBeacon>>,
  showShelves: boolean,
): readonly MobileConversationShelf[] {
  if (!showShelves || conversations.length === 0) {
    return conversations.length === 0
      ? Object.freeze([])
      : Object.freeze([{ id: "recent", title: "Messages", items: conversations }]);
  }

  const waiting: ConversationRecord[] = [];
  const active: ConversationRecord[] = [];
  const recent: ConversationRecord[] = [];

  for (const item of conversations) {
    const agentId = item.peerAgentId ?? item.soleActiveAgentId ?? null;
    const beacon = agentId ? beaconsByPrincipal[agentId.toLowerCase()] : undefined;
    if (beacon?.state === "waiting") {
      waiting.push(item);
    } else if (beacon?.state === "working" || beacon?.state === "ready") {
      active.push(item);
    } else {
      recent.push(item);
    }
  }

  const shelves: MobileConversationShelf[] = [];
  if (waiting.length > 0) shelves.push({ id: "waiting", title: "Waiting", items: waiting });
  if (active.length > 0) shelves.push({ id: "active", title: "Active", items: active });
  if (recent.length > 0) shelves.push({ id: "recent", title: "Recent", items: recent });
  return Object.freeze(shelves);
}

/* ---------------- Upgraded Model Picker (Search + Show More + Immediate Apply) ---------------- */

const LEGACY_MODEL_PATTERN =
  /(?:^|[-_./])(?:gpt-4(?:o|-turbo|-mini)?|gpt-3\.5|o1(?:-mini|-preview)?|o3-mini|claude-3(?:[-.]5)?|claude-2|legacy|deprecated|classic|2024\d{4}|20250[1-6]\d{2})(?:$|[-_./])/i;

const PRIMARY_MODELS_PER_PROVIDER = 3;

export function isLegacyOrSecondaryModel(slug: string, indexWithinProvider: number): boolean {
  if (LEGACY_MODEL_PATTERN.test(slug)) return true;
  return indexWithinProvider >= PRIMARY_MODELS_PER_PROVIDER;
}

export function buildMobileModelPickerGroups(input: {
  readonly choices: MobileModelPickerChoices;
  readonly activeSelection?: ModelSelection | null;
  readonly fallbackModelByProvider?: Readonly<Record<string, string>>;
}): readonly ProviderGroup[] {
  const groups: ProviderGroup[] = [];
  for (const entry of input.choices.providers) {
    const rawModels =
      entry.models.length > 0
        ? entry.models
        : [
            input.fallbackModelByProvider?.[entry.provider] ??
              (input.activeSelection?.provider === entry.provider
                ? input.activeSelection.model
                : entry.provider),
          ];

    const models: ModelOption[] = rawModels.map((slug, idx) => {
      const providerKey = entry.provider;
      const key = modelFavoriteKey(providerKey as never, slug);
      return {
        key,
        slug,
        label: slug,
        subtitle: entry.provider,
        providerKey,
        providerLabel: entry.provider,
        providerDriver: entry.provider,
        isDefault: idx === 0,
        isLegacy: isLegacyOrSecondaryModel(slug, idx),
        capabilities: null,
        selection: {
          provider: entry.provider,
          instanceId: entry.provider as never,
          model: slug,
        } as never,
      };
    });

    groups.push({
      providerKey: entry.provider,
      providerLabel: entry.provider,
      models,
    });
  }
  return Object.freeze(groups);
}

export interface MobileModelPickerView {
  readonly groups: readonly {
    readonly providerKey: string;
    readonly providerLabel: string;
    readonly visibleModels: readonly ModelOption[];
    readonly hiddenLegacyCount: number;
  }[];
  readonly totalHiddenLegacyCount: number;
  readonly totalVisibleCount: number;
}

export function filterMobileModelPickerGroups(input: {
  readonly groups: readonly ProviderGroup[];
  readonly query: string;
  readonly showMore: boolean;
  readonly activeProvider?: string | null;
  readonly activeModel?: string | null;
  readonly favoriteKeys?: ReadonlySet<string>;
}): MobileModelPickerView {
  const query = input.query.trim();
  const favoriteKeys = input.favoriteKeys ?? new Set<string>();
  const activeKey =
    input.activeProvider && input.activeModel
      ? modelFavoriteKey(input.activeProvider as never, input.activeModel)
      : null;

  let totalHiddenLegacyCount = 0;
  let totalVisibleCount = 0;
  const outGroups: {
    readonly providerKey: string;
    readonly providerLabel: string;
    readonly visibleModels: readonly ModelOption[];
    readonly hiddenLegacyCount: number;
  }[] = [];

  for (const group of input.groups) {
    // 1. Apply upstream `#50286` decomposed-accent search ranking via mirrored `modelSearch.ts`
    const searchMatched =
      query.length > 0
        ? rankModelPickerSearch(group.models, query, (m) => ({
            name: m.label,
            shortName: m.shortName ?? m.slug,
            providerDisplayName: group.providerLabel,
            driverKind: m.providerDriver,
            isFavorite: favoriteKeys.has(m.key),
          }))
        : group.models;

    // 2. Apply upstream `#49312` "Show more" folding via mirrored `visibleCatalogModels`
    const visibleModels = visibleCatalogModels({
      models: searchMatched,
      providerLabel: group.providerLabel,
      query: "",
      favoriteKeys,
      favoritesOnly: false,
      showLegacy: input.showMore || query.length > 0,
      isDisplayed: (m) => activeKey !== null && m.key === activeKey,
    });

    const hiddenLegacyCount = Math.max(0, searchMatched.length - visibleModels.length);
    totalHiddenLegacyCount += hiddenLegacyCount;
    totalVisibleCount += visibleModels.length;

    if (visibleModels.length > 0 || hiddenLegacyCount > 0) {
      outGroups.push({
        providerKey: group.providerKey,
        providerLabel: group.providerLabel,
        visibleModels,
        hiddenLegacyCount,
      });
    }
  }

  return Object.freeze({
    groups: Object.freeze(outGroups),
    totalHiddenLegacyCount,
    totalVisibleCount,
  });
}

/**
 * Resolve the shell picker selection with the upstream pending model and availability checks. It
 * applies immediately on tap without an extra Done button, returning `null` if already applied
 * or unavailable/hidden.
 */
export function resolveImmediateMobileModelPress(input: {
  readonly pressed: ModelOption;
  readonly activeProvider?: string | null;
  readonly activeModel?: string | null;
  readonly providerGroups: readonly ProviderGroup[];
}): { readonly provider: string; readonly model: string } | null {
  const pressedIsApplied =
    input.activeProvider === input.pressed.providerKey &&
    input.activeModel === input.pressed.slug;
  const resolved = pendingModelAfterPress({
    current: null,
    pressed: input.pressed,
    pressedIsApplied,
  });
  if (!resolved || !canCommitPendingModel(resolved, input.providerGroups)) return null;
  return {
    provider: resolved.providerKey,
    model: resolved.slug,
  };
}

export { DEFAULT_SIDEBAR_ROW_LAYOUT, MOBILE_DEFAULT_STORED_LAYOUT, SIDEBAR_ROW_ITEMS };
export type { ModelOption, ProviderGroup, RuntimeMode, SidebarRowLayout, StoredSidebarRowLayout };
