/**
 * Upgraded Mobile 2.5 Model Picker component shared by `MobileAgentThreadView` (Model & Mode sheet)
 * and `LaunchHostThreadSheet`:
 * - Decomposed/accented model search via mirrored `modelSearch.ts` (`rankModelPickerSearch`)
 * - "Show more" legacy/secondary folding via mirrored `thread-settings-sheet-state.ts` (`visibleCatalogModels`)
 * - Immediate selection on tap without an extra Done button with the upstream catalog availability check
 *
 * Pure UI component: zero external network requests, zero helper text or taglines.
 */
import React, { useMemo, useState } from "react";
import {
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import type { ModelSelection } from "../../../../../packages/session-client/src/index.ts";
import type { MobileModelPickerChoices } from "../../agent-dm-model.ts";
import type { MobileThemePalette } from "../../constants.ts";
import {
  buildMobileModelPickerGroups,
  filterMobileModelPickerGroups,
  resolveImmediateMobileModelPress,
  resolveMobileMonoFontFamily,
  resolveMobileTextFontFamily,
  type ModelOption,
} from "../../lib/mobile-25-preferences.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";
import { useOptionalMobileTheme } from "../../ui/ThemeContext.tsx";

const DEFAULT_PLATFORM =
  Platform.OS === "ios" ? "ios" : Platform.OS === "android" ? "android" : "web";

export interface MobileModelPickerProps {
  readonly choices: MobileModelPickerChoices;
  readonly activeSelection?: ModelSelection | null;
  readonly activeProvider?: string | null;
  readonly activeModel?: string | null;
  readonly palette: MobileThemePalette;
  readonly testIDPrefix?: string;
  readonly onSelectModel: (selection: { readonly provider: string; readonly model: string }) => void;
}

export function MobileModelPicker({
  choices,
  activeSelection = null,
  activeProvider,
  activeModel,
  palette,
  testIDPrefix = "model-picker",
  onSelectModel,
}: MobileModelPickerProps): React.ReactElement | null {
  const theme = useOptionalMobileTheme();
  const textFontFamily =
    theme?.textFontFamily ?? resolveMobileTextFontFamily("system", DEFAULT_PLATFORM);
  const monoFontFamily =
    theme?.monoFontFamily ?? resolveMobileMonoFontFamily("system", DEFAULT_PLATFORM);

  const [query, setQuery] = useState("");
  const [showMore, setShowMore] = useState(false);

  const resolvedProvider = activeProvider ?? activeSelection?.provider ?? null;
  const resolvedModel = activeModel ?? activeSelection?.model ?? null;

  const groups = useMemo(
    () =>
      buildMobileModelPickerGroups({
        choices,
        activeSelection,
      }),
    [choices, activeSelection],
  );

  const view = useMemo(
    () =>
      filterMobileModelPickerGroups({
        groups,
        query,
        showMore,
        activeProvider: resolvedProvider,
        activeModel: resolvedModel,
      }),
    [groups, query, showMore, resolvedProvider, resolvedModel],
  );

  if (groups.length === 0) {
    return null;
  }

  const handlePressOption = (option: ModelOption) => {
    const resolved = resolveImmediateMobileModelPress({
      pressed: option,
      activeProvider: resolvedProvider,
      activeModel: resolvedModel,
      providerGroups: groups,
    });
    if (!resolved) return;
    triggerHaptic("selection");
    onSelectModel(resolved);
  };

  return (
    <View testID={`${testIDPrefix}-root`} style={styles.root}>
      <View
        style={[
          styles.searchBox,
          {
            backgroundColor: palette.canvas,
            borderColor: palette.border,
          },
        ]}
      >
        <AppSymbol name="search" size={14} color={palette.muted} />
        <TextInput
          testID={`${testIDPrefix}-search-input`}
          value={query}
          onChangeText={setQuery}
          placeholder="Search models"
          placeholderTextColor={palette.muted}
          autoCapitalize="none"
          autoCorrect={false}
          returnKeyType="search"
          style={[styles.searchInput, { color: palette.ink, fontFamily: textFontFamily }]}
        />
        {query.length > 0 ? (
          <Pressable
            testID={`${testIDPrefix}-search-clear`}
            accessibilityRole="button"
            accessibilityLabel="Clear model search"
            hitSlop={8}
            onPress={() => setQuery("")}
          >
            <AppSymbol name="close" size={14} color={palette.muted} />
          </Pressable>
        ) : null}
      </View>

      {view.totalVisibleCount === 0 && view.totalHiddenLegacyCount === 0 ? (
        <Text
          testID={`${testIDPrefix}-empty`}
          style={[styles.emptyText, { color: palette.muted, fontFamily: textFontFamily }]}
        >
          No matching models
        </Text>
      ) : (
        view.groups.map((group) => (
          <View key={group.providerKey} style={styles.providerSection}>
            <Text
              style={[
                styles.providerLabel,
                { color: palette.muted, fontFamily: textFontFamily },
              ]}
            >
              {group.providerLabel}
            </Text>
            <View style={styles.optionWrap}>
              {group.visibleModels.map((option) => {
                const selected =
                  resolvedProvider === option.providerKey && resolvedModel === option.slug;
                return (
                  <Pressable
                    key={option.key}
                    testID={`model-option-${option.providerKey}-${option.slug}`}
                    accessibilityRole="button"
                    accessibilityState={{ selected }}
                    onPress={() => handlePressOption(option)}
                    style={[
                      styles.optionChip,
                      {
                        borderColor: selected ? palette.accent : palette.border,
                        backgroundColor: selected ? palette.accentSurface : palette.canvas,
                      },
                    ]}
                  >
                    <Text
                      numberOfLines={1}
                      style={[
                        styles.optionChipText,
                        {
                          color: selected ? palette.accentInk : palette.ink,
                          fontFamily: monoFontFamily,
                        },
                      ]}
                    >
                      {option.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
          </View>
        ))
      )}

      {query.trim().length === 0 && (view.totalHiddenLegacyCount > 0 || showMore) ? (
        <Pressable
          testID={`${testIDPrefix}-show-more`}
          accessibilityRole="button"
          onPress={() => {
            triggerHaptic("selection");
            setShowMore((prev) => !prev);
          }}
          style={[
            styles.showMoreBtn,
            {
              borderColor: palette.hairline,
              backgroundColor: palette.subtle,
            },
          ]}
        >
          <Text
            style={[
              styles.showMoreText,
              { color: palette.secondary, fontFamily: textFontFamily },
            ]}
          >
            {showMore
              ? "Show fewer models"
              : `Show more (${view.totalHiddenLegacyCount})`}
          </Text>
        </Pressable>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  root: {
    gap: 10,
  },
  searchBox: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    minHeight: 38,
    paddingHorizontal: 10,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
  },
  searchInput: {
    flex: 1,
    fontSize: 14,
    paddingVertical: 6,
  },
  providerSection: {
    gap: 6,
  },
  providerLabel: {
    fontSize: 12,
    fontWeight: "600",
    textTransform: "uppercase",
    letterSpacing: 0.4,
  },
  optionWrap: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
  },
  optionChip: {
    minHeight: 34,
    paddingHorizontal: 11,
    paddingVertical: 7,
    borderRadius: 9,
    borderWidth: StyleSheet.hairlineWidth,
    justifyContent: "center",
  },
  optionChipText: {
    fontSize: 12.5,
    fontWeight: "600",
  },
  showMoreBtn: {
    alignSelf: "flex-start",
    minHeight: 32,
    paddingHorizontal: 11,
    paddingVertical: 6,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
    justifyContent: "center",
  },
  showMoreText: {
    fontSize: 12.5,
    fontWeight: "600",
  },
  emptyText: {
    fontSize: 13,
    paddingVertical: 4,
  },
});
