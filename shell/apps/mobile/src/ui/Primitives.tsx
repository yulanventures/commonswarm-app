import React, { useRef } from "react";
import {
  ActivityIndicator,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
  type PressableProps,
  type StyleProp,
  type TextProps,
  type TextStyle,
  type ViewStyle,
} from "react-native";
import * as Haptics from "expo-haptics";
import ReanimatedSwipeable, {
  type SwipeableMethods,
} from "react-native-gesture-handler/ReanimatedSwipeable";
import { formatInitials } from "../lib/mobile-format.ts";
import { MOBILE_SHAPE, MOBILE_TYPOGRAPHY, resolveAvatarColors } from "../lib/mobile-theme.ts";
import { AppSymbol, type AppSymbolId } from "./AppSymbol.tsx";
import { useMobileTheme } from "./ThemeContext.tsx";

export const MONO_FONT = Platform.select({
  ios: "Menlo",
  android: "monospace",
  default: "monospace",
});

export function triggerHaptic(
  kind: "light" | "medium" | "success" | "selection" | "warning" = "light",
): void {
  try {
    if (kind === "success") {
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
    } else if (kind === "warning") {
      void Haptics.notificationAsync(Haptics.NotificationFeedbackType.Warning);
    } else if (kind === "selection") {
      void Haptics.selectionAsync();
    } else if (kind === "medium") {
      void Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Medium);
    } else {
      void Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Light);
    }
  } catch {
    // Ignore on platforms/simulators without haptics.
  }
}

export type TextRole = keyof typeof MOBILE_TYPOGRAPHY;

export interface AppTextProps extends Omit<TextProps, "role"> {
  readonly role?: TextRole;
  readonly weight?: "400" | "500" | "600" | "700";
  readonly tone?: "ink" | "body" | "prose" | "secondary" | "muted" | "accent" | "danger" | "working" | "needsYou" | "link";
  readonly mono?: boolean;
}

export function AppText({
  role = "body",
  weight = "400",
  tone = "ink",
  mono = false,
  style,
  ...rest
}: AppTextProps): React.ReactElement {
  const { palette, textFontFamily, monoFontFamily, scaleTextRole } = useMobileTheme();
  const typo = scaleTextRole(role);
  const color =
    tone === "body"
      ? palette.body
      : tone === "prose"
        ? palette.prose
        : tone === "secondary"
          ? palette.secondary
          : tone === "muted"
            ? palette.muted
            : tone === "accent"
              ? palette.accentInk
              : tone === "danger"
                ? palette.dangerInk
                : tone === "working"
                  ? palette.workingInk
                  : tone === "needsYou"
                    ? palette.needsYouInk
                    : tone === "link"
                      ? palette.link
                      : palette.ink;
  return (
    <Text
      style={[
        {
          fontSize: typo.fontSize,
          lineHeight: typo.lineHeight,
          fontWeight: weight,
          color,
          fontFamily: mono ? monoFontFamily : textFontFamily,
        },
        style,
      ]}
      {...rest}
    />
  );
}

export interface ButtonProps {
  readonly label: string;
  readonly onPress: () => void;
  readonly icon?: AppSymbolId;
  readonly tone?: "primary" | "secondary" | "sky" | "danger" | "ghost";
  readonly size?: "default" | "compact";
  readonly disabled?: boolean;
  readonly loading?: boolean;
  readonly fullWidth?: boolean;
  readonly testID?: string;
}

export function Button({
  label,
  onPress,
  icon,
  tone = "secondary",
  size = "default",
  disabled = false,
  loading = false,
  fullWidth = false,
  testID,
}: ButtonProps): React.ReactElement {
  const { palette, textFontFamily } = useMobileTheme();
  const isDisabled = disabled || loading;

  const bg =
    tone === "primary"
      ? palette.accent
      : tone === "sky"
        ? palette.sky
        : tone === "danger"
          ? palette.dangerSurface
          : tone === "ghost"
            ? "transparent"
            : palette.subtle;

  const borderColor =
    tone === "primary" || tone === "sky" || tone === "ghost"
      ? "transparent"
      : tone === "danger"
        ? palette.danger
        : palette.border;

  const fg =
    tone === "primary"
      ? palette.onAccent
      : tone === "sky"
        ? palette.onSky
        : tone === "danger"
          ? palette.dangerInk
          : palette.ink;

  return (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      accessibilityLabel={label}
      hitSlop={size === "compact" ? { top: 4, bottom: 4, left: 4, right: 4 } : undefined}
      disabled={isDisabled}
      onPress={() => {
        triggerHaptic("light");
        onPress();
      }}
      style={({ pressed }) => [
        styles.buttonBase,
        size === "compact" ? styles.buttonCompact : styles.buttonDefault,
        {
          backgroundColor: bg,
          borderColor,
          borderWidth: borderColor === "transparent" ? 0 : StyleSheet.hairlineWidth * 2,
          opacity: isDisabled ? 0.48 : pressed ? 0.82 : 1,
          ...(fullWidth ? { width: "100%" as const } : {}),
        },
      ]}
    >
      {loading ? (
        <ActivityIndicator size="small" color={fg} />
      ) : icon ? (
        <AppSymbol name={icon} size={size === "compact" ? 15 : 17} color={fg} />
      ) : null}
      <Text
        numberOfLines={1}
        style={{
          color: fg,
          fontSize: size === "compact" ? 13 : 15,
          fontWeight: "600",
          fontFamily: textFontFamily,
        }}
      >
        {label}
      </Text>
    </Pressable>
  );
}

export interface ChipProps {
  readonly label: string;
  readonly tone?: "neutral" | "accent" | "working" | "needsYou" | "danger" | "sky";
  readonly icon?: AppSymbolId;
  readonly mono?: boolean;
  readonly onPress?: () => void;
  readonly selected?: boolean;
}

export function Chip({
  label,
  tone = "neutral",
  icon,
  mono = false,
  onPress,
  selected = false,
}: ChipProps): React.ReactElement {
  const { palette, textFontFamily, monoFontFamily } = useMobileTheme();
  const bg = selected
    ? palette.accent
    : tone === "accent"
      ? palette.accentSurface
      : tone === "working"
        ? palette.workingSurface
        : tone === "needsYou"
          ? palette.needsYouSurface
          : tone === "danger"
            ? palette.dangerSurface
            : tone === "sky"
              ? palette.skySurface
              : palette.subtle;
  const fg = selected
    ? palette.onAccent
    : tone === "accent"
      ? palette.accentInk
      : tone === "working"
        ? palette.workingInk
        : tone === "needsYou"
          ? palette.needsYouInk
          : tone === "danger"
            ? palette.dangerInk
            : tone === "sky"
              ? palette.skyInk
              : palette.secondary;

  const content = (
    <View
      style={[
        styles.chip,
        {
          backgroundColor: bg,
          borderColor: selected ? palette.accent : palette.border,
          borderWidth: tone === "neutral" && !selected ? StyleSheet.hairlineWidth : 0,
        },
      ]}
    >
      {icon ? <AppSymbol name={icon} size={12} color={fg} /> : null}
      <Text
        numberOfLines={1}
        style={[
          styles.chipText,
          { color: fg, fontFamily: mono ? monoFontFamily : textFontFamily },
        ]}
      >
        {label}
      </Text>
    </View>
  );

  if (onPress) {
    return (
      <Pressable
        accessibilityRole="button"
        accessibilityState={{ selected }}
        hitSlop={{ top: 8, bottom: 8, left: 4, right: 4 }}
        onPress={() => {
          triggerHaptic("light");
          onPress();
        }}
        style={({ pressed }) => ({ opacity: pressed ? 0.78 : 1 })}
      >
        {content}
      </Pressable>
    );
  }
  return content;
}

export function StatusDot({
  state,
  size = 8,
}: {
  readonly state: "working" | "needs_you" | "online" | "offline" | "danger";
  readonly size?: number;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const color =
    state === "working" || state === "online"
      ? palette.working
      : state === "needs_you"
        ? palette.needsYou
        : state === "danger"
          ? palette.danger
          : palette.offline;
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size / 2,
        backgroundColor: color,
      }}
    />
  );
}

export function Avatar({
  name,
  seed,
  size = 34,
  isAgent = false,
  status,
}: {
  readonly name: string;
  readonly seed?: string;
  readonly size?: number;
  readonly isAgent?: boolean;
  readonly status?: "working" | "needs_you" | "online" | "offline";
}): React.ReactElement {
  const { scheme, palette } = useMobileTheme();
  const colors = resolveAvatarColors(seed ?? name, scheme);
  const initials = formatInitials(name);
  return (
    <View style={{ width: size, height: size, position: "relative" }}>
      <View
        style={{
          width: size,
          height: size,
          borderRadius: isAgent ? Math.round(size * 0.3) : size / 2,
          backgroundColor: colors.bg,
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <Text
          style={{
            color: colors.ink,
            fontSize: Math.max(11, Math.round(size * 0.38)),
            fontWeight: "700",
          }}
        >
          {initials}
        </Text>
      </View>
      {status ? (
        <View
          style={{
            position: "absolute",
            right: -1,
            bottom: -1,
            borderRadius: 6,
            padding: 1.5,
            backgroundColor: palette.raised,
          }}
        >
          <StatusDot state={status} size={8} />
        </View>
      ) : null}
    </View>
  );
}

export function ListSection({
  title,
  trailing,
  children,
  style,
}: {
  readonly title?: string;
  readonly trailing?: React.ReactNode;
  readonly children: React.ReactNode;
  readonly style?: StyleProp<ViewStyle>;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const radius = Platform.OS === "android" ? MOBILE_SHAPE.group.android : MOBILE_SHAPE.group.ios;
  return (
    <View style={[{ gap: 8 }, style]}>
      {title || trailing ? (
        <View style={styles.sectionHeaderRow}>
          {title ? (
            <AppText role="caption" weight="600" tone="muted" style={{ letterSpacing: 0.4 }}>
              {title.toUpperCase()}
            </AppText>
          ) : (
            <View />
          )}
          {trailing}
        </View>
      ) : null}
      <View
        style={[
          styles.sectionCard,
          {
            backgroundColor: palette.raised,
            borderColor: palette.hairline,
            borderRadius: radius,
          },
        ]}
      >
        {children}
      </View>
    </View>
  );
}

export interface NavigationRowProps extends Omit<PressableProps, "children" | "style"> {
  readonly title: string;
  readonly subtitle?: string | null;
  readonly leading?: React.ReactNode;
  readonly trailing?: React.ReactNode;
  readonly badgeCount?: number;
  readonly showChevron?: boolean;
  readonly selected?: boolean;
  readonly isLast?: boolean;
  readonly density?: "comfortable" | "compact";
  readonly style?: StyleProp<ViewStyle>;
  readonly titleStyle?: StyleProp<TextStyle>;
}

export function NavigationRow({
  title,
  subtitle,
  leading,
  trailing,
  badgeCount = 0,
  showChevron = true,
  selected = false,
  isLast = false,
  density,
  style,
  titleStyle,
  onPress,
  ...rest
}: NavigationRowProps): React.ReactElement {
  const { palette, threadRowPrefs } = useMobileTheme();
  const effectiveDensity = density ?? threadRowPrefs.density;
  const compactRow = effectiveDensity === "compact";
  return (
    <Pressable
      accessibilityRole="button"
      onPress={(e) => {
        if (onPress) {
          triggerHaptic("light");
          onPress(e);
        }
      }}
      style={({ pressed }) => [
        styles.navRow,
        compactRow ? styles.navRowCompact : null,
        {
          backgroundColor: pressed
            ? palette.subtle
            : selected
              ? palette.selected
              : "transparent",
          borderBottomColor: palette.hairline,
          borderBottomWidth: isLast ? 0 : StyleSheet.hairlineWidth,
        },
        style,
      ]}
      {...rest}
    >
      {leading ? <View style={styles.rowLeading}>{leading}</View> : null}
      <View style={styles.rowBody}>
        <AppText role="body" weight={selected ? "600" : "500"} numberOfLines={1} style={titleStyle}>
          {title}
        </AppText>
        {subtitle ? (
          <AppText role="caption" tone="muted" numberOfLines={1}>
            {subtitle}
          </AppText>
        ) : null}
      </View>
      {badgeCount > 0 ? (
        <View style={[styles.countBadge, { backgroundColor: palette.needsYouSurface }]}>
          <Text style={[styles.countBadgeText, { color: palette.needsYouInk }]}>
            {badgeCount > 99 ? "99+" : String(badgeCount)}
          </Text>
        </View>
      ) : null}
      {trailing}
      {showChevron ? (
        <AppSymbol name="chevronRight" size={14} color={palette.chevron} />
      ) : null}
    </Pressable>
  );
}

export function SearchField({
  value,
  onChangeText,
  placeholder = "Search",
  testID,
}: {
  readonly value: string;
  readonly onChangeText: (text: string) => void;
  readonly placeholder?: string;
  readonly testID?: string;
}): React.ReactElement {
  const { palette, textFontFamily } = useMobileTheme();
  return (
    <View
      style={[
        styles.searchBox,
        {
          backgroundColor: palette.elevated,
          borderColor: palette.hairline,
        },
      ]}
    >
      <AppSymbol name="search" size={16} color={palette.muted} />
      <TextInput
        testID={testID}
        value={value}
        onChangeText={onChangeText}
        placeholder={placeholder}
        placeholderTextColor={palette.muted}
        autoCapitalize="none"
        autoCorrect={false}
        returnKeyType="search"
        clearButtonMode="while-editing"
        style={[styles.searchInput, { color: palette.ink, fontFamily: textFontFamily }]}
      />
      {value.length > 0 && Platform.OS !== "ios" ? (
        <Pressable
          accessibilityLabel="Clear search"
          onPress={() => onChangeText("")}
          hitSlop={8}
        >
          <AppSymbol name="close" size={15} color={palette.muted} />
        </Pressable>
      ) : null}
    </View>
  );
}

export function ScreenHeaderButton({
  icon,
  label,
  onPress,
  testID,
}: {
  readonly icon?: AppSymbolId;
  readonly label?: string;
  readonly onPress: () => void;
  readonly testID?: string;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  return (
    <Pressable
      testID={testID}
      accessibilityRole="button"
      accessibilityLabel={label ?? icon ?? "Action"}
      onPress={() => {
        triggerHaptic("light");
        onPress();
      }}
      hitSlop={8}
      style={({ pressed }) => [
        styles.headerButton,
        {
          backgroundColor: pressed ? palette.subtle : "transparent",
        },
      ]}
    >
      {icon ? <AppSymbol name={icon} size={18} color={palette.ink} /> : null}
      {label ? (
        <AppText role="footnote" weight="600" tone="ink" numberOfLines={1}>
          {label}
        </AppText>
      ) : null}
    </Pressable>
  );
}

export function EmptyState({
  icon,
  title,
  actionLabel,
  onAction,
}: {
  readonly icon: AppSymbolId;
  readonly title: string;
  readonly actionLabel?: string;
  readonly onAction?: () => void;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  return (
    <View style={styles.emptyWrap}>
      <View style={[styles.emptyIconCircle, { backgroundColor: palette.subtle }]}>
        <AppSymbol name={icon} size={22} color={palette.muted} />
      </View>
      <AppText role="body" weight="500" tone="secondary" style={{ textAlign: "center" }}>
        {title}
      </AppText>
      {actionLabel && onAction ? (
        <Button label={actionLabel} onPress={onAction} tone="secondary" size="compact" />
      ) : null}
    </View>
  );
}

export function ErrorBanner({
  message,
  onDismiss,
}: {
  readonly message: string;
  readonly onDismiss?: () => void;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  return (
    <View
      style={[
        styles.banner,
        { backgroundColor: palette.dangerSurface, borderColor: palette.danger },
      ]}
    >
      <AppSymbol name="warning" size={16} color={palette.dangerInk} />
      <AppText role="caption" tone="danger" style={{ flex: 1 }}>
        {message}
      </AppText>
      {onDismiss ? (
        <Pressable accessibilityLabel="Dismiss" onPress={onDismiss} hitSlop={8}>
          <AppSymbol name="close" size={14} color={palette.dangerInk} />
        </Pressable>
      ) : null}
    </View>
  );
}

export function Notice({
  message,
  tone = "neutral",
  icon = "warning",
}: {
  readonly message: string;
  readonly tone?: "neutral" | "needsYou" | "danger";
  readonly icon?: AppSymbolId;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const bg =
    tone === "needsYou"
      ? palette.needsYouSurface
      : tone === "danger"
        ? palette.dangerSurface
        : palette.elevated;
  const border =
    tone === "needsYou"
      ? palette.approvalBorder
      : tone === "danger"
        ? palette.danger
        : palette.hairline;
  const fg =
    tone === "needsYou"
      ? palette.needsYouInk
      : tone === "danger"
        ? palette.dangerInk
        : palette.secondary;
  return (
    <View style={[styles.banner, { backgroundColor: bg, borderColor: border }]}>
      <AppSymbol name={icon} size={15} color={fg} />
      <Text style={{ flex: 1, fontSize: 12, lineHeight: 17, color: fg }}>{message}</Text>
    </View>
  );
}

export interface SwipeAction {
  readonly label: string;
  readonly icon: AppSymbolId;
  readonly tone: "accent" | "working" | "danger" | "sky";
  readonly onPress: () => void;
}

export function SwipeableRow({
  children,
  rightAction,
  leftAction,
  borderRadius,
}: {
  readonly children: React.ReactNode;
  readonly rightAction?: SwipeAction;
  readonly leftAction?: SwipeAction;
  readonly borderRadius?: number;
}): React.ReactElement {
  const { palette } = useMobileTheme();
  const ref = useRef<SwipeableMethods | null>(null);

  if (!rightAction && !leftAction) {
    return <>{children}</>;
  }

  const resolveColors = (tone: SwipeAction["tone"]) => {
    if (tone === "accent") return { bg: palette.accent, fg: palette.onAccent };
    if (tone === "working") return { bg: palette.working, fg: "#FFFFFF" };
    if (tone === "danger") return { bg: palette.danger, fg: "#FFFFFF" };
    return { bg: palette.sky, fg: palette.onSky };
  };

  const renderAction = (action: SwipeAction) => {
    const colors = resolveColors(action.tone);
    return (
      <Pressable
        accessibilityRole="button"
        accessibilityLabel={action.label}
        onPress={() => {
          triggerHaptic("medium");
          ref.current?.close();
          action.onPress();
        }}
        style={[styles.swipeAction, { backgroundColor: colors.bg }]}
      >
        <AppSymbol name={action.icon} size={17} color={colors.fg} />
        <Text style={{ color: colors.fg, fontSize: 12, fontWeight: "600" }}>{action.label}</Text>
      </Pressable>
    );
  };

  return (
    <ReanimatedSwipeable
      ref={ref}
      friction={2}
      overshootRight={false}
      overshootLeft={false}
      containerStyle={
        borderRadius !== undefined
          ? { borderRadius, overflow: "hidden" }
          : undefined
      }
      renderRightActions={rightAction ? () => renderAction(rightAction) : undefined}
      renderLeftActions={leftAction ? () => renderAction(leftAction) : undefined}
    >
      {children}
    </ReanimatedSwipeable>
  );
}

const styles = StyleSheet.create({
  buttonBase: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
    borderRadius: MOBILE_SHAPE.control,
  },
  buttonDefault: {
    minHeight: 44,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  buttonCompact: {
    minHeight: 38,
    paddingHorizontal: 12,
    paddingVertical: 8,
  },
  chip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingHorizontal: 9,
    paddingVertical: 4,
    borderRadius: MOBILE_SHAPE.pill,
  },
  chipText: {
    fontSize: 12,
    fontWeight: "600",
  },
  sectionHeaderRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 6,
  },
  sectionCard: {
    overflow: "hidden",
    borderWidth: StyleSheet.hairlineWidth,
  },
  navRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    minHeight: 50,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  navRowCompact: {
    minHeight: 40,
    paddingVertical: 6,
  },
  rowLeading: {
    alignItems: "center",
    justifyContent: "center",
  },
  rowBody: {
    flex: 1,
    minWidth: 0,
    gap: 2,
  },
  countBadge: {
    minWidth: 22,
    height: 22,
    borderRadius: 11,
    paddingHorizontal: 7,
    alignItems: "center",
    justifyContent: "center",
  },
  countBadgeText: {
    fontSize: 12,
    fontWeight: "700",
  },
  searchBox: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    minHeight: 40,
    paddingHorizontal: 12,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
  },
  searchInput: {
    flex: 1,
    fontSize: 15,
    paddingVertical: 8,
  },
  headerButton: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    minWidth: 44,
    minHeight: 44,
    paddingHorizontal: 8,
    borderRadius: 10,
  },
  emptyWrap: {
    alignItems: "center",
    justifyContent: "center",
    paddingVertical: 44,
    paddingHorizontal: 24,
    gap: 12,
  },
  emptyIconCircle: {
    width: 48,
    height: 48,
    borderRadius: 24,
    alignItems: "center",
    justifyContent: "center",
  },
  banner: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth * 2,
  },
  swipeAction: {
    minWidth: 84,
    paddingHorizontal: 14,
    alignItems: "center",
    justifyContent: "center",
    gap: 4,
  },
});
