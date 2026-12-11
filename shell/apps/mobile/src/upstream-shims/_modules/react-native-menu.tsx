import React from "react";
import { ActionSheetIOS, Platform, Pressable, View, type StyleProp, type ViewStyle } from "react-native";

export interface MenuAction {
  readonly id?: string;
  readonly title: string;
  readonly subtitle?: string;
  readonly image?: string;
  readonly imageColor?: string;
  readonly state?: "on" | "off" | "mixed";
  readonly attributes?: {
    readonly destructive?: boolean;
    readonly disabled?: boolean;
    readonly hidden?: boolean;
  };
  readonly subactions?: readonly MenuAction[];
}

export interface NativeActionEvent {
  readonly nativeEvent: {
    readonly event: string;
  };
}

export interface MenuComponentProps {
  readonly title?: string;
  readonly actions: readonly MenuAction[];
  readonly onPressAction?: (event: NativeActionEvent) => void;
  readonly shouldOpenOnLongPress?: boolean;
  readonly style?: StyleProp<ViewStyle>;
  readonly children?: React.ReactNode;
  readonly [key: string]: unknown;
}

export function MenuView({
  title,
  actions,
  onPressAction,
  shouldOpenOnLongPress,
  style,
  children,
}: MenuComponentProps) {
  const visibleActions = (actions ?? []).filter((a) => !a.attributes?.hidden);
  const openMenu = () => {
    if (visibleActions.length === 0) return;
    if (Platform.OS === "ios" && typeof ActionSheetIOS?.showActionSheetWithOptions === "function") {
      const options = [...visibleActions.map((a) => a.title), "Cancel"];
      const cancelButtonIndex = options.length - 1;
      const destructiveButtonIndex = visibleActions.findIndex((a) => a.attributes?.destructive);
      const disabledButtonIndices = visibleActions
        .map((a, idx) => (a.attributes?.disabled ? idx : -1))
        .filter((idx) => idx >= 0);
      ActionSheetIOS.showActionSheetWithOptions(
        {
          ...(title ? { title } : {}),
          options,
          cancelButtonIndex,
          ...(destructiveButtonIndex >= 0 ? { destructiveButtonIndex } : {}),
          ...(disabledButtonIndices.length > 0 ? { disabledButtonIndices } : {}),
        },
        (buttonIndex) => {
          const picked = visibleActions[buttonIndex];
          if (picked && picked.id) {
            onPressAction?.({ nativeEvent: { event: picked.id } });
          }
        },
      );
      return;
    }
    const first = visibleActions.find((a) => !a.attributes?.disabled && a.id);
    if (first?.id) {
      onPressAction?.({ nativeEvent: { event: first.id } });
    }
  };

  return (
    <Pressable
      onPress={shouldOpenOnLongPress ? undefined : openMenu}
      onLongPress={shouldOpenOnLongPress ? openMenu : undefined}
      style={style}
    >
      <View>{children}</View>
    </Pressable>
  );
}

export default { MenuView };
