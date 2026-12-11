import React from "react";
import { Platform, Text, View } from "react-native";
import { CommonSwarmWordmark } from "./CommonSwarmWordmark.tsx";

export function brandTitleOffset(): number {
  return Platform.OS === "ios" && Platform.isPad ? 8 : 0;
}

export function CompactBrandTitle(
  props: {
    readonly allowFontScaling?: boolean;
    readonly accessibilityLabel?: string;
    readonly fit?: boolean;
  } = {},
) {
  return (
    <View
      accessible
      accessibilityRole="header"
      accessibilityLabel={props.accessibilityLabel ?? "CommonSwarm"}
      style={{
        flexDirection: "row",
        alignItems: "center",
        gap: 7,
        marginLeft: brandTitleOffset(),
        ...(props.fit ? { flexShrink: 1 } : {}),
      }}
    >
      <CommonSwarmWordmark height={18} />
      <Text
        allowFontScaling={props.allowFontScaling}
        maxFontSizeMultiplier={1.35}
        numberOfLines={1}
        style={{
          color: "#f0f0ed",
          fontSize: 17,
          fontWeight: "600",
          letterSpacing: -0.35,
        }}
      >
        CommonSwarm
      </Text>
    </View>
  );
}
