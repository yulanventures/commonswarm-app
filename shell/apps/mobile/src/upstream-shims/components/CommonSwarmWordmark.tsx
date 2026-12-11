import React from "react";
import { View } from "react-native";
import Svg, { Path, Rect } from "react-native-svg";

export interface CommonSwarmWordmarkProps {
  readonly height?: number;
  readonly color?: string;
  readonly colorClassName?: string;
}

export function CommonSwarmWordmark({
  height = 16,
  color = "#f0f0ed",
}: CommonSwarmWordmarkProps) {
  return (
    <View style={{ width: height, height, alignItems: "center", justifyContent: "center" }}>
      <Svg width={height} height={height} viewBox="0 0 32 32">
        <Path
          d="M22.6 8.15a9.7 9.7 0 1 0 0 15.7"
          fill="none"
          stroke={color}
          strokeWidth={4.8}
          strokeLinecap="round"
        />
        <Rect x={18.35} y={11.4} width={9.2} height={9.2} rx={2.35} fill="#d6f25c" />
      </Svg>
    </View>
  );
}

export default CommonSwarmWordmark;
