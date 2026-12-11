import React, { createContext, type ComponentProps, type ReactNode } from "react";
import { ScrollView, View } from "react-native";

export type ScrollEdgeEffects = Readonly<Record<string, unknown>> | undefined;

export const NativeScrollEdgeEffectsContext = createContext<ScrollEdgeEffects>(undefined);

export function NativeScrollViewMarker({
  children,
  style,
}: {
  readonly children?: ReactNode;
  readonly style?: unknown;
  readonly [key: string]: unknown;
}) {
  return <View style={style as never}>{children}</View>;
}

export function NativeScrollView(props: ComponentProps<typeof ScrollView>) {
  return <ScrollView {...props} />;
}
