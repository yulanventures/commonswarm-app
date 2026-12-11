import React from "react";
import { Text, View, type StyleProp, type TextStyle, type ViewStyle } from "react-native";

export type MarkdownStyle = Record<string, unknown>;
export type LinkPillContent = { readonly text?: string; readonly [key: string]: unknown };
export type MarkdownImageSource = { readonly uri?: string; readonly [key: string]: unknown };
export type MarkdownImageOccurrence = { readonly url: string; readonly [key: string]: unknown };
export type SelectionCopyEvent = { readonly nativeEvent?: { readonly text?: string } };
export type RenderedTextChangeEvent = { readonly nativeEvent?: { readonly text?: string } };
export type TextPressEvent = { readonly nativeEvent?: { readonly offset?: number } };

export interface EnrichedMarkdownTextProps {
  readonly markdown?: string;
  readonly style?: StyleProp<TextStyle>;
  readonly containerStyle?: StyleProp<ViewStyle>;
  readonly selectable?: boolean;
  readonly [key: string]: unknown;
}

export function EnrichedMarkdownText({
  markdown,
  style,
  selectable = true,
}: EnrichedMarkdownTextProps) {
  return (
    <Text selectable={selectable} style={[{ color: "#c5ccd6", fontSize: 15, lineHeight: 22 }, style]}>
      {markdown ?? ""}
    </Text>
  );
}

export function EnrichedMarkdown({
  markdown,
  style,
  selectable = true,
}: EnrichedMarkdownTextProps) {
  return (
    <View>
      <EnrichedMarkdownText markdown={markdown} style={style} selectable={selectable} />
    </View>
  );
}

export default EnrichedMarkdownText;
