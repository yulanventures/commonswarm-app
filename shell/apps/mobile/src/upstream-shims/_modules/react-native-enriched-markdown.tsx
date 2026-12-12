import React from "react";
import {
  Linking,
  Platform,
  Text,
  View,
  type StyleProp,
  type TextStyle,
  type ViewStyle,
} from "react-native";
import {
  parseSafeMarkdownBlocks,
  parseSafeMarkdownInline,
  sanitizeMarkdownExternalUrl,
  type SafeMarkdownBlock,
  type SafeMarkdownInlineToken,
} from "../../lib/mobile-markdown.ts";

export { sanitizeMarkdownExternalUrl, parseSafeMarkdownBlocks, parseSafeMarkdownInline };
export type { SafeMarkdownBlock, SafeMarkdownInlineToken };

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
  readonly onLinkPress?: (event: { readonly url: string }) => void;
  readonly [key: string]: unknown;
}

const MONO_FONT = Platform.OS === "ios" ? "Menlo" : "monospace";

function renderInlineTokens(
  tokens: readonly SafeMarkdownInlineToken[],
  onOpenLink: (url: string) => void,
  keyPrefix: string,
): React.ReactNode[] {
  return tokens.map((token, idx) => {
    const key = `${keyPrefix}:${idx}`;
    switch (token.kind) {
      case "code":
        return (
          <Text
            key={key}
            style={{
              fontFamily: MONO_FONT,
              fontSize: 13,
              color: "#e6edf3",
              backgroundColor: "#1b1f26",
            }}
          >
            {` ${token.text} `}
          </Text>
        );
      case "bold":
        return (
          <Text key={key} style={{ fontWeight: "700", color: "#f0f0ed" }}>
            {token.text}
          </Text>
        );
      case "link":
        return (
          <Text
            key={key}
            onPress={() => onOpenLink(token.url)}
            style={{ color: "#d6f25c", textDecorationLine: "underline" }}
          >
            {token.label}
          </Text>
        );
      case "text":
      default:
        return <React.Fragment key={key}>{token.text}</React.Fragment>;
    }
  });
}

export function EnrichedMarkdownText({
  markdown,
  style,
  containerStyle,
  selectable = true,
  onLinkPress,
}: EnrichedMarkdownTextProps) {
  const blocks = parseSafeMarkdownBlocks(markdown ?? "");
  const openLink = (rawUrl: string) => {
    const safeUrl = sanitizeMarkdownExternalUrl(rawUrl);
    if (!safeUrl) return;
    if (onLinkPress) {
      onLinkPress({ url: safeUrl });
      return;
    }
    void Linking.openURL(safeUrl).catch(() => {});
  };

  if (blocks.length === 0) {
    return null;
  }

  return (
    <View style={[{ gap: 6 }, containerStyle]}>
      {blocks.map((block, idx) => {
        if (block.kind === "code_block") {
          return (
            <View
              key={`cb:${idx}`}
              style={{
                backgroundColor: "#111317",
                borderColor: "#292c31",
                borderWidth: 1,
                borderRadius: 8,
                paddingHorizontal: 10,
                paddingVertical: 8,
                gap: 4,
              }}
            >
              {block.language ? (
                <Text
                  style={{
                    color: "#777e88",
                    fontSize: 11,
                    fontFamily: MONO_FONT,
                  }}
                >
                  {block.language}
                </Text>
              ) : null}
              <Text
                selectable={selectable}
                style={{
                  color: "#e6edf3",
                  fontSize: 13,
                  lineHeight: 19,
                  fontFamily: MONO_FONT,
                }}
              >
                {block.code}
              </Text>
            </View>
          );
        }
        if (block.kind === "heading") {
          const fontSize = block.level <= 1 ? 18 : block.level === 2 ? 16 : 15;
          return (
            <Text
              key={`h:${idx}`}
              selectable={selectable}
              style={[{ color: "#f0f0ed", fontSize, fontWeight: "700", lineHeight: fontSize + 6 }, style]}
            >
              {renderInlineTokens(parseSafeMarkdownInline(block.text), openLink, `h:${idx}`)}
            </Text>
          );
        }
        if (block.kind === "list_item") {
          return (
            <View key={`li:${idx}`} style={{ flexDirection: "row", gap: 6, paddingLeft: 4 }}>
              <Text style={{ color: "#969ba5", fontSize: 15, lineHeight: 22 }}>{block.marker}</Text>
              <Text
                selectable={selectable}
                style={[{ flex: 1, color: "#c5ccd6", fontSize: 15, lineHeight: 22 }, style]}
              >
                {renderInlineTokens(parseSafeMarkdownInline(block.text), openLink, `li:${idx}`)}
              </Text>
            </View>
          );
        }
        return (
          <Text
            key={`p:${idx}`}
            selectable={selectable}
            style={[{ color: "#c5ccd6", fontSize: 15, lineHeight: 22 }, style]}
          >
            {renderInlineTokens(parseSafeMarkdownInline(block.text), openLink, `p:${idx}`)}
          </Text>
        );
      })}
    </View>
  );
}

export function EnrichedMarkdown({
  markdown,
  style,
  containerStyle,
  selectable = true,
  onLinkPress,
}: EnrichedMarkdownTextProps) {
  return (
    <EnrichedMarkdownText
      markdown={markdown}
      style={style}
      containerStyle={containerStyle}
      selectable={selectable}
      onLinkPress={onLinkPress}
    />
  );
}

export default EnrichedMarkdownText;
