import React from "react";
import { StyleSheet, Text, View } from "react-native";
import {
  parseMarkdownBlocks,
  splitBrainTextSegments,
} from "../lib/mobile-format.ts";
import { MONO_FONT, triggerHaptic } from "./Primitives.tsx";
import { useMobileTheme } from "./ThemeContext.tsx";

export interface InlineBrainTextProps {
  readonly text: string;
  readonly knownTopics: readonly string[];
  readonly onOpenTopic?: (topic: string) => void;
  readonly fontSize?: number;
  readonly lineHeight?: number;
}

export function InlineBrainText({
  text,
  knownTopics,
  onOpenTopic,
  fontSize = 15,
  lineHeight = 22,
}: InlineBrainTextProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const segments = splitBrainTextSegments(text, knownTopics);
  return (
    <Text style={{ color: palette.prose, fontSize, lineHeight }}>
      {segments.map((seg, idx) =>
        seg.topic ? (
          <Text
            key={`${idx}:${seg.topic}`}
            onPress={() => {
              if (!onOpenTopic) return;
              triggerHaptic("light");
              onOpenTopic(seg.topic!);
            }}
            style={{
              color: palette.link,
              fontWeight: "600",
              textDecorationLine: "underline",
            }}
          >
            {seg.text}
          </Text>
        ) : (
          <Text key={`${idx}:t`}>{seg.text}</Text>
        ),
      )}
    </Text>
  );
}

export interface BrainMarkdownViewProps {
  readonly markdown: string;
  readonly knownTopics: readonly string[];
  readonly onOpenTopic?: (topic: string) => void;
}

export function BrainMarkdownView({
  markdown,
  knownTopics,
  onOpenTopic,
}: BrainMarkdownViewProps): React.ReactElement {
  const { palette } = useMobileTheme();
  const blocks = parseMarkdownBlocks(markdown);

  return (
    <View style={styles.container}>
      {blocks.map((block, index) => {
        if (block.kind === "heading") {
          const size = block.level === 1 ? 22 : block.level === 2 ? 18 : 16;
          const lh = block.level === 1 ? 28 : block.level === 2 ? 24 : 22;
          return (
            <Text
              key={`h-${index}`}
              style={{
                color: palette.ink,
                fontSize: size,
                lineHeight: lh,
                fontWeight: "700",
                marginTop: index === 0 ? 0 : 10,
              }}
            >
              {block.text}
            </Text>
          );
        }

        if (block.kind === "code") {
          return (
            <View
              key={`c-${index}`}
              style={[
                styles.codeBlock,
                { backgroundColor: palette.elevated, borderColor: palette.hairline },
              ]}
            >
              {block.language ? (
                <Text style={[styles.codeLang, { color: palette.muted }]}>{block.language}</Text>
              ) : null}
              <Text selectable style={[styles.codeText, { color: palette.body }]}>
                {block.code}
              </Text>
            </View>
          );
        }

        if (block.kind === "quote") {
          return (
            <View
              key={`q-${index}`}
              style={[
                styles.quoteBlock,
                { borderLeftColor: palette.accent, backgroundColor: palette.elevated },
              ]}
            >
              <InlineBrainText
                text={block.text}
                knownTopics={knownTopics}
                onOpenTopic={onOpenTopic}
              />
            </View>
          );
        }

        if (block.kind === "list_item") {
          return (
            <View key={`l-${index}`} style={styles.listRow}>
              <Text style={[styles.bullet, { color: palette.muted }]}>{block.bullet}</Text>
              <View style={{ flex: 1 }}>
                <InlineBrainText
                  text={block.text}
                  knownTopics={knownTopics}
                  onOpenTopic={onOpenTopic}
                />
              </View>
            </View>
          );
        }

        return (
          <InlineBrainText
            key={`p-${index}`}
            text={block.text}
            knownTopics={knownTopics}
            onOpenTopic={onOpenTopic}
          />
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    gap: 10,
  },
  codeBlock: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth * 2,
    padding: 12,
    gap: 6,
  },
  codeLang: {
    fontFamily: MONO_FONT,
    fontSize: 11,
    fontWeight: "600",
    textTransform: "uppercase",
  },
  codeText: {
    fontFamily: MONO_FONT,
    fontSize: 12.5,
    lineHeight: 18,
  },
  quoteBlock: {
    borderLeftWidth: 3,
    borderRadius: 8,
    paddingVertical: 8,
    paddingHorizontal: 12,
  },
  listRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 8,
    paddingLeft: 4,
  },
  bullet: {
    fontSize: 15,
    lineHeight: 22,
    minWidth: 14,
  },
});
