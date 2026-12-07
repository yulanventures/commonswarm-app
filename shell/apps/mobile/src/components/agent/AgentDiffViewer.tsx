import React, { useEffect, useMemo, useState } from "react";
import {
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from "react-native";
import * as Clipboard from "expo-clipboard";
import type { DiffHunk } from "../../../../../packages/session-client/src/index.ts";
import type { MobileThemePalette } from "../../constants.ts";
import {
  parseUnifiedDiffHunks,
  type DiffSyntaxTokenKind,
  type ParsedDiffFile,
} from "../../lib/diff-parser.ts";
import {
  resolveMobileMonoFontFamily,
  resolveMobileTextFontFamily,
} from "../../lib/mobile-25-preferences.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { EmptyState, triggerHaptic } from "../../ui/Primitives.tsx";
import { useOptionalMobileTheme } from "../../ui/ThemeContext.tsx";

const DEFAULT_PLATFORM =
  Platform.OS === "ios" ? "ios" : Platform.OS === "android" ? "android" : "web";
const MONO_FONT = resolveMobileMonoFontFamily("system", DEFAULT_PLATFORM);

function isDarkPalette(palette: MobileThemePalette): boolean {
  return palette.canvas.toLowerCase().startsWith("#0") || palette.canvas.toLowerCase().startsWith("#1");
}

function syntaxColorForToken(
  kind: DiffSyntaxTokenKind,
  palette: MobileThemePalette,
  dark: boolean,
): string {
  switch (kind) {
    case "keyword":
      return dark ? "#D6F25C" : "#526619";
    case "string":
      return dark ? "#93C5FD" : "#1D4ED8";
    case "comment":
      return palette.muted;
    case "number":
      return dark ? "#FDBA74" : "#B45309";
    case "type":
      return dark ? "#C4B5FD" : "#6D28D9";
    case "property":
      return dark ? "#86EFAC" : "#15803D";
    default:
      return palette.ink;
  }
}

export interface AgentDiffViewerProps {
  readonly diffHunks: readonly DiffHunk[];
  readonly contextFenceKey: string;
  readonly palette: MobileThemePalette;
  readonly initialFocusedFilePath?: string | null;
}

export function AgentDiffViewer({
  diffHunks,
  contextFenceKey,
  palette,
  initialFocusedFilePath = null,
}: AgentDiffViewerProps): React.ReactElement {
  const theme = useOptionalMobileTheme();
  const textFontFamily =
    theme?.textFontFamily ?? resolveMobileTextFontFamily("system", DEFAULT_PLATFORM);
  const monoFontFamily =
    theme?.monoFontFamily ?? resolveMobileMonoFontFamily("system", DEFAULT_PLATFORM);
  const codeFontSize = theme?.typography.codeSurface.fontSize ?? 11.5;
  const codeLineHeight = theme?.typography.codeSurface.rowHeight ?? 19;
  const lineNumberFontSize = theme?.typography.codeSurface.lineNumberFontSize ?? 10.5;
  const doc = useMemo(
    () => parseUnifiedDiffHunks(diffHunks, { orderForReview: true }),
    [diffHunks],
  );
  const dark = useMemo(() => isDarkPalette(palette), [palette]);

  const [expandedPaths, setExpandedPaths] = useState<Readonly<Record<string, boolean>>>({});
  const [filesSheetOpen, setFilesSheetOpen] = useState(false);
  const [focusedFilePath, setFocusedFilePath] = useState<string | null>(initialFocusedFilePath);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  // Fence all inspector UI state strictly to contextFenceKey (clears on account/workspace switch).
  useEffect(() => {
    setExpandedPaths({});
    setFilesSheetOpen(false);
    setFocusedFilePath(initialFocusedFilePath);
    setCopiedPath(null);
  }, [contextFenceKey, initialFocusedFilePath]);

  const visibleFiles = useMemo<readonly ParsedDiffFile[]>(() => {
    if (!focusedFilePath) return doc.files;
    const match = doc.files.find((f) => f.filePath === focusedFilePath);
    return match ? [match] : doc.files;
  }, [doc.files, focusedFilePath]);

  const toggleFile = (filePath: string) => {
    triggerHaptic("selection");
    setExpandedPaths((prev) => {
      const currentlyExpanded =
        prev[filePath] !== undefined
          ? prev[filePath]
          : doc.files.length <= 2 || focusedFilePath === filePath;
      return { ...prev, [filePath]: !currentlyExpanded };
    });
  };

  const handleCopyPath = async (filePath: string) => {
    try {
      await Clipboard.setStringAsync(filePath);
      triggerHaptic("light");
      setCopiedPath(filePath);
      setTimeout(() => {
        setCopiedPath((prev) => (prev === filePath ? null : prev));
      }, 1400);
    } catch {
      // Ignore clipboard failures on headless runtimes.
    }
  };

  if (doc.fileCount === 0) {
    return <EmptyState icon="diff" title="No diffs yet" />;
  }

  return (
    <View testID="agent-diff-viewer" style={styles.container}>
      {/* Summary Header & Files Sheet Trigger */}
      <View
        style={[
          styles.summaryBar,
          { backgroundColor: palette.raised, borderColor: palette.hairline },
        ]}
      >
        <View style={styles.summaryStats}>
          <AppSymbol name="diff" size={15} color={palette.secondary} />
          <Text style={[styles.summaryLabel, { color: palette.ink, fontFamily: textFontFamily }]}>
            {doc.fileCount} {doc.fileCount === 1 ? "file" : "files"}
          </Text>
          <View style={[styles.statPill, { backgroundColor: palette.workingSurface }]}>
            <Text style={[styles.statText, { color: palette.workingInk, fontFamily: monoFontFamily }]}>
              +{doc.totalAdded}
            </Text>
          </View>
          <View style={[styles.statPill, { backgroundColor: palette.dangerSurface }]}>
            <Text style={[styles.statText, { color: palette.dangerInk, fontFamily: monoFontFamily }]}>
              -{doc.totalRemoved}
            </Text>
          </View>
        </View>

        <View style={styles.summaryActions}>
          {focusedFilePath ? (
            <Pressable
              accessibilityRole="button"
              onPress={() => {
                triggerHaptic("selection");
                setFocusedFilePath(null);
              }}
              style={[
                styles.filesButton,
                { borderColor: palette.border, backgroundColor: palette.canvas },
              ]}
            >
              <Text style={[styles.filesButtonText, { color: palette.ink }]}>
                All
              </Text>
            </Pressable>
          ) : null}
          <Pressable
            testID="diff-files-sheet-trigger"
            accessibilityRole="button"
            onPress={() => {
              triggerHaptic("light");
              setFilesSheetOpen(true);
            }}
            style={[
              styles.filesButton,
              { borderColor: palette.border, backgroundColor: palette.subtle },
            ]}
          >
            <AppSymbol name="files" size={13} color={palette.ink} />
            <Text style={[styles.filesButtonText, { color: palette.ink }]}>
              Files
            </Text>
          </Pressable>
        </View>
      </View>

      {/* File Cards */}
      {visibleFiles.map((file) => {
        const isExpanded =
          expandedPaths[file.filePath] !== undefined
            ? expandedPaths[file.filePath]
            : doc.files.length <= 2 || focusedFilePath === file.filePath;

        return (
          <View
            key={file.filePath}
            testID={`diff-file-card-${file.fileName}`}
            style={[
              styles.fileCard,
              { backgroundColor: palette.raised, borderColor: palette.hairline },
            ]}
          >
            <Pressable
              accessibilityRole="button"
              onPress={() => toggleFile(file.filePath)}
              style={styles.fileHeader}
            >
              <AppSymbol
                name={isExpanded ? "chevronDown" : "chevronRight"}
                size={13}
                color={palette.muted}
              />
              <View style={styles.fileNameStack}>
                <Text
                  numberOfLines={1}
                  style={[styles.fileNameText, { color: palette.ink, fontFamily: monoFontFamily }]}
                >
                  {file.fileName}
                </Text>
                {file.directory ? (
                  <Text
                    numberOfLines={1}
                    style={[styles.fileDirText, { color: palette.muted, fontFamily: monoFontFamily }]}
                  >
                    {file.directory}
                  </Text>
                ) : null}
              </View>

              <View style={styles.fileStatsRow}>
                {file.addedLines > 0 ? (
                  <Text style={[styles.statText, { color: palette.workingInk }]}>
                    +{file.addedLines}
                  </Text>
                ) : null}
                {file.removedLines > 0 ? (
                  <Text style={[styles.statText, { color: palette.dangerInk }]}>
                    -{file.removedLines}
                  </Text>
                ) : null}
                <Pressable
                  accessibilityRole="button"
                  hitSlop={8}
                  onPress={() => void handleCopyPath(file.filePath)}
                  style={styles.copyIconBtn}
                >
                  <AppSymbol
                    name={copiedPath === file.filePath ? "check" : "copy"}
                    size={13}
                    color={
                      copiedPath === file.filePath
                        ? palette.working
                        : palette.muted
                    }
                  />
                </Pressable>
              </View>
            </Pressable>

            {isExpanded ? (
              <View
                style={[
                  styles.fileCodeContainer,
                  {
                    borderTopColor: palette.hairline,
                    backgroundColor: palette.canvas,
                  },
                ]}
              >
                {file.isBinary ? (
                  <View style={styles.binaryRow}>
                    <Text style={[styles.hunkHeaderText, { color: palette.muted }]}>
                      Binary file changed
                    </Text>
                  </View>
                ) : (
                  file.hunks.map((hunk) => (
                    <View key={hunk.id}>
                      <View
                        style={[
                          styles.hunkHeaderBar,
                          {
                            backgroundColor: palette.elevated,
                            borderBottomColor: palette.hairline,
                          },
                        ]}
                      >
                        <Text
                          numberOfLines={1}
                          style={[styles.hunkHeaderText, { color: palette.skyInk, fontFamily: monoFontFamily }]}
                        >
                          {hunk.header}
                        </Text>
                      </View>
                      <ScrollView
                        horizontal
                        showsHorizontalScrollIndicator={false}
                        contentContainerStyle={styles.hunkScrollContent}
                      >
                        <View style={styles.hunkLinesColumn}>
                          {hunk.lines.map((line) => {
                            const rowBg =
                              line.kind === "add"
                                ? palette.workingSurface
                                : line.kind === "del"
                                  ? palette.dangerSurface
                                  : "transparent";
                            const gutterColor =
                              line.kind === "add"
                                ? palette.workingInk
                                : line.kind === "del"
                                  ? palette.dangerInk
                                  : palette.muted;
                            const prefixColor =
                              line.kind === "add"
                                ? palette.workingInk
                                : line.kind === "del"
                                  ? palette.dangerInk
                                  : palette.muted;

                            return (
                              <View
                                key={line.id}
                                style={[styles.codeLineRow, { backgroundColor: rowBg }]}
                              >
                                <Text
                                  style={[
                                    styles.lineNumGutter,
                                    {
                                      color: gutterColor,
                                      fontFamily: monoFontFamily,
                                      fontSize: lineNumberFontSize,
                                      lineHeight: codeLineHeight,
                                    },
                                  ]}
                                >
                                  {line.oldLineNumber !== null
                                    ? String(line.oldLineNumber).padStart(3, " ")
                                    : "   "}
                                </Text>
                                <Text
                                  style={[
                                    styles.lineNumGutter,
                                    styles.lineNumNew,
                                    {
                                      color: gutterColor,
                                      borderRightColor: palette.hairline,
                                      fontFamily: monoFontFamily,
                                      fontSize: lineNumberFontSize,
                                      lineHeight: codeLineHeight,
                                    },
                                  ]}
                                >
                                  {line.newLineNumber !== null
                                    ? String(line.newLineNumber).padStart(3, " ")
                                    : "   "}
                                </Text>
                                <Text
                                  style={[
                                    styles.linePrefix,
                                    {
                                      color: prefixColor,
                                      fontFamily: monoFontFamily,
                                      fontSize: codeFontSize,
                                      lineHeight: codeLineHeight,
                                    },
                                  ]}
                                >
                                  {line.prefix || " "}
                                </Text>
                                <Text
                                  testID="diff-code-line-text"
                                  style={[
                                    styles.codeText,
                                    {
                                      fontFamily: monoFontFamily,
                                      fontSize: codeFontSize,
                                      lineHeight: codeLineHeight,
                                    },
                                  ]}
                                >
                                  {line.tokens.length === 0 ? (
                                    <Text style={{ color: palette.ink }}> </Text>
                                  ) : (
                                    line.tokens.map((tok, tokIdx) => (
                                      <Text
                                        key={tokIdx}
                                        style={{
                                          color:
                                            line.kind === "meta"
                                              ? palette.muted
                                              : syntaxColorForToken(tok.kind, palette, dark),
                                        }}
                                      >
                                        {tok.text}
                                      </Text>
                                    ))
                                  )}
                                </Text>
                              </View>
                            );
                          })}
                        </View>
                      </ScrollView>
                    </View>
                  ))
                )}

                {file.truncated ? (
                  <View
                    style={[
                      styles.truncatedBar,
                      {
                        backgroundColor: palette.elevated,
                        borderTopColor: palette.hairline,
                      },
                    ]}
                  >
                    <Text style={[styles.hunkHeaderText, { color: palette.muted }]}>
                      Patch truncated at 400 lines
                    </Text>
                  </View>
                ) : null}
              </View>
            ) : null}
          </View>
        );
      })}

      {/* Native Diff Files Sheet Modal */}
      <Modal
        visible={filesSheetOpen}
        transparent
        animationType="slide"
        onRequestClose={() => setFilesSheetOpen(false)}
      >
        <View style={styles.sheetScrim}>
          <Pressable
            style={styles.sheetBackdropTap}
            onPress={() => setFilesSheetOpen(false)}
          />
          <View
            style={[
              styles.sheetCard,
              { backgroundColor: palette.raised, borderColor: palette.border },
            ]}
          >
            <View style={styles.sheetHandleWrap}>
              <View style={[styles.sheetHandle, { backgroundColor: palette.border }]} />
            </View>
            <View style={styles.sheetHeader}>
              <Text style={[styles.sheetTitle, { color: palette.ink }]}>
                Changed files ({doc.fileCount})
              </Text>
              <Pressable
                accessibilityRole="button"
                onPress={() => setFilesSheetOpen(false)}
                style={[
                  styles.sheetCloseBtn,
                  { backgroundColor: palette.subtle },
                ]}
              >
                <AppSymbol name="close" size={14} color={palette.ink} />
              </Pressable>
            </View>
            <ScrollView contentContainerStyle={styles.sheetList}>
              <Pressable
                onPress={() => {
                  triggerHaptic("selection");
                  setFocusedFilePath(null);
                  setFilesSheetOpen(false);
                }}
                style={[
                  styles.sheetRow,
                  {
                    backgroundColor: !focusedFilePath ? palette.selected : palette.canvas,
                    borderColor: !focusedFilePath ? palette.accent : palette.hairline,
                  },
                ]}
              >
                <Text style={[styles.fileNameText, { color: palette.ink, flex: 1 }]}>
                  All files
                </Text>
                <Text style={[styles.statText, { color: palette.workingInk }]}>
                  +{doc.totalAdded}
                </Text>
                <Text style={[styles.statText, { color: palette.dangerInk }]}>
                  -{doc.totalRemoved}
                </Text>
              </Pressable>

              {doc.files.map((file) => {
                const selected = focusedFilePath === file.filePath;
                return (
                  <Pressable
                    key={file.filePath}
                    onPress={() => {
                      triggerHaptic("selection");
                      setFocusedFilePath(file.filePath);
                      setExpandedPaths((prev) => ({ ...prev, [file.filePath]: true }));
                      setFilesSheetOpen(false);
                    }}
                    style={[
                      styles.sheetRow,
                      {
                        backgroundColor: selected ? palette.selected : palette.canvas,
                        borderColor: selected ? palette.accent : palette.hairline,
                      },
                    ]}
                  >
                    <View style={styles.fileNameStack}>
                      <Text
                        numberOfLines={1}
                        style={[styles.fileNameText, { color: palette.ink }]}
                      >
                        {file.fileName}
                      </Text>
                      {file.directory ? (
                        <Text
                          numberOfLines={1}
                          style={[styles.fileDirText, { color: palette.muted }]}
                        >
                          {file.directory}
                        </Text>
                      ) : null}
                    </View>
                    <View style={styles.fileStatsRow}>
                      <Text style={[styles.statText, { color: palette.workingInk }]}>
                        +{file.addedLines}
                      </Text>
                      <Text style={[styles.statText, { color: palette.dangerInk }]}>
                        -{file.removedLines}
                      </Text>
                    </View>
                  </Pressable>
                );
              })}
            </ScrollView>
          </View>
        </View>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    gap: 10,
  },
  summaryBar: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 12,
    paddingVertical: 9,
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    gap: 8,
  },
  summaryStats: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    flexShrink: 1,
  },
  summaryLabel: {
    fontSize: 13,
    fontWeight: "600",
  },
  summaryActions: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  statPill: {
    paddingHorizontal: 6,
    paddingVertical: 2,
    borderRadius: 6,
  },
  statText: {
    fontSize: 11.5,
    fontWeight: "600",
    fontFamily: MONO_FONT,
  },
  filesButton: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    minHeight: 32,
    paddingHorizontal: 10,
    borderRadius: 8,
    borderWidth: StyleSheet.hairlineWidth,
  },
  filesButtonText: {
    fontSize: 12.5,
    fontWeight: "600",
  },
  fileCard: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    overflow: "hidden",
  },
  fileHeader: {
    minHeight: 46,
    paddingHorizontal: 12,
    paddingVertical: 9,
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  fileNameStack: {
    flex: 1,
    minWidth: 0,
    gap: 1,
  },
  fileNameText: {
    fontSize: 13,
    fontWeight: "600",
    fontFamily: MONO_FONT,
  },
  fileDirText: {
    fontSize: 11,
    fontFamily: MONO_FONT,
  },
  fileStatsRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  copyIconBtn: {
    padding: 4,
  },
  fileCodeContainer: {
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  binaryRow: {
    padding: 12,
  },
  hunkHeaderBar: {
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  hunkHeaderText: {
    fontSize: 11,
    fontFamily: MONO_FONT,
  },
  hunkScrollContent: {
    minWidth: "100%",
  },
  hunkLinesColumn: {
    minWidth: "100%",
    paddingVertical: 4,
  },
  codeLineRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    paddingRight: 12,
    minHeight: 19,
  },
  lineNumGutter: {
    width: 30,
    textAlign: "right",
    paddingRight: 5,
    fontSize: 10.5,
    lineHeight: 19,
    fontFamily: MONO_FONT,
    opacity: 0.75,
  },
  lineNumNew: {
    borderRightWidth: StyleSheet.hairlineWidth,
    marginRight: 6,
  },
  linePrefix: {
    width: 12,
    fontSize: 11.5,
    lineHeight: 19,
    fontWeight: "700",
    fontFamily: MONO_FONT,
  },
  codeText: {
    fontSize: 11.5,
    lineHeight: 19,
    fontFamily: MONO_FONT,
  },
  truncatedBar: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  sheetScrim: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.52)",
    justifyContent: "flex-end",
  },
  sheetBackdropTap: {
    flex: 1,
  },
  sheetCard: {
    maxHeight: "70%",
    borderTopLeftRadius: 18,
    borderTopRightRadius: 18,
    borderTopWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 16,
    paddingBottom: 28,
    gap: 12,
  },
  sheetHandleWrap: {
    alignItems: "center",
    paddingTop: 10,
  },
  sheetHandle: {
    width: 36,
    height: 4,
    borderRadius: 2,
  },
  sheetHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  sheetTitle: {
    fontSize: 16,
    fontWeight: "700",
  },
  sheetCloseBtn: {
    width: 32,
    height: 32,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
  },
  sheetList: {
    gap: 8,
    paddingBottom: 8,
  },
  sheetRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    minHeight: 48,
    paddingHorizontal: 12,
    paddingVertical: 9,
    borderRadius: 10,
    borderWidth: StyleSheet.hairlineWidth,
  },
});
