import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Modal,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import * as Clipboard from "expo-clipboard";
import { LegendList } from "@legendapp/list/react-native";
import {
  FILE_CONTENT_WARNING,
  type WorkspaceFileRecord,
} from "../../../../packages/contracts/src/index.ts";
import {
  classifyMobileFilePreview,
  type MobileFilePreviewDecision,
} from "../file-preview.ts";
import {
  formatSelectedFileKey,
  loadFencedFilePreview,
  resolveFencedFileDownload,
} from "../lib/file-inspector-fence.ts";
import {
  filterWorkspaceFiles,
  formatCompactTimestamp,
  formatFileSize,
} from "../lib/mobile-format.ts";
import { MOBILE_SHAPE } from "../lib/mobile-theme.ts";
import { AppSymbol, type AppSymbolId } from "../ui/AppSymbol.tsx";
import {
  AppText,
  Button,
  Chip,
  EmptyState,
  ErrorBanner,
  ListSection,
  MONO_FONT,
  NavigationRow,
  Notice,
  SearchField,
  triggerHaptic,
} from "../ui/Primitives.tsx";
import { useMobileTheme } from "../ui/ThemeContext.tsx";
import { useMobileHost } from "./MobileHostContext.tsx";

function fileIconFor(decision: MobileFilePreviewDecision, contentType: string): AppSymbolId {
  if (decision.mode === "inline-raster") return "image";
  if (decision.mode === "inline-text") return "document";
  if (contentType.includes("json") || contentType.includes("javascript") || contentType.includes("xml")) {
    return "code";
  }
  return "file";
}

function previewBadgeLabel(decision: MobileFilePreviewDecision): string {
  if (decision.mode === "inline-raster") return "Image";
  if (decision.mode === "inline-text") return "Text";
  return "Share sheet";
}

export function FilesScreen(): React.ReactElement {
  const { palette } = useMobileTheme();
  const { host, contextFenceKey, controllerState, onOpenExternalUrl } = useMobileHost();
  const [query, setQuery] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [selectedFile, setSelectedFile] = useState<WorkspaceFileRecord | null>(null);
  const [previewText, setPreviewText] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [copiedSha, setCopiedSha] = useState(false);

  const mountedRef = useRef(true);
  const fenceKeyRef = useRef(contextFenceKey);
  const requestSeqRef = useRef(0);
  const selectedFileKeyRef = useRef<string | null>(null);

  fenceKeyRef.current = contextFenceKey;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestSeqRef.current += 1;
      selectedFileKeyRef.current = null;
    };
  }, []);

  const clearInspector = useCallback(() => {
    requestSeqRef.current += 1;
    selectedFileKeyRef.current = null;
    setSelectedFile(null);
    setPreviewText(null);
    setPreviewLoading(false);
    setPreviewError(null);
    setCopiedSha(false);
  }, []);

  // Immediately clear inspector state and invalidate in-flight preview/download completions
  // whenever the active account, workspace, or viewGeneration changes.
  useEffect(() => {
    setQuery("");
    clearInspector();
  }, [contextFenceKey, clearInspector]);

  const files = useMemo(
    () => filterWorkspaceFiles(controllerState.files, query),
    [controllerState.files, query],
  );

  const handleRefresh = useCallback(async () => {
    setRefreshing(true);
    try {
      await host.controller.refreshFiles();
    } finally {
      if (mountedRef.current) setRefreshing(false);
    }
  }, [host]);

  const handleSelectFile = useCallback(
    async (file: WorkspaceFileRecord) => {
      const seq = ++requestSeqRef.current;
      const pinned = host.accounts.pinContext();
      const fenceKey = fenceKeyRef.current;
      const fileKey = formatSelectedFileKey(file.fileId, file.currentVersion);
      selectedFileKeyRef.current = fileKey;

      setSelectedFile(file);
      setPreviewText(null);
      setPreviewError(null);
      setCopiedSha(false);

      const decision = classifyMobileFilePreview({
        name: file.name,
        declaredMimeType: file.contentType,
      });

      if (decision.mode !== "inline-text" || file.sizeBytes > 256 * 1024) {
        setPreviewLoading(false);
        return;
      }

      setPreviewLoading(true);
      const result = await loadFencedFilePreview({
        file,
        fence: {
          pinned,
          fenceKey,
          seq,
          fileId: file.fileId,
          versionN: file.currentVersion ?? null,
          getCurrentFenceKey: () => fenceKeyRef.current,
          getCurrentSeq: () => requestSeqRef.current,
          getSelectedFileKey: () => selectedFileKeyRef.current,
          isMounted: () => mountedRef.current,
        },
        loadAttachmentBlob: (req) => host.controller.loadAttachmentBlob(req),
      });

      if (result.status === "stale") {
        return;
      }
      setPreviewLoading(false);
      if (result.status === "ready") {
        setPreviewText(result.text);
      } else if (result.status === "handoff_required" || result.status === "error") {
        setPreviewError(result.message);
      }
    },
    [host],
  );

  const handleOpenExternal = useCallback(
    async (file: WorkspaceFileRecord) => {
      const seq = requestSeqRef.current;
      const pinned = host.accounts.pinContext();
      const fenceKey = fenceKeyRef.current;
      setPreviewError(null);

      const result = await resolveFencedFileDownload({
        file,
        fence: {
          pinned,
          fenceKey,
          seq,
          fileId: file.fileId,
          versionN: file.currentVersion ?? null,
          getCurrentFenceKey: () => fenceKeyRef.current,
          getCurrentSeq: () => requestSeqRef.current,
          getSelectedFileKey: () => selectedFileKeyRef.current,
          isMounted: () => mountedRef.current,
        },
        resolveAttachmentDownloadUrl: (req) =>
          host.controller.resolveAttachmentDownloadUrl(req),
      });

      if (result.status === "stale") {
        return;
      }
      if (result.status === "ready") {
        await onOpenExternalUrl(result.url);
      } else {
        setPreviewError(result.message);
      }
    },
    [host, onOpenExternalUrl],
  );

  const selectedDecision = selectedFile
    ? classifyMobileFilePreview({
        name: selectedFile.name,
        declaredMimeType: selectedFile.contentType,
      })
    : null;

  return (
    <View style={[styles.screen, { backgroundColor: palette.canvas }]}>
      <LegendList
        data={files as WorkspaceFileRecord[]}
        keyExtractor={(item) => item.fileId}
        estimatedItemSize={64}
        recycleItems
        contentContainerStyle={styles.listContent}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void handleRefresh()}
            tintColor={palette.muted}
          />
        }
        ListHeaderComponent={
          <View style={styles.listHeader}>
            <SearchField
              value={query}
              onChangeText={setQuery}
              placeholder="Filter files"
              testID="files-search-input"
            />
            <Notice message={FILE_CONTENT_WARNING} tone="needsYou" icon="warning" />
          </View>
        }
        ListEmptyComponent={
          <EmptyState
            icon="files"
            title={query ? "No matching files" : "No files"}
          />
        }
        renderItem={({ item, index }) => {
          const decision = classifyMobileFilePreview({
            name: item.name,
            declaredMimeType: item.contentType,
          });
          const isFirst = index === 0;
          const isLast = index === files.length - 1;
          const meta = [
            formatFileSize(item.sizeBytes),
            item.uploadedBy ?? undefined,
            formatCompactTimestamp(item.uploadedAt) || undefined,
          ]
            .filter(Boolean)
            .join(" · ");

          return (
            <View
              style={[
                styles.groupedItem,
                {
                  backgroundColor: palette.raised,
                  borderColor: palette.hairline,
                  borderTopLeftRadius: isFirst ? MOBILE_SHAPE.group.ios : 0,
                  borderTopRightRadius: isFirst ? MOBILE_SHAPE.group.ios : 0,
                  borderBottomLeftRadius: isLast ? MOBILE_SHAPE.group.ios : 0,
                  borderBottomRightRadius: isLast ? MOBILE_SHAPE.group.ios : 0,
                  borderTopWidth: isFirst ? StyleSheet.hairlineWidth : 0,
                  borderBottomWidth: isLast ? StyleSheet.hairlineWidth : 0,
                },
              ]}
            >
              <NavigationRow
                testID={`file-row-${item.fileId}`}
                title={item.name}
                subtitle={meta}
                leading={
                  <View style={[styles.iconBox, { backgroundColor: palette.subtle }]}>
                    <AppSymbol
                      name={fileIconFor(decision, item.contentType)}
                      size={16}
                      color={palette.secondary}
                    />
                  </View>
                }
                trailing={
                  <Chip
                    label={previewBadgeLabel(decision)}
                    tone={decision.mode === "os-share-sheet" ? "needsYou" : "neutral"}
                  />
                }
                isLast={isLast}
                onPress={() => void handleSelectFile(item)}
              />
            </View>
          );
        }}
      />

      <Modal
        visible={selectedFile !== null}
        animationType="slide"
        presentationStyle="pageSheet"
        onRequestClose={clearInspector}
      >
        <SafeAreaView style={[styles.modalRoot, { backgroundColor: palette.canvas }]}>
          <View style={[styles.modalHeader, { borderBottomColor: palette.hairline }]}>
            <AppText role="headline" weight="600" numberOfLines={1} style={{ flex: 1 }}>
              {selectedFile?.name ?? "File"}
            </AppText>
            <Button label="Done" tone="ghost" size="compact" onPress={clearInspector} />
          </View>

          {selectedFile && selectedDecision ? (
            <ScrollView contentContainerStyle={styles.modalBody}>
              <Notice message={selectedDecision.warning} tone="needsYou" icon="warning" />

              {previewError ? <ErrorBanner message={previewError} /> : null}

              <ListSection title="Details">
                <View style={styles.detailRow}>
                  <AppText role="caption" tone="muted">Type</AppText>
                  <AppText role="footnote" mono>{selectedFile.contentType}</AppText>
                </View>
                <View style={[styles.detailRow, { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: palette.hairline }]}>
                  <AppText role="caption" tone="muted">Size</AppText>
                  <AppText role="footnote">{formatFileSize(selectedFile.sizeBytes)}</AppText>
                </View>
                <View style={[styles.detailRow, { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: palette.hairline }]}>
                  <AppText role="caption" tone="muted">Preview</AppText>
                  <Chip
                    label={previewBadgeLabel(selectedDecision)}
                    tone={selectedDecision.mode === "os-share-sheet" ? "needsYou" : "working"}
                  />
                </View>
                {selectedFile.sha256 ? (
                  <View style={[styles.detailRow, { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: palette.hairline }]}>
                    <AppText role="caption" tone="muted">SHA-256</AppText>
                    <AppText role="micro" mono numberOfLines={1} style={{ maxWidth: 180 }}>
                      {selectedFile.sha256}
                    </AppText>
                  </View>
                ) : null}
              </ListSection>

              {previewLoading ? (
                <ActivityIndicator size="small" color={palette.muted} style={{ paddingVertical: 16 }} />
              ) : previewText !== null ? (
                <View
                  style={[
                    styles.previewBox,
                    { backgroundColor: palette.elevated, borderColor: palette.hairline },
                  ]}
                >
                  <Text selectable style={[styles.previewText, { color: palette.body }]}>
                    {previewText}
                  </Text>
                </View>
              ) : null}

              <View style={styles.modalActions}>
                <Button
                  label="Open securely"
                  icon="externalLink"
                  tone="primary"
                  fullWidth
                  onPress={() => void handleOpenExternal(selectedFile)}
                />
                {selectedFile.sha256 ? (
                  <Button
                    label={copiedSha ? "SHA-256 copied" : "Copy SHA-256"}
                    icon="copy"
                    tone="secondary"
                    fullWidth
                    onPress={() => {
                      void Clipboard.setStringAsync(selectedFile.sha256 ?? "");
                      triggerHaptic("success");
                      setCopiedSha(true);
                    }}
                  />
                ) : null}
              </View>
            </ScrollView>
          ) : null}
        </SafeAreaView>
      </Modal>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
  },
  listContent: {
    paddingHorizontal: 16,
    paddingBottom: 28,
  },
  listHeader: {
    paddingVertical: 12,
    gap: 10,
  },
  groupedItem: {
    overflow: "hidden",
    borderLeftWidth: StyleSheet.hairlineWidth,
    borderRightWidth: StyleSheet.hairlineWidth,
  },
  iconBox: {
    width: 32,
    height: 32,
    borderRadius: 9,
    alignItems: "center",
    justifyContent: "center",
  },
  modalRoot: {
    flex: 1,
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 12,
    paddingHorizontal: 18,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  modalBody: {
    padding: 16,
    gap: 14,
  },
  detailRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 12,
    paddingHorizontal: 14,
    paddingVertical: 12,
  },
  previewBox: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth * 2,
    padding: 14,
  },
  previewText: {
    fontFamily: MONO_FONT,
    fontSize: 12.5,
    lineHeight: 18,
  },
  modalActions: {
    gap: 10,
  },
});
