/**
 * Native MCP Connector status, tool-grant, and host-verified HTTPS sign-in cards
 * for CommonSwarm Mobile (aligned with Slice 4c `@commonswarm/upstream-orchestration`).
 *
 * Production status:
 * - Explicitly deferred and NOT mounted in production MobileNavigator screens until the
 *   authenticated host-relay MCP connector RPC ships and `createExpoProductionMobileHost()`
 *   wires a live `MobileMcpConnectorAuthorityPort`.
 *
 * Security invariants:
 * - NEVER launches a raw caller-supplied `authorizationUrl` or `issuer` via `Linking.openURL`.
 * - Every Sign-In button requires a host-verified `VerifiedMobileMcpSignIn` bound to the
 *   active `(accountId, workspaceId, viewGeneration)` scope, configured connector HTTPS
 *   origin, and non-expired host-issued OAuth transaction, and displays the exact verified
 *   destination origin visibly beside the action.
 * - Any mismatched HTTPS URL, stale/expired notice, missing authority, or context switch
 *   hides the action and causes ZERO external opens.
 */
import React, { useEffect, useMemo, useState } from "react";
import { Pressable, StyleSheet, Text, View } from "react-native";
import type { MobileThemePalette } from "../../constants.ts";
import {
  buildSafeMobileMcpConnectors,
  summarizeMobileMcpConnectors,
  type McpConnectorView,
  type McpSignInNoticeView,
  type MobileMcpSignInVerificationResult,
  type VerifiedMobileMcpSignIn,
} from "../../lib/mobile-orchestration-model.ts";
import { AppSymbol } from "../../ui/AppSymbol.tsx";
import { triggerHaptic } from "../../ui/Primitives.tsx";

export interface MobileMcpSignInCardProps {
  readonly notices: readonly McpSignInNoticeView[];
  readonly contextFenceKey: string;
  readonly palette: MobileThemePalette;
  readonly onResolveSignIn: (notice: McpSignInNoticeView) => MobileMcpSignInVerificationResult;
  readonly onOpenSignIn: (notice: McpSignInNoticeView) => Promise<MobileMcpSignInVerificationResult>;
}

export function MobileMcpSignInCard({
  notices,
  contextFenceKey,
  palette,
  onResolveSignIn,
  onOpenSignIn,
}: MobileMcpSignInCardProps): React.ReactElement | null {
  const evaluatedNotices = useMemo(
    () =>
      notices.map((notice) => ({
        notice,
        verification: onResolveSignIn(notice),
      })),
    [notices, onResolveSignIn, contextFenceKey],
  );
  const [errorByKey, setErrorByKey] = useState<Readonly<Record<string, string>>>({});
  const [busyByKey, setBusyByKey] = useState<Readonly<Record<string, boolean>>>({});

  useEffect(() => {
    setErrorByKey({});
    setBusyByKey({});
  }, [contextFenceKey]);

  if (evaluatedNotices.length === 0) return null;

  return (
    <View testID="mobile-mcp-signin-list" style={styles.stack}>
      {evaluatedNotices.map(({ notice, verification }) => {
        const err = errorByKey[notice.noticeId];
        const busy = busyByKey[notice.noticeId] === true;
        return (
          <View
            key={notice.noticeId}
            testID={`mobile-mcp-signin-${notice.connectorId}`}
            style={[
              styles.card,
              {
                backgroundColor: palette.approvalSurface,
                borderColor: palette.approvalBorder,
              },
            ]}
          >
            <View style={styles.rowBetween}>
              <View style={styles.titleRow}>
                <AppSymbol name="shield" size={14} color={palette.needsYouInk} />
                <Text style={[styles.title, { color: palette.ink }]}>
                  {verification.ok ? verification.connectorLabel : notice.connectorLabel}
                </Text>
              </View>
              <Text style={[styles.badge, { color: palette.needsYouInk }]}>MCP</Text>
            </View>
            {notice.scopes.length > 0 ? (
              <Text style={[styles.body, { color: palette.secondary }]}>
                {notice.scopes.join(", ")}
              </Text>
            ) : null}
            {verification.ok ? (
              <>
                <Text
                  testID={`mobile-mcp-signin-destination-${notice.connectorId}`}
                  style={[styles.destinationText, { color: palette.secondary }]}
                >
                  {`Destination: ${verification.verifiedDestinationOrigin}`}
                </Text>
                {err ? (
                  <Text style={[styles.error, { color: palette.dangerInk }]}>{err}</Text>
                ) : null}
                <Pressable
                  testID={`mobile-mcp-signin-btn-${notice.connectorId}`}
                  disabled={busy}
                  accessibilityRole="button"
                  style={[
                    styles.signInBtn,
                    { backgroundColor: palette.accent, opacity: busy ? 0.55 : 1 },
                  ]}
                  onPress={() => {
                    if (busy) return;
                    triggerHaptic("light");
                    setBusyByKey((prev) => ({ ...prev, [notice.noticeId]: true }));
                    void onOpenSignIn(notice)
                      .then((outcome) => {
                        if (!outcome.ok) {
                          setErrorByKey((prev) => ({ ...prev, [notice.noticeId]: outcome.reason }));
                        }
                      })
                      .catch((e) => {
                        setErrorByKey((prev) => ({
                          ...prev,
                          [notice.noticeId]:
                            e instanceof Error ? e.message : "Unable to open sign-in URL.",
                        }));
                      })
                      .finally(() => {
                        setBusyByKey((prev) => ({ ...prev, [notice.noticeId]: false }));
                      });
                  }}
                >
                  <Text style={[styles.signInBtnText, { color: palette.onAccent }]}>
                    {busy ? "Opening..." : "Sign in"}
                  </Text>
                </Pressable>
              </>
            ) : (
              <Text
                testID={`mobile-mcp-signin-blocked-${notice.connectorId}`}
                style={[styles.error, { color: palette.dangerInk }]}
              >
                {verification.reason}
              </Text>
            )}
          </View>
        );
      })}
    </View>
  );
}

export interface MobileMcpConnectorsPanelProps {
  readonly connectors: readonly McpConnectorView[];
  readonly signInNotices?: readonly McpSignInNoticeView[];
  readonly contextFenceKey: string;
  readonly palette: MobileThemePalette;
  readonly onResolveSignIn?: (notice: McpSignInNoticeView) => MobileMcpSignInVerificationResult;
  readonly onOpenSignIn?: (notice: McpSignInNoticeView) => Promise<MobileMcpSignInVerificationResult>;
}

export function MobileMcpConnectorsPanel({
  connectors,
  signInNotices = [],
  contextFenceKey,
  palette,
  onResolveSignIn,
  onOpenSignIn,
}: MobileMcpConnectorsPanelProps): React.ReactElement | null {
  const verifiedByConnector = useMemo(() => {
    const map: Record<string, { readonly notice: McpSignInNoticeView; readonly verified: VerifiedMobileMcpSignIn }> = {};
    if (!onResolveSignIn) return map;
    for (const notice of signInNotices) {
      const result = onResolveSignIn(notice);
      if (result.ok && !map[notice.connectorId]) {
        map[notice.connectorId] = { notice, verified: result };
      }
    }
    return map;
  }, [signInNotices, onResolveSignIn, contextFenceKey]);

  const items = useMemo(
    () =>
      buildSafeMobileMcpConnectors(
        connectors,
        Object.fromEntries(
          Object.entries(verifiedByConnector).map(([id, entry]) => [id, entry.verified]),
        ),
      ),
    [connectors, verifiedByConnector],
  );
  const summary = useMemo(() => summarizeMobileMcpConnectors(connectors), [connectors]);
  const [errorByKey, setErrorByKey] = useState<Readonly<Record<string, string>>>({});

  useEffect(() => {
    setErrorByKey({});
  }, [contextFenceKey]);

  if (items.length === 0) {
    return null;
  }

  return (
    <View testID="mobile-mcp-connectors-panel" style={styles.stack}>
      <View style={styles.rowBetween}>
        <Text style={[styles.sectionHeading, { color: palette.secondary }]}>
          MCP Connectors
        </Text>
        <Text style={[styles.summaryText, { color: palette.muted }]}>
          {summary.connected}/{summary.total} connected
        </Text>
      </View>

      {items.map((item) => {
        const err = errorByKey[item.connector.connectorId];
        const verifiedEntry = verifiedByConnector[item.connector.connectorId] ?? null;
        return (
          <View
            key={item.connector.connectorId}
            testID={`mobile-mcp-connector-${item.connector.connectorId}`}
            style={[
              styles.card,
              { backgroundColor: palette.raised, borderColor: palette.hairline },
            ]}
          >
            <View style={styles.rowBetween}>
              <Text style={[styles.title, { color: palette.ink }]}>
                {item.connector.label}
              </Text>
              <Text
                style={[
                  styles.statusPill,
                  {
                    color: item.requiresSignIn
                      ? palette.needsYouInk
                      : item.connector.authenticated
                        ? palette.accentInk
                        : palette.muted,
                  },
                ]}
              >
                {item.statusLabel}
              </Text>
            </View>
            <Text style={[styles.body, { color: palette.secondary }]}>
              {item.grantSummary}
            </Text>
            {verifiedEntry ? (
              <Text
                testID={`mobile-mcp-connector-destination-${item.connector.connectorId}`}
                style={[styles.destinationText, { color: palette.secondary }]}
              >
                {`Destination: ${verifiedEntry.verified.verifiedDestinationOrigin}`}
              </Text>
            ) : null}
            {err ? (
              <Text style={[styles.error, { color: palette.dangerInk }]}>{err}</Text>
            ) : null}
            {item.requiresSignIn && verifiedEntry && onOpenSignIn ? (
              <Pressable
                testID={`mobile-mcp-connector-signin-${item.connector.connectorId}`}
                accessibilityRole="button"
                style={[styles.signInBtn, { backgroundColor: palette.accent }]}
                onPress={() => {
                  triggerHaptic("light");
                  void onOpenSignIn(verifiedEntry.notice).then((outcome) => {
                    if (!outcome.ok) {
                      setErrorByKey((prev) => ({
                        ...prev,
                        [item.connector.connectorId]: outcome.reason,
                      }));
                    }
                  });
                }}
              >
                <Text style={[styles.signInBtnText, { color: palette.onAccent }]}>Sign in</Text>
              </Pressable>
            ) : null}
          </View>
        );
      })}
    </View>
  );
}

const styles = StyleSheet.create({
  stack: {
    gap: 8,
  },
  sectionHeading: {
    fontSize: 12,
    fontWeight: "600",
    textTransform: "uppercase",
    letterSpacing: 0.6,
  },
  summaryText: {
    fontSize: 12,
  },
  card: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: 12,
    padding: 12,
    gap: 6,
  },
  rowBetween: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    gap: 8,
  },
  titleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    flex: 1,
  },
  title: {
    fontSize: 14,
    fontWeight: "600",
  },
  badge: {
    fontSize: 11,
    fontWeight: "700",
  },
  statusPill: {
    fontSize: 12,
    fontWeight: "600",
  },
  body: {
    fontSize: 12,
  },
  destinationText: {
    fontSize: 12,
    fontWeight: "500",
  },
  error: {
    fontSize: 12,
    fontWeight: "500",
  },
  signInBtn: {
    alignSelf: "flex-start",
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 7,
    marginTop: 2,
  },
  signInBtnText: {
    fontSize: 12,
    fontWeight: "600",
  },
});
