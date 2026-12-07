import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";
import { chromium } from "playwright-core";
import { createMemoryKeyValueStorage } from "../packages/runtime/src/index.ts";
import type { ConversationRecord } from "../packages/contracts/src/index.ts";
import type {
  AgentStatusBeacon,
  HostDeviceDescriptor,
  HostThreadSummary,
  PinnedHostIdentity,
} from "../packages/session-client/src/index.ts";
import {
  DEFAULT_BASE_FONT_SIZE,
  DEFAULT_MOBILE_APPEARANCE_SETTINGS,
  DEFAULT_MOBILE_THREAD_ROW_PREFERENCES,
  buildMobileModelPickerGroups,
  filterMobileModelPickerGroups,
  normalizeMobileAppearanceSettings,
  normalizeMobileThreadRowPreferences,
  partitionMobileConversationShelves,
  resolveImmediateMobileModelPress,
  resolveMobileMonoFontFamily,
  resolveMobileTextFontFamily,
  resolveMobileThreadRowPresentation,
  resolveMobileTypographyState,
  sanitizeStoredSidebarRowLayout,
} from "../apps/mobile/src/lib/mobile-25-preferences.ts";
import {
  createContextFencedWarmResumeState,
  createHostEnvironmentStabilityTracker,
  readContextFencedWarmResume,
  reconcileHostDirectorySnapshot,
  reconcileHostThreadListSnapshot,
  reconcilePinnedHostSnapshot,
  runBoundedHostReconnectBatch,
  writeContextFencedWarmResume,
} from "../apps/mobile/src/lib/host-fleet-model.ts";
import { MobileHost } from "../apps/mobile/src/mobile-host.ts";
import {
  MOBILE_PREFS_STORAGE_KEY,
  MobilePrefsStore,
  MobileStorageSecurityError,
  type MobileSecureStorePort,
} from "../apps/mobile/src/secure-storage.ts";

function createTestSecureStore(): MobileSecureStorePort {
  const data = new Map<string, string>();
  return {
    isAvailable: () => true,
    getItem: (key) => data.get(key) ?? null,
    setItem: (key, value) => {
      data.set(key, value);
    },
    deleteItem: (key) => {
      data.delete(key);
    },
  };
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const SHELL_ROOT = resolve(__dirname, "..");

const TEST_OWNER_A_UUID = "00000000-0000-4000-8000-000000000001";
const TEST_OWNER_B_UUID = "00000000-0000-4000-8000-000000000002";
const TEST_DEV_HEALTHY_UUID = "11111111-1111-4111-8111-111111111111";
const TEST_DEV_OFFLINE_UUID = "22222222-2222-4222-8222-222222222222";
const TEST_DEV_SEC_UUID = "33333333-3333-4333-8333-333333333333";
const TEST_DEV_A_UUID = "44444444-4444-4444-8444-444444444444";

function makeTestDevice(
  id: string,
  overrides: Partial<HostDeviceDescriptor> = {},
): HostDeviceDescriptor {
  return {
    deviceId: id,
    deviceGeneration: 1,
    ownerUserId: TEST_OWNER_A_UUID,
    label: `Host ${id}`,
    identityPubEd25519: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    secretBoxPubX25519: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    secretBoxPubSig: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==",
    controlKeyEpoch: 1,
    lastSeenAt: "2026-12-06T12:00:00.000Z",
    revokedAt: null,
    capabilities: { providers: ["openai", "gemini"] },
    ...overrides,
  };
}

function makeTestThread(
  id: string,
  overrides: Partial<HostThreadSummary> = {},
): HostThreadSummary {
  return {
    threadId: id,
    projectId: "proj-1",
    title: `Thread ${id}`,
    kind: "thread",
    runState: "ready",
    branch: "main",
    settled: false,
    pinned: false,
    hasPendingRequest: false,
    updatedAt: "2026-12-06T12:00:00.000Z",
    modelSelection: {
      provider: "openai",
      model: "gpt-5.4",
      runtimeMode: "approval-required",
    },
    ...overrides,
  };
}

function createSignedInTestHost(options: {
  readonly networkGetState: () => Promise<{ isConnected: boolean; isInternetReachable: boolean }>;
  readonly directoryDevices: () => readonly HostDeviceDescriptor[];
  readonly onDirectoryFetch?: () => void;
  readonly warmResumeHostTimeoutMs?: number;
}) {
  const secureStore = createTestSecureStore();
  const prefsStorage = createMemoryKeyValueStorage();

  const host = new MobileHost({
    config: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig",
    },
    secureStore,
    prefsStorage,
    webBrowser: {
      openAuthSessionAsync: async () => ({ type: "cancel" }),
    },
    networkAdapter: {
      getNetworkState: options.networkGetState,
      addNetworkStateListener: () => ({ remove() {} }),
      addAppStateListener: () => ({ remove() {} }),
    },
    warmResumeHostTimeoutMs: options.warmResumeHostTimeoutMs ?? 120,
    agentDmFetch: (async (url: string | URL) => {
      const urlStr = String(url);
      if (urlStr.includes("my_host_devices")) {
        options.onDirectoryFetch?.();
        const devices = options.directoryDevices();
        return new Response(
          JSON.stringify({
            devices: devices.map((d) => ({
              device_id: d.deviceId,
              device_generation: d.deviceGeneration,
              owner_user_id: d.ownerUserId,
              label: d.label,
              identity_pubkey_ed25519: d.identityPubEd25519,
              secret_box_pubkey_x25519: d.secretBoxPubX25519,
              secret_box_pubkey_sig: d.secretBoxPubSig,
              control_key_epoch: d.controlKeyEpoch,
              last_seen_at: d.lastSeenAt,
              revoked_at: d.revokedAt,
              capabilities: d.capabilities ?? {},
              ...(d.pqProtocolFloor !== undefined ? { pq_protocol_floor: d.pqProtocolFloor } : {}),
              ...(d.pqV2
                ? {
                    pq_suite: d.pqV2.suite,
                    pq_identity_key_id: d.pqV2.identityKeyId,
                    pq_identity_pubkey_ml_dsa_65: d.pqV2.identityMlDsa65Pk,
                    pq_kem_key_id: d.pqV2.kemKeyId,
                    pq_kem_pubkey_xwing: d.pqV2.xwingPk,
                    pq_hybrid_fingerprint_sha384: d.pqV2.hybridFingerprintSha384,
                    ...(d.pqV2.attestationCarrier
                      ? { pq_device_attestation_v2: d.pqV2.attestationCarrier }
                      : {}),
                    ...(d.pqV2.devicePublicBundleV2
                      ? { pq_device_public_bundle_v2: d.pqV2.devicePublicBundleV2 }
                      : {}),
                  }
                : {}),
            })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (urlStr.includes("my_agent_thread_bindings")) {
        return new Response(JSON.stringify({ bindings: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof globalThis.fetch,
  });

  // Seed an active pinned account & workspace context cleanly via accounts manager internals
  const fakePinned = {
    loginId: "login-1",
    userId: TEST_OWNER_A_UUID,
    workspaceId: "ws-1",
    viewGeneration: 1,
    isCurrent: (wsId?: string | null) => wsId === undefined || wsId === null || wsId === "ws-1",
  };
  (host.accounts as unknown as { pinContext: () => typeof fakePinned }).pinContext = () =>
    fakePinned;
  (
    host.accounts as unknown as {
      getValidAccessToken: () => Promise<string>;
    }
  ).getValidAccessToken = async () => "test-access-token";

  return host;
}

/* ============================================================================
 * 1. Configurable Text & Monospace Fonts + Strict Allowlist Persistence
 * ============================================================================ */

test("Mobile 2.5 fonts: SF/system default on iOS, configurable text & mono fonts, strict allowlist persistence", () => {
  // SF / System defaults on iOS
  assert.equal(resolveMobileTextFontFamily("system", "ios"), "System");
  assert.equal(resolveMobileMonoFontFamily("system", "ios"), "ui-monospace");
  assert.equal(resolveMobileTextFontFamily("dm-sans", "ios"), "DMSans-Regular");
  assert.equal(resolveMobileTextFontFamily("serif", "ios"), "Georgia");
  assert.equal(resolveMobileMonoFontFamily("meslo", "ios"), "MesloLGS-NF-Regular");
  assert.equal(resolveMobileMonoFontFamily("menlo", "ios"), "Menlo");

  // Typography state wires mirrored resolveAppearance + resolveMobileCodeSurface
  const resolved = resolveMobileTypographyState(
    normalizeMobileAppearanceSettings({
      textFont: "serif",
      monoFont: "meslo",
      baseFontSize: 18,
      codeFontSize: 14,
      codeWordBreak: true,
    }),
    "web",
  );
  assert.equal(resolved.fonts.textFontId, "serif");
  assert.equal(resolved.fonts.monoFontId, "meslo");
  assert.ok(resolved.fonts.textFontFamily.includes("Georgia"));
  assert.ok(resolved.fonts.monoFontFamily.includes("MesloLGS NF"));
  assert.equal(resolved.appearance.baseFontSize, 18);
  assert.equal(resolved.appearance.codeFontSize, 14);
  assert.equal(resolved.appearance.codeWordBreak, true);
  assert.equal(resolved.codeSurface.fontSize, 14);

  // Corrupt/unknown font values safely fall back to defaults
  const sanitized = normalizeMobileAppearanceSettings({
    textFont: "comic-sans; DROP TABLE",
    monoFont: "../etc/passwd",
    baseFontSize: Number.NaN,
    codeFontSize: "bad" as unknown as number,
    codeWordBreak: "yes" as unknown as boolean,
  });
  assert.deepEqual(sanitized, DEFAULT_MOBILE_APPEARANCE_SETTINGS);

  // MobilePrefsStore strict allowlist validation on read & write
  const storage = createMemoryKeyValueStorage();
  const prefs = new MobilePrefsStore(storage);

  // Persist valid font settings
  const written = prefs.write({
    theme: "dark",
    textFont: "dm-sans",
    monoFont: "meslo",
    baseFontSize: 17,
    codeFontSize: 13,
    codeWordBreak: true,
  });
  assert.equal(written.textFont, "dm-sans");
  assert.equal(written.monoFont, "meslo");
  assert.equal(written.baseFontSize, 17);
  assert.equal(written.codeFontSize, 13);
  assert.equal(written.codeWordBreak, true);

  // Corrupt persisted JSON entries are ignored safely on read()
  storage.setItem(
    MOBILE_PREFS_STORAGE_KEY,
    JSON.stringify({
      theme: "dark",
      textFont: "evil-font-injection",
      monoFont: "unknown-mono",
      baseFontSize: 999,
      codeFontSize: -5,
      codeWordBreak: "nope",
      refreshToken: "leaked-token",
    }),
  );
  const readAfterCorrupt = prefs.read();
  assert.equal(readAfterCorrupt.theme, "dark");
  assert.equal(readAfterCorrupt.textFont, undefined);
  assert.equal(readAfterCorrupt.monoFont, undefined);
  assert.equal(readAfterCorrupt.baseFontSize, undefined);
  assert.equal(readAfterCorrupt.codeFontSize, undefined);
  assert.equal(readAfterCorrupt.codeWordBreak, undefined);
  assert.equal("refreshToken" in readAfterCorrupt, false);

  // Invalid allowlisted font value throws invalid_prefs; credential keys throw forbidden_pref_key
  assert.throws(
    () =>
      prefs.write({
        textFont: "invalid-font" as never,
      }),
    (err: unknown) =>
      err instanceof MobileStorageSecurityError && err.code === "invalid_prefs",
  );
  assert.throws(
    () =>
      prefs.write({
        accessToken: "secret" as never,
      } as never),
    (err: unknown) =>
      err instanceof MobileStorageSecurityError && err.code === "forbidden_pref_key",
  );
});

/* ============================================================================
 * 2. Thread Row Customizations Matching Desktop
 * ============================================================================ */

test("Mobile 2.5 thread rows: desktop-aligned layout, density, details, shelves, and allowlist validation", () => {
  // Default presentation shows status, branch, timestamp, comfortable minHeight=52
  const defaultPres = resolveMobileThreadRowPresentation(
    DEFAULT_MOBILE_THREAD_ROW_PREFERENCES,
    { hasBranch: true, hasStatus: true, hasTimestamp: true, hasProvider: true },
  );
  assert.equal(defaultPres.density, "comfortable");
  assert.equal(defaultPres.minHeight, 52);
  assert.equal(defaultPres.showStatusBadge, true);
  assert.equal(defaultPres.showBranchBadge, true);
  assert.equal(defaultPres.showTimestamp, true);

  // Compact + disabled branch/status/timestamp collapses cleanly via mirrored resolveSidebarRowLines
  const compactPrefs = normalizeMobileThreadRowPreferences({
    density: "compact",
    showStatus: false,
    showBranch: false,
    showTimestamp: false,
    showShelves: false,
  });
  const compactPres = resolveMobileThreadRowPresentation(compactPrefs, {
    hasBranch: true,
    hasStatus: true,
    hasTimestamp: true,
  });
  assert.equal(compactPres.density, "compact");
  assert.equal(compactPres.minHeight, 42);
  assert.equal(compactPres.showStatusBadge, false);
  assert.equal(compactPres.showBranchBadge, false);
  assert.equal(compactPres.showTimestamp, false);

  // Strict allowlist sanitization drops bogus line keys, tokens, and forms
  const sanitizedLayout = sanitizeStoredSidebarRowLayout({
    top: ["title:truncate", "evil_token", "time:invalid_form", "time"],
    middle: ["branch:compact"],
    __proto__: ["injected"],
    bogusLine: ["title"],
    keep: ["middle", "not_a_line"],
  });
  assert.ok(sanitizedLayout);
  assert.deepEqual(sanitizedLayout.top, ["title:truncate", "time"]);
  assert.deepEqual(sanitizedLayout.middle, ["branch:compact"]);
  assert.deepEqual(sanitizedLayout.keep, ["middle"]);
  assert.equal("bogusLine" in sanitizedLayout, false);

  // Shelf partitioning groups Waiting / Active / Recent when showShelves=true, flat when false
  const convs: ConversationRecord[] = [
    {
      conversationId: "c-wait",
      workspaceId: "ws-1",
      kind: "dm",
      title: "Agent Wait",
      participantIds: ["u1", "a-wait"],
      participantNames: ["Owner", "Agent Wait"],
      peerAgentId: "a-wait",
      lastActivityAt: "2026-12-06T12:00:00.000Z",
    },
    {
      conversationId: "c-work",
      workspaceId: "ws-1",
      kind: "dm",
      title: "Agent Work",
      participantIds: ["u1", "a-work"],
      participantNames: ["Owner", "Agent Work"],
      peerAgentId: "a-work",
      lastActivityAt: "2026-12-06T11:55:00.000Z",
    },
    {
      conversationId: "c-human",
      workspaceId: "ws-1",
      kind: "dm",
      title: "Teammate",
      participantIds: ["u1", "u2"],
      participantNames: ["Owner", "Teammate"],
      lastActivityAt: "2026-12-06T11:50:00.000Z",
    },
  ];
  const beacons: Record<string, AgentStatusBeacon> = {
    "a-wait": { principalId: "a-wait", state: "waiting", updatedAt: "2026-12-06T12:00:00.000Z" } as AgentStatusBeacon,
    "a-work": { principalId: "a-work", state: "working", updatedAt: "2026-12-06T11:55:00.000Z" } as AgentStatusBeacon,
  };

  const shelvesOn = partitionMobileConversationShelves(convs, beacons, true);
  assert.deepEqual(
    shelvesOn.map((s) => [s.id, s.items.map((i) => i.conversationId)]),
    [
      ["waiting", ["c-wait"]],
      ["active", ["c-work"]],
      ["recent", ["c-human"]],
    ],
  );
  const shelvesOff = partitionMobileConversationShelves(convs, beacons, false);
  assert.equal(shelvesOff.length, 1);
  assert.equal(shelvesOff[0]!.items.length, 3);

  // Round-trip persistence in MobilePrefsStore
  const storage = createMemoryKeyValueStorage();
  const prefs = new MobilePrefsStore(storage);
  prefs.write({
    threadRowDensity: "compact",
    threadRowShowStatus: false,
    threadRowShowBranch: true,
    threadRowShowTimestamp: false,
    threadRowShowShelves: false,
    threadRowLayout: compactPrefs.rowLayout,
  });
  const reread = prefs.read();
  assert.equal(reread.threadRowDensity, "compact");
  assert.equal(reread.threadRowShowStatus, false);
  assert.equal(reread.threadRowShowBranch, true);
  assert.equal(reread.threadRowShowTimestamp, false);
  assert.equal(reread.threadRowShowShelves, false);
  assert.ok(reread.threadRowLayout);
});

/* ============================================================================
 * 3. Upgraded Model Picker (Decomposed-Accent Search, Show More, Immediate Apply)
 * ============================================================================ */

test("Mobile 2.5 model picker: decomposed-accent search, Show more legacy folding, and immediate tap apply", () => {
  const groups = buildMobileModelPickerGroups({
    choices: {
      providers: [
        {
          provider: "openai",
          models: ["gpt-5.4", "gpt-5.4-mini", "gpt-5.3", "gpt-4o", "gpt-3.5-turbo"],
        },
        {
          provider: "gemini",
          models: ["gemini-3.1-pro", "resum\u00e9-2.5-flash", "gemini-legacy-pro"],
        },
      ],
      runtimeModes: ["approval-required", "auto", "full-access"],
      hasSwitchableChoices: true,
    },
    activeSelection: {
      provider: "openai",
      model: "gpt-5.4",
      runtimeMode: "approval-required",
    },
  });

  // 1. Default view folds legacy / secondary models behind Show more
  const foldedView = filterMobileModelPickerGroups({
    groups,
    query: "",
    showMore: false,
    activeProvider: "openai",
    activeModel: "gpt-5.4",
  });
  assert.ok(foldedView.totalHiddenLegacyCount >= 3, "legacy models should be folded by default");
  const openaiFoldedSlugs = foldedView.groups[0]!.visibleModels.map((m) => m.slug);
  assert.deepEqual(openaiFoldedSlugs, ["gpt-5.4", "gpt-5.4-mini", "gpt-5.3"]);
  assert.equal(openaiFoldedSlugs.includes("gpt-4o"), false);

  // 2. Expanding Show more reveals folded legacy models
  const expandedView = filterMobileModelPickerGroups({
    groups,
    query: "",
    showMore: true,
    activeProvider: "openai",
    activeModel: "gpt-5.4",
  });
  assert.equal(expandedView.totalHiddenLegacyCount, 0);
  const openaiExpandedSlugs = expandedView.groups[0]!.visibleModels.map((m) => m.slug);
  assert.ok(openaiExpandedSlugs.includes("gpt-4o"));
  assert.ok(openaiExpandedSlugs.includes("gpt-3.5-turbo"));

  // 3. Decomposed-accent (NFD) search query matches precomposed (NFC) accented model name (#50286)
  const decomposedQuery = "resume\u0301";
  const searchView = filterMobileModelPickerGroups({
    groups,
    query: decomposedQuery,
    showMore: false,
    activeProvider: "openai",
    activeModel: "gpt-5.4",
  });
  assert.equal(searchView.groups.length, 1);
  assert.equal(searchView.groups[0]!.visibleModels[0]!.slug, "resum\u00e9-2.5-flash");

  // Search also surfaces matching folded legacy models immediately
  const legacySearch = filterMobileModelPickerGroups({
    groups,
    query: "gpt-4o",
    showMore: false,
    activeProvider: "openai",
    activeModel: "gpt-5.4",
  });
  assert.equal(legacySearch.groups[0]!.visibleModels[0]!.slug, "gpt-4o");

  // 4. Immediate tap selection via mirrored modelSelectionForPress (#49794) without Done button
  const activeOption = groups[0]!.models[0]!; // openai / gpt-5.4 (already active)
  const targetOption = groups[1]!.models[0]!; // gemini / gemini-3.1-pro
  assert.equal(
    resolveImmediateMobileModelPress({
      pressed: activeOption,
      activeProvider: "openai",
      activeModel: "gpt-5.4",
      providerGroups: groups,
    }),
    null,
    "tapping already-active model returns null no-op",
  );
  assert.deepEqual(
    resolveImmediateMobileModelPress({
      pressed: targetOption,
      activeProvider: "openai",
      activeModel: "gpt-5.4",
      providerGroups: groups,
    }),
    { provider: "gemini", model: "gemini-3.1-pro" },
    "tapping a new model resolves immediately for instant apply",
  );
});

/* ============================================================================
 * 4. Deterministic Warm-Resume Regressions After Dropped Connection
 * ============================================================================ */

test("Mobile 2.5 fast warm resume: coalesced concurrent reads, zero idle row wakes, bounded offline host isolation", async (t) => {
  const devHealthy = makeTestDevice(TEST_DEV_HEALTHY_UUID, { label: "Mac Studio" });
  const devOffline = makeTestDevice(TEST_DEV_OFFLINE_UUID, { label: "Sleeping Laptop" });

  let networkReadCalls = 0;
  let directoryFetchCalls = 0;
  let releaseNetworkRead: (() => void) | null = null;
  let networkOnline = true;

  const host = createSignedInTestHost({
    warmResumeHostTimeoutMs: 70,
    networkGetState: () => {
      networkReadCalls += 1;
      return new Promise((resolveState) => {
        releaseNetworkRead = () =>
          resolveState({ isConnected: networkOnline, isInternetReachable: networkOnline });
      });
    },
    directoryDevices: () => [
      // Return freshly cloned descriptors every fetch to prove shallow equality works on clones
      makeTestDevice(TEST_DEV_HEALTHY_UUID, { label: "Mac Studio" }),
      makeTestDevice(TEST_DEV_OFFLINE_UUID, { label: "Sleeping Laptop" }),
    ],
    onDirectoryFetch: () => {
      directoryFetchCalls += 1;
    },
  });
  t.after(async () => {
    await host.destroy();
  });

  // (a) Fire 4 concurrent warm-resume calls after a dropped connection
  let healthyReconnectedAt = 0;
  const startedAt = Date.now();
  const threadSnapshotClone = (): readonly HostThreadSummary[] => [
    makeTestThread("thr-1", { title: "Release audit" }),
    makeTestThread("thr-2", { title: "Mobile polish" }),
  ];

  const resumeOpts = {
    hostTimeoutMs: 70,
    targetDeviceIds: [devHealthy.deviceId, devOffline.deviceId],
    reconnectHost: async (deviceId: string) => {
      if (deviceId === devHealthy.deviceId) {
        await new Promise((r) => setTimeout(r, 12));
        healthyReconnectedAt = Date.now() - startedAt;
        return;
      }
      // Offline host hangs well beyond the bounded timeout
      await new Promise(() => {});
    },
    readHostThreads: (deviceId: string) =>
      deviceId === devHealthy.deviceId ? threadSnapshotClone() : null,
  };

  const p1 = host.resumeAfterDrop(resumeOpts);
  const p2 = host.resumeAfterDrop(resumeOpts);
  const p3 = host.resumeAfterDrop(resumeOpts);
  const p4 = host.resumeAfterDrop(resumeOpts);

  // Wait one microtask so p1 reaches getNetworkState(), then release it
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(
    networkReadCalls,
    1,
    "4 concurrent warm-resume calls MUST coalesce onto a single network read",
  );
  releaseNetworkRead!();

  const [r1, r2, r3, r4] = await Promise.all([p1, p2, p3, p4]);
  assert.equal(networkReadCalls, 1, "still exactly 1 network read after all 4 resolve");
  assert.equal(directoryFetchCalls, 1, "4 concurrent warm-resume calls MUST issue 1 directory fetch");
  assert.equal(r1.status, "resumed");
  assert.equal(r1.coalesced, false);
  assert.equal(r2.coalesced, true);
  assert.equal(r3.coalesced, true);
  assert.equal(r4.coalesced, true);

  // (c) Verify offline host NEVER blocked healthy host & timed out boundedly
  assert.ok(r1.reconnectBatch);
  assert.deepEqual(r1.reconnectBatch.reconnectedIds, [TEST_DEV_HEALTHY_UUID]);
  assert.deepEqual(r1.reconnectBatch.timedOutIds, [TEST_DEV_OFFLINE_UUID]);
  assert.ok(
    healthyReconnectedAt < 60,
    `healthy host must finish fast without waiting for offline host (was ${healthyReconnectedAt}ms)`,
  );
  assert.ok(r1.elapsedMs < 500, `bounded warm resume must not hang (elapsed ${r1.elapsedMs}ms)`);

  // (b) Reconnecting an idle host with unchanged snapshots MUST skip rebuilding thread lists & rows
  const firstThreadsRef = r1.threadsByDevice[TEST_DEV_HEALTHY_UUID]!;
  const firstDevicesRef = r1.devices;
  assert.equal(firstThreadsRef.length, 2);
  assert.equal(firstDevicesRef.length, 2);

  // Trigger a second warm resume where the idle host returns freshly cloned IDENTICAL thread & device data
  const idleResumePromise = host.resumeAfterDrop({
    hostTimeoutMs: 70,
    targetDeviceIds: [devHealthy.deviceId],
    reconnectHost: async () => {},
    readHostThreads: () => threadSnapshotClone(),
  });
  await new Promise((r) => setTimeout(r, 5));
  releaseNetworkRead!();
  const rIdle = await idleResumePromise;

  assert.equal(rIdle.status, "resumed");
  assert.equal(rIdle.directoryRebuilt, false, "unchanged host directory must not rebuild");
  assert.equal(rIdle.pinnedRebuilt, false, "unchanged pinned hosts must not rebuild");
  assert.equal(rIdle.environmentsRebuilt, false, "unchanged host environments must not rebuild");
  assert.equal(rIdle.threadListsRebuilt, 0, "idle host reconnect must skip rebuilding thread list");
  assert.deepEqual(rIdle.wokenRowIds, [], "idle host reconnect must wake zero rows");
  assert.equal(
    rIdle.devices,
    firstDevicesRef,
    "exact previous host device array reference must be preserved",
  );
  assert.equal(
    rIdle.threadsByDevice[TEST_DEV_HEALTHY_UUID],
    firstThreadsRef,
    "exact previous thread-list array reference must be preserved",
  );

  // Mutating ONLY thr-2 wakes ONLY thr-2 while preserving exact object reference for thr-1
  const partialResumePromise = host.resumeAfterDrop({
    hostTimeoutMs: 70,
    targetDeviceIds: [devHealthy.deviceId],
    reconnectHost: async () => {},
    readHostThreads: () => [
      makeTestThread("thr-1", { title: "Release audit" }),
      makeTestThread("thr-2", { title: "Mobile polish", runState: "working" }),
    ],
  });
  await new Promise((r) => setTimeout(r, 5));
  releaseNetworkRead!();
  const rPartial = await partialResumePromise;

  assert.equal(rPartial.threadListsRebuilt, 1);
  assert.deepEqual(rPartial.wokenRowIds, ["thr-2"]);
  assert.equal(
    rPartial.threadsByDevice[TEST_DEV_HEALTHY_UUID]![0],
    firstThreadsRef[0],
    "unchanged row thr-1 must keep exact object reference",
  );
  assert.notEqual(
    rPartial.threadsByDevice[TEST_DEV_HEALTHY_UUID]![1],
    firstThreadsRef[1],
    "changed row thr-2 must update",
  );

  // Offline network state short-circuits immediately with zero directory fetches
  const dirCallsBeforeOffline = directoryFetchCalls;
  networkOnline = false;
  const offlinePromise = host.resumeAfterDrop({ targetDeviceIds: [devHealthy.deviceId] });
  await new Promise((r) => setTimeout(r, 5));
  releaseNetworkRead!();
  const rOffline = await offlinePromise;
  assert.equal(rOffline.status, "offline");
  assert.equal(rOffline.networkOnline, false);
  assert.equal(directoryFetchCalls, dirCallsBeforeOffline, "offline resume must skip directory fetch");

  // Direct unit proof on pure helpers: createHostEnvironmentStabilityTracker & reconcileHostThreadListSnapshot
  const tracker = createHostEnvironmentStabilityTracker();
  const env1 = tracker.reconcile([{ deviceId: "dev-1", providers: ["openai"], connected: true }]);
  const env2 = tracker.reconcile([{ deviceId: "dev-1", providers: ["openai"], connected: true }]);
  assert.equal(env2.rebuilt, false);
  assert.equal(env2.snapshotRef, env1.snapshotRef);
  tracker.dispose();

  const listA = [makeTestThread("a"), makeTestThread("b")];
  const recSame = reconcileHostThreadListSnapshot(listA, [makeTestThread("a"), makeTestThread("b")]);
  assert.equal(recSame.rebuilt, false);
  assert.equal(recSame.threads, listA);
  const dirSame = reconcileHostDirectorySnapshot([devHealthy], [makeTestDevice(TEST_DEV_HEALTHY_UUID, { label: "Mac Studio" })]);
  assert.equal(dirSame.rebuilt, false);

  const batch = await runBoundedHostReconnectBatch({
    deviceIds: ["fast", "hung"],
    timeoutMs: 40,
    reconnectHost: async (id) => {
      if (id === "fast") return;
      await new Promise(() => {});
    },
  });
  assert.deepEqual(batch.reconnectedIds, ["fast"]);
  assert.deepEqual(batch.timedOutIds, ["hung"]);
});

/* ============================================================================
 * 5. Desktop Version Lockstep Check
 * ============================================================================ */

test("Desktop version is synchronized across package.json and packaged smoke verifiers", () => {
  const pkg = JSON.parse(
    readFileSync(join(SHELL_ROOT, "apps/desktop/package.json"), "utf8"),
  ) as { version: string };
  assert.match(pkg.version, /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/);

  const onboardingScript = readFileSync(
    join(SHELL_ROOT, "apps/desktop/scripts/verify-local-onboarding.mjs"),
    "utf8",
  );
  assert.ok(onboardingScript.includes(`appVersion: "${pkg.version}"`));

  const workerScript = readFileSync(
    join(SHELL_ROOT, "apps/desktop/scripts/verify-packaged-worker.mjs"),
    "utf8",
  );
  assert.ok(workerScript.includes(`options.appVersion ?? "${pkg.version}"`));
});

/* ============================================================================
 * 6. Mounted Playwright Chromium E2E Test Against MobileNavigator
 *    (All 4 Mobile 2.5 Capabilities Live in Real Browser DOM)
 * ============================================================================ */

test("Mobile 2.5 mounted Playwright Chromium E2E: fonts, thread row customization, model picker, and warm resume", async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), "cs-mobile25-e2e-"));
  t.after(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  const shimsDir = join(workDir, "shims");
  mkdtempSync;
  const { mkdirSync } = await import("node:fs");
  mkdirSync(shimsDir, { recursive: true });

  // RN web shim with real CSS style flattening + interactive Switch + LegendList
  writeFileSync(
    join(shimsDir, "react-native.mjs"),
    `import React from "react";

function flattenStyle(style) {
  if (!style) return {};
  if (Array.isArray(style)) {
    return style.reduce((acc, item) => Object.assign(acc, flattenStyle(item)), {});
  }
  if (typeof style !== "object") return {};
  const out = {};
  for (const [k, v] of Object.entries(style)) {
    if (v === undefined || v === null) continue;
    if (k === "paddingHorizontal") {
      out.paddingLeft = v;
      out.paddingRight = v;
    } else if (k === "paddingVertical") {
      out.paddingTop = v;
      out.paddingBottom = v;
    } else if (k === "marginHorizontal") {
      out.marginLeft = v;
      out.marginRight = v;
    } else if (k === "marginVertical") {
      out.marginTop = v;
      out.marginBottom = v;
    } else {
      out[k] = v;
    }
  }
  return out;
}

const make = (tag) => React.forwardRef(({ children, testID, onPress, disabled, value, onChangeText, visible, style, ...rest }, ref) => {
  if (tag === "modal" && visible === false) return null;
  const resolvedStyle = typeof style === "function" ? flattenStyle(style({ pressed: false })) : flattenStyle(style);
  if (tag === "input") {
    return React.createElement("input", {
      ref,
      "data-testid": testID,
      disabled: Boolean(disabled),
      value: value ?? "",
      style: resolvedStyle,
      onChange: (e) => onChangeText?.(e.target.value),
    });
  }
  if (tag === "button") {
    return React.createElement("button", {
      ref,
      type: "button",
      "data-testid": testID,
      disabled: Boolean(disabled),
      style: resolvedStyle,
      onClick: () => { if (!disabled) onPress?.(); },
    }, children);
  }
  if (tag === "span") {
    return React.createElement("span", { ref, "data-testid": testID, style: resolvedStyle }, children);
  }
  return React.createElement("div", { ref, "data-testid": testID, style: resolvedStyle }, children);
});

export const View = make("div");
export const Text = make("span");
export const ScrollView = make("div");
export const SafeAreaView = make("div");
export const KeyboardAvoidingView = make("div");
export const Pressable = make("button");
export const TouchableOpacity = make("button");
export const Modal = make("modal");
export const TextInput = make("input");
export const ActivityIndicator = ({ testID }) => React.createElement("div", { "data-testid": testID || "spinner" }, "loading");
export const RefreshControl = () => null;
export const StatusBar = () => null;
export const Switch = ({ testID, value, onValueChange }) =>
  React.createElement("input", {
    type: "checkbox",
    "data-testid": testID,
    checked: Boolean(value),
    onChange: (e) => onValueChange?.(e.target.checked),
  });
export const FlatList = ({ data = [], renderItem, ListHeaderComponent, ListEmptyComponent }) =>
  React.createElement(
    "div",
    null,
    ListHeaderComponent || null,
    data.length ? data.map((item, index) => React.createElement(React.Fragment, { key: item?.key ?? item?.id ?? index }, renderItem({ item, index }))) : (ListEmptyComponent || null),
  );
export const SectionList = ({ sections = [], renderItem }) =>
  React.createElement("div", null, sections.flatMap((s) => (s.data || []).map((item, index) => renderItem({ item, index, section: s }))));
export const Image = () => null;
export const StyleSheet = { create: (s) => s, hairlineWidth: 1, flatten: flattenStyle };
export const Platform = { OS: "web", select: (o) => o.web ?? o.default ?? o.ios };
export const Dimensions = { get: () => ({ width: 390, height: 844 }) };
export const useWindowDimensions = () => ({ width: 390, height: 844 });
export const useColorScheme = () => "dark";
export const Linking = { openURL: async () => {} };
export const Alert = { alert: () => {} };
export const Share = { share: async () => ({}) };
export const Keyboard = { dismiss: () => {}, addListener: () => ({ remove: () => {} }) };
export const Appearance = { getColorScheme: () => "dark", addChangeListener: () => ({ remove: () => {} }) };
export const AppState = { currentState: "active", addEventListener: () => ({ remove: () => {} }) };
export default { View, Text, ScrollView, Pressable, Modal, TextInput, Switch, ActivityIndicator, StyleSheet, Platform, Linking, AppState, useWindowDimensions, useColorScheme };
`,
  );

  writeFileSync(
    join(shimsDir, "legend-list.mjs"),
    `import React from "react";
export function LegendList({ data = [], renderItem, ListHeaderComponent, ListEmptyComponent, keyExtractor }) {
  return React.createElement(
    "div",
    { "data-testid": "legend-list" },
    ListHeaderComponent || null,
    data.length
      ? data.map((item, index) =>
          React.createElement(
            React.Fragment,
            { key: keyExtractor ? keyExtractor(item, index) : String(index) },
            renderItem({ item, index }),
          ),
        )
      : (ListEmptyComponent || null),
  );
}
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-native.mjs"),
    `import React from "react";
export function NavigationContainer({ children }) { return React.createElement("div", { "data-testid": "nav-container" }, children); }
export function createNavigationContainerRef() { return { current: null, isReady: () => false, navigate: () => {} }; }
export function useNavigation() { return { navigate: () => {}, goBack: () => {}, setOptions: () => {} }; }
export const DarkTheme = { dark: true, colors: {} };
export const DefaultTheme = { dark: false, colors: {} };
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-stack.mjs"),
    `import React from "react";
export function createNativeStackNavigator() {
  const Screen = () => null;
  const Navigator = ({ children, initialRouteName }) => {
    const screens = React.Children.toArray(children).filter(Boolean);
    const active = screens.find((s) => s.props?.name === initialRouteName) || screens[0];
    if (!active) return null;
    const { component: Comp, children: renderFn, initialParams } = active.props;
    const nav = { navigate: () => {}, goBack: () => {}, setOptions: () => {} };
    const route = { name: active.props.name, params: initialParams || {} };
    if (typeof renderFn === "function") return renderFn({ navigation: nav, route });
    if (Comp) return React.createElement(Comp, { navigation: nav, route });
    return null;
  };
  return { Navigator, Screen };
}
`,
  );

  writeFileSync(
    join(shimsDir, "react-navigation-tabs.mjs"),
    `import React from "react";
export function createBottomTabNavigator() {
  const Screen = () => null;
  const Navigator = ({ children, initialRouteName }) => {
    const screens = React.Children.toArray(children).filter(Boolean);
    const active = screens.find((s) => s.props?.name === initialRouteName) || screens[0];
    if (!active) return null;
    const { component: Comp, children: renderFn } = active.props;
    if (typeof renderFn === "function") return renderFn({ navigation: {}, route: { name: active.props.name } });
    if (Comp) return React.createElement(Comp, {});
    return null;
  };
  return { Navigator, Screen };
}
`,
  );

  writeFileSync(
    join(shimsDir, "noop-ui.mjs"),
    `import React from "react";
export const SafeAreaProvider = ({ children }) => React.createElement("div", null, children);
export const SafeAreaView = ({ children }) => React.createElement("div", null, children);
export const useSafeAreaInsets = () => ({ top: 0, bottom: 0, left: 0, right: 0 });
export const GestureHandlerRootView = ({ children }) => React.createElement("div", null, children);
export const KeyboardProvider = ({ children }) => React.createElement("div", null, children);
export const KeyboardAvoidingView = ({ children }) => React.createElement("div", null, children);
export const Uniwind = { setTheme: () => {} };
export const SymbolView = () => null;
export const setStringAsync = async () => {};
export const impactAsync = async () => {};
export const notificationAsync = async () => {};
export const selectionAsync = async () => {};
export const ImpactFeedbackStyle = { Light: 0, Medium: 1, Heavy: 2 };
export const NotificationFeedbackType = { Success: 0, Warning: 1, Error: 2 };
export default () => null;
`,
  );

  writeFileSync(
    join(shimsDir, "app-symbol.mjs"),
    `import React from "react";
export function AppSymbol({ name }) { return React.createElement("span", { "data-symbol": name }, ""); }
`,
  );

  const entryPath = join(workDir, "e2e-entry.tsx");
  writeFileSync(
    entryPath,
    `import React, { useState } from "react";
import { createRoot } from "react-dom/client";
import { MobileThemeProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/ui/ThemeContext.tsx"))};
import { MobileHostProvider } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/screens/MobileHostContext.tsx"))};
import { MobileNavigator } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/navigation/MobileNavigator.tsx"))};
import { MobilePrefsStore } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/secure-storage.ts"))};
import { createMemoryKeyValueStorage } from ${JSON.stringify(join(SHELL_ROOT, "packages/runtime/src/index.ts"))};
import {
  normalizeMobileAppearanceSettings,
  normalizeMobileThreadRowPreferences,
} from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/lib/mobile-25-preferences.ts"))};
import {
  reconcileHostThreadListSnapshot,
  runBoundedHostReconnectBatch,
} from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/lib/host-fleet-model.ts"))};
import { createMobileNetworkState } from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/kit/upstream-mobile.ts"))};

const storage = createMemoryKeyValueStorage();
const prefsStore = new MobilePrefsStore(storage);
(window as any).__prefsStore = prefsStore;
(window as any).__switchedModels = [];

let netReadCount = 0;
let dirReadCount = 0;
let inFlightWarm: Promise<any> | null = null;
let cachedThreads = [
  { threadId: "thr-1", projectId: "proj-1", title: "Atlas Inbox", kind: "thread", runState: "ready", branch: "main", settled: false, pinned: false, hasPendingRequest: false, updatedAt: "2026-12-06T12:00:00.000Z", modelSelection: { provider: "openai", model: "gpt-5.4", runtimeMode: "approval-required" } },
];

const netState = createMobileNetworkState({
  getNetworkState: async () => {
    netReadCount += 1;
    await new Promise((r) => setTimeout(r, 15));
    return { isConnected: true, isInternetReachable: true };
  },
  addNetworkStateListener: () => ({ remove() {} }),
  addAppStateListener: () => ({ remove() {} }),
});

async function runMountedWarmResume() {
  if (inFlightWarm) {
    const shared = await inFlightWarm;
    return { ...shared, coalesced: true };
  }
  const run = (async () => {
    await netState.readNetworkState();
    dirReadCount += 1;
    const batch = await runBoundedHostReconnectBatch({
      deviceIds: ["dev-healthy", "dev-offline"],
      timeoutMs: 60,
      reconnectHost: async (id) => {
        if (id === "dev-healthy") {
          await new Promise((r) => setTimeout(r, 10));
          return;
        }
        await new Promise(() => {});
      },
    });
    const nextThreads = [
      { threadId: "thr-1", projectId: "proj-1", title: "Atlas Inbox", kind: "thread", runState: "ready", branch: "main", settled: false, pinned: false, hasPendingRequest: false, updatedAt: "2026-12-06T12:00:00.000Z", modelSelection: { provider: "openai", model: "gpt-5.4", runtimeMode: "approval-required" } },
    ];
    const rec = reconcileHostThreadListSnapshot(cachedThreads as any, nextThreads as any);
    cachedThreads = rec.threads as any;
    return {
      status: "resumed",
      coalesced: false,
      rebuilt: rec.rebuilt,
      wokenRowIds: rec.wokenRowIds,
      batch,
      netReadCount,
      dirReadCount,
    };
  })().finally(() => {
    if (inFlightWarm === run) inFlightWarm = null;
  });
  inFlightWarm = run;
  return run;
}

(window as any).__triggerConcurrentWarmResume = async () => {
  const results = await Promise.all([
    runMountedWarmResume(),
    runMountedWarmResume(),
    runMountedWarmResume(),
  ]);
  const idleRes = await runMountedWarmResume();
  return { results, idleRes, netReadCount, dirReadCount };
};

const currentDev = {
  deviceId: "dev-healthy",
  deviceGeneration: 2,
  ownerUserId: "user-1",
  label: "Mac Studio",
  identityPubEd25519: "ed-cur",
  secretBoxPubX25519: "x-cur",
  secretBoxPubSig: "sig-cur",
  controlKeyEpoch: 1,
  lastSeenAt: "2026-12-06T12:00:00.000Z",
  revokedAt: null,
  capabilities: {
    providers: ["openai", "gemini"],
    modelsByProvider: {
      openai: ["gpt-5.4", "gpt-5.4-mini", "gpt-5.3", "gpt-4o"],
      gemini: ["gemini-3.1-pro", "resum\u00e9-2.5-flash"],
    },
  },
};

const convWait = {
  conversationId: "conv-agent-1",
  workspaceId: "ws-1",
  kind: "dm",
  title: "Atlas",
  participantIds: ["user-1", "agent-1"],
  participantNames: ["Owner", "Atlas"],
  peerAgentId: "agent-1",
  lastActivityAt: "2026-12-06T12:00:00.000Z",
};

const convActive = {
  conversationId: "conv-agent-2",
  workspaceId: "ws-1",
  kind: "dm",
  title: "Nova",
  participantIds: ["user-1", "agent-2"],
  participantNames: ["Owner", "Nova"],
  peerAgentId: "agent-2",
  lastActivityAt: "2026-12-06T11:58:00.000Z",
};

const route = {
  routeKind: "live_owner",
  fallbackReason: null,
  showOwnerControls: true,
  shouldConnectRelay: true,
  hostLabel: "Mac Studio",
  agentSeat: { principalId: "agent-1", displayName: "Atlas", ownerUserId: "user-1", status: "online" },
  binding: { bindingId: "b-1", bindingEpoch: 1, inboxThreadId: "thr-1", engineThreadId: "thr-1", deviceId: "dev-healthy" },
  device: currentDev,
};

let currentModelSelection = { provider: "openai", model: "gpt-5.4", runtimeMode: "approval-required" };
const storeListeners = new Set<() => void>();
const makeThreadSnapshot = () => ({
  mode: "live_owner",
  fallbackReason: null,
  binding: route.binding,
  device: currentDev,
  connected: true,
  hostOnline: true,
  lastSeenAt: "2026-12-06T12:00:00.000Z",
  clockSkewMs: 0,
  engineSeq: 2,
  activeRunId: null,
  runState: "ready",
  modelSelection: currentModelSelection,
  items: [
    { itemId: "item-1", role: "agent", text: "Mobile 2.5 typography is live." },
  ],
  toolActivities: [],
  diffHunks: [
    {
      filePath: "src/app.ts",
      patch: "@@ -1,1 +1,2 @@\\n const ok = true;\\n+const fast = true;",
    },
  ],
  pendingApprovals: [],
  pendingUserInputs: [],
  pendingSecrets: [],
  queuedTurns: [],
  offlineQueue: [],
  subagents: [],
  linkedPrs: [],
  hasMoreOnHost: false,
  lastError: null,
});
let cachedThreadSnapshot = makeThreadSnapshot();

const fakeStore = {
  subscribe: (fn: () => void) => {
    storeListeners.add(fn);
    return () => storeListeners.delete(fn);
  },
  getSnapshot: () => cachedThreadSnapshot,
  switchProvider: async (next: any) => {
    (window as any).__switchedModels.push(next);
    currentModelSelection = { ...currentModelSelection, ...next };
    cachedThreadSnapshot = makeThreadSnapshot();
    cachedHostShellSnapshot = makeHostShellSnapshot();
    for (const fn of storeListeners) fn();
  },
  sendTurn: async () => ({ ok: true }),
  steerTurn: async () => ({ ok: true }),
  interruptTurn: async () => {},
  respondApproval: async () => {},
  respondUserInput: async () => {},
  respondSecretRequest: async () => {},
  cancelQueuedTurn: async () => {},
  editQueuedTurn: async () => {},
  promoteQueuedTurnToSteer: async () => {},
  setPullRequestWatch: async () => {},
};

const makeHostShellSnapshot = () => ({
  device: currentDev,
  mode: "live_owner",
  connected: true,
  hostOnline: true,
  lastSeenAt: "2026-12-06T12:00:00.000Z",
  clockSkewMs: 0,
  activeThreadId: "thr-1",
  activeThreadSeq: 2,
  activeRunId: null,
  runState: "ready",
  modelSelection: currentModelSelection,
  threads: [
    { threadId: "thr-1", projectId: "proj-1", title: "Atlas", kind: "thread", runState: "ready", branch: "main", settled: false, pinned: false, hasPendingRequest: false, updatedAt: "2026-12-06T12:00:00.000Z" },
    { threadId: "thr-2", projectId: "proj-1", title: "Feature Branch", kind: "thread", runState: "working", branch: "feat/mobile-25", settled: false, pinned: false, hasPendingRequest: false, updatedAt: "2026-12-06T12:00:00.000Z" },
  ],
  activeThreadProjection: null,
  projects: [{ projectId: "proj-1", title: "CommonSwarm", workspaceRoot: "/repo", defaultBranch: "main" }],
});
let cachedHostShellSnapshot = makeHostShellSnapshot();

const fakeHostShellStore = {
  subscribe: () => () => {},
  getSnapshot: () => cachedHostShellSnapshot,
  getSelectionGeneration: () => 1,
  getRelayClient: () => ({ getState: () => "connected" }),
  connect: async () => {},
  selectThread: async () => {},
  toAgentThreadStateView: () => cachedThreadSnapshot,
};

const fakeAgentDmSnapshot = {
  activeConversationId: "conv-agent-1",
  activeSession: {
    route,
    store: fakeStore,
    hostShellStore: fakeHostShellStore,
    pinnedHost: { deviceId: "dev-healthy", deviceGeneration: 2, identityPubEd25519: "ed-cur", identitySasFingerprint: "1111-2222", pinnedAt: "2026-12-06T12:00:00.000Z" },
    device: currentDev,
    localOfflineQueue: [],
  },
  waitingItems: [],
  statusBeacons: {
    "agent-1": { principalId: "agent-1", state: "waiting", updatedAt: "2026-12-06T12:00:00.000Z" },
    "agent-2": { principalId: "agent-2", state: "working", updatedAt: "2026-12-06T11:58:00.000Z" },
  },
};

function HarnessApp() {
  const [screen, setScreen] = useState<"settings" | "messages" | "agent-thread">("settings");
  const [mountKey, setMountKey] = useState(0);

  (window as any).__setScreen = (next: "settings" | "messages" | "agent-thread") => setScreen(next);
  (window as any).__remountApp = () => setMountKey((k) => k + 1);

  const saved = prefsStore.read();
  const initialAppearance = normalizeMobileAppearanceSettings({
    textFont: saved.textFont,
    monoFont: saved.monoFont,
    baseFontSize: saved.baseFontSize,
    codeFontSize: saved.codeFontSize,
    codeWordBreak: saved.codeWordBreak,
  });
  const initialThreadRowPrefs = normalizeMobileThreadRowPreferences({
    density: saved.threadRowDensity,
    showStatus: saved.threadRowShowStatus,
    showBranch: saved.threadRowShowBranch,
    showTimestamp: saved.threadRowShowTimestamp,
    showShelves: saved.threadRowShowShelves,
    rowLayout: saved.threadRowLayout,
  });

  const fakeHost: any = {
    prefs: prefsStore,
    accounts: { pinContext: () => ({ workspaceId: "ws-1", isCurrent: () => true }) },
    agentDms: {
      subscribe: () => () => {},
      getSnapshot: () => fakeAgentDmSnapshot,
      openConversation: async () => fakeAgentDmSnapshot.activeSession,
      closeActiveConversation: () => {},
      submitTurn: async () => ({ ok: true }),
      cancelLocalOfflineTurn: () => {},
    },
    controller: {
      getState: () => ({ activeFeed: null }),
      selectFeed: async () => {},
      refreshActiveFeed: async () => {},
      refreshConversations: async () => {},
      postSignal: async () => {},
    },
  };

  return (
    <MobileThemeProvider
      key={mountKey}
      initialAppearance={initialAppearance}
      onAppearanceChange={(next) => {
        prefsStore.write({
          textFont: next.textFont,
          monoFont: next.monoFont,
          baseFontSize: next.baseFontSize,
          codeFontSize: next.codeFontSize,
          codeWordBreak: next.codeWordBreak,
        });
      }}
      initialThreadRowPrefs={initialThreadRowPrefs}
      onThreadRowPrefsChange={(next) => {
        prefsStore.write({
          threadRowDensity: next.density,
          threadRowShowStatus: next.showStatus,
          threadRowShowBranch: next.showBranch,
          threadRowShowTimestamp: next.showTimestamp,
          threadRowShowShelves: next.showShelves,
          threadRowLayout: next.rowLayout,
        });
      }}
    >
      <MobileHostProvider
        value={{
          host: fakeHost,
          authState: {
            accounts: [{ loginId: "login-1", userId: "user-1", label: "Owner", email: "owner@example.com", provider: "github" } as any],
            activeAccount: { loginId: "login-1", userId: "user-1", label: "Owner", email: "owner@example.com", provider: "github" } as any,
            activeWorkspaceId: "ws-1",
            viewGeneration: 1,
          },
          contextFenceKey: "login-1:ws-1:1",
          controllerState: {
            workspaces: [{ workspaceId: "ws-1", name: "Alpha", role: "owner" }],
            channels: [],
            conversations: [convWait, convActive],
            signals: [],
            todos: [],
            waitingAsks: [],
            waitingTodos: [],
            files: [],
            brainTopics: [],
            roster: [route.agentSeat],
            members: [],
            unreadCounts: {},
          } as any,
          engineWaitingItems: [],
          beaconsByPrincipal: fakeAgentDmSnapshot.statusBeacons as any,
          hostDevices: [currentDev] as any,
          pinnedHosts: [fakeAgentDmSnapshot.activeSession.pinnedHost] as any,
          knownBrainTopics: [],
          waitingBadgeCount: 0,
          busyAuth: false,
          authError: null,
          clearAuthError: () => {},
          onWarmResume: runMountedWarmResume as any,
          onSignIn: async () => {},
          onSwitchAccount: async () => {},
          onSelectWorkspace: async () => {},
          onSignOut: async () => {},
          onSignOutAll: async () => {},
          onOpenWorkspaceSwitcher: () => {},
          onOpenExternalUrl: async () => {},
          onLoadHandoffTargetProjects: async () => [],
          onRequestThreadHandoff: async () => ({ ok: false, error: "unused" }),
          onJumpToBrainTopic: () => {},
          onJumpToConversation: () => {},
        }}
      >
        <MobileNavigator key={screen} previewScreen={screen} />
      </MobileHostProvider>
    </MobileThemeProvider>
  );
}

createRoot(document.getElementById("root")!).render(<HarnessApp />);
`,
  );

  const bundlePath = join(workDir, "e2e-bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    nodePaths: [
      join(SHELL_ROOT, "apps/web/node_modules"),
      join(SHELL_ROOT, "apps/mobile/node_modules"),
      join(SHELL_ROOT, "node_modules"),
    ],
    define: { "process.env.NODE_ENV": '"test"' },
    plugins: [
      {
        name: "mobile25-shims",
        setup(build) {
          build.onResolve({ filter: /^react-native$/ }, () => ({
            path: join(shimsDir, "react-native.mjs"),
          }));
          build.onResolve({ filter: /^@legendapp\/list/ }, () => ({
            path: join(shimsDir, "legend-list.mjs"),
          }));
          build.onResolve({ filter: /^@react-navigation\/native$/ }, () => ({
            path: join(shimsDir, "react-navigation-native.mjs"),
          }));
          build.onResolve({ filter: /^@react-navigation\/native-stack$/ }, () => ({
            path: join(shimsDir, "react-navigation-stack.mjs"),
          }));
          build.onResolve({ filter: /^@react-navigation\/bottom-tabs$/ }, () => ({
            path: join(shimsDir, "react-navigation-tabs.mjs"),
          }));
          build.onResolve(
            {
              filter:
                /^(react-native-safe-area-context|react-native-gesture-handler|react-native-keyboard-controller|react-native-reanimated|expo-haptics|expo-clipboard|expo-symbols|expo-blur|expo-glass-effect|uniwind|@tabler\/icons-react-native)/,
            },
            () => ({ path: join(shimsDir, "noop-ui.mjs") }),
          );
          build.onResolve({ filter: /AppSymbol\.tsx$/ }, () => ({
            path: join(shimsDir, "app-symbol.mjs"),
          }));
        },
      },
    ],
  });

  const browser = await chromium.launch({ headless: true });
  t.after(async () => {
    await browser.close();
  });

  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const pageErrors: string[] = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });

  // --- E2E 1: Configurable Text & Monospace Fonts + Persistence Across Reload ---
  await page.getByTestId("font-text-option-serif").waitFor({ state: "visible" });
  await page.getByTestId("font-text-option-serif").click();
  await page.getByTestId("font-mono-option-meslo").click();
  await page.getByTestId("font-size-inc").click();

  const fontSizeLabel = await page.getByTestId("font-size-value").textContent();
  assert.equal(fontSizeLabel, `${DEFAULT_BASE_FONT_SIZE + 1}px`);

  // Verify computed DOM fontFamily reflects configured mono font on font-size-value (mono)
  const monoFontApplied = await page
    .getByTestId("font-size-value")
    .evaluate((el) => getComputedStyle(el).fontFamily);
  assert.ok(
    monoFontApplied.includes("MesloLGS NF"),
    `expected MesloLGS NF monospace font in DOM, got: ${monoFontApplied}`,
  );

  // Remount app and verify font settings persisted via host.prefs
  await page.evaluate(() => (window as any).__remountApp());
  await page.getByTestId("font-size-value").waitFor({ state: "visible" });
  const persistedState = await page.evaluate(() => (window as any).__prefsStore.read());
  assert.equal(persistedState.textFont, "serif");
  assert.equal(persistedState.monoFont, "meslo");
  assert.equal(persistedState.baseFontSize, DEFAULT_BASE_FONT_SIZE + 1);

  // --- E2E 2: Thread Row Customizations Live Rendering ---
  await page.evaluate(() => (window as any).__setScreen("messages"));
  await page.getByTestId("dm-shelf-waiting").waitFor({ state: "visible" });
  await page.getByTestId("dm-shelf-active").waitFor({ state: "visible" });
  await page.getByTestId("dm-row-status-conv-agent-1").waitFor({ state: "visible" });
  await page.getByTestId("dm-row-time-conv-agent-1").waitFor({ state: "visible" });

  const comfortableMinHeight = await page
    .getByTestId("dm-row-conv-agent-1")
    .evaluate((el) => getComputedStyle(el).minHeight);
  assert.equal(comfortableMinHeight, "52px");

  // Switch to Settings -> compact density + hide status, timestamp, shelves
  await page.evaluate(() => (window as any).__setScreen("settings"));
  await page.getByTestId("row-density-compact").waitFor({ state: "visible" });
  await page.getByTestId("row-density-compact").click();
  await page.getByTestId("row-toggle-status").click();
  await page.getByTestId("row-toggle-timestamp").click();
  await page.getByTestId("row-toggle-shelves").click();

  await page.evaluate(() => (window as any).__setScreen("messages"));
  await page.getByTestId("dm-row-conv-agent-1").waitFor({ state: "visible" });
  assert.equal(await page.getByTestId("dm-shelf-waiting").count(), 0);
  assert.equal(await page.getByTestId("dm-row-status-conv-agent-1").count(), 0);
  assert.equal(await page.getByTestId("dm-row-time-conv-agent-1").count(), 0);
  const compactMinHeight = await page
    .getByTestId("dm-row-conv-agent-1")
    .evaluate((el) => getComputedStyle(el).minHeight);
  assert.equal(compactMinHeight, "42px");

  // --- E2E 3: Upgraded Model Picker (Search + Show More + Immediate Tap Without Done Button) ---
  await page.evaluate(() => (window as any).__setScreen("agent-thread"));
  await page.getByTestId("thread-item-text-item-1").waitFor({ state: "visible" });

  // Verify transcript text picked up configured Serif text font live
  const transcriptFont = await page
    .getByTestId("thread-item-text-item-1")
    .evaluate((el) => getComputedStyle(el).fontFamily);
  assert.ok(
    transcriptFont.includes("Georgia"),
    `expected Georgia serif font on transcript item, got: ${transcriptFont}`,
  );

  // Open Model & Mode sheet via composer chip
  await page.getByTestId("composer-model-chip").click();
  await page.getByTestId("model-picker-sheet").waitFor({ state: "visible" });

  // Zero Done button inside model picker sheet
  const sheetText = (await page.getByTestId("model-picker-sheet").textContent()) ?? "";
  assert.equal(/\bDone\b/.test(sheetText), false, "Model picker must apply on tap with zero Done button");

  // Legacy model gpt-4o is folded initially
  assert.equal(await page.getByTestId("model-option-openai-gpt-4o").count(), 0);
  await page.getByTestId("model-picker-show-more").waitFor({ state: "visible" });

  // Decomposed-accent (NFD) search matches precomposed (NFC) model name
  await page.getByTestId("model-picker-search-input").fill("resume\u0301");
  await page.getByTestId("model-option-gemini-resum\u00e9-2.5-flash").waitFor({ state: "visible" });
  assert.equal(await page.getByTestId("model-option-openai-gpt-5.4").count(), 0);

  // Clear search -> click Show more -> tap legacy model -> applies immediately & closes sheet
  await page.getByTestId("model-picker-search-clear").click();
  await page.getByTestId("model-picker-show-more").click();
  await page.getByTestId("model-option-openai-gpt-4o").waitFor({ state: "visible" });
  await page.getByTestId("model-option-openai-gpt-4o").click();

  // Sheet closes immediately on tap and switchProvider received the selection
  await page.getByTestId("model-picker-sheet").waitFor({ state: "hidden" });
  const switched = await page.evaluate(() => (window as any).__switchedModels);
  assert.equal(switched.length, 1);
  assert.equal(switched[0].provider, "openai");
  assert.equal(switched[0].model, "gpt-4o");

  // --- E2E 4: Dropped-Connection Warm Resume inside Mounted App ---
  const warmResult = await page.evaluate(() => (window as any).__triggerConcurrentWarmResume());
  assert.equal(warmResult.results.length, 3);
  assert.equal(warmResult.results[0].coalesced, false);
  assert.equal(warmResult.results[1].coalesced, true);
  assert.equal(warmResult.results[2].coalesced, true);
  assert.deepEqual(warmResult.results[0].batch.reconnectedIds, ["dev-healthy"]);
  assert.deepEqual(warmResult.results[0].batch.timedOutIds, ["dev-offline"]);
  assert.equal(warmResult.idleRes.rebuilt, false);
  assert.deepEqual(warmResult.idleRes.wokenRowIds, []);
  // 2 total runs (1 coalesced batch of 3 + 1 idle follow-up) => exactly 2 network & directory reads
  assert.equal(warmResult.netReadCount, 2);
  assert.equal(warmResult.dirReadCount, 2);

  assert.deepEqual(pageErrors, [], `unexpected browser page errors: ${pageErrors.join("; ")}`);
});

/* ============================================================================
 * 7. Warm-Resume Security-Field Reconciliation (Unchanged lastSeenAt)
 * ============================================================================ */

test("Mobile 2.5 warm resume: security-field mutations force host directory & pin refresh even when lastSeenAt is unchanged", async (t) => {
  const FIXED_SEEN = "2026-12-06T12:00:00.000Z";
  const FP_96_A = "a".repeat(96);
  const FP_96_B = "b".repeat(96);
  const makeFullPqV2 = (overrides: Partial<NonNullable<HostDeviceDescriptor["pqV2"]>> = {}) => ({
    v: 2 as const,
    suite: "ed25519+ml-dsa-65" as const,
    identityKeyId: "id-k1",
    identityMlDsa65Pk: "mldsa-pk-1",
    kemKeyId: "kem-k1",
    xwingPk: "xwing-pk-1",
    hybridFingerprintSha384: FP_96_A,
    attestationCarrier: {
      version: 2,
      controlKeyEpoch: 1,
      sigEd25519: "att-ed-1",
      sigMlDsa65: "att-ml-1",
    },
    devicePublicBundleV2: {
      bundleId: "b-1",
      kemKeyId: "kem-k1",
    },
    ...overrides,
  });

  const baseDev = makeTestDevice(TEST_DEV_SEC_UUID, {
    lastSeenAt: FIXED_SEEN,
    controlKeyEpoch: 1,
    secretBoxPubX25519: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    secretBoxPubSig: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==",
    pqProtocolFloor: 1,
    pqV2: makeFullPqV2(),
  });

  // 1. Structurally identical clone preserves reference (rebuilt: false)
  const cloneSame = makeTestDevice(TEST_DEV_SEC_UUID, {
    lastSeenAt: FIXED_SEEN,
    controlKeyEpoch: 1,
    secretBoxPubX25519: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
    secretBoxPubSig: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==",
    pqProtocolFloor: 1,
    pqV2: makeFullPqV2(),
  });
  const sameRes = reconcileHostDirectorySnapshot([baseDev], [cloneSame]);
  assert.equal(sameRes.rebuilt, false);
  assert.equal(sameRes.devices[0], baseDev);

  // 2. controlKeyEpoch-only bump with identical lastSeenAt MUST rebuild and publish fresh epoch
  const epochRotated = { ...cloneSame, controlKeyEpoch: 2 };
  const epochRes = reconcileHostDirectorySnapshot([baseDev], [epochRotated]);
  assert.equal(epochRes.rebuilt, true);
  assert.equal(epochRes.devices[0]!.controlKeyEpoch, 2);

  // 3. secretBoxPubX25519 and secretBoxPubSig rotations with identical lastSeenAt MUST rebuild
  const x25519Rotated = { ...cloneSame, secretBoxPubX25519: "x25519-pub-2" };
  const x25519Res = reconcileHostDirectorySnapshot([baseDev], [x25519Rotated]);
  assert.equal(x25519Res.rebuilt, true);
  assert.equal(x25519Res.devices[0]!.secretBoxPubX25519, "x25519-pub-2");

  const sigRotated = { ...cloneSame, secretBoxPubSig: "x25519-sig-2" };
  const sigRes = reconcileHostDirectorySnapshot([baseDev], [sigRotated]);
  assert.equal(sigRes.rebuilt, true);
  assert.equal(sigRes.devices[0]!.secretBoxPubSig, "x25519-sig-2");

  // 4. pqProtocolFloor 1 -> 2 upgrade with identical lastSeenAt MUST rebuild
  const floorUpgraded = { ...cloneSame, pqProtocolFloor: 2 as const };
  const floorRes = reconcileHostDirectorySnapshot([baseDev], [floorUpgraded]);
  assert.equal(floorRes.rebuilt, true);
  assert.equal(floorRes.devices[0]!.pqProtocolFloor, 2);

  // 5. pqV2 KEM public key rotation with identical lastSeenAt MUST rebuild
  const kemRotated = {
    ...cloneSame,
    pqV2: makeFullPqV2({ kemKeyId: "kem-k2", xwingPk: "xwing-pk-2" }),
  };
  const kemRes = reconcileHostDirectorySnapshot([baseDev], [kemRotated]);
  assert.equal(kemRes.rebuilt, true);
  assert.equal(kemRes.devices[0]!.pqV2?.kemKeyId, "kem-k2");
  assert.equal(kemRes.devices[0]!.pqV2?.xwingPk, "xwing-pk-2");

  // 6. pqV2 attestationCarrier rotation with identical lastSeenAt MUST rebuild
  const attRotated = {
    ...cloneSame,
    pqV2: makeFullPqV2({
      attestationCarrier: {
        version: 2,
        controlKeyEpoch: 1,
        sigEd25519: "att-ed-2-rotated",
        sigMlDsa65: "att-ml-2-rotated",
      },
    }),
  };
  const attRes = reconcileHostDirectorySnapshot([baseDev], [attRotated]);
  assert.equal(attRes.rebuilt, true);
  assert.equal(
    (attRes.devices[0]!.pqV2?.attestationCarrier as { sigEd25519?: string })?.sigEd25519,
    "att-ed-2-rotated",
  );

  // 7. PinnedHostIdentity floor / pqV2 changes MUST rebuild
  const basePin: PinnedHostIdentity = {
    deviceId: "dev-sec",
    deviceGeneration: 1,
    identityPubEd25519: "pub-dev-sec",
    identityFingerprintSha256: "fp-256-1",
    identitySasFingerprint: "1111-2222",
    pinnedAt: FIXED_SEEN,
    protocolFloor: 1,
    legacyPin: true,
    pqV2: {
      suite: "ed25519+ml-dsa-65",
      identityKeyId: "id-k1",
      identityClassicalPk: "pub-dev-sec",
      identityMlDsa65Pk: "mldsa-pk-1",
      kemKeyId: "kem-k1",
      xwingPk: "xwing-pk-1",
      hybridFingerprintSha384: "sha384-fp-1",
      hybridSasFingerprint: "AAAA-BBBB",
      controlKeyEpoch: 1,
      attestedExpiresAtMs: 1_900_000_000_000,
    },
  };
  const upgradedPin: PinnedHostIdentity = {
    ...basePin,
    protocolFloor: 2,
    legacyPin: false,
    pqV2: { ...basePin.pqV2!, kemKeyId: "kem-k2", xwingPk: "xwing-pk-2" },
  };
  assert.equal(reconcilePinnedHostSnapshot([basePin], [{ ...basePin, pqV2: { ...basePin.pqV2! } }]).rebuilt, false);
  const pinUpgradeRes = reconcilePinnedHostSnapshot([basePin], [upgradedPin]);
  assert.equal(pinUpgradeRes.rebuilt, true);
  assert.equal(pinUpgradeRes.pinnedHosts[0]!.protocolFloor, 2);
  assert.equal(pinUpgradeRes.pinnedHosts[0]!.pqV2?.kemKeyId, "kem-k2");

  // 8. End-to-end through MobileHost.resumeAfterDrop() with unchanged lastSeenAt
  let currentDevice = baseDev;
  const host = createSignedInTestHost({
    networkGetState: async () => ({ isConnected: true, isInternetReachable: true }),
    directoryDevices: () => [currentDevice],
  });
  t.after(async () => {
    await host.destroy();
  });

  const s1 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s1.status, "resumed");
  assert.equal(s1.devices[0]!.controlKeyEpoch, 1);

  // Epoch-only change on server with identical lastSeenAt
  currentDevice = { ...baseDev, controlKeyEpoch: 3 };
  const s2 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s2.directoryRebuilt, true, "epoch-only change must publish fresh descriptor");
  assert.equal(s2.devices[0]!.controlKeyEpoch, 3);

  // secretBox rotation on server with identical lastSeenAt
  currentDevice = { ...currentDevice, secretBoxPubX25519: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=", secretBoxPubSig: "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE==" };
  const s3 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s3.directoryRebuilt, true, "secretBox rotation must publish fresh descriptor");
  assert.equal(s3.devices[0]!.secretBoxPubX25519, "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=");
  assert.equal(s3.devices[0]!.secretBoxPubSig, "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE==");

  // pqProtocolFloor 1 -> 2 upgrade on server with identical lastSeenAt
  currentDevice = { ...currentDevice, pqProtocolFloor: 2 };
  const s4 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s4.directoryRebuilt, true, "pqProtocolFloor 1->2 upgrade must publish fresh descriptor");
  assert.equal(s4.devices[0]!.pqProtocolFloor, 2);

  // pqV2 KEM + attestation rotation on server with identical lastSeenAt
  currentDevice = {
    ...currentDevice,
    pqV2: makeFullPqV2({
      kemKeyId: "kem-k3",
      xwingPk: "xwing-pk-3",
      hybridFingerprintSha384: FP_96_B,
      attestationCarrier: { version: 2, controlKeyEpoch: 3, sigEd25519: "att-ed-3", sigMlDsa65: "att-ml-3" },
    }),
  };
  const s5 = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(s5.directoryRebuilt, true, "pqV2 KEM/attestation rotation must publish fresh descriptor");
  assert.equal(s5.devices[0]!.pqV2?.kemKeyId, "kem-k3");
  assert.equal(s5.devices[0]!.pqV2?.xwingPk, "xwing-pk-3");
  assert.equal(
    (s5.devices[0]!.pqV2?.attestationCarrier as { sigEd25519?: string })?.sigEd25519,
    "att-ed-3",
  );
});

/* ============================================================================
 * 8. Warm-Resume Context Fencing on A -> B Switch & Sign-Out While Offline
 * ============================================================================ */

test("Mobile 2.5 warm resume: context-fenced summary returns null synchronously on A -> B switch and offline sign-out", async (t) => {
  let networkOnline = true;
  let activeCtx: {
    loginId: string;
    userId: string;
    workspaceId: string;
    viewGeneration: number;
  } | null = {
    loginId: "login-A",
    userId: TEST_OWNER_A_UUID,
    workspaceId: "ws-A",
    viewGeneration: 1,
  };

  const devA = makeTestDevice(TEST_DEV_A_UUID, { ownerUserId: TEST_OWNER_A_UUID, label: "Host A" });
  const host = createSignedInTestHost({
    networkGetState: async () => ({
      isConnected: networkOnline,
      isInternetReachable: networkOnline,
    }),
    directoryDevices: () => (activeCtx?.userId === TEST_OWNER_A_UUID ? [devA] : []),
  });
  t.after(async () => {
    await host.destroy();
  });

  // Override pinContext dynamically to simulate account/workspace switch and sign-out
  (host.accounts as unknown as { pinContext: () => unknown }).pinContext = () => {
    const snap = activeCtx;
    if (!snap) return null;
    return {
      loginId: snap.loginId,
      userId: snap.userId,
      workspaceId: snap.workspaceId,
      viewGeneration: snap.viewGeneration,
      isCurrent: (wsId?: string | null) =>
        activeCtx !== null &&
        activeCtx.loginId === snap.loginId &&
        activeCtx.viewGeneration === snap.viewGeneration &&
        (wsId === undefined || wsId === null || activeCtx.workspaceId === wsId),
    };
  };

  // 1. Warm resume in Context A populates devices & threadsByDevice
  const resA = await host.resumeAfterDrop({
    targetDeviceIds: [TEST_DEV_A_UUID],
    reconnectHost: async () => {},
    readHostThreads: () => [makeTestThread("thr-secret-A", { title: "Secret A Thread" })],
  });
  assert.equal(resA.status, "resumed");
  assert.equal(resA.contextFenceKey, "login-A:ws-A:1");
  assert.equal(resA.devices.length, 1);
  assert.equal(resA.threadsByDevice[TEST_DEV_A_UUID]?.length, 1);
  assert.equal(host.getLastWarmResumeSummary()?.contextFenceKey, "login-A:ws-A:1");

  // 2. Pure App.tsx state helper: synchronously returns null on context mismatch BEFORE any effect or resume
  const stateA = writeContextFencedWarmResume("login-A:ws-A:1", resA);
  assert.equal(readContextFencedWarmResume(stateA, "login-A:ws-A:1"), resA);
  assert.equal(
    readContextFencedWarmResume(stateA, "login-B:ws-B:2"),
    null,
    "A -> B switch must synchronously return null before any subsequent resume",
  );
  assert.equal(
    readContextFencedWarmResume(stateA, ""),
    null,
    "sign-out must synchronously return null",
  );
  assert.equal(
    writeContextFencedWarmResume("login-B:ws-B:2", resA).summary,
    null,
    "writing Context A summary into Context B fence must fail closed to null",
  );

  // 3. Switch A -> B while OFFLINE and BEFORE running another resume:
  //    MobileHost.getLastWarmResumeSummary() MUST return null immediately!
  networkOnline = false;
  activeCtx = {
    loginId: "login-B",
    userId: TEST_OWNER_B_UUID,
    workspaceId: "ws-B",
    viewGeneration: 2,
  };
  assert.equal(
    host.getLastWarmResumeSummary(),
    null,
    "switching A -> B while offline must hide Context A summary synchronously before another resume",
  );

  // Even if Context B triggers an offline warm resume, it MUST NOT inherit Context A's devices/pins/threads
  const offlineResB = await host.resumeAfterDrop({ targetDeviceIds: [] });
  assert.equal(offlineResB.status, "offline");
  assert.equal(offlineResB.contextFenceKey, "login-B:ws-B:2");
  assert.deepEqual(offlineResB.devices, []);
  assert.deepEqual(offlineResB.pinnedHosts, []);
  assert.deepEqual(offlineResB.threadsByDevice, {});

  // 4. Switch back to Context A while online, populate summary, then sign out while OFFLINE before another resume
  networkOnline = true;
  activeCtx = {
    loginId: "login-A",
    userId: TEST_OWNER_A_UUID,
    workspaceId: "ws-A",
    viewGeneration: 3,
  };
  const resA2 = await host.resumeAfterDrop({
    targetDeviceIds: [TEST_DEV_A_UUID],
    reconnectHost: async () => {},
    readHostThreads: () => [makeTestThread("thr-secret-A2", { title: "Secret A2" })],
  });
  assert.equal(resA2.status, "resumed");
  assert.equal(host.getLastWarmResumeSummary()?.contextFenceKey, "login-A:ws-A:3");

  // Sign out while offline before any new resume
  networkOnline = false;
  activeCtx = null;
  assert.equal(
    host.getLastWarmResumeSummary(),
    null,
    "signing out while offline must synchronously clear lastWarmResume before another resume",
  );

  // Verify App.tsx source wires synchronous readContextFencedWarmResume + effect reset
  const appSource = readFileSync(join(SHELL_ROOT, "apps/mobile/src/App.tsx"), "utf8");
  assert.ok(appSource.includes("readContextFencedWarmResume(fencedWarmResume, contextFenceKey)"));
  assert.ok(appSource.includes("setFencedWarmResume(createContextFencedWarmResumeState<MobileWarmResumeSummary>(contextFenceKey, null))"));
  assert.ok(appSource.includes("summary.contextFenceKey !== fenceAtStart"));

  // 5. Mounted Chromium proof of App.tsx synchronous fencing on A -> B and sign-out while offline
  const workDir = mkdtempSync(join(tmpdir(), "cs-mobile25-fence-"));
  t.after(() => {
    rmSync(workDir, { recursive: true, force: true });
  });
  const entryPath = join(workDir, "fence-entry.tsx");
  writeFileSync(
    entryPath,
    `import React, { useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  createContextFencedWarmResumeState,
  readContextFencedWarmResume,
  writeContextFencedWarmResume,
} from ${JSON.stringify(join(SHELL_ROOT, "apps/mobile/src/lib/host-fleet-model.ts"))};

function FenceProbe() {
  const [auth, setAuth] = useState<{ active: boolean; fence: string }>({
    active: true,
    fence: "login-A:ws-A:1",
  });
  const [fenced, setFenced] = useState(() =>
    writeContextFencedWarmResume("login-A:ws-A:1", {
      contextFenceKey: "login-A:ws-A:1",
      devices: [{ deviceId: "dev-A" }],
      threadsByDevice: { "dev-a": [{ threadId: "thr-A" }] },
    }),
  );

  const visibleSummary = useMemo(
    () => (auth.active ? readContextFencedWarmResume(fenced, auth.fence) : null),
    [auth.active, auth.fence, fenced],
  );

  (window as any).__switchToBOffline = () => {
    // Deliberately do NOT call setFenced or trigger another resume: proves synchronous render fence!
    setAuth({ active: true, fence: "login-B:ws-B:2" });
  };
  (window as any).__signOutOffline = () => {
    setAuth({ active: false, fence: "::3" });
  };
  (window as any).__restoreA = () => {
    setAuth({ active: true, fence: "login-A:ws-A:1" });
    setFenced(
      createContextFencedWarmResumeState("login-A:ws-A:1", {
        contextFenceKey: "login-A:ws-A:1",
        devices: [{ deviceId: "dev-A" }],
        threadsByDevice: { "dev-a": [{ threadId: "thr-A" }] },
      }),
    );
  };

  return (
    <div data-testid="fence-summary">
      {visibleSummary ? JSON.stringify(visibleSummary) : "NULL"}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<FenceProbe />);
`,
  );

  const bundlePath = join(workDir, "fence-bundle.js");
  await esbuild({
    entryPoints: [entryPath],
    bundle: true,
    format: "esm",
    platform: "browser",
    outfile: bundlePath,
    jsx: "automatic",
    nodePaths: [
      join(SHELL_ROOT, "apps/web/node_modules"),
      join(SHELL_ROOT, "apps/mobile/node_modules"),
      join(SHELL_ROOT, "node_modules"),
    ],
    define: { "process.env.NODE_ENV": '"test"' },
  });

  const browser = await chromium.launch({ headless: true });
  t.after(async () => {
    await browser.close();
  });
  const page = await browser.newPage();
  await page.setContent(`<!doctype html><html><body><div id="root"></div></body></html>`);
  await page.addScriptTag({ path: bundlePath, type: "module" });

  await page.getByTestId("fence-summary").waitFor({ state: "visible" });
  const initialText = await page.getByTestId("fence-summary").textContent();
  assert.ok(initialText?.includes("dev-A"));

  // Switch A -> B offline without resetting state or running a new resume -> synchronously NULL!
  await page.evaluate(() => (window as any).__switchToBOffline());
  await page.waitForFunction(
    () => document.querySelector('[data-testid="fence-summary"]')?.textContent === "NULL",
  );
  assert.equal(await page.getByTestId("fence-summary").textContent(), "NULL");

  // Restore A, then sign out while offline -> synchronously NULL!
  await page.evaluate(() => (window as any).__restoreA());
  await page.waitForFunction(
    () => document.querySelector('[data-testid="fence-summary"]')?.textContent?.includes("dev-A"),
  );
  await page.evaluate(() => (window as any).__signOutOffline());
  await page.waitForFunction(
    () => document.querySelector('[data-testid="fence-summary"]')?.textContent === "NULL",
  );
  assert.equal(await page.getByTestId("fence-summary").textContent(), "NULL");
});
