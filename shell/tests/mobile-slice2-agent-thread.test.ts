import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  AgentSheetFenceController,
  MOBILE_UNIVERSAL_LINK_ORIGIN,
  buildWorkLogViewModel,
  clearContextFencedDraft,
  createContextFencedDraftState,
  createMobileSessionCryptoProvider,
  createNativeControlKeyHandleProvider,
  deriveComposerToolbarState,
  detectDiffLanguage,
  extractThreadPlanChecklist,
  formatRuntimeModeShortLabel,
  parseUnifiedDiffHunks,
  readContextFencedDraftText,
  reconcileContextFencedDrafts,
  sha256BytesSync,
  splitDiffFilePath,
  tokenizeDiffCodeLine,
  validateHostThreadLaunchDraft,
  writeContextFencedDraftText,
} from "../apps/mobile/src/index.ts";
import type { AgentThreadStoreState } from "../packages/session-client/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const MOBILE_SRC_DIR = resolve(SHELL_ROOT, "apps/mobile/src");

function collectTsFiles(dir: string, prefix = ""): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const rel = prefix ? `${prefix}/${name}` : name;
    if (statSync(full).isDirectory()) {
      out.push(...collectTsFiles(full, rel));
    } else if (name.endsWith(".ts") || name.endsWith(".tsx")) {
      out.push(rel);
    }
  }
  return out;
}

function makeBaseThreadState(
  overrides: Partial<AgentThreadStoreState> = {},
): AgentThreadStoreState {
  return {
    mode: "live_owner",
    fallbackReason: null,
    binding: null,
    device: null,
    connected: true,
    hostOnline: true,
    lastSeenAt: "2026-12-06T00:00:00.000Z",
    clockSkewMs: 0,
    engineSeq: 5,
    activeRunId: null,
    runState: "ready",
    modelSelection: {
      provider: "codex",
      model: "gpt-6.2",
      runtimeMode: "approval-required",
    },
    items: [],
    toolActivities: [],
    diffHunks: [],
    pendingApprovals: [],
    pendingUserInputs: [],
    pendingSecrets: [],
    queuedTurns: [],
    offlineQueue: [],
    subagents: [],
    linkedPrs: [],
    hasMoreOnHost: false,
    lastError: null,
    ...overrides,
  };
}

test("Slice 2 diff-parser parses multi-file unified diffs, hunk headers, dual line numbers, and syntax tokens", () => {
  const doc = parseUnifiedDiffHunks([
    {
      filePath: "src/server/health.ts",
      patch: [
        "diff --git a/src/server/health.ts b/src/server/health.ts",
        "index 1111111..2222222 100644",
        "--- a/src/server/health.ts",
        "+++ b/src/server/health.ts",
        "@@ -10,4 +10,5 @@ export function getHealth()",
        " export function getHealth(): HealthStatus {",
        "-  return { ok: false, version: 1 };",
        "+  // Added latency probe",
        "+  return { ok: true, version: 2, label: \"ready\" };",
        " }",
      ].join("\n"),
    },
    {
      filePath: "assets/logo.png",
      patch: "Binary files a/assets/logo.png and b/assets/logo.png differ",
    },
  ]);

  assert.equal(doc.fileCount, 2);
  assert.equal(doc.totalAdded, 2);
  assert.equal(doc.totalRemoved, 1);

  const tsFile = doc.files[0]!;
  assert.equal(tsFile.fileName, "health.ts");
  assert.equal(tsFile.directory, "src/server");
  assert.equal(tsFile.language, "ts");
  assert.equal(tsFile.addedLines, 2);
  assert.equal(tsFile.removedLines, 1);
  assert.equal(tsFile.isBinary, false);
  assert.equal(tsFile.hunks.length, 1);

  const lines = tsFile.hunks[0]!.lines;
  assert.equal(lines.length, 5);
  assert.equal(lines[0]!.kind, "context");
  assert.equal(lines[0]!.oldLineNumber, 10);
  assert.equal(lines[0]!.newLineNumber, 10);
  assert.equal(lines[1]!.kind, "del");
  assert.equal(lines[1]!.oldLineNumber, 11);
  assert.equal(lines[1]!.newLineNumber, null);
  assert.equal(lines[2]!.kind, "add");
  assert.equal(lines[2]!.oldLineNumber, null);
  assert.equal(lines[2]!.newLineNumber, 11);
  assert.equal(lines[2]!.tokens[1]?.kind, "comment");

  const addedReturnTokens = lines[3]!.tokens;
  assert.ok(addedReturnTokens.some((t) => t.kind === "keyword" && t.text === "return"));
  assert.ok(addedReturnTokens.some((t) => t.kind === "keyword" && t.text === "true"));
  assert.ok(addedReturnTokens.some((t) => t.kind === "number" && t.text === "2"));
  assert.ok(addedReturnTokens.some((t) => t.kind === "string" && t.text === "\"ready\""));

  const binFile = doc.files[1]!;
  assert.equal(binFile.isBinary, true);
  assert.equal(splitDiffFilePath("README.md").directory, "");
  assert.equal(detectDiffLanguage("Package.swift"), "swift");
  assert.equal(detectDiffLanguage("schema.sql"), "sql");
  assert.equal(detectDiffLanguage("config.json"), "json");

  const jsonTokens = tokenizeDiffCodeLine("  \"port\": 8080, \"enabled\": true", "json");
  assert.ok(jsonTokens.some((t) => t.kind === "property" && t.text === "\"port\""));
  assert.ok(jsonTokens.some((t) => t.kind === "number" && t.text === "8080"));
  assert.ok(jsonTokens.some((t) => t.kind === "keyword" && t.text === "true"));
});

test("Slice 2 work-log-model groups tools, extracts plan checklists, and derives fail-closed composer toolbar states", () => {
  const vm = buildWorkLogViewModel([
    {
      activityId: "a1",
      toolKind: "command_execution",
      status: "completed",
      command: "npm test",
      output: "All 14 tests passed",
      exitCode: 0,
    },
    {
      activityId: "a2",
      toolKind: "file_edit",
      status: "running",
      summary: "Updating MobileAgentThreadView.tsx",
    },
    {
      activityId: "a3",
      toolKind: "shell",
      status: "failed",
      command: "git push",
      exitCode: 1,
    },
  ]);

  assert.equal(vm.total, 3);
  assert.equal(vm.running, 1);
  assert.equal(vm.failed, 1);
  assert.equal(vm.completed, 1);
  assert.match(vm.headline, /Working · 1 active of 3/);
  assert.equal(vm.entries[0]!.category, "command");
  assert.equal(vm.entries[0]!.title, "npm test");
  assert.equal(vm.entries[0]!.exitCode, 0);
  assert.equal(vm.entries[1]!.category, "edit");
  assert.equal(vm.entries[2]!.exitCode, 1);

  const planFromProjection = extractThreadPlanChecklist({
    plans: [
      {
        title: "Slice 2 Plan",
        explanation: "Ship native diff viewer and launch sheet",
        steps: [
          { id: "s1", text: "Build diff parser", status: "completed" },
          { id: "s2", text: "Wire launch sheet", status: "in_progress" },
          { id: "s3", text: "Run Simulator E2E", status: "pending" },
        ],
      },
    ],
  });
  assert.ok(planFromProjection);
  assert.equal(planFromProjection.title, "Slice 2 Plan");
  assert.equal(planFromProjection.completedCount, 1);
  assert.equal(planFromProjection.totalCount, 3);
  assert.equal(planFromProjection.steps[1]!.status, "running");

  const planFromActivity = extractThreadPlanChecklist(null, [
    {
      activityId: "p1",
      toolKind: "update_plan",
      status: "completed",
      detail: "[x] Step one\n[~] Step two\n[ ] Step three",
    },
  ]);
  assert.ok(planFromActivity);
  assert.equal(planFromActivity.completedCount, 1);
  assert.equal(planFromActivity.steps[1]!.status, "running");

  assert.equal(formatRuntimeModeShortLabel("approval-required"), "Approval");
  assert.equal(formatRuntimeModeShortLabel("auto-accept-edits"), "Auto-Edit");
  assert.equal(formatRuntimeModeShortLabel("auto"), "Auto");
  assert.equal(formatRuntimeModeShortLabel("full-access"), "Full");

  const workingToolbar = deriveComposerToolbarState({
    isOwnerLane: true,
    state: makeBaseThreadState({ runState: "working", activeRunId: "run-1" }),
    hostThreadAligned: true,
    hasSwitchableModelChoices: true,
  });
  assert.equal(workingToolbar.isWorking, true);
  assert.equal(workingToolbar.canInterrupt, true);
  assert.equal(workingToolbar.canSteer, true);
  assert.equal(workingToolbar.primaryActionLabel, "Queue");
  assert.equal(workingToolbar.modelChipLabel, "codex / gpt-6.2");
  assert.equal(workingToolbar.runtimeModeLabel, "Approval");
  assert.equal(workingToolbar.disabledReason, null);

  const offlineToolbar = deriveComposerToolbarState({
    isOwnerLane: true,
    state: makeBaseThreadState({ mode: "offline_bound", connected: false, hostOnline: false }),
    hostThreadAligned: true,
    hasSwitchableModelChoices: true,
  });
  assert.equal(offlineToolbar.isLiveConnected, false);
  assert.equal(offlineToolbar.canSwitchModel, false);
  assert.equal(offlineToolbar.canInterrupt, false);
  assert.equal(offlineToolbar.canSteer, false);
  assert.equal(offlineToolbar.disabledReason, "Host offline");

  const readOnlyToolbar = deriveComposerToolbarState({
    isOwnerLane: true,
    state: makeBaseThreadState(),
    hostThreadAligned: true,
    hasSwitchableModelChoices: true,
    readOnly: true,
  });
  assert.equal(readOnlyToolbar.canSend, false);
  assert.equal(readOnlyToolbar.canSwitchModel, false);
  assert.equal(readOnlyToolbar.disabledReason, "Read-only");
});

test("Slice 2 security review view-fencing drops stale async completions and clears drafts on context switch", async () => {
  const fence = new AgentSheetFenceController({
    contextFenceKey: "acct-a:ws-1:1",
    deviceId: "dev-mac-1",
    threadKey: "proj-1",
  });

  // 1. Account/workspace switch while listVcsRefs is in flight MUST drop stale result.
  let resolveRefs!: (value: readonly string[]) => void;
  const inflight = fence.run(
    () =>
      new Promise<readonly string[]>((resolve) => {
        resolveRefs = resolve;
      }),
  );

  const changed = fence.updateAnchor({
    contextFenceKey: "acct-b:ws-2:2",
    deviceId: "dev-mac-1",
    threadKey: "proj-1",
  });
  assert.equal(changed, true);

  resolveRefs(["origin/main", "feat/old-account"]);
  const outcome = await inflight;
  assert.equal(outcome.status, "stale");

  // 2. Concurrent overlapping request for same anchor drops earlier completion.
  let resolveFirst!: (value: string) => void;
  let resolveSecond!: (value: string) => void;
  const firstReq = fence.run(
    () =>
      new Promise<string>((resolve) => {
        resolveFirst = resolve;
      }),
  );
  const secondReq = fence.run(
    () =>
      new Promise<string>((resolve) => {
        resolveSecond = resolve;
      }),
  );
  resolveSecond("fresh-thread");
  resolveFirst("stale-thread");
  assert.deepEqual(await secondReq, { status: "commit", value: "fresh-thread" });
  assert.deepEqual(await firstReq, { status: "stale" });

  // 3. Context-fenced composer drafts isolate destinations and wipe on account/workspace switch.
  let drafts = createContextFencedDraftState("acct-a:ws-1:1");
  drafts = writeContextFencedDraftText(drafts, "acct-a:ws-1:1", "thread-1", "Run unit tests");
  drafts = writeContextFencedDraftText(drafts, "acct-a:ws-1:1", "thread-2", "Inspect diff");
  assert.equal(readContextFencedDraftText(drafts, "acct-a:ws-1:1", "thread-1"), "Run unit tests");
  assert.equal(readContextFencedDraftText(drafts, "acct-a:ws-1:1", "thread-2"), "Inspect diff");

  // Reading under a switched contextFenceKey immediately returns empty string.
  assert.equal(readContextFencedDraftText(drafts, "acct-b:ws-2:2", "thread-1"), "");
  const reconciled = reconcileContextFencedDrafts(drafts, "acct-b:ws-2:2");
  assert.equal(reconciled.contextFenceKey, "acct-b:ws-2:2");
  assert.equal(readContextFencedDraftText(reconciled, "acct-b:ws-2:2", "thread-1"), "");

  // Clearing one thread draft leaves sibling draft intact within the same context.
  const cleared = clearContextFencedDraft(drafts, "acct-a:ws-1:1", "thread-1");
  assert.equal(readContextFencedDraftText(cleared, "acct-a:ws-1:1", "thread-1"), "");
  assert.equal(readContextFencedDraftText(cleared, "acct-a:ws-1:1", "thread-2"), "Inspect diff");
});

test("Slice 2 validateHostThreadLaunchDraft enforces project, worktree baseRef, and git branch safety", () => {
  assert.equal(
    validateHostThreadLaunchDraft({
      projectId: null,
      useWorktree: false,
      branch: "",
      baseRef: "",
      defaultBranch: null,
      provider: "codex",
      model: "gpt-6.2",
      runtimeMode: "approval-required",
      prompt: "",
      selectedRepoPaths: [],
    }).valid,
    false,
  );

  const rootOk = validateHostThreadLaunchDraft({
    projectId: "proj-1",
    useWorktree: false,
    branch: "",
    baseRef: "",
    defaultBranch: null,
    provider: "codex",
    model: "gpt-6.2",
    runtimeMode: "approval-required",
    prompt: "Check git status",
    selectedRepoPaths: [],
  });
  assert.equal(rootOk.valid, true);

  const missingBase = validateHostThreadLaunchDraft({
    projectId: "proj-1",
    useWorktree: true,
    branch: "feat/slice2",
    baseRef: "",
    defaultBranch: null,
    provider: "codex",
    model: "gpt-6.2",
    runtimeMode: "auto-accept-edits",
    prompt: "",
    selectedRepoPaths: [],
  });
  assert.equal(missingBase.valid, false);

  const badBranch = validateHostThreadLaunchDraft({
    projectId: "proj-1",
    useWorktree: true,
    branch: "feat/bad..branch",
    baseRef: "origin/main",
    defaultBranch: "main",
    provider: "codex",
    model: "gpt-6.2",
    runtimeMode: "auto-accept-edits",
    prompt: "",
    selectedRepoPaths: [],
  });
  assert.equal(badBranch.valid, false);

  const goodWorktree = validateHostThreadLaunchDraft({
    projectId: "proj-1",
    useWorktree: true,
    branch: "feat/mobile-diff",
    baseRef: "origin/main",
    defaultBranch: "main",
    provider: "codex",
    model: "gpt-6.2",
    runtimeMode: "auto-accept-edits",
    prompt: "Implement syntax diff viewer",
    selectedRepoPaths: [],
  });
  assert.equal(goodWorktree.valid, true);
  assert.equal(goodWorktree.resolvedBaseRef, "origin/main");
  assert.equal(goodWorktree.resolvedBranch, "feat/mobile-diff");
});

test("Slice 2 static security, view-fencing, icon import, and trademark hygiene invariants hold", () => {
  const files = collectTsFiles(MOBILE_SRC_DIR);
  for (const file of files) {
    const src = readFileSync(join(MOBILE_SRC_DIR, file), "utf8");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:/, `${file} must not import node:*`);
    assert.doesNotMatch(codeOnly, /\bBuffer\b/, `${file} must not reference Buffer`);
    assert.doesNotMatch(codeOnly, /\bAsyncStorage\b/, `${file} must not reference AsyncStorage`);
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${file} must not reference localStorage`);
    assert.doesNotMatch(
      src,
      /EXPO_PUBLIC_MOBILE_LOCAL_E2E_URL|local-e2e-host/,
      `${file} must not embed a dev HTTP E2E bootstrap harness in shipping mobile source`,
    );
    assert.doesNotMatch(
      src,
      /from\s+["']@tabler\/icons-react-native["']/,
      `${file} must use direct per-icon imports from @tabler/icons-react-native/Icon*`,
    );
  }

  const slice2Files = [
    "lib/diff-parser.ts",
    "lib/work-log-model.ts",
    "lib/agent-thread-fence.ts",
    "components/agent/AgentWorkLog.tsx",
    "components/agent/AgentDiffViewer.tsx",
    "components/agent/AgentComposer.tsx",
    "components/agent/LaunchHostThreadSheet.tsx",
    "MobileAgentThreadView.tsx",
    "screens/RosterAndHostsScreen.tsx",
    "screens/MessagesScreens.tsx",
  ];
  for (const rel of slice2Files) {
    const src = readFileSync(join(MOBILE_SRC_DIR, rel), "utf8");
    assert.doesNotMatch(src, /[—–]/, `${rel} must not contain em/en dashes`);
  }

  // Verify view-fencing is wired into every new sheet and screen.
  assert.match(
    readFileSync(join(MOBILE_SRC_DIR, "components/agent/LaunchHostThreadSheet.tsx"), "utf8"),
    /AgentSheetFenceController/,
  );
  assert.match(
    readFileSync(join(MOBILE_SRC_DIR, "components/agent/AgentDiffViewer.tsx"), "utf8"),
    /contextFenceKey/,
  );
  assert.match(
    readFileSync(join(MOBILE_SRC_DIR, "screens/RosterAndHostsScreen.tsx"), "utf8"),
    /releaseHostShell/,
  );
  assert.match(
    readFileSync(join(MOBILE_SRC_DIR, "MobileAgentThreadView.tsx"), "utf8"),
    /createContextFencedDraftState/,
  );

  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Trademark hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("Slice 2 real-device Hermes crypto & relay Origin regressions: partial WebCrypto + native verifyEd25519 + relay Origin header", async () => {
  // Simulate Hermes with installMobileCryptoPolyfill() (getRandomValues + subtle.digest ONLY; NO subtle.sign/importKey).
  const hermesCrypto = {
    getRandomValues<T extends ArrayBufferView>(arr: T): T {
      const view = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
      for (let i = 0; i < view.length; i += 1) view[i] = (i * 31 + 7) & 0xff;
      return arr;
    },
    subtle: {
      async digest(_alg: string, data: ArrayBuffer | ArrayBufferView): Promise<ArrayBuffer> {
        const bytes =
          data instanceof ArrayBuffer
            ? new Uint8Array(data)
            : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        return sha256BytesSync(bytes).buffer;
      },
    },
  } as unknown as Crypto;

  let verifyCalled = false;
  const nativeProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key(tag: string) {
      return { keyHandleRef: tag, publicKeyP256: "", backedByHardware: true };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return "";
    },
    async deleteKey() {
      return true;
    },
    async verifyEd25519(pubB64: string, sigB64: string, msgB64: string) {
      verifyCalled = pubB64.length > 0 && sigB64.length > 0 && msgB64.length > 0;
      return verifyCalled;
    },
  });

  const provider = createMobileSessionCryptoProvider({
    crypto: hermesCrypto,
    nativeKeyHandleProvider: nativeProvider,
  });

  // Random bytes, UUID, SHA-256, and native Ed25519 verification MUST work on Hermes without subtle.sign!
  const rand = provider.randomBytes(16);
  assert.equal(rand.byteLength, 16);
  assert.match(provider.randomUuid(), /^[0-9a-f-]{36}$/);
  const digest = await provider.sha256(new Uint8Array([1, 2, 3]));
  assert.equal(digest.byteLength, 32);
  const edOk = await provider.verifyEd25519(
    new Uint8Array(32).fill(1),
    new Uint8Array(64).fill(2),
    new Uint8Array([9, 8, 7]),
  );
  assert.equal(edOk, true);
  assert.equal(verifyCalled, true);

  // Full WebCrypto-only ops (e.g., AES-GCM) still fail closed when subtle.importKey is absent.
  await assert.rejects(
    () =>
      provider.aesGcmEncrypt(
        new Uint8Array(32),
        new Uint8Array(12),
        new Uint8Array([1]),
        new Uint8Array(0),
      ),
    /WebCrypto/,
  );

  // Verify iOS Swift CryptoKit Ed25519 bridge & React Native relay Origin header wiring.
  const swiftSrc = readFileSync(
    resolve(SHELL_ROOT, "apps/mobile/modules/commonswarm-control-key/ios/CommonSwarmControlKeyModule.swift"),
    "utf8",
  );
  assert.match(swiftSrc, /import CryptoKit/);
  assert.match(swiftSrc, /AsyncFunction\("verifyEd25519"\)/);

  const nativeAdaptersSrc = readFileSync(join(MOBILE_SRC_DIR, "native-adapters.ts"), "utf8");
  assert.match(nativeAdaptersSrc, /createMobileRelayWebSocketFactory/);
  assert.match(nativeAdaptersSrc, /MOBILE_UNIVERSAL_LINK_ORIGIN/);
  assert.equal(MOBILE_UNIVERSAL_LINK_ORIGIN, "https://commonswarm.com");
});
