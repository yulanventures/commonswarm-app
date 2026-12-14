/**
 * Resolves imports for the byte-identical upstream mirror (`upstream/src`).
 *
 * Mirrored files import each other through `~/...` and relative paths. Each lookup tries
 * CommonSwarm's shim root first, generated workspace-rewritten mirrors second, and the raw
 * mirror third, so a module the shell implements itself replaces the upstream one without
 * editing any mirrored file. TypeScript applies the same rule through `paths` and `rootDirs`
 * in tsconfig.json.
 *
 * Wrapper shims (declared under `wrapped` in UPSTREAM_MIRROR.json) can import the stock
 * original via `~upstream/...` (which skips the shim root and resolves generated -> mirror)
 * or via a relative path leaving the shim root. Non-shim files are refused `~upstream/...`.
 *
 * `brandRewriteRules` (global pattern rules) and `brandRewrites` (narrow per-file fail-closed
 * literal overrides) in UPSTREAM_MIRROR.json rewrite upstream runtime strings at build time.
 *
 * `outputCssRewrites` replaces the `url(...)` value of a named custom property in the built CSS.
 * The mirrored stylesheet is inlined by the CSS toolchain, so this runs on the final asset.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import type { Plugin } from "vite";
import {
  htmlSinks,
  isDeniedBrowserImport,
  isDeniedBrowserUrl,
  isReviewedHtmlSinkLocalPath,
} from "../../../scripts/web-source-security.mjs";
import { isDeniedMirrorPath, localPathFor } from "../../../scripts/upstream-mirror.mjs";
import {
  applyBrandRewrites,
  compileBrandRewriteRules,
  type BrandRewriteRuleSpec,
  type FileBrandRewriteSpec,
} from "../../../scripts/brand-rewrites.mjs";

interface MirrorManifest {
  readonly roots: ReadonlyArray<{ readonly upstream: string; readonly local: string; readonly shims: string }>;
  readonly moduleShims: Readonly<Record<string, { readonly local: string }>>;
  readonly brandRewriteRules?: ReadonlyArray<BrandRewriteRuleSpec>;
  readonly brandRewrites?: Readonly<Record<string, ReadonlyArray<FileBrandRewriteSpec>>>;
  readonly stockWorkspaceExports?: Readonly<Record<string, string>>;
  readonly outputCssRewrites?: ReadonlyArray<{ readonly property: string; readonly to: string }>;
}

const EXTENSIONS = ["", ".ts", ".tsx", "/index.ts", "/index.tsx"];

function probe(base: string): string | null {
  for (const ext of EXTENSIONS) {
    const candidate = base + ext;
    if (existsSync(candidate) && statSync(candidate).isFile()) return candidate;
  }
  return null;
}

// These stock preferences and UI stores may contain typed model names, imported themes,
// usage filters, file paths, PR/issue references, and thread/project IDs. Route their
// pinned storage call sites through scoped in-memory storage instead of global localStorage.
const stockSettingsStorageSites: Readonly<Record<string, number>> = {
  "closedViewStore.ts": 1,
  "components/settings/SettingsPanels.logic.ts": 2,
  "diffPanelStore.ts": 1,
  "hooks/useDefaultTheme.ts": 2,
  "hooks/useLocalStorage.ts": 1,
  "hooks/useTheme.ts": 13,
  "rightPanelStore.ts": 1,
  "terminalUiStateStore.ts": 1,
  "themePalette.ts": 4,
  "threadDetailsExpandedStore.ts": 1,
  "uiStateStore.ts": 4,
  "worktreeRepositoryChoiceStore.ts": 1,
};

function scopedStockSource(file: string, source: string): string {
  if (file === "appInit.tsx") {
    const history = "isElectron ? createHashHistory() : createBrowserHistory()";
    if (source.split(history).length !== 2) throw new Error("Review stock history setup.");
    source = source.replace(history, 'isElectron || import.meta.env.BASE_URL !== "/" ? createHashHistory() : createBrowserHistory()');
    // Defer non-critical background coordinators until after initial mount so initial bundle
    // does not eagerly parse PR guide/toast/migration/browser-profile modules on cold start.
    const deferImport = (line: string) => {
      if (source.split(line).length !== 2) throw new Error(`Review deferred appInit import: ${line}`);
      source = source.replace(line, "");
    };
    deferImport('import { startGuideRunNotifications } from "./components/pullRequest/guide/PullRequestGuideRunCoordinator";');
    deferImport('import { startGitHubStarPromptSync } from "./components/GitHubStarPrompt";');
    deferImport('import { startLegacyThreadMigrationToast } from "./components/LegacyThreadMigrationToast";');
    deferImport('import { startHostFreezeToasts } from "./components/HostFreezeToastCoordinator";');
    deferImport('import { startSlowRpcRequestToasts } from "./components/SlowRpcRequestToastCoordinator";');
    deferImport('import { startKeybindingsUpdateToasts } from "./components/KeybindingsUpdateToast";');
    deferImport('import { startSshPasswordPromptQueue } from "./components/desktop/SshPasswordPromptDialog";');
    deferImport('import { startBrowserProfileReporting } from "./browser/BrowserProfileReporter";');
    deferImport('import { startAgentOpenedPreviews } from "./components/preview/agentOpenedPreviews";');
    const deferredBlock = `  startGitHubStarPromptSync();
  startAgentOpenedPreviews();
  if (isElectron) startElectronBrowserHost();
  startPreviewTitleRecording();
  startBrowserProfileReporting();`;
    if (source.split(deferredBlock).length !== 2) throw new Error("Review deferred appInit startup block 1.");
    source = source.replace(
      deferredBlock,
      `  if (isElectron) startElectronBrowserHost();
  startPreviewTitleRecording();
  queueMicrotask(() => {
    void import("./components/GitHubStarPrompt").then((m) => m.startGitHubStarPromptSync());
    void import("./components/preview/agentOpenedPreviews").then((m) => m.startAgentOpenedPreviews());
    void import("./browser/BrowserProfileReporter").then((m) => m.startBrowserProfileReporting());
  });`,
    );
    const deferredBlock2 = `  startSshPasswordPromptQueue();

  startKeybindingsUpdateToasts();
  startSlowRpcRequestToasts();
  startHostFreezeToasts();
  startLegacyThreadMigrationToast();
  startPermissionUpdateNotices(router);
  startThreadNotifications(appAtomRegistry, router);
  startGuideRunNotifications(appAtomRegistry, router);`;
    if (source.split(deferredBlock2).length !== 2) throw new Error("Review deferred appInit startup block 2.");
    source = source.replace(
      deferredBlock2,
      `  startPermissionUpdateNotices(router);
  startThreadNotifications(appAtomRegistry, router);
  queueMicrotask(() => {
    void import("./components/desktop/SshPasswordPromptDialog").then((m) => m.startSshPasswordPromptQueue());
    void import("./components/KeybindingsUpdateToast").then((m) => m.startKeybindingsUpdateToasts());
    void import("./components/SlowRpcRequestToastCoordinator").then((m) => m.startSlowRpcRequestToasts());
    void import("./components/HostFreezeToastCoordinator").then((m) => m.startHostFreezeToasts());
    void import("./components/LegacyThreadMigrationToast").then((m) => m.startLegacyThreadMigrationToast());
    void import("./components/pullRequest/guide/PullRequestGuideRunCoordinator").then((m) =>
      m.startGuideRunNotifications(appAtomRegistry, router),
    );
  });`,
    );
    return source;
  }
  const places = stockSettingsStorageSites[file];
  if (places !== undefined) {
    const pattern = /(?<![\w.])(?:window\.)?localStorage(?=\.(?:getItem|setItem|removeItem)\(|\s*(?:: (?:fallbackStorage|undefined\))|;))/g;
    if ([...source.matchAll(pattern)].length !== places) throw new Error(`Review stock settings storage in ${file}`);
    return 'import { stockSettingsStorage } from "~/lib/stock-settings-storage";\n' + source.replace(pattern, "stockSettingsStorage");
  }
  const replace = (from: string, to: string) => {
    if (source.split(from).length !== 2) throw new Error(`Review stock settings lifecycle in ${file}`);
    source = source.replace(from, to);
  };
  if (file === "components/files/pdfDocument.ts") {
    const pattern = /\.\.\/\.\.\/\.\.\/node_modules\/pdfjs-dist\//g;
    if ([...source.matchAll(pattern)].length !== 4) {
      throw new Error("Review pdfjs-dist asset glob depth in components/files/pdfDocument.ts.");
    }
    source = source.replace(pattern, "../../../../node_modules/pdfjs-dist/");
  }
  if (file === "lib/attachmentUploadQueue.ts") {
    replace("  const xhr = new XMLHttpRequest();", `  const scoped = uploadScopedStockAsset(input);
  if (scoped) return scoped;
  const xhr = new XMLHttpRequest();`);
    source = 'import { uploadScopedStockAsset } from "~/lib/stock-ipc";\n' + source;
  }
  if (file === "packages/client-runtime/src/state/assets.ts") {
    replace("    return new URL(relativeUrl, httpBaseUrl).toString();", `    const scoped = scopedStockAssetUrl(httpBaseUrl, relativeUrl);
    return scoped === undefined ? new URL(relativeUrl, httpBaseUrl).toString() : scoped;`);
    source = 'import { scopedStockAssetUrl } from "~/lib/stock-ipc";\n' + source;
  }
  if (file === "localApi.ts") {
    replace('        if (window.desktopBridge) {\n          return window.desktopBridge.getClientSettings();\n        }\n', "");
    replace('        if (window.desktopBridge) {\n          return window.desktopBridge.setClientSettings(settings);\n        }\n', "");
  }
  if (file === "components/CommandPalette.tsx") {
    // The dialog is a lazy sibling of the composer. Use its existing handle.
    replace(
      "  const composerHandleRef = useRef<ChatComposerHandle | null>(null);",
      "  const localHandle = useRef<ChatComposerHandle | null>(null);\n  const composerHandleRef = useComposerHandleContext() ?? localHandle;",
    );
  }
  if (file === "routes/__root.tsx") {
    replace(
      'import { useEffect, useEffectEvent, useRef, useState } from "react";',
      'import { lazy, Suspense, useEffect, useEffectEvent, useRef, useState } from "react";',
    );
    replace(
      'import { CommandPalette } from "../components/CommandPalette";',
      "",
    );
    // Mount the dialog inside CompanyShellFrame so it sees the same workspace
    // and thread projections as the sidebar. Its first open must not replace it.
    replace("    <CommandPalette>", "    <>");
    replace("    </CommandPalette>", "    </>");
    replace(
      'import { AddProjectToMachineDialogHost } from "../components/AddProjectToMachineDialog";',
      'const AddProjectToMachineDialogHost = lazy(() => import("../components/AddProjectToMachineDialog").then((m) => ({ default: m.AddProjectToMachineDialogHost })));',
    );
    replace(
      'import { ThreadHandoffDialogHost } from "../components/chat/ThreadHandoffDialog";',
      'const ThreadHandoffDialogHost = lazy(() => import("../components/chat/ThreadHandoffDialog").then((m) => ({ default: m.ThreadHandoffDialogHost })));',
    );
    replace(
      'import { ThreadGroupDialogHost } from "../components/ThreadGroupDialog";',
      'const ThreadGroupDialogHost = lazy(() => import("../components/ThreadGroupDialog").then((m) => ({ default: m.ThreadGroupDialogHost })));',
    );
    replace(
      'import { ThreadPopoutHost } from "../components/ThreadPopoutHost";',
      'const ThreadPopoutHost = lazy(() => import("../components/ThreadPopoutHost").then((m) => ({ default: m.ThreadPopoutHost })));',
    );
    replace(
      'import { ThreadWorkspaceDialogHost } from "../components/chat/ThreadWorkspaceDialog";',
      'const ThreadWorkspaceDialogHost = lazy(() => import("../components/chat/ThreadWorkspaceDialog").then((m) => ({ default: m.ThreadWorkspaceDialogHost })));',
    );
    replace(
      'import { WorktreeLayoutApprovalDialogHost } from "../components/WorktreeLayoutApprovalDialogHost";',
      'const WorktreeLayoutApprovalDialogHost = lazy(() => import("../components/WorktreeLayoutApprovalDialogHost").then((m) => ({ default: m.WorktreeLayoutApprovalDialogHost })));',
    );
    replace(
      'import { ThemeEditorHost } from "../components/settings/ThemeEditorHost";',
      'const ThemeEditorHost = lazy(() => import("../components/settings/ThemeEditorHost").then((m) => ({ default: m.ThemeEditorHost })));',
    );
    replace('<WorktreeLayoutApprovalDialogHost />', '<Suspense fallback={null}><WorktreeLayoutApprovalDialogHost /></Suspense>');
    replace('<ThreadGroupDialogHost />', '<Suspense fallback={null}><ThreadGroupDialogHost /></Suspense>');
    replace('<ThreadHandoffDialogHost />', '<Suspense fallback={null}><ThreadHandoffDialogHost /></Suspense>');
    replace('<ThreadWorkspaceDialogHost />', '<Suspense fallback={null}><ThreadWorkspaceDialogHost /></Suspense>');
    replace('<AddProjectToMachineDialogHost />', '<Suspense fallback={null}><AddProjectToMachineDialogHost /></Suspense>');
    replace('<ThreadPopoutHost />', '<Suspense fallback={null}><ThreadPopoutHost /></Suspense>');
    replace('<ThemeEditorHost />', '<Suspense fallback={null}><ThemeEditorHost /></Suspense>');
  }
  if (file === "components/Sidebar.tsx") {
    // Only native thread bindings awaiting their shell need a slot. T3 owns
    // every admitted thread, its triage, keyboard navigation, search and menus.
    replace("  const canShowEmptyState =", `  const workspace = useCommonSwarmSidebarSlots();
  const pending = pendingThreadLayout(workspace?.pendingThreads);
  const canShowEmptyState = !workspace &&`);
    // Insert individually keyed children. An unkeyed array is remounted when
    // the first pinned row arrives or leaves ahead of it.
    replace("                    for (const item of sidebarListItems) {", `                    if (!sidebarListItems.length) items.push(...pending.rows);
                    for (const item of sidebarListItems) {
                      if (item.kind === "marker" && item.marker === "active-placeholder") items.push(...pending.rows);`);
    // Let T3 measure placeholder handoffs like shelf layout changes. A removal
    // animation would otherwise clone the old row alongside its live thread.
    replace("  const shelfLayoutKey = [", `  const shelfLayoutKey = [
    pending.key,`);
    source = 'import { pendingThreadLayout, useCommonSwarmSidebarSlots } from "~/lib/stock-sidebar-slots";\n' + source;
    replace("gt`No threads found`", "gt`No agents found`");
    replace("gt`Thread search results`", "gt`Agent search results`");
  }
  if (file === "hooks/useSettings.ts") {
    replace('function emitClientSettingsChange()', `subscribeStockSettingsReset((sameView) => {
  clientSettingsHydrationGeneration++;
  clientSettingsHydrationPromise = null;
  replaceClientSettingsSnapshot(sameView
    ? sidebarSettingsForView(DEFAULT_CLIENT_SETTINGS, getClientSettingsSnapshot())
    : DEFAULT_CLIENT_SETTINGS);
  setClientSettingsHydrationStatus("pending");
});

function emitClientSettingsChange()`);
    replace('function refreshClientSettingsFromOtherTab(): void {', 'function refreshClientSettingsFromOtherTab(): void {\n  const generation = stockSettingsGeneration();');
    replace('    if (persistedSettings) {\n      replaceClientSettingsSnapshot', '    if (persistedSettings && generation === stockSettingsGeneration()) {\n      replaceClientSettingsSnapshot');
    replace('  // Patches queued before hydration', '  const generation = stockSettingsGeneration();\n  // Patches queued before hydration');
    replace('    // Also reapplies an optimistic patch', '    if (generation !== stockSettingsGeneration()) return;\n    // Also reapplies an optimistic patch');
    replace('): Promise<ClientSettings> {\n  return enqueueClientSettingsPersistence', '): Promise<ClientSettings> {\n  const generation = stockSettingsGeneration();\n  return enqueueClientSettingsPersistence');
    replace('    for (;;) {\n      const current = getClientSettingsSnapshot();', '    for (;;) {\n      if (generation !== stockSettingsGeneration()) return getClientSettingsSnapshot();\n      const current = getClientSettingsSnapshot();');
    replace('      if (getClientSettingsSnapshot() === current)', '      if (generation !== stockSettingsGeneration()) return getClientSettingsSnapshot();\n      if (getClientSettingsSnapshot() === current)');
    source = 'import { sidebarSettingsForView, stockSettingsGeneration, subscribeStockSettingsReset } from "~/lib/stock-settings-storage";\n' + source;
  }
  return source;
}

export function upstreamOverlayPlugin(shellRoot: string, { stockEntry = false, worker = false } = {}): Plugin {
  const manifest = JSON.parse(readFileSync(join(shellRoot, "UPSTREAM_MIRROR.json"), "utf8")) as MirrorManifest;
  const root = manifest.roots.find((entry) => entry.upstream === "apps/web/src/");
  if (
    !root ||
    root.upstream !== "apps/web/src/" ||
    root.local !== "apps/web/upstream/src/" ||
    root.shims !== "apps/web/src/upstream-shims/"
  ) {
    throw new Error("UPSTREAM_MIRROR.json must declare the fixed apps/web/src/ mirror mapping.");
  }
  const mirrorRoot = resolve(shellRoot, root.local);
  const generatedRoot = resolve(shellRoot, "apps/web/src/upstream-generated");
  const shimRoot = resolve(shellRoot, root.shims);
  const shippingSource = resolve(shellRoot, "apps/web/src/upstream-shipping");
  const shippingRoot = resolve(shellRoot, "apps/web/src/shipping-overlay");
  const overlayRoots = stockEntry ? [shimRoot, mirrorRoot] : [shippingRoot, shimRoot, generatedRoot, shippingSource, mirrorRoot];
  const stockSourceRoots = manifest.roots.filter((entry) => entry.upstream !== "apps/mobile/src/");
  const packageRoots = stockEntry ? manifest.roots.filter(({ upstream }) => upstream.startsWith("packages/")) : [];
  const upstreamScope = ["@t3", "tools/"].join("");
  const moduleShims = new Map(
    Object.entries(manifest.moduleShims).map(([specifier, shim]) => [specifier, resolve(shellRoot, shim.local)]),
  );
  const patternRules = [...compileBrandRewriteRules(manifest.brandRewriteRules, "vite"),
    ...(stockEntry ? compileBrandRewriteRules(manifest.brandRewriteRules?.filter((rule) => rule.scope === "stock"), "stock") : []),
  ];
  const rewrites = new Map<string, ReadonlyArray<FileBrandRewriteSpec>>();
  for (const [upstreamPath, list] of Object.entries(manifest.brandRewrites ?? {})) {
    const matchedRoot = [root, ...packageRoots].find((entry) => upstreamPath.startsWith(entry.upstream));
    if (matchedRoot) {
      rewrites.set(
        resolve(shellRoot, matchedRoot.local, upstreamPath.slice(matchedRoot.upstream.length)),
        list,
      );
    }
  }
  const inside = (file: string, dir: string) => file.startsWith(dir + sep);

  return {
    name: "commonswarm-upstream-overlay",
    enforce: "pre",
    resolveId(rawSource, importer) {
      const queryStart = rawSource.indexOf("?");
      const source = queryStart === -1 ? rawSource : rawSource.slice(0, queryStart);
      const from = importer?.split("?")[0] ?? "";
      if (stockEntry && source.startsWith("node:") && !from.includes("/node_modules/")) throw new Error(`Node import in stock browser graph: ${source}`);
      const query = queryStart === -1 ? "" : rawSource.slice(queryStart);
      const addQuery = (path: string | null) => path === null ? null : path + query;
      const overlay = (roots: string[], target: string) => {
        if (target.startsWith("../") || target.startsWith("/")) return null;
        for (const root of roots) {
          const result = probe(join(root, target));
          if (result) return addQuery(result);
        }
        return null;
      };
      const moduleShim = moduleShims.get(source);
      if (moduleShim) return addQuery(moduleShim);
      if (isDeniedBrowserImport(source) || isDeniedBrowserUrl(source)) throw new Error(`Denied browser import: ${source}`);
      if (stockEntry && (source === "effect" || source.startsWith("effect/"))) {
        return this.resolve(`stock-effect${source.slice("effect".length)}${query}`, join(shimRoot, "stock-entry.tsx"));
      }
      if (stockEntry && source === "@zip.js/zip.js/index-native.cjs") {
        return this.resolve(`@zip.js/zip.js/index-native.js${query}`, join(shimRoot, "stock-entry.tsx"));
      }
      if (stockEntry && source.startsWith("@pierre/diffs/utils/")) {
        return this.resolve(`@pierre/diffs${query}`, join(shimRoot, "stock-entry.tsx"));
      }
      if (stockEntry && (source.startsWith(upstreamScope) || source.startsWith("@stock/"))) {
        const spec = source.replace(/^@stock\//, upstreamScope);
        const upstream = manifest.stockWorkspaceExports?.[spec];
        if (!upstream) throw new Error(`Unmapped pinned workspace export ${source} from ${from}`);
        const shim = probe(join(shellRoot, localPathFor(manifest, upstream, "shims")));
        if (shim) return addQuery(shim);
        if (isDeniedMirrorPath(manifest, upstream)) throw new Error(`Denied workspace module: ${source}`);
        return addQuery(probe(join(shellRoot, localPathFor(manifest, upstream))));
      }
      if (stockEntry && source.startsWith(".") && importer) {
        for (const root of packageRoots) {
          const roots = [root.shims, root.local].map((path) => resolve(shellRoot, path));
          const owner = roots.find((dir) => inside(from, dir));
          if (owner) return overlay(roots, relative(owner, resolve(dirname(from), source)));
        }
      }

      if (source.startsWith("~upstream/")) {
        if (!inside(from, shimRoot)) {
          throw new Error(
            `~upstream/* imports are restricted to ${root.shims} (importer: ${from ? relative(shellRoot, from) : "<entry>"}).`,
          );
        }
        const target = source.slice("~upstream/".length);
        return overlay(stockEntry ? [mirrorRoot] : [generatedRoot, mirrorRoot], target);
      }

      if (stockEntry && (source.endsWith("/CommonSwarmWordmark") || source === "~/components/CommonSwarmWordmark")) {
        return join(shimRoot, "components", ["T3", "Wordmark.tsx"].join(""));
      }
      let overlayPath: string | null = null;
      if (source.startsWith("~/")) {
        overlayPath = source.slice(2);
      } else if (source.startsWith(".") && importer) {
        const owner = overlayRoots.find((dir) => inside(from, dir));
        if (owner) {
          const rel = relative(owner, resolve(dirname(from), source));
          if (!rel.startsWith("..")) overlayPath = rel;
        }
      }
      if (overlayPath === null) {
        const fromStockPackage = packageRoots.some((root) => inside(from, resolve(shellRoot, root.local)) || inside(from, resolve(shellRoot, root.shims)));
        if (fromStockPackage && !source.startsWith(".") && !source.startsWith("/") && !source.startsWith("\0")) {
          return this.resolve(rawSource, join(shimRoot, "stock-entry.tsx"), { skipSelf: true });
        }
        return null;
      }
      return overlay(overlayRoots, overlayPath);
    },
    load(id) {
      if (!stockEntry) return;
      const file = id.split("?")[0]!;
      for (const root of stockSourceRoots) {
        const local = resolve(shellRoot, root.local);
        if (inside(file, local) && isDeniedMirrorPath(manifest, root.upstream + relative(local, file))) {
          throw new Error(`Denied upstream module: ${relative(shellRoot, file)}`);
        }
      }
    },
    transform(code, id) {
      const cleanId = id.split("?")[0]!;
      const authored = stockEntry && inside(cleanId, dirname(shellRoot)) && !cleanId.includes(`${sep}node_modules${sep}`);
      if (authored && /\.[cm]?[jt]sx?$/.test(cleanId)) {
        const relPath = relative(shellRoot, cleanId).replaceAll("\\", "/");
        if (!isReviewedHtmlSinkLocalPath(relPath)) {
          const sinks = htmlSinks(code);
          if (sinks.length > 0) throw new Error(`Unreviewed HTML sink in ${relPath}`);
        }
      }
      const pinnedPackage = packageRoots.find((root) => inside(cleanId, resolve(shellRoot, root.local)));
      const wordmarkShim = cleanId === join(shimRoot, "components", ["T3", "Wordmark.tsx"].join(""));
      if (!inside(cleanId, mirrorRoot) && !inside(cleanId, shippingSource) && !pinnedPackage && !wordmarkShim) return null;
      if (isDeniedBrowserUrl(code)) throw new Error(`Denied service URL in ${relative(shellRoot, cleanId)}`);
      const source = stockEntry && inside(cleanId, mirrorRoot) ? scopedStockSource(relative(mirrorRoot, cleanId), code)
        : pinnedPackage ? scopedStockSource(pinnedPackage.upstream + relative(resolve(shellRoot, pinnedPackage.local), cleanId), code)
        : code;
      const result = applyBrandRewrites(source, relative(shellRoot, cleanId), {
        fileRewrites: rewrites.get(cleanId.replace(shippingSource, mirrorRoot)) ?? [],
        patternRules: wordmarkShim ? [] : patternRules,
      });
      return result.changed || source !== code ? { code: result.code, map: null } : null;
    },
    generateBundle(_options, bundle) {
      if (worker) return;
      for (const { property, to } of manifest.outputCssRewrites ?? []) {
        const escaped = property.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const pattern = new RegExp(`(${escaped}:\\s*)url\\((?:"[^"]*"|'[^']*'|[^)]*)\\)`, "g");
        let replaced = 0;
        for (const asset of Object.values(bundle)) {
          if (asset.type !== "asset" || !asset.fileName.endsWith(".css")) continue;
          const css = typeof asset.source === "string" ? asset.source : Buffer.from(asset.source).toString("utf8");
          asset.source = css.replace(pattern, (_match, head: string) => {
            replaced += 1;
            return `${head}${to}`;
          });
        }
        if (replaced === 0) throw new Error(`Stale output CSS rewrite: no url() value found for ${property}.`);
      }
    },
  };
}
