#!/usr/bin/env node
/**
 * Deterministically builds runtime TypeScript modules under
 * `packages/upstream-orchestration/src/generated/` from the byte-identical upstream mirrors
 * verified by `UPSTREAM_MIRROR.json`.
 *
 * Every import rewrite and brand rewrite is declared in `UPSTREAM_MIRROR.json` (fail-closed if
 * a declared rewrite disappears upstream). The generated tree receives ZERO trademark-hygiene
 * exemptions and runs identically across Vite (Web), Node/tsx, Desktop, and Expo/Metro (Mobile).
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyInventory } from "./check-stock-protocol-inventory.mjs";
import { applyBrandRewrites, compileBrandRewriteRules } from "./brand-rewrites.mjs";
import { DEFAULT_SHELL_ROOT, loadMirrorManifest, localPathFor } from "./upstream-mirror.mjs";

const ORCHESTRATION_PREFIXES = Object.freeze([
  { upstream: "packages/contracts/src/", generated: "packages/upstream-orchestration/src/generated/contracts/" },
  { upstream: "packages/client-runtime/src/", generated: "packages/upstream-orchestration/src/generated/client-runtime/" },
  { upstream: "packages/shared/src/", generated: "packages/upstream-orchestration/src/generated/shared/" },
]);

const CONTRACTS_BARREL_EXPORTS = Object.freeze([
  "./baseSchemas.ts",
  "./canonicalDigest.ts",
  "./assistantCitations.ts",
  "./composerContext.ts",
  "./background.ts",
  "./acpRegistry.ts",
  "./auth.ts",
  "./environment.ts",
  "./relayClient.ts",
  "./desktopBootstrap.ts",
  "./desktopAppActivation.ts",
  "./remoteAccess.ts",
  "./ipc.ts",
  "./terminal.ts",
  "./provider.ts",
  "./providerInstance.ts",
  "./providerSetup.ts",
  "./providerRuntime.ts",
  "./providerUsageLimits.ts",
  "./usageLimitSourceId.ts",
  "./providerPolicy.ts",
  "./modelSelection.ts",
  "./chatAttachment.ts",
  "./checkpointDiff.ts",
  "./model.ts",
  "./keybindings.ts",
  "./server.ts",
  "./settings.ts",
  "./managedPolicy.ts",
  "./agentTools.ts",
  "./git.ts",
  "./vcs.ts",
  "./sourceControl.ts",
  "./projectClone.ts",
  "./speech.ts",
  "./pullRequest.ts",
  "./pullRequestReviewGuide.ts",
  "./issue.ts",
  "./orchestrationDispatch.ts",
  "./orchestrationProject.ts",
  "./orchestrationV2.ts",
  "./orchestrationV2IdTable.ts",
  "./orchestrationV2ShellWire.ts",
  "./guestShare.ts",
  "./peerLink.ts",
  "./threadPullRequest.ts",
  "./threadSearch.ts",
  "./threadTags.ts",
  "./threadTitle.ts",
  "./editor.ts",
  "./project.ts",
  "./workspaceFolders.ts",
  "./filesystem.ts",
  "./agentSessions.ts",
  "./assets.ts",
  "./review.ts",
  "./mcpApps.ts",
  "./browserImport.ts",
  "./browserProfile.ts",
  "./device.ts",
  "./preview.ts",
  "./previewCapture.ts",
  "./usage.ts",
  "./scheduledTask.ts",
  "./workflow.ts",
  "./resourceTelemetry.ts",
  "./rpc.ts",
  "./worktreeSetup.ts",
  "./secretRequest.ts",
  "./agentFeedback.ts",
  "./secretReference.ts",
  "./settingsSecretValue.ts",
  "./readAloud.ts",
]);

function toPosixRelativeImport(fromGeneratedRel, targetRel) {
  let rel = posix.relative(posix.dirname(fromGeneratedRel), targetRel);
  if (!rel.startsWith(".")) rel = `./${rel}`;
  return rel;
}

function rewriteOrchestrationWorkspaceImports(text, generatedRel, workspaceRewrites) {
  const entries = Object.entries(workspaceRewrites ?? {});
  if (entries.length === 0) return text;
  const replaceSpec = (spec) => {
    for (const [key, target] of entries) {
      if (key.endsWith("/")) {
        if (spec.startsWith(key)) {
          const sub = spec.slice(key.length).replace(/\.ts$/, "");
          return toPosixRelativeImport(generatedRel, `${target}${sub}.ts`);
        }
      } else if (spec === key) {
        return toPosixRelativeImport(generatedRel, target);
      }
    }
    return null;
  };

  return text
    .replace(/(from\s+)(["'])([^"']+)\2/g, (full, prefix, quote, spec) => {
      const rewritten = replaceSpec(spec);
      return rewritten ? `${prefix}${quote}${rewritten}${quote}` : full;
    })
    .replace(/(import\()(["'])([^"']+)\2(\))/g, (full, prefix, quote, spec, suffix) => {
      const rewritten = replaceSpec(spec);
      return rewritten ? `${prefix}${quote}${rewritten}${quote}${suffix}` : full;
    });
}

function walkFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walkFiles(full, out);
    else out.push(full);
  }
  return out;
}

function transformMirroredSource({
  shellRoot,
  manifest,
  upstreamPath,
  generatedRel,
  workspaceRewrites,
  brandRewrites,
  patternRules,
  importRewrites,
  commentRewrites,
}) {
  const localMirror = localPathFor(manifest, upstreamPath);
  let text = readFileSync(join(shellRoot, localMirror), "utf8");

  // 1. Per-file fail-closed literal rewrites (semantic/security overrides) run first.
  text = applyBrandRewrites(text, upstreamPath, {
    fileRewrites: brandRewrites[upstreamPath] ?? [],
  }).code;

  // 2. Per-file fail-closed import rewrites and workspace import rewrites run before
  //    global brand/scope pattern rules so upstream package imports resolve to relative paths.
  const fileImportRewrites = importRewrites[upstreamPath] ?? [];
  for (const { from, to } of fileImportRewrites) {
    if (!text.includes(from)) {
      throw new Error(`Stale import rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
    }
    text = text.replaceAll(from, to);
  }

  text = rewriteOrchestrationWorkspaceImports(text, generatedRel, workspaceRewrites);

  // 3. Global pattern-based brand rules (and any legacy comment rewrites).
  text = applyBrandRewrites(text, upstreamPath, { patternRules }).code;
  for (const { from, to } of commentRewrites) {
    text = text.replaceAll(from, to);
  }

  const header = `// GENERATED from byte-identical upstream mirror (${upstreamPath}); do not hand-edit.\n`;
  return header + text;
}

/**
 * Compute the complete map of expected generated files (`shellRoot`-relative POSIX path -> UTF-8 string).
 */
export function renderGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const manifest = loadMirrorManifest(shellRoot);
  const brandRewrites = manifest.brandRewrites ?? {};
  const patternRules = compileBrandRewriteRules(manifest.brandRewriteRules, "generated");
  const importRewrites = manifest.orchestrationImportRewrites ?? {};
  const commentRewrites = Array.isArray(manifest.orchestrationCommentRewrites)
    ? manifest.orchestrationCommentRewrites
    : [];

  /** @type {Map<string, string>} */
  const outputs = new Map();

  for (const upstreamPath of [...manifest.orchestrationGeneratedFiles].sort()) {
    const mapping = ORCHESTRATION_PREFIXES.find((p) => upstreamPath.startsWith(p.upstream));
    if (!mapping) continue;

    const generatedRel = mapping.generated + upstreamPath.slice(mapping.upstream.length);
    outputs.set(
      generatedRel,
      transformMirroredSource({
        shellRoot,
        manifest,
        upstreamPath,
        generatedRel,
        workspaceRewrites: manifest.orchestrationWorkspaceRewrites,
        brandRewrites,
        patternRules,
        importRewrites,
        commentRewrites,
      }),
    );
  }

  const shimRoots = [
    ["packages/contracts/src/", "packages/upstream-orchestration/src/generated/contracts/", "packages/upstream-orchestration/src/shims/contracts/"],
    ["packages/client-runtime/src/", "packages/upstream-orchestration/src/generated/client-runtime/", "packages/upstream-orchestration/src/shims/client-runtime/"],
    ["packages/shared/src/", "packages/upstream-orchestration/src/generated/shared/", "packages/upstream-orchestration/src/shims/shared/"],
  ];

  // Wrapped orchestration entries generate the transformed stock original under generated/__wrapped__/
  // AND a re-export pointing at the wrapper shim at the normal generated path.
  for (const upstreamPath of Object.keys(manifest.wrapped ?? {}).sort()) {
    for (const [prefix, genPrefix, shimPrefix] of shimRoots) {
      if (!upstreamPath.startsWith(prefix)) continue;
      const relName = upstreamPath.slice(prefix.length);
      const wrappedOriginalRel = `${genPrefix}__wrapped__/${relName}`;
      outputs.set(
        wrappedOriginalRel,
        transformMirroredSource({
          shellRoot,
          manifest,
          upstreamPath,
          generatedRel: wrappedOriginalRel,
          workspaceRewrites: manifest.orchestrationWorkspaceRewrites,
          brandRewrites,
          patternRules,
          importRewrites,
          commentRewrites,
        }),
      );
      const generatedRel = `${genPrefix}${relName}`;
      const shimTarget = toPosixRelativeImport(generatedRel, `${shimPrefix}${relName}`);
      outputs.set(
        generatedRel,
        `// GENERATED wrapper shim re-export for ${upstreamPath}; do not hand-edit.\nexport * from ${JSON.stringify(shimTarget)};\n`,
      );
    }
  }

  for (const upstreamPath of [...(manifest.orchestrationGeneratedShims ?? Object.keys(manifest.shimmed)), ...Object.keys(manifest.shippingOrchestrationShims ?? {})].sort()) {
    for (const [prefix, genPrefix, shimPrefix] of [
      ["packages/contracts/src/", "packages/upstream-orchestration/src/generated/contracts/", "packages/upstream-orchestration/src/shims/contracts/"],
      ["packages/shared/src/", "packages/upstream-orchestration/src/generated/shared/", "packages/upstream-orchestration/src/shims/shared/"],
    ]) {
      if (!upstreamPath.startsWith(prefix)) continue;
      const relName = upstreamPath.slice(prefix.length);
      const generatedRel = `${genPrefix}${relName}`;
      const selectedPrefix = Object.hasOwn(manifest.shippingOrchestrationShims ?? {}, upstreamPath) ? shimPrefix.replace("/shims/", "/shipping-shims/") : shimPrefix;
      const shimTarget = toPosixRelativeImport(generatedRel, `${selectedPrefix}${relName}`);
      outputs.set(
        generatedRel,
        `// GENERATED shim re-export for ${upstreamPath}; do not hand-edit.\nexport * from ${JSON.stringify(shimTarget)};\n`,
      );
    }
  }

  const barrelLines = [
    "// GENERATED barrel for mirrored OrchestrationV2 contracts; do not hand-edit.",
    ...CONTRACTS_BARREL_EXPORTS.map((spec) => `export * from ${JSON.stringify(spec)};`),
    "",
  ];
  outputs.set("packages/upstream-orchestration/src/generated/contracts/index.ts", barrelLines.join("\n"));

  const webGeneratedFiles = Array.isArray(manifest.webGeneratedFiles) ? [...manifest.webGeneratedFiles].sort() : [];
  for (const upstreamPath of webGeneratedFiles) {
    if (!upstreamPath.startsWith("apps/web/src/")) {
      throw new Error(`webGeneratedFiles entry must live under apps/web/src/: ${upstreamPath}`);
    }
    if (!Object.hasOwn(manifest.mirrored, upstreamPath) && !Object.hasOwn(manifest.wrapped ?? {}, upstreamPath)) {
      throw new Error(`webGeneratedFiles entry is not declared in mirrored or wrapped: ${upstreamPath}`);
    }
    const generatedRel = `apps/web/src/upstream-generated/${upstreamPath.slice("apps/web/src/".length)}`;
    outputs.set(
      generatedRel,
      transformMirroredSource({
        shellRoot,
        manifest,
        upstreamPath,
        generatedRel,
        workspaceRewrites: manifest.webWorkspaceRewrites,
        brandRewrites,
        patternRules,
        importRewrites,
        commentRewrites,
      }),
    );
  }

  const mobileGeneratedFiles = Array.isArray(manifest.mobileGeneratedFiles)
    ? [...manifest.mobileGeneratedFiles].sort()
    : [];
  for (const upstreamPath of mobileGeneratedFiles) {
    if (!upstreamPath.startsWith("apps/mobile/src/")) {
      throw new Error(`mobileGeneratedFiles entry must live under apps/mobile/src/: ${upstreamPath}`);
    }
    if (!Object.hasOwn(manifest.mirrored, upstreamPath) && !Object.hasOwn(manifest.wrapped ?? {}, upstreamPath)) {
      throw new Error(`mobileGeneratedFiles entry is not declared in mirrored or wrapped: ${upstreamPath}`);
    }
    const generatedRel = `apps/mobile/src/upstream-generated/${upstreamPath.slice("apps/mobile/src/".length)}`;
    outputs.set(
      generatedRel,
      transformMirroredSource({
        shellRoot,
        manifest,
        upstreamPath,
        generatedRel,
        workspaceRewrites: manifest.mobileWorkspaceRewrites,
        brandRewrites,
        patternRules,
        importRewrites,
        commentRewrites,
      }),
    );
  }

  for (const upstreamPath of manifest.shippingWebFiles ?? []) {
    if (!Object.hasOwn(manifest.mirrored, upstreamPath) && !Object.hasOwn(manifest.wrapped, upstreamPath)) {
      throw new Error(`Missing shipping mirror: ${upstreamPath}`);
    }
    const source = readFileSync(join(shellRoot, localPathFor(manifest, upstreamPath)), "utf8");
    outputs.set(`apps/web/src/upstream-shipping/${upstreamPath.slice("apps/web/src/".length)}`, source);
  }

  return outputs;
}

export const GENERATED_ROOTS = Object.freeze([
  "packages/upstream-orchestration/src/generated",
  "apps/web/src/upstream-generated",
  "apps/web/src/upstream-shipping",
  "apps/mobile/src/upstream-generated",
]);

export function writeGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const outputs = renderGeneratedOrchestration(shellRoot);
  // Remove stale or unexpected files inside generated roots while preserving mtimes of unchanged files.
  for (const relRoot of GENERATED_ROOTS) {
    for (const full of walkFiles(join(shellRoot, relRoot))) {
      const rel = relative(shellRoot, full).replaceAll("\\", "/");
      if (!outputs.has(rel)) {
        rmSync(full, { force: true });
      }
    }
  }
  let written = 0;
  for (const [rel, content] of outputs.entries()) {
    const full = join(shellRoot, rel);
    if (existsSync(full) && readFileSync(full, "utf8") === content) continue;
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
    written += 1;
  }
  return { count: outputs.size, written };
}

export function verifyGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const expected = renderGeneratedOrchestration(shellRoot);
  const problems = [];

  for (const [rel, expectedContent] of expected.entries()) {
    const full = join(shellRoot, rel);
    if (!existsSync(full)) {
      problems.push(`missing generated file: ${rel}`);
      continue;
    }
    const actualContent = readFileSync(full, "utf8");
    if (actualContent !== expectedContent) {
      problems.push(`stale or hand-edited generated file: ${rel}`);
    }
  }

  for (const relRoot of GENERATED_ROOTS) {
    for (const full of walkFiles(join(shellRoot, relRoot))) {
      const rel = relative(shellRoot, full).replaceAll("\\", "/");
      if (!expected.has(rel)) {
        problems.push(`unexpected extra file in generated tree: ${rel}`);
      }
    }
  }

  return { ok: problems.length === 0, count: expected.size, problems };
}

if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) {
  verifyInventory();
  const mode = process.argv[2] ?? "build";
  if (mode === "verify") {
    const result = verifyGeneratedOrchestration();
    if (!result.ok) {
      console.error(`generated orchestration check FAILED (${result.problems.length}):`);
      for (const p of result.problems) console.error(`  - ${p}`);
      process.exit(1);
    }
    console.log(`generated orchestration ok: ${result.count} files`);
  } else {
    const result = writeGeneratedOrchestration();
    console.log(`generated orchestration built: ${result.count} files`);
  }
}
