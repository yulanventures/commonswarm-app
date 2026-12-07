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

/**
 * Compute the complete map of expected generated files (`shellRoot`-relative POSIX path -> UTF-8 string).
 */
export function renderGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const manifest = loadMirrorManifest(shellRoot);
  const brandRewrites = manifest.brandRewrites ?? {};
  const importRewrites = manifest.orchestrationImportRewrites ?? {};
  const commentRewrites = Array.isArray(manifest.orchestrationCommentRewrites)
    ? manifest.orchestrationCommentRewrites
    : [];

  /** @type {Map<string, string>} */
  const outputs = new Map();

  for (const upstreamPath of Object.keys(manifest.mirrored).sort()) {
    const mapping = ORCHESTRATION_PREFIXES.find((p) => upstreamPath.startsWith(p.upstream));
    if (!mapping) continue;

    const localMirror = localPathFor(manifest, upstreamPath);
    let text = readFileSync(join(shellRoot, localMirror), "utf8");

    const fileBrandRewrites = brandRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileBrandRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale brand rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    const generatedRel = mapping.generated + upstreamPath.slice(mapping.upstream.length);

    const fileImportRewrites = importRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileImportRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale import rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    text = rewriteOrchestrationWorkspaceImports(text, generatedRel, manifest.orchestrationWorkspaceRewrites);

    for (const { from, to } of commentRewrites) {
      text = text.replaceAll(from, to);
    }

    const header = `// GENERATED from byte-identical upstream mirror (${upstreamPath}); do not hand-edit.\n`;
    outputs.set(generatedRel, header + text);
  }

  for (const upstreamPath of Object.keys(manifest.shimmed ?? {}).sort()) {
    for (const [prefix, genPrefix, shimPrefix] of [
      ["packages/contracts/src/", "packages/upstream-orchestration/src/generated/contracts/", "packages/upstream-orchestration/src/shims/contracts/"],
      ["packages/shared/src/", "packages/upstream-orchestration/src/generated/shared/", "packages/upstream-orchestration/src/shims/shared/"],
    ]) {
      if (!upstreamPath.startsWith(prefix)) continue;
      const relName = upstreamPath.slice(prefix.length);
      const generatedRel = `${genPrefix}${relName}`;
      const shimTarget = toPosixRelativeImport(generatedRel, `${shimPrefix}${relName}`);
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
    if (!Object.hasOwn(manifest.mirrored, upstreamPath)) {
      throw new Error(`webGeneratedFiles entry is not declared in mirrored: ${upstreamPath}`);
    }
    const localMirror = localPathFor(manifest, upstreamPath);
    let text = readFileSync(join(shellRoot, localMirror), "utf8");

    const fileBrandRewrites = brandRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileBrandRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale brand rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    const generatedRel = `apps/web/src/upstream-generated/${upstreamPath.slice("apps/web/src/".length)}`;

    const fileImportRewrites = importRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileImportRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale import rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    text = rewriteOrchestrationWorkspaceImports(text, generatedRel, manifest.webWorkspaceRewrites);

    for (const { from, to } of commentRewrites) {
      text = text.replaceAll(from, to);
    }

    const header = `// GENERATED from byte-identical upstream mirror (${upstreamPath}); do not hand-edit.\n`;
    outputs.set(generatedRel, header + text);
  }

  const mobileGeneratedFiles = Array.isArray(manifest.mobileGeneratedFiles)
    ? [...manifest.mobileGeneratedFiles].sort()
    : [];
  for (const upstreamPath of mobileGeneratedFiles) {
    if (!upstreamPath.startsWith("apps/mobile/src/")) {
      throw new Error(`mobileGeneratedFiles entry must live under apps/mobile/src/: ${upstreamPath}`);
    }
    if (!Object.hasOwn(manifest.mirrored, upstreamPath)) {
      throw new Error(`mobileGeneratedFiles entry is not declared in mirrored: ${upstreamPath}`);
    }
    const localMirror = localPathFor(manifest, upstreamPath);
    let text = readFileSync(join(shellRoot, localMirror), "utf8");

    const fileBrandRewrites = brandRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileBrandRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale brand rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    const generatedRel = `apps/mobile/src/upstream-generated/${upstreamPath.slice("apps/mobile/src/".length)}`;

    const fileImportRewrites = importRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileImportRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale import rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    text = rewriteOrchestrationWorkspaceImports(text, generatedRel, manifest.mobileWorkspaceRewrites);

    for (const { from, to } of commentRewrites) {
      text = text.replaceAll(from, to);
    }

    const header = `// GENERATED from byte-identical upstream mirror (${upstreamPath}); do not hand-edit.\n`;
    outputs.set(generatedRel, header + text);
  }

  return outputs;
}

const GENERATED_ROOTS = Object.freeze([
  "packages/upstream-orchestration/src/generated",
  "apps/web/src/upstream-generated",
  "apps/mobile/src/upstream-generated",
]);

export function writeGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const outputs = renderGeneratedOrchestration(shellRoot);
  for (const relRoot of GENERATED_ROOTS) {
    rmSync(join(shellRoot, relRoot), { recursive: true, force: true });
  }
  for (const [rel, content] of outputs.entries()) {
    const full = join(shellRoot, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
  }
  return { count: outputs.size };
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
