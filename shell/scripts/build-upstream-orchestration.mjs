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
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_SHELL_ROOT, loadMirrorManifest, localPathFor } from "./upstream-mirror.mjs";

const ORCHESTRATION_PREFIXES = Object.freeze([
  { upstream: "packages/contracts/src/", generated: "packages/upstream-orchestration/src/generated/contracts/" },
  { upstream: "packages/client-runtime/src/", generated: "packages/upstream-orchestration/src/generated/client-runtime/" },
  { upstream: "packages/shared/src/", generated: "packages/upstream-orchestration/src/generated/shared/" },
]);

const CONTRACTS_BARREL_EXPORTS = Object.freeze([
  "./baseSchemas.ts",
  "./assistantCitations.ts",
  "./composerContext.ts",
  "./desktopBootstrap.ts",
  "./auth.ts",
  "./environment.ts",
  "./providerInstance.ts",
  "./providerRuntime.ts",
  "./providerPolicy.ts",
  "./modelSelection.ts",
  "./chatAttachment.ts",
  "./checkpointDiff.ts",
  "./model.ts",
  "./agentTools.ts",
  "./vcs.ts",
  "./sourceControl.ts",
  "./pullRequest.ts",
  "./issue.ts",
  "./orchestrationProject.ts",
  "./orchestrationV2.ts",
  "./orchestrationV2IdTable.ts",
  "./guestShare.ts",
  "./threadPullRequest.ts",
  "./threadSearch.ts",
  "./threadTags.ts",
  "./threadTitle.ts",
  "./project.ts",
  "./scheduledTask.ts",
  "./secretRequest.ts",
  "./agentFeedback.ts",
  "./secretReference.ts",
]);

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

    const fileImportRewrites = importRewrites[upstreamPath] ?? [];
    for (const { from, to } of fileImportRewrites) {
      if (!text.includes(from)) {
        throw new Error(`Stale import rewrite for ${upstreamPath}: ${JSON.stringify(from)} not found.`);
      }
      text = text.replaceAll(from, to);
    }

    for (const { from, to } of commentRewrites) {
      text = text.replaceAll(from, to);
    }

    const generatedRel = mapping.generated + upstreamPath.slice(mapping.upstream.length);
    const header = `// GENERATED from byte-identical upstream mirror (${upstreamPath}); do not hand-edit.\n`;
    outputs.set(generatedRel, header + text);
  }

  for (const upstreamPath of Object.keys(manifest.shimmed ?? {}).sort()) {
    if (!upstreamPath.startsWith("packages/contracts/src/")) continue;
    const relName = upstreamPath.slice("packages/contracts/src/".length);
    const generatedRel = `packages/upstream-orchestration/src/generated/contracts/${relName}`;
    outputs.set(
      generatedRel,
      `// GENERATED shim re-export for ${upstreamPath}; do not hand-edit.\nexport * from "../../shims/contracts/${relName}";\n`,
    );
  }

  const barrelLines = [
    "// GENERATED barrel for mirrored OrchestrationV2 contracts; do not hand-edit.",
    ...CONTRACTS_BARREL_EXPORTS.map((spec) => `export * from ${JSON.stringify(spec)};`),
    "",
  ];
  outputs.set("packages/upstream-orchestration/src/generated/contracts/index.ts", barrelLines.join("\n"));

  return outputs;
}

export function writeGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const outputs = renderGeneratedOrchestration(shellRoot);
  const generatedRoot = join(shellRoot, "packages/upstream-orchestration/src/generated");
  rmSync(generatedRoot, { recursive: true, force: true });
  for (const [rel, content] of outputs.entries()) {
    const full = join(shellRoot, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content, "utf8");
  }
  return { count: outputs.size };
}

export function verifyGeneratedOrchestration(shellRoot = DEFAULT_SHELL_ROOT) {
  const expected = renderGeneratedOrchestration(shellRoot);
  const generatedRoot = join(shellRoot, "packages/upstream-orchestration/src/generated");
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

  for (const full of walkFiles(generatedRoot)) {
    const rel = relative(shellRoot, full).replaceAll("\\", "/");
    if (!expected.has(rel)) {
      problems.push(`unexpected extra file in generated tree: ${rel}`);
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
