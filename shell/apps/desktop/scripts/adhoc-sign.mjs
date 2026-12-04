/**
 * Inside-out macOS ad-hoc code signing and verification for unsigned CommonSwarm Desktop preview builds.
 *
 * Why this exists:
 * - Upstream Electron ships linker-signed / ad-hoc binaries bound to Electron's original `Info.plist`.
 * - Packaging rewrites `Contents/Info.plist` (`com.commonswarm.desktop`, URL protocol) and adds
 *   `Contents/Resources/app.asar` + `Contents/Resources/engine`.
 * - Leaving `mac.identity: null` without re-signing ships an invalid signature (`Identifier=Electron`,
 *   `Info.plist=not bound`, `Sealed Resources=none`), causing macOS Gatekeeper on downloaded DMGs to
 *   report `"CommonSwarm is damaged and can't be opened"` instead of allowing `Open Anyway`.
 * - We sign ONLY `Contents/Frameworks/**` (nested Mach-Os deepest-first, then `.framework`s, then
 *   Helper `.app`s) and finally the outer `.app` bundle WITHOUT `--deep`, so
 *   `Contents/Resources/engine/**` files are sealed read-only into `_CodeSignature/CodeResources`
 *   without ever mutating a single byte of the engine files verified by `engine-artifact-manifest.json`.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { join, sep } from "node:path";

const MACHO_MAGICS = new Set([
  0xfeedface, // MH_MAGIC
  0xcefaedfe, // MH_CIGAM
  0xfeedfacf, // MH_MAGIC_64
  0xcffaedfe, // MH_CIGAM_64
  0xcafebabe, // FAT_MAGIC
  0xbebafeca, // FAT_CIGAM
]);

function isInsideRoot(candidate, root) {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

async function isMachOFile(filePath) {
  const fh = await open(filePath, "r");
  try {
    const buf = Buffer.alloc(4);
    const { bytesRead } = await fh.read(buf, 0, 4, 0);
    if (bytesRead < 4) return false;
    return MACHO_MAGICS.has(buf.readUInt32BE(0));
  } finally {
    await fh.close();
  }
}

/**
 * Parse and validate `codesign -dv --verbose=4` output for an ad-hoc signed macOS `.app` bundle.
 * Fails closed if the identifier does not match `expectedAppId`, if `Info.plist=not bound`,
 * or if `Sealed Resources=none`.
 */
export function parseCodesignDisplayOutput(output, expectedAppId = "com.commonswarm.desktop") {
  const text = String(output ?? "");
  const identifierMatch = text.match(/^Identifier=(.+)$/m);
  const signatureMatch = text.match(/^Signature=(.+)$/m);
  const infoPlistEntriesMatch = text.match(/^Info\.plist entries=(\d+)$/m);
  const infoPlistNotBound = /^Info\.plist=not bound$/m.test(text);
  const sealedResourcesMatch = text.match(/^Sealed Resources version=(\d+)\b.*files=(\d+)$/m);
  const sealedResourcesNone = /^Sealed Resources=none$/m.test(text);

  const identifier = identifierMatch ? identifierMatch[1].trim() : null;
  const signature = signatureMatch ? signatureMatch[1].trim() : null;
  const infoPlistEntries = infoPlistEntriesMatch ? Number(infoPlistEntriesMatch[1]) : 0;
  const sealedResourcesFiles = sealedResourcesMatch ? Number(sealedResourcesMatch[2]) : 0;

  if (identifier !== expectedAppId) {
    throw new Error(`Ad-hoc codesign verification failed: expected Identifier=${expectedAppId}, got ${String(identifier)}.`);
  }
  if (signature !== "adhoc") {
    throw new Error(`Ad-hoc codesign verification failed: expected Signature=adhoc, got ${String(signature)}.`);
  }
  if (infoPlistNotBound || infoPlistEntries <= 0) {
    throw new Error("Ad-hoc codesign verification failed: Info.plist is not bound.");
  }
  if (sealedResourcesNone || sealedResourcesFiles <= 0) {
    throw new Error("Ad-hoc codesign verification failed: Sealed Resources are missing.");
  }

  return {
    identifier,
    signature,
    infoPlistEntries,
    sealedResourcesFiles,
  };
}

/**
 * Plan deterministic inside-out ad-hoc signing targets for a macOS `.app` bundle.
 * Walks ONLY `Contents/Frameworks` (never `Contents/Resources/**`) so bundled engine files
 * are never modified. Rejects any symlink escaping the bundle root.
 */
export async function planMacAdhocSignTargets(appBundleDir) {
  const topStat = await lstat(appBundleDir);
  if (topStat.isSymbolicLink() || !topStat.isDirectory() || !appBundleDir.endsWith(".app")) {
    throw new Error(`Expected real .app bundle directory for ad-hoc signing: ${appBundleDir}`);
  }
  const canonicalAppRoot = await realpath(appBundleDir);
  const frameworksDir = join(canonicalAppRoot, "Contents", "Frameworks");

  const nestedMachOs = [];
  const frameworks = [];
  const helperApps = [];

  const fwStat = await lstat(frameworksDir).catch(() => null);
  if (fwStat) {
    if (fwStat.isSymbolicLink() || !fwStat.isDirectory()) {
      throw new Error(`Contents/Frameworks must be a real directory: ${frameworksDir}`);
    }
    const walk = async (dir) => {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = join(dir, entry.name);
        const st = await lstat(fullPath);
        if (st.isSymbolicLink()) {
          const resolved = await realpath(fullPath).catch(() => null);
          if (!resolved || !isInsideRoot(resolved, canonicalAppRoot)) {
            throw new Error(`Refusing to ad-hoc sign bundle with symlink escape: ${fullPath}`);
          }
          continue;
        }
        if (st.isDirectory()) {
          await walk(fullPath);
          if (entry.name.endsWith(".framework")) {
            frameworks.push(fullPath);
          } else if (entry.name.endsWith(".app")) {
            helperApps.push(fullPath);
          }
        } else if (st.isFile() && (await isMachOFile(fullPath))) {
          nestedMachOs.push(fullPath);
        }
      }
    };
    await walk(frameworksDir);
  }

  const deepestFirst = (a, b) => b.split(sep).length - a.split(sep).length || a.localeCompare(b);
  nestedMachOs.sort(deepestFirst);
  frameworks.sort(deepestFirst);
  helperApps.sort(deepestFirst);

  return {
    canonicalAppRoot,
    nestedMachOs,
    frameworks,
    helperApps,
    orderedTargets: [...nestedMachOs, ...frameworks, ...helperApps, canonicalAppRoot],
  };
}

/**
 * Inside-out ad-hoc sign an unsigned macOS `.app` bundle and verify the resulting signature
 * with `codesign --verify --deep --strict` and `codesign -dv --verbose=4`.
 */
export async function adhocSignAndVerifyMacAppBundle(appBundleDir, options = {}) {
  const expectedAppId = options.expectedAppId ?? "com.commonswarm.desktop";
  const runCodesign =
    options.execCodesign ??
    ((args) => {
      try {
        const out = execFileSync("codesign", args, {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        });
        return { stdout: out ?? "", stderr: "" };
      } catch (err) {
        const stderr = typeof err?.stderr === "string" ? err.stderr : String(err?.stderr ?? "");
        const stdout = typeof err?.stdout === "string" ? err.stdout : String(err?.stdout ?? "");
        throw new Error(`codesign ${args.join(" ")} failed: ${(stderr || stdout || err.message).trim()}`);
      }
    });

  const plan = await planMacAdhocSignTargets(appBundleDir);
  for (const target of plan.orderedTargets) {
    await runCodesign(["--force", "--sign", "-", target]);
  }

  await runCodesign(["--verify", "--deep", "--strict", "--verbose=2", plan.canonicalAppRoot]);

  // `codesign -dv --verbose=4` writes its metadata summary to stderr; capture both streams.
  const inspectResult = options.execCodesign
    ? await runCodesign(["-dv", "--verbose=4", plan.canonicalAppRoot])
    : (() => {
        const res = spawnSync("codesign", ["-dv", "--verbose=4", plan.canonicalAppRoot], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        });
        if (res.error) throw res.error;
        if (res.status !== 0) {
          throw new Error(`codesign -dv failed with exit ${res.status}: ${(res.stderr || res.stdout || "").trim()}`);
        }
        return { stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
      })();

  const displayText = `${inspectResult?.stdout ?? ""}\n${inspectResult?.stderr ?? ""}`;
  const verified = parseCodesignDisplayOutput(displayText, expectedAppId);
  return {
    ok: true,
    appBundleDir: plan.canonicalAppRoot,
    signedTargetCount: plan.orderedTargets.length,
    ...verified,
  };
}
