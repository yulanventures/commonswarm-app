/**
 * Electron packaging `afterPack` security integrity hook for `shell/apps/desktop`.
 *
 * Fails the build closed if the packed output directory (including INSIDE `.asar` archives!)
 * contains:
 * - Any symlink escaping `appOutDir` (or archive link escaping ASAR root)
 * - Any corrupt or unreadable `.asar` archive
 * - Any forbidden credential, key, certificate, `.env*`, or `.map` sourcemap file
 * - Any scannable text/JS/JSON/HTML/CSS/plist file exceeding `maxScanFileBytes` (fail closed!)
 * - Any embedded `service_role` JWT in unpacked OR ASAR-packed text/JS/JSON/HTML files
 */
import { lstat, readdir, readFile, realpath } from "node:fs/promises";
import { extname, join, relative, sep } from "node:path";
import { parseAsarBuffer } from "./asar-util.mjs";

const FORBIDDEN_FILE_RE = /(?:^\.env(?:\.|$)|\.(?:p12|pfx|key|pem|mobileprovision|map)$)/i;
const SCANNABLE_EXTS = new Set([".js", ".mjs", ".cjs", ".json", ".html", ".css", ".txt", ".plist"]);
export const DEFAULT_MAX_SCAN_FILE_BYTES = 32 * 1024 * 1024;
const JWT_TOKEN_RE = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+/g;

function isInsideRoot(candidate, root) {
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

function hasServiceRoleJwt(content) {
  const matches = content.match(JWT_TOKEN_RE);
  if (!matches) return false;
  for (const token of matches) {
    try {
      const payloadPart = token.split(".")[1];
      if (!payloadPart) continue;
      const padded = payloadPart
        .replace(/-/g, "+")
        .replace(/_/g, "/")
        .padEnd(Math.ceil(payloadPart.length / 4) * 4, "=");
      const parsed = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
      if (parsed && typeof parsed === "object" && parsed.role === "service_role") {
        return true;
      }
    } catch {
      // Ignore non-JSON JWT-like substrings.
    }
  }
  return false;
}

function auditAsarEntries(asarRelPath, buffer, maxScanBytes, violations) {
  let parsed;
  try {
    parsed = parseAsarBuffer(buffer);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    violations.push(`corrupt_asar:${asarRelPath}(${msg})`);
    return 0;
  }

  let scannedCount = 0;
  for (const entry of parsed.entries) {
    if (entry.kind === "link") continue;

    if (FORBIDDEN_FILE_RE.test(entry.name)) {
      violations.push(`asar_forbidden_file:${asarRelPath}!${entry.path}`);
      continue;
    }

    if (entry.kind === "unpacked") {
      // Unpacked entries live under `<asar>.unpacked/...` which the filesystem walk audits.
      continue;
    }

    if (SCANNABLE_EXTS.has(extname(entry.name).toLowerCase())) {
      if (entry.size > maxScanBytes) {
        violations.push(`unscannable_oversized_file:${asarRelPath}!${entry.path}`);
        continue;
      }
      const text = entry.readBytes().toString("utf8");
      scannedCount += 1;
      if (hasServiceRoleJwt(text)) {
        violations.push(`asar_service_role_jwt:${asarRelPath}!${entry.path}`);
      }
    }
  }
  return scannedCount;
}

export async function auditPackedDesktopBundle(appOutDir, options = {}) {
  const maxScanBytes = options.maxScanFileBytes ?? DEFAULT_MAX_SCAN_FILE_BYTES;
  const canonicalRoot = await realpath(appOutDir);
  const violations = [];
  let asarArchivesAudited = 0;
  let scannedFiles = 0;

  async function walk(currentDir) {
    const entries = await readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = join(currentDir, entry.name);
      const relPath = relative(canonicalRoot, fullPath);
      const st = await lstat(fullPath);

      if (st.isSymbolicLink()) {
        const resolved = await realpath(fullPath).catch(() => null);
        if (!resolved || !isInsideRoot(resolved, canonicalRoot)) {
          violations.push(`symlink_escape:${relPath}`);
        }
        continue;
      }

      if (st.isDirectory()) {
        await walk(fullPath);
        continue;
      }

      if (FORBIDDEN_FILE_RE.test(entry.name)) {
        violations.push(`forbidden_file:${relPath}`);
        continue;
      }

      const ext = extname(entry.name).toLowerCase();
      if (st.isFile() && ext === ".asar") {
        asarArchivesAudited += 1;
        let rawAsar;
        try {
          rawAsar = await readFile(fullPath);
        } catch {
          violations.push(`corrupt_asar:${relPath}(unreadable)`);
          continue;
        }
        scannedFiles += auditAsarEntries(relPath, rawAsar, maxScanBytes, violations);
        continue;
      }

      if (st.isFile() && SCANNABLE_EXTS.has(ext)) {
        if (st.size > maxScanBytes) {
          violations.push(`unscannable_oversized_file:${relPath}`);
          continue;
        }
        let text;
        try {
          text = await readFile(fullPath, "utf8");
        } catch {
          violations.push(`unscannable_file:${relPath}`);
          continue;
        }
        scannedFiles += 1;
        if (hasServiceRoleJwt(text)) {
          violations.push(`service_role_jwt:${relPath}`);
        }
      }
    }
  }

  await walk(canonicalRoot);
  if (violations.length > 0) {
    throw new Error(`Desktop afterPack security audit failed: ${violations.join(", ")}`);
  }
  return { ok: true, root: canonicalRoot, asarArchivesAudited, scannedFiles };
}

export default async function afterPack(context) {
  if (!context || typeof context.appOutDir !== "string" || context.appOutDir.length === 0) {
    throw new Error("afterPack context.appOutDir is required.");
  }
  await auditPackedDesktopBundle(context.appOutDir);
}
