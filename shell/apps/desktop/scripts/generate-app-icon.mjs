#!/usr/bin/env node
/**
 * Reproducible macOS Dock app icon generator for CommonSwarm Desktop.
 *
 * Uses the canonical commonswarm.com junction-C mark (white C `#fafafa` + Alloy lime square
 * `#d6f25c` on an obsidian dark squircle `#000000`/`#0d0d0d` with Apple HIG 100px Dock margins
 * on a 1024x1024 canvas) and builds `shell/apps/desktop/packaging/icon.icns` via `sharp` + `iconutil`.
 *
 * Usage:
 *   node shell/apps/desktop/scripts/generate-app-icon.mjs [--out <path.icns>] [--preview <path.png>]
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const DESKTOP_ROOT = resolve(SCRIPT_DIR, "..");
const REPO_ROOT = resolve(DESKTOP_ROOT, "../../..");
const DEFAULT_OUT = join(DESKTOP_ROOT, "packaging", "icon.icns");

async function loadSharp() {
  for (const candidate of [
    join(REPO_ROOT, "site", "package.json"),
    join(REPO_ROOT, "package.json"),
  ]) {
    try {
      const req = createRequire(candidate);
      return req("sharp");
    } catch {
      // Try next workspace package root.
    }
  }
  const mod = await import("sharp");
  return mod.default ?? mod;
}

/**
 * Renders the 1024x1024 macOS app icon SVG (Apple HIG squircle bounds: 824x824 centered
 * with 100px outer margin and rx=185, matching native macOS Dock sizing).
 */
export function buildMacAppIconSvg() {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    <filter id="cs-dock-shadow" x="-12%" y="-12%" width="124%" height="128%">
      <feDropShadow dx="0" dy="16" stdDeviation="18" flood-color="#000000" flood-opacity="0.38"/>
    </filter>
  </defs>
  <rect x="100" y="100" width="824" height="824" rx="185" fill="#09090b" filter="url(#cs-dock-shadow)"/>
  <rect x="101.5" y="101.5" width="821" height="821" rx="183.5" fill="none" stroke="#27272a" stroke-width="3"/>
  <g transform="translate(512 512) scale(20.5) translate(-15.7 -16)">
    <path d="M22.6 8.15a9.7 9.7 0 1 0 0 15.7" fill="none" stroke="#fafafa" stroke-width="4.8" stroke-linecap="round"/>
    <rect x="18.35" y="11.4" width="9.2" height="9.2" rx="2.35" fill="#d6f25c"/>
  </g>
</svg>`;
}

const ICONSET_SPECS = [
  { name: "icon_16x16.png", size: 16 },
  { name: "icon_16x16@2x.png", size: 32 },
  { name: "icon_32x32.png", size: 32 },
  { name: "icon_32x32@2x.png", size: 64 },
  { name: "icon_128x128.png", size: 128 },
  { name: "icon_128x128@2x.png", size: 256 },
  { name: "icon_256x256.png", size: 256 },
  { name: "icon_256x256@2x.png", size: 512 },
  { name: "icon_512x512.png", size: 512 },
  { name: "icon_512x512@2x.png", size: 1024 },
];

export async function generateMacAppIcon(options = {}) {
  const outPath = resolve(options.outPath ?? DEFAULT_OUT);
  const previewPath = options.previewPath ? resolve(options.previewPath) : null;
  const sharp = await loadSharp();
  const svgBuffer = Buffer.from(buildMacAppIconSvg(), "utf8");

  const tempRoot = mkdtempSync(join(tmpdir(), "cs-iconset-"));
  const iconsetDir = join(tempRoot, "CommonSwarm.iconset");
  mkdirSync(iconsetDir, { recursive: true });

  try {
    for (const spec of ICONSET_SPECS) {
      await sharp(svgBuffer, { density: 288 })
        .resize(spec.size, spec.size, { kernel: sharp.kernel.lanczos3 })
        .png({ compressionLevel: 9 })
        .toFile(join(iconsetDir, spec.name));
    }

    if (previewPath) {
      mkdirSync(dirname(previewPath), { recursive: true });
      await sharp(svgBuffer, { density: 288 })
        .resize(1024, 1024, { kernel: sharp.kernel.lanczos3 })
        .png({ compressionLevel: 9 })
        .toFile(previewPath);
    }

    if (process.platform !== "darwin") {
      throw new Error("Generating .icns requires macOS iconutil.");
    }
    mkdirSync(dirname(outPath), { recursive: true });
    execFileSync("/usr/bin/iconutil", ["-c", "icns", iconsetDir, "-o", outPath], {
      stdio: "inherit",
    });
    return { outPath, previewPath, resolutions: ICONSET_SPECS.map((s) => s.name) };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const outIdx = argv.indexOf("--out");
  const previewIdx = argv.indexOf("--preview");
  const result = await generateMacAppIcon({
    ...(outIdx >= 0 && argv[outIdx + 1] ? { outPath: argv[outIdx + 1] } : {}),
    ...(previewIdx >= 0 && argv[previewIdx + 1] ? { previewPath: argv[previewIdx + 1] } : {}),
  });
  console.log(`Generated ${result.outPath} (${result.resolutions.length} iconset layers)`);
}
