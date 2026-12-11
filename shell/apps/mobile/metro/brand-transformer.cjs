"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const SHELL_ROOT = path.resolve(__dirname, "..", "..", "..");
const MANIFEST_PATH = path.join(SHELL_ROOT, "UPSTREAM_MIRROR.json");
const OVERLAY_PATH = path.join(__dirname, "upstream-overlay.mjs");
const MOBILE_SECURITY_PATH = path.join(SHELL_ROOT, "scripts", "mobile-source-security.mjs");
const OVERLAY_URL = pathToFileURL(OVERLAY_PATH).href;

let overlayPromise = null;
let cachedInnerTransformer = null;

async function loadOverlay() {
  if (!overlayPromise) {
    overlayPromise = import(OVERLAY_URL).then((mod) => mod.createMobileOverlay(SHELL_ROOT));
  }
  return overlayPromise;
}

function getInnerTransformer(config) {
  if (cachedInnerTransformer) return cachedInnerTransformer;
  const innerPath =
    config?.commonswarmInnerTransformerPath ??
    path.join(path.dirname(require.resolve("uniwind/metro")), "transformer.cjs");
  cachedInnerTransformer = require(innerPath);
  return cachedInnerTransformer;
}

exports.transform = async function transform(config, projectRoot, filePath, data, options) {
  let nextData = data;
  if (/\.[cm]?[jt]sx?$/.test(filePath) && !filePath.includes(`${path.sep}node_modules${path.sep}`)) {
    const absPath = path.resolve(projectRoot, filePath);
    const overlay = await loadOverlay();
    const result = overlay.transformMobileSource(data.toString("utf8"), absPath);
    if (result.changed) {
      nextData = Buffer.from(result.code, "utf8");
    }
  }
  return getInnerTransformer(config).transform(config, projectRoot, filePath, nextData, options);
};

exports.getCacheKey = function getCacheKey() {
  const innerPath = path.join(path.dirname(require.resolve("uniwind/metro")), "transformer.cjs");
  const inner = require(innerPath);
  const baseKey = typeof inner.getCacheKey === "function" ? inner.getCacheKey() : "uniwind";
  const overlaySalt = crypto
    .createHash("sha256")
    .update(fs.readFileSync(MANIFEST_PATH))
    .update(fs.readFileSync(OVERLAY_PATH))
    .update(fs.readFileSync(MOBILE_SECURITY_PATH))
    .digest("hex")
    .slice(0, 12);
  return `${baseKey}-commonswarm-mobile-overlay-${overlaySalt}`;
};
