/**
 * Shared brand-rewrite engine for the upstream mirror pipeline.
 *
 * Applies per-file fail-closed literal rewrites (`brandRewrites` in UPSTREAM_MIRROR.json)
 * followed by ordered global pattern rules (`brandRewriteRules` in UPSTREAM_MIRROR.json).
 * Both `scripts/build-upstream-orchestration.mjs` and `apps/web/vite/upstream-overlay.ts`
 * run through this module so generated runtime files and Vite-transformed mirrors stay in
 * exact lockstep while `check-trademark-hygiene.mjs` and `check-built-output.mjs` remain
 * strict and fail-closed.
 */

const VALID_REGEX_FLAGS = /^[dgimsuvy]*$/;
const VALID_SCOPES = new Set(["all", "generated", "vite", "stock"]);

/**
 * Validate and compile `brandRewriteRules` from `UPSTREAM_MIRROR.json`.
 *
 * @param {ReadonlyArray<{ pattern: string; flags?: string; to: string; scope?: string }> | undefined} rawRules
 * @param {"generated" | "vite" | "stock"} [targetScope]
 * @returns {ReadonlyArray<{ re: RegExp; to: string; pattern: string; scope: string }>}
 */
export function compileBrandRewriteRules(rawRules, targetScope = "generated") {
  if (rawRules === undefined) return Object.freeze([]);
  if (!Array.isArray(rawRules)) {
    throw new Error("UPSTREAM_MIRROR.json: brandRewriteRules must be an array.");
  }
  const compiled = [];
  for (let i = 0; i < rawRules.length; i += 1) {
    const entry = rawRules[i];
    if (!entry || typeof entry !== "object" || typeof entry.pattern !== "string" || entry.pattern.length === 0) {
      throw new Error(`UPSTREAM_MIRROR.json: brandRewriteRules[${i}] requires a non-empty string pattern.`);
    }
    if (typeof entry.to !== "string") {
      throw new Error(`UPSTREAM_MIRROR.json: brandRewriteRules[${i}] requires a string replacement ("to").`);
    }
    const rawFlags = entry.flags === undefined ? "g" : String(entry.flags);
    if (!VALID_REGEX_FLAGS.test(rawFlags)) {
      throw new Error(`UPSTREAM_MIRROR.json: brandRewriteRules[${i}] has invalid RegExp flags: ${JSON.stringify(rawFlags)}`);
    }
    const flags = rawFlags.includes("g") ? rawFlags : `${rawFlags}g`;
    const scope = entry.scope === undefined ? "all" : String(entry.scope);
    if (!VALID_SCOPES.has(scope)) {
      throw new Error(`UPSTREAM_MIRROR.json: brandRewriteRules[${i}] has invalid scope: ${JSON.stringify(scope)}`);
    }
    if (scope !== "all" && scope !== targetScope) continue;
    compiled.push(Object.freeze({ re: new RegExp(entry.pattern, flags), to: entry.to, pattern: entry.pattern, scope }));
  }
  return Object.freeze(compiled);
}

/**
 * Apply fail-closed per-file rewrites (literal `from` or regex `pattern`) first,
 * then global pattern rules.
 *
 * @param {string} text
 * @param {string} fileLabel
 * @param {{
 *   fileRewrites?: ReadonlyArray<{ from?: string; pattern?: string; flags?: string; to: string }>;
 *   patternRules?: ReadonlyArray<{ re: RegExp; to: string }>;
 * }} options
 * @returns {{ code: string; changed: boolean }}
 */
export function applyBrandRewrites(text, fileLabel, options = {}) {
  let out = text;
  for (const entry of options.fileRewrites ?? []) {
    if (typeof entry.from === "string") {
      if (!out.includes(entry.from)) {
        throw new Error(`Stale brand rewrite for ${fileLabel}: ${JSON.stringify(entry.from)} not found.`);
      }
      out = out.replaceAll(entry.from, entry.to);
    } else if (typeof entry.pattern === "string" && entry.pattern.length > 0) {
      const rawFlags = entry.flags === undefined ? "g" : String(entry.flags);
      if (!VALID_REGEX_FLAGS.test(rawFlags)) {
        throw new Error(`Invalid RegExp flags in brand rewrite for ${fileLabel}: ${JSON.stringify(rawFlags)}`);
      }
      const flags = rawFlags.includes("g") ? rawFlags : `${rawFlags}g`;
      const re = new RegExp(entry.pattern, flags);
      if (!re.test(out)) {
        throw new Error(`Stale brand rewrite for ${fileLabel}: pattern ${JSON.stringify(entry.pattern)} did not match.`);
      }
      re.lastIndex = 0;
      out = out.replace(re, entry.to);
    } else {
      throw new Error(`Invalid brand rewrite entry for ${fileLabel}: requires "from" or "pattern".`);
    }
  }
  for (const rule of options.patternRules ?? []) {
    out = out.replace(rule.re, rule.to);
  }
  return { code: out, changed: out !== text };
}
