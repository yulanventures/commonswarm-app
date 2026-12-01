import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  SHELL_OPEN_SOURCE_ATTRIBUTION,
  formatGraphemeMonogram,
  getOwnValue,
  hasOwnKey,
  isBlankWhitespace,
  splitGraphemes,
  truncateMiddleGraphemes,
} from "../packages/contracts/src/index.ts";
import { CloudTransportAdapter } from "../packages/cloud-transport/src/cloud-adapter.ts";

const SHELL_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("formatGraphemeMonogram preserves multi-codepoint emoji and Indic/Khmer conjunct clusters", () => {
  assert.equal(formatGraphemeMonogram("CommonSwarm Core"), "CC");
  assert.equal(formatGraphemeMonogram("acme-ops"), "AO");
  assert.equal(formatGraphemeMonogram("Alpha"), "AL");
  assert.equal(formatGraphemeMonogram("   "), "?");

  // Flag emoji is 2 regional indicator code points forming 1 grapheme cluster.
  const flagMono = formatGraphemeMonogram("🇺🇸 Launch");
  assert.equal(splitGraphemes(flagMono).length, 2);
  assert.equal(flagMono, "🇺🇸L");

  // Devanagari conjunct 'क्ष' (क + ् + ष) stays intact as 1 grapheme cluster.
  const indic = "क्षेत्र";
  const indicMono = formatGraphemeMonogram(indic, 1);
  assert.equal(indicMono, splitGraphemes(indic)[0]);

  // Khmer conjunct cluster stays intact without splitting combining marks.
  const khmer = "ខ្មែរ";
  const khmerMono = formatGraphemeMonogram(khmer, 1);
  assert.equal(khmerMono, splitGraphemes(khmer)[0]);
});

test("truncateMiddleGraphemes preserves head/extension and never splits surrogate pairs or clusters", () => {
  assert.equal(truncateMiddleGraphemes("short.txt", 20), "short.txt");

  const longFile = "quarterly-financial-review-🇺🇸🇺🇸🇺🇸🇺🇸-final-approved-2026.pdf";
  const truncated = truncateMiddleGraphemes(longFile, 24);
  assert.equal(splitGraphemes(truncated).length, 24);
  assert.ok(truncated.includes("…"));
  assert.ok(truncated.endsWith(".pdf"));
  // Verify valid UTF-16 (no lone surrogates).
  assert.equal(/[\uD800-\uDFFF]/.test(truncated.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, "")), false);
});

test("isBlankWhitespace rejects ASCII and invisible Unicode whitespace-only submissions", () => {
  assert.equal(isBlankWhitespace(""), true);
  assert.equal(isBlankWhitespace("   \t\n\r  "), true);
  assert.equal(isBlankWhitespace("\u00A0\u200B\u200C\u200D\uFEFF\u2060"), true);
  assert.equal(isBlankWhitespace(" hi "), false);
  assert.equal(isBlankWhitespace("\u200B.\u200B"), false);
});

test("hasOwnKey and getOwnValue ignore Object.prototype keys like constructor and __proto__", () => {
  const table: Readonly<Record<string, number>> = Object.freeze({ alpha: 1 });
  assert.equal(hasOwnKey(table, "alpha"), true);
  assert.equal(getOwnValue(table, "alpha"), 1);

  for (const dangerous of ["constructor", "__proto__", "toString", "valueOf", "hasOwnProperty"]) {
    assert.equal(hasOwnKey(table, dangerous), false);
    assert.equal(getOwnValue(table, dangerous), undefined);
  }
});

test("CloudTransportAdapter.read does not treat Object.prototype keys as PostgREST swarm_read views", async () => {
  const seenUrls: string[] = [];
  const syntheticAnonJwt = [
    Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
    Buffer.from(JSON.stringify({ role: "anon", iss: "commonswarm-test" })).toString("base64url"),
    "synthetic-sig",
  ].join(".");
  const adapter = new CloudTransportAdapter({
    config: {
      apiUrl: "https://api.commonswarm.com",
      anonKey: syntheticAnonJwt,
    },
    getAccessToken: async () => "user-access-token",
    fetcher: (async (input: RequestInfo | URL) => {
      seenUrls.push(String(input));
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch,
  });

  const pinned = {
    loginId: "login-1",
    userId: "user-1",
    workspaceId: "00000000-0000-4000-8000-000000000001",
    generation: 1,
    isCurrent: () => true,
  };

  await adapter.read(pinned, {
    resource: "constructor" as unknown as "channels",
    workspaceId: pinned.workspaceId,
  });
  assert.equal(seenUrls.length, 1);
  assert.equal(seenUrls[0], "https://api.commonswarm.com/functions/v1/read");
});

test("UPSTREAM_PIN.json, THIRD_PARTY_NOTICES.md, and SHELL_OPEN_SOURCE_ATTRIBUTION stay in exact commit lockstep", () => {
  const pin = JSON.parse(readFileSync(resolve(SHELL_ROOT, "UPSTREAM_PIN.json"), "utf8")) as {
    upstreamRepository: string;
    pinnedCommit: string;
    upstreamLicense: string;
  };
  const notices = readFileSync(resolve(SHELL_ROOT, "THIRD_PARTY_NOTICES.md"), "utf8");

  assert.match(pin.pinnedCommit, /^[0-9a-f]{40}$/);
  assert.equal(SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamRepository, pin.upstreamRepository);
  assert.equal(SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamPinnedCommit, pin.pinnedCommit);
  assert.equal(SHELL_OPEN_SOURCE_ATTRIBUTION.upstreamLicense, pin.upstreamLicense);
  assert.ok(SHELL_OPEN_SOURCE_ATTRIBUTION.statement.includes(pin.pinnedCommit));
  assert.ok(notices.includes(pin.pinnedCommit));
});
