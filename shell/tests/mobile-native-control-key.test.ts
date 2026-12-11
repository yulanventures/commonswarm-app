/**
 * Phase 1.5 PR-P1.5-D2 Verification Suite:
 * Production Mobile Native Non-Extractable Keychain/Secure Enclave `NativeKeyHandleProvider`.
 *
 * Closes Astra 6.2 Review #2 P0-4 by proving:
 * 1. Pure-TS SHA-256 tag derivation (`com.commonswarm.controlkey.<sha256(origin|userId|keyId)>`)
 *    and strict ASN.1 DER -> 64-byte IEEE P1363 conversion (`derEcdsaSignatureToP1363`) across
 *    32-byte, 33-byte leading-0x00, short <32-byte, real Node P-256 signatures, and malformed DER.
 * 2. Strict `createNativeControlKeyHandleProvider` validation (65-byte SEC1 0x04 pubkeys,
 *    64-byte P1363 signatures, scoped tag matching, graceful null loader in non-native runtimes).
 * 3. End-to-end production enrollment, cold relaunch across process termination (same keyId &
 *    same native handle signing fresh commands verified by real Host Broker), key rotation cleanup,
 *    and sign-out erasure of BOTH SecureStore and native Keychain handle.
 * 4. Fail-closed production refusal (`SessionClientError("crypto_unavailable")`) whenever the
 *    native module is absent or legacy JWK records exist — ZERO fallback to extractable JWK export.
 * 5. Static audit: local Expo native module structure (iOS Swift + podspec, Android Kotlin + Gradle,
 *    expo-module.config.json), production adapter wiring, zero `node:*` / `Buffer` / `AsyncStorage`
 *    in `shell/apps/mobile/src/` and `shell/apps/mobile/modules/`, and trademark hygiene.
 */
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as nodeCryptoSign } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";
import { verifyOwnerCommandSignature } from "../../src/host/broker/crypto.ts";
import type {
  EnvironmentCapabilities,
  EnvironmentTransportPort,
  GoTrueAuthPort,
  ShellSessionTokens,
  SubscriptionHandle,
} from "../packages/contracts/src/index.ts";
import {
  SessionClientError,
  buildOwnerCommandPreimage,
  createWebCryptoOwnerControlKeySigner,
  encodeBase64Url,
  revokeClientControlKey,
  signOwnerCommandEnvelope,
} from "../packages/session-client/src/index.ts";
import {
  COMMONSWARM_CONTROL_KEY_MODULE_NAME,
  CONTROL_KEY_TAG_PREFIX,
  CRYPTO_UNAVAILABLE_ERROR_CODE,
  MOBILE_CRYPTO_UNAVAILABLE_CODE,
  MOBILE_UNIVERSAL_LINK_ORIGIN,
  MobileHost,
  SecureStoreControlKeyStore,
  createExpoProductionMobileHost,
  createExpoSecureStorePort,
  createMobileSessionCryptoProvider,
  createNativeControlKeyHandleProvider,
  createNativeKeyHandleCryptoKey,
  derEcdsaSignatureToP1363,
  deriveControlKeyTag,
  enrollMobileOwnerControlKey,
  getNativeKeyHandleRef,
  isMobileCryptoUnavailableError,
  isValidControlKeyTag,
  loadOptionalCommonSwarmControlKeyModule,
  sha256BytesSync,
  type CommonSwarmControlKeyNativeModule,
  type ExpoSecureStoreModuleLike,
  type ExpoWebBrowserModuleLike,
} from "../apps/mobile/src/index.ts";
import { checkShellTrademarkHygiene } from "../scripts/check-trademark-hygiene.mjs";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const MOBILE_ROOT = join(SHELL_ROOT, "apps/mobile");
const MOBILE_SRC_DIR = join(MOBILE_ROOT, "src");
const MOBILE_MODULES_DIR = join(MOBILE_ROOT, "modules");
const NATIVE_MOD_DIR = join(MOBILE_MODULES_DIR, "commonswarm-control-key");

const API_URL = "https://api.commonswarm.com";
const ORIGIN = "https://api.commonswarm.com";
const USER_OWNER = "10000000-0000-4000-8000-000000000011";
const DEVICE_ID = "30000000-0000-4000-8000-000000000011";
const BINDING_ID = "40000000-0000-4000-8000-000000000011";

function fakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

function encodeDerInt(bytes: Uint8Array): Uint8Array {
  return Uint8Array.from([0x02, bytes.byteLength, ...bytes]);
}

function encodeDerSeq(rDer: Uint8Array, sDer: Uint8Array): Uint8Array {
  return Uint8Array.from([0x30, rDer.byteLength + sDer.byteLength, ...rDer, ...sDer]);
}

function createPersistentSecureStoreBacking() {
  const entries = new Map<string, string>();
  let deleteAsyncCalls = 0;
  const moduleLike: ExpoSecureStoreModuleLike = {
    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY: 2,
    async isAvailableAsync() {
      return true;
    },
    getItem(key) {
      return entries.has(key) ? entries.get(key)! : null;
    },
    setItem(key, value) {
      entries.set(key, value);
    },
    async deleteItemAsync(key) {
      await Promise.resolve();
      entries.delete(key);
      deleteAsyncCalls += 1;
    },
  };
  return {
    entries,
    moduleLike,
    getDeleteAsyncCalls: () => deleteAsyncCalls,
  };
}

/**
 * Deterministic native Keychain / Secure Enclave double backed by real ECDSA P-256 keys.
 * Private keys stay strictly inside `keychainStorage` (never exported to JS), and signing
 * produces real ASN.1 DER signatures converted through `derEcdsaSignatureToP1363`.
 */
function createPersistentKeychainNativeModuleDouble(options: { readonly backedByHardware?: boolean } = {}) {
  const backedByHardware = options.backedByHardware ?? true;
  const keychainStorage = new Map<
    string,
    {
      readonly privateKeyObj: ReturnType<typeof generateKeyPairSync>["privateKey"];
      readonly publicKeySec1Base64Url: string;
    }
  >();
  const generateCalls: string[] = [];
  const getCalls: string[] = [];
  const signCalls: Array<{ readonly tag: string; readonly preimageBytesLength: number }> = [];
  const deleteCalls: string[] = [];

  const nativeModule: CommonSwarmControlKeyNativeModule = {
    async generateNonExtractableP256Key(tag: string) {
      generateCalls.push(tag);
      const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const spkiDer = publicKey.export({ format: "der", type: "spki" });
      // For P-256 SubjectPublicKeyInfo, the trailing 65 bytes are exact uncompressed SEC1 (0x04 || X || Y).
      const sec1 = new Uint8Array(spkiDer.subarray(spkiDer.byteLength - 65));
      assert.equal(sec1.byteLength, 65);
      assert.equal(sec1[0], 0x04);
      const publicKeySec1Base64Url = encodeBase64Url(sec1);
      keychainStorage.set(tag, { privateKeyObj: privateKey, publicKeySec1Base64Url });
      return {
        keyHandleRef: tag,
        publicKeyP256: publicKeySec1Base64Url,
        backedByHardware,
      };
    },
    async getNonExtractableP256Key(tag: string) {
      getCalls.push(tag);
      const entry = keychainStorage.get(tag);
      if (!entry) return null;
      return {
        keyHandleRef: tag,
        publicKeyP256: entry.publicKeySec1Base64Url,
        backedByHardware,
      };
    },
    async signP256(tag: string, preimageBase64: string) {
      const entry = keychainStorage.get(tag);
      if (!entry) {
        throw new Error(`Keychain handle missing: ${tag}`);
      }
      const preimage = Buffer.from(preimageBase64, "base64");
      signCalls.push({ tag, preimageBytesLength: preimage.byteLength });
      const derSig = new Uint8Array(
        nodeCryptoSign("sha256", preimage, { key: entry.privateKeyObj, dsaEncoding: "der" }),
      );
      const p1363 = derEcdsaSignatureToP1363(derSig);
      return encodeBase64Url(p1363);
    },
    async deleteKey(tag: string) {
      deleteCalls.push(tag);
      return keychainStorage.delete(tag);
    },
  };

  return {
    nativeModule,
    keychainStorage,
    generateCalls,
    getCalls,
    signCalls,
    deleteCalls,
  };
}

function createMinimalGoTrue(): GoTrueAuthPort {
  let seq = 0;
  return {
    buildPkceAuthorizeUrl({ provider, redirectTo, codeChallenge, state }) {
      const u = new URL("/auth/v1/authorize", API_URL);
      u.searchParams.set("provider", provider);
      u.searchParams.set("redirect_to", redirectTo);
      u.searchParams.set("code_challenge", codeChallenge);
      u.searchParams.set("code_challenge_method", "S256");
      u.searchParams.set("state", state);
      return u.toString();
    },
    async exchangePkceCode() {
      seq += 1;
      const tokens: ShellSessionTokens = {
        accessToken: fakeJwt({ sub: USER_OWNER, session_id: `nat-sess-${seq}` }),
        refreshToken: `nat-refresh-${seq}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_OWNER, email: "owner@example.test", displayName: "The Owner" },
      };
      return tokens;
    },
    async verifyUser() {
      return { id: USER_OWNER, email: "owner@example.test", displayName: "The Owner" };
    },
    async refreshSession(refreshToken) {
      return {
        accessToken: fakeJwt({ sub: USER_OWNER, session_id: "nat-refreshed" }),
        refreshToken: `${refreshToken}-next`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: USER_OWNER, email: "owner@example.test", displayName: "The Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };
}

function createMinimalTransport(): EnvironmentTransportPort {
  return {
    getCapabilities(): EnvironmentCapabilities {
      return {
        supportsCloudWorkspaces: true,
        supportsRealtimeSignals: true,
        supportsLocalWorktrees: false,
        supportsInlineDiffs: false,
        supportsTerminal: false,
        supportsAcpProviders: false,
      };
    },
    async connect() {},
    async disconnect() {},
    async read<T = Record<string, unknown>>(): Promise<T> {
      return { items: [] } as T;
    },
    async command<T = Record<string, unknown>>(): Promise<T> {
      return { status: "committed" } as T;
    },
    async subscribeWorkspaceSignals(): Promise<SubscriptionHandle> {
      return { unsubscribe() {} };
    },
  };
}

function createAutoOAuthWebBrowser(): ExpoWebBrowserModuleLike {
  return {
    async openAuthSessionAsync(url, redirectUrl) {
      const state = new URL(url).searchParams.get("state")!;
      return {
        type: "success",
        url: `${redirectUrl}?code=owner-native-code&state=${encodeURIComponent(state)}`,
      };
    },
  };
}

/* ---------------- 1. Pure-TS SHA-256 & Scoped Tag Derivation ---------------- */

test("sha256BytesSync and deriveControlKeyTag match NIST/Node SHA-256 and enforce deterministic scoping", () => {
  const inputs = [
    "",
    "a",
    "abc",
    "x".repeat(55),
    "x".repeat(56),
    "x".repeat(63),
    "x".repeat(64),
    "y".repeat(128),
    "https://api.commonswarm.com|user-1|key-1-✓-🔐",
  ];
  for (const input of inputs) {
    const actual = Buffer.from(sha256BytesSync(new TextEncoder().encode(input))).toString("hex");
    const expected = createHash("sha256").update(input, "utf8").digest("hex");
    assert.equal(actual, expected, `SHA-256 mismatch for length ${input.length}`);
  }

  const tag1 = deriveControlKeyTag({ origin: "https://API.COMMONSWARM.COM/extra/path", userId: USER_OWNER }, "key-a");
  const tag2 = deriveControlKeyTag({ origin: ORIGIN, userId: USER_OWNER }, "key-a");
  const tagOtherKey = deriveControlKeyTag({ origin: ORIGIN, userId: USER_OWNER }, "key-b");
  const tagOtherUser = deriveControlKeyTag({ origin: ORIGIN, userId: "10000000-0000-4000-8000-000000000099" }, "key-a");

  assert.equal(tag1, tag2, "origin normalization must produce identical deterministic tag");
  assert.ok(tag1.startsWith(CONTROL_KEY_TAG_PREFIX));
  assert.equal(isValidControlKeyTag(tag1), true);
  assert.notEqual(tag1, tagOtherKey);
  assert.notEqual(tag1, tagOtherUser);

  const expectedHash = createHash("sha256").update(`${ORIGIN}|${USER_OWNER}|key-a`, "utf8").digest("hex");
  assert.equal(tag1, `com.commonswarm.controlkey.${expectedHash}`);

  assert.equal(isValidControlKeyTag("com.commonswarm.controlkey.short"), false);
  assert.equal(isValidControlKeyTag("com.other.controlkey." + "a".repeat(64)), false);
  assert.equal(isValidControlKeyTag("com.commonswarm.controlkey." + "A".repeat(64)), false);
});

/* ---------------- 2. Strict ASN.1 DER -> IEEE P1363 Conversion ---------------- */

test("derEcdsaSignatureToP1363 handles 32-byte, 33-byte leading-0x00, short <32-byte, and real P-256 DER signatures, and fails closed on malformed DER", async () => {
  // 1. Normal 32-byte r and 32-byte s (MSB < 0x80).
  const r32 = new Uint8Array(32).fill(0x11);
  r32[0] = 0x7f;
  const s32 = new Uint8Array(32).fill(0x22);
  s32[0] = 0x44;
  const p1363Normal = derEcdsaSignatureToP1363(encodeDerSeq(encodeDerInt(r32), encodeDerInt(s32)));
  assert.equal(p1363Normal.byteLength, 64);
  assert.deepEqual(p1363Normal.subarray(0, 32), r32);
  assert.deepEqual(p1363Normal.subarray(32, 64), s32);

  // 2. 33-byte leading-0x00 positive integers (MSB >= 0x80) for both r and s.
  const rHigh = new Uint8Array(32).fill(0x33);
  rHigh[0] = 0x80;
  const sHigh = new Uint8Array(32).fill(0x55);
  sHigh[0] = 0xfe;
  const der33 = encodeDerSeq(
    encodeDerInt(Uint8Array.from([0x00, ...rHigh])),
    encodeDerInt(Uint8Array.from([0x00, ...sHigh])),
  );
  const p1363High = derEcdsaSignatureToP1363(der33);
  assert.deepEqual(p1363High.subarray(0, 32), rHigh);
  assert.deepEqual(p1363High.subarray(32, 64), sHigh);

  // 3. Short <32-byte scalars (1-byte r, 31-byte high-bit s with 0x00 prefix -> left-zero-padded).
  const rShort = Uint8Array.from([0x07]);
  const s31High = new Uint8Array(31).fill(0x99);
  s31High[0] = 0xa5;
  const derShort = encodeDerSeq(encodeDerInt(rShort), encodeDerInt(Uint8Array.from([0x00, ...s31High])));
  const p1363Short = derEcdsaSignatureToP1363(derShort);
  const expectedRShort = new Uint8Array(32);
  expectedRShort[31] = 0x07;
  const expectedSShort = new Uint8Array(32);
  expectedSShort.set(s31High, 1);
  assert.deepEqual(p1363Short.subarray(0, 32), expectedRShort);
  assert.deepEqual(p1363Short.subarray(32, 64), expectedSShort);

  // 4. Real Node ECDSA P-256 DER signatures across 64 randomized messages (hits 32-byte, 33-byte, and <32-byte scalars).
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubB64Url = encodeBase64Url(new Uint8Array(spki.subarray(spki.byteLength - 65)));
  let saw33ByteInt = false;
  let saw32OrShorterInt = false;
  for (let i = 0; i < 64; i += 1) {
    const payload = Buffer.from(`commonswarm-der-test-msg-${i}`, "utf8");
    const der = new Uint8Array(nodeCryptoSign("sha256", payload, { key: privateKey, dsaEncoding: "der" }));
    const rLen = der[3]!;
    if (rLen === 33) saw33ByteInt = true;
    if (rLen <= 32) saw32OrShorterInt = true;

    const p1363 = derEcdsaSignatureToP1363(der);
    const directP1363 = new Uint8Array(
      nodeCryptoSign("sha256", payload, { key: privateKey, dsaEncoding: "ieee-p1363" }),
    );
    assert.equal(p1363.byteLength, 64);
    assert.equal(directP1363.byteLength, 64);
    // Verify via real Host Broker verification by signing a real envelope preimage!
    const env = {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: "60000000-0000-4000-8000-000000000011",
      client_seq: i + 1,
      command_id: `70000000-0000-4000-8000-${String(i + 1).padStart(12, "0")}`,
      command_kind: "turn.start" as const,
      issued_at_ms: 1_760_000_000_000 + i,
      expires_at_ms: 1_760_000_060_000 + i,
      canonical_payload_utf8: JSON.stringify({ text: `msg-${i}` }),
    };
    const { preimage } = await buildOwnerCommandPreimage(env);
    const envDer = new Uint8Array(
      nodeCryptoSign("sha256", Buffer.from(preimage, "utf8"), { key: privateKey, dsaEncoding: "der" }),
    );
    const envP1363 = derEcdsaSignatureToP1363(envDer);
    const check = verifyOwnerCommandSignature(
      { ...env, signature: encodeBase64Url(envP1363) },
      { algorithm: "ecdsa-p256", publicKey: pubB64Url },
    );
    assert.equal(check.ok, true, `real Host Broker must accept converted P1363 signature #${i}`);
  }
  assert.equal(saw33ByteInt, true, "real signatures should exercise 33-byte leading-0x00 DER integers");
  assert.equal(saw32OrShorterInt, true, "real signatures should exercise <=32-byte DER integers");

  // 5. Malformed DER inputs MUST fail closed with invalid_crypto_key.
  const validDer = encodeDerSeq(encodeDerInt(r32), encodeDerInt(s32));
  const orderN = new Uint8Array([
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
  ]);
  const malformedCases: Array<[string, Uint8Array]> = [
    ["empty", new Uint8Array(0)],
    ["truncated header", new Uint8Array([0x30, 0x06, 0x02, 0x01])],
    ["wrong outer tag", Uint8Array.from([0x31, ...validDer.subarray(1)])],
    ["trailing byte outside sequence", Uint8Array.from([...validDer, 0x00])],
    ["trailing byte inside sequence", Uint8Array.from([0x30, validDer[1]! + 1, ...validDer.subarray(2), 0x00])],
    ["indefinite sequence length", Uint8Array.from([0x30, 0x80, ...validDer.subarray(2)])],
    ["non-minimal long-form length", Uint8Array.from([0x30, 0x81, validDer[1]!, ...validDer.subarray(2)])],
    ["wrong integer tag for r", encodeDerSeq(Uint8Array.from([0x04, 0x01, 0x01]), encodeDerInt(s32))],
    ["negative r (high bit set without 0x00)", encodeDerSeq(encodeDerInt(rHigh), encodeDerInt(s32))],
    ["non-minimal leading 0x00 before <0x80", encodeDerSeq(encodeDerInt(Uint8Array.from([0x00, 0x7f])), encodeDerInt(s32))],
    ["double leading 0x00", encodeDerSeq(encodeDerInt(Uint8Array.from([0x00, 0x00, 0x80])), encodeDerInt(s32))],
    ["zero scalar r", encodeDerSeq(encodeDerInt(Uint8Array.from([0x00])), encodeDerInt(s32))],
    ["zero scalar s", encodeDerSeq(encodeDerInt(r32), encodeDerInt(Uint8Array.from([0x00])))],
    ["33-byte magnitude exceeding P-256", encodeDerSeq(encodeDerInt(new Uint8Array(33).fill(0x01)), encodeDerInt(s32))],
    ["scalar equal to P-256 order n", encodeDerSeq(encodeDerInt(Uint8Array.from([0x00, ...orderN])), encodeDerInt(s32))],
  ];

  for (const [label, badDer] of malformedCases) {
    assert.throws(
      () => derEcdsaSignatureToP1363(badDer),
      (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
      `expected malformed DER rejected (${label})`,
    );
  }
});

/* ---------------- 3. Native Bridge Validation & Graceful Optional Loader ---------------- */

test("loadOptionalCommonSwarmControlKeyModule returns null cleanly in Node and createNativeControlKeyHandleProvider rejects malformed native outputs", async () => {
  // Graceful null without crashing when native module is absent in Node/Vitest.
  assert.equal(loadOptionalCommonSwarmControlKeyModule(), null);
  assert.equal(loadOptionalCommonSwarmControlKeyModule(() => null), null);
  assert.equal(
    loadOptionalCommonSwarmControlKeyModule(() => {
      throw new Error("no native binary");
    }),
    null,
  );

  // Detects module supplied via loader or globalThis.expo.modules.
  const double = createPersistentKeychainNativeModuleDouble();
  assert.equal(
    loadOptionalCommonSwarmControlKeyModule((name) =>
      name === COMMONSWARM_CONTROL_KEY_MODULE_NAME ? double.nativeModule : null,
    ),
    double.nativeModule,
  );

  const scope = { origin: ORIGIN, userId: USER_OWNER };
  const keyId = "60000000-0000-4000-8000-000000000022";
  const expectedTag = deriveControlKeyTag(scope, keyId);

  // Malformed public key (compressed 33-byte key instead of 65-byte uncompressed 0x04 SEC1) fails closed.
  const badPubProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key(tag) {
      return {
        keyHandleRef: tag,
        publicKeyP256: encodeBase64Url(Uint8Array.from([0x02, ...new Uint8Array(32).fill(1)])),
        backedByHardware: true,
      };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return encodeBase64Url(new Uint8Array(64).fill(1));
    },
    async deleteKey() {},
  });
  await assert.rejects(
    () => badPubProvider.generateNonExtractableP256Key(scope, keyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );

  // Malformed keyHandleRef returned by native module fails closed.
  const badRefProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key() {
      return {
        keyHandleRef: "com.commonswarm.controlkey." + "0".repeat(64),
        publicKeyP256: encodeBase64Url(Uint8Array.from([0x04, ...new Uint8Array(64).fill(1)])),
        backedByHardware: true,
      };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return encodeBase64Url(new Uint8Array(64).fill(1));
    },
    async deleteKey() {},
  });
  await assert.rejects(
    () => badRefProvider.generateNonExtractableP256Key(scope, keyId),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );

  // Malformed signature (wrong length / all-zero scalar) fails closed.
  const badSigProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key(tag) {
      return {
        keyHandleRef: tag,
        publicKeyP256: encodeBase64Url(Uint8Array.from([0x04, ...new Uint8Array(64).fill(2)])),
        backedByHardware: true,
      };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return encodeBase64Url(new Uint8Array(70).fill(3));
    },
    async deleteKey() {},
  });
  await assert.rejects(
    () => badSigProvider.signP256(expectedTag, new Uint8Array([1, 2, 3])),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );

  const zeroSigProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key(tag) {
      return {
        keyHandleRef: tag,
        publicKeyP256: encodeBase64Url(Uint8Array.from([0x04, ...new Uint8Array(64).fill(2)])),
        backedByHardware: true,
      };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return encodeBase64Url(new Uint8Array(64));
    },
    async deleteKey() {},
  });
  await assert.rejects(
    () => zeroSigProvider.signP256(expectedTag, new Uint8Array([1, 2, 3])),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );

  // Cross-scope getNonExtractableP256Key returns null; cross-scope deleteKey fails closed.
  const validProvider = createNativeControlKeyHandleProvider(double.nativeModule);
  const gen = await validProvider.generateNonExtractableP256Key(scope, keyId);
  assert.equal(gen.keyHandleRef, expectedTag);
  const wrongScope = { origin: ORIGIN, userId: "10000000-0000-4000-8000-000000000099" };
  assert.equal(await validProvider.getNonExtractableP256Key(wrongScope, keyId, gen.keyHandleRef), null);
  await assert.rejects(
    () => validProvider.deleteKey(wrongScope, keyId, gen.keyHandleRef),
    (err: unknown) => err instanceof SessionClientError && err.code === "invalid_crypto_key",
  );
});

/* ---------------- 4. End-to-End Production Enrollment, Cold Relaunch, Key Rotation & Sign-Out Erasure ---------------- */

test("Production mobile host enrolls non-extractable native Keychain handle (zero JWK persisted), signs with SAME handle after full cold relaunch, rotates cleanly, and wipes Keychain on sign-out", async (t) => {
  const secureBacking = createPersistentSecureStoreBacking();
  const keychain = createPersistentKeychainNativeModuleDouble({ backedByHardware: true });
  const constants = { expoConfig: { extra: { apiUrl: API_URL, mcpOrigin: "https://mcp.commonswarm.com" } } };
  const env = { EXPO_PUBLIC_SUPABASE_ANON_KEY: ANON_KEY };
  const scope = { origin: ORIGIN, userId: USER_OWNER };

  // --- Process 1: Boot production MobileHost, sign in, enroll native handle, and sign command #1 ---
  const host1 = createExpoProductionMobileHost(
    {
      constants,
      env,
      secureStore: secureBacking.moduleLike,
      webBrowser: createAutoOAuthWebBrowser(),
      nativeControlKeyModule: keychain.nativeModule,
    },
    {
      goTrue: createMinimalGoTrue(),
      transport: createMinimalTransport(),
      enableStatusBeacons: false,
    },
  );

  assert.equal(host1.controlKeys.isNativeKeyHandleRequired(), true);
  assert.equal(host1.controlKeys.getNativeKeyHandleProvider()?.providerName, COMMONSWARM_CONTROL_KEY_MODULE_NAME);

  await host1.initialize();
  const signInRes = await host1.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  assert.equal(signInRes.status, "signed_in");

  const enrolled = await host1.controlKeys.enrollControlKey(scope, { label: "Owner iPhone SE" });
  assert.equal(enrolled.privateKey.extractable, false, "runtime CryptoKey handle must be non-extractable");
  const expectedTag = deriveControlKeyTag(scope, enrolled.metadata.keyId);
  assert.equal(getNativeKeyHandleRef(enrolled.privateKey), expectedTag);
  assert.equal(keychain.generateCalls.length, 1);
  assert.equal(keychain.keychainStorage.size, 1);

  // Verify ZERO private JWK bytes were persisted anywhere in SecureStore (ONLY opaque privateKeyRef!).
  assert.ok(secureBacking.entries.size > 0);
  let sawPrivateKeyRef = false;
  for (const rawValue of secureBacking.entries.values()) {
    assert.equal(rawValue.includes("privateKeyJwk"), false, "SecureStore MUST NOT contain privateKeyJwk");
    assert.equal(rawValue.includes('"d":'), false, "SecureStore MUST NOT contain raw JWK private scalar d");
    if (rawValue.includes(expectedTag)) {
      sawPrivateKeyRef = true;
    }
  }
  assert.equal(sawPrivateKeyRef, true, "SecureStore must persist opaque native privateKeyRef tag");

  // Sign command #1 before process termination -> real Host Broker verifies signature.
  const cmd1 = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: enrolled.metadata.keyId,
      client_seq: await host1.controlKeys.nextClientSeq(scope, DEVICE_ID, enrolled.metadata.keyId),
      command_id: "70000000-0000-4000-8000-000000000001",
      command_kind: "turn.start",
      issued_at_ms: Date.now(),
      expires_at_ms: Date.now() + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "before process termination" }),
    },
    enrolled.signer,
    host1.controlKeys.getCryptoProvider(),
  );
  assert.equal(
    verifyOwnerCommandSignature(cmd1, {
      algorithm: "ecdsa-p256",
      publicKey: enrolled.metadata.publicKeyP256,
    }).ok,
    true,
    "command #1 signed before cold relaunch must verify with real Host Broker",
  );
  assert.equal(keychain.signCalls.length, 1);
  assert.equal(keychain.signCalls[0]!.tag, expectedTag);

  // Simulate full OS process termination (destroy host1 completely; zero in-memory handles survive).
  await host1.destroy();

  // --- Process 2 (COLD RELAUNCH): Completely fresh MobileHost reading ONLY persisted SecureStore + Keychain ---
  const host2 = createExpoProductionMobileHost(
    {
      constants,
      env,
      secureStore: secureBacking.moduleLike,
      webBrowser: createAutoOAuthWebBrowser(),
      nativeControlKeyModule: keychain.nativeModule,
    },
    {
      goTrue: createMinimalGoTrue(),
      transport: createMinimalTransport(),
      enableStatusBeacons: false,
    },
  );
  t.after(() => host2.destroy());

  await host2.initialize();
  assert.equal(host2.accounts.getActiveAccount()?.userId, USER_OWNER, "account restored on cold relaunch");

  const reloaded = await host2.controlKeys.getControlKey(scope);
  assert.ok(reloaded, "native Keychain control key must reload cleanly after cold relaunch");
  assert.equal(reloaded.metadata.keyId, enrolled.metadata.keyId, "cold relaunch must return the EXACT same keyId");
  assert.equal(reloaded.metadata.publicKeyP256, enrolled.metadata.publicKeyP256);
  assert.equal(reloaded.privateKey.extractable, false);
  assert.equal(
    getNativeKeyHandleRef(reloaded.privateKey),
    expectedTag,
    "cold relaunch must reference the EXACT same native Keychain handle",
  );
  assert.equal(keychain.generateCalls.length, 1, "cold relaunch must NOT regenerate a new key");

  // Sign command #2 after cold relaunch using the SAME native Keychain handle!
  const reloadedSigner = createWebCryptoOwnerControlKeySigner(
    reloaded.metadata,
    reloaded.privateKey,
    host2.controlKeys.getCryptoProvider(),
  );
  const seq2 = await host2.controlKeys.nextClientSeq(scope, DEVICE_ID, reloaded.metadata.keyId);
  assert.equal(seq2, 2, "client_seq must remain monotonic across cold relaunch");
  const cmd2 = await signOwnerCommandEnvelope(
    {
      device_id: DEVICE_ID,
      device_generation: 1,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      key_id: reloaded.metadata.keyId,
      client_seq: seq2,
      command_id: "70000000-0000-4000-8000-000000000002",
      command_kind: "turn.start",
      issued_at_ms: Date.now(),
      expires_at_ms: Date.now() + 60_000,
      canonical_payload_utf8: JSON.stringify({ text: "after cold relaunch" }),
    },
    reloadedSigner,
    host2.controlKeys.getCryptoProvider(),
  );
  assert.equal(
    verifyOwnerCommandSignature(cmd2, {
      algorithm: "ecdsa-p256",
      publicKey: enrolled.metadata.publicKeyP256,
    }).ok,
    true,
    "command #2 signed after cold relaunch MUST verify against Process-1 enrolled public key",
  );
  assert.equal(keychain.signCalls.length, 2);
  assert.equal(keychain.signCalls[1]!.tag, expectedTag);

  // --- Key Rotation: enrolling a fresh key deletes superseded Keychain handle cleanly ---
  const rotated = await host2.controlKeys.enrollControlKey(scope, { label: "Owner iPhone SE Rotated" });
  const rotatedTag = deriveControlKeyTag(scope, rotated.metadata.keyId);
  assert.notEqual(rotated.metadata.keyId, enrolled.metadata.keyId);
  assert.equal(keychain.deleteCalls.includes(expectedTag), true, "rotation must delete superseded native Keychain key");
  assert.equal(keychain.keychainStorage.has(expectedTag), false);
  assert.equal(keychain.keychainStorage.has(rotatedTag), true);

  const pinned = host2.accounts.pinContext();
  assert.ok(pinned);
  const revocation = await revokeClientControlKey({
    apiUrl: API_URL,
    anonKey: ANON_KEY,
    pinned,
    expectedWorkspaceId: pinned.workspaceId,
    getAccessToken: async () => "test-access-token",
    controlKeyStore: host2.controlKeys,
    keyId: rotated.metadata.keyId,
    cryptoProvider: host2.controlKeys.getCryptoProvider(),
    fetchFn: async (_url, init) => {
      const body = JSON.parse(String(init?.body));
      assert.equal(body.command.kind, "revoke_owner_control_key");
      assert.equal(body.command.key_id, rotated.metadata.keyId);
      return Response.json({ status: "accepted", ok: true, revoked_at: new Date().toISOString(), control_key_epoch: 2 });
    },
  });
  assert.equal(revocation.clearedLocalKey, true);
  assert.equal(keychain.keychainStorage.has(rotatedTag), false);
  assert.equal(await host2.controlKeys.getControlKey(scope), null);

  const replacement = await host2.controlKeys.enrollControlKey(scope, { label: "Replacement iPhone key" });
  const replacementTag = deriveControlKeyTag(scope, replacement.metadata.keyId);

  // --- Sign-Out Erasure: wipes BOTH SecureStore record AND active native Keychain handle ---
  const deletesBeforeSignOut = secureBacking.getDeleteAsyncCalls();
  await host2.signOut();
  assert.ok(secureBacking.getDeleteAsyncCalls() > deletesBeforeSignOut);
  assert.equal(keychain.deleteCalls.includes(replacementTag), true, "sign-out must invoke deleteKey on native Keychain handle");
  assert.equal(keychain.keychainStorage.size, 0, "native Keychain must have zero keys remaining after sign-out");
  assert.equal(await host2.controlKeys.getControlKey(scope), null);
});

/* ---------------- 5. Fail-Closed Production Refusal (No Extractable JWK Fallback!) ---------------- */

test("Production mobile host FAILS CLOSED with crypto_unavailable when native module is absent and refuses legacy JWK-exported records", async (t) => {
  const secureBacking = createPersistentSecureStoreBacking();
  const constants = { expoConfig: { extra: { apiUrl: API_URL, mcpOrigin: "https://mcp.commonswarm.com" } } };
  const env = { EXPO_PUBLIC_SUPABASE_ANON_KEY: ANON_KEY };
  const scope = { origin: ORIGIN, userId: USER_OWNER };

  // 5a. Production host with native module absent (loader returns null) -> enroll refuses with crypto_unavailable!
  const missingNativeHost = createExpoProductionMobileHost(
    {
      constants,
      env,
      secureStore: secureBacking.moduleLike,
      webBrowser: createAutoOAuthWebBrowser(),
      nativeControlKeyModule: () => null,
    },
    {
      goTrue: createMinimalGoTrue(),
      transport: createMinimalTransport(),
      enableStatusBeacons: false,
    },
  );
  t.after(() => missingNativeHost.destroy());
  await missingNativeHost.initialize();

  await assert.rejects(
    () => enrollMobileOwnerControlKey(missingNativeHost.controlKeys, scope, { label: "Should refuse" }),
    (err: unknown) =>
      err instanceof SessionClientError &&
      isMobileCryptoUnavailableError(err) &&
      (err.code as string) === CRYPTO_UNAVAILABLE_ERROR_CODE &&
      (err.code as string) === MOBILE_CRYPTO_UNAVAILABLE_CODE,
    "missing native module must reject enrollment with SessionClientError('crypto_unavailable')",
  );
  assert.equal(secureBacking.entries.size, 0, "refused enrollment must persist ZERO SecureStore entries");

  // 5b. Production host with explicit `nativeKeyHandleProvider: null` ALSO refuses with crypto_unavailable!
  const nullProviderHost = createExpoProductionMobileHost(
    {
      constants,
      env,
      secureStore: secureBacking.moduleLike,
      webBrowser: createAutoOAuthWebBrowser(),
      nativeControlKeyModule: null,
    },
    {
      nativeKeyHandleProvider: null,
      goTrue: createMinimalGoTrue(),
      transport: createMinimalTransport(),
      enableStatusBeacons: false,
    },
  );
  t.after(() => nullProviderHost.destroy());
  await nullProviderHost.initialize();

  await assert.rejects(
    () => nullProviderHost.controlKeys.enrollControlKey(scope, { label: "Null provider" }),
    (err: unknown) => err instanceof SessionClientError && isMobileCryptoUnavailableError(err),
  );
  assert.equal(secureBacking.entries.size, 0);

  // 5c. putControlKey in requireNativeKeyHandle mode refuses extractable WebCrypto keys AND unverified native handles!
  const extractablePair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", extractablePair.publicKey));
  const fakeMeta = {
    keyId: "60000000-0000-4000-8000-000000000099",
    algorithm: "ecdsa-p256" as const,
    publicKeyP256: encodeBase64Url(rawPub),
    fingerprintSha256: "a".repeat(64),
    sasFingerprint: "aa:aa:aa:aa:aa:aa:aa:aa",
    clientKind: "mobile" as const,
    createdAt: new Date().toISOString(),
  };
  await assert.rejects(
    () =>
      missingNativeHost.controlKeys.putControlKey(scope, {
        metadata: fakeMeta,
        privateKey: extractablePair.privateKey,
        publicKey: extractablePair.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && isMobileCryptoUnavailableError(err),
  );
  await assert.rejects(
    () =>
      missingNativeHost.controlKeys.putControlKey(scope, {
        metadata: fakeMeta,
        privateKey: createNativeKeyHandleCryptoKey(deriveControlKeyTag(scope, fakeMeta.keyId)),
        publicKey: extractablePair.publicKey,
      }),
    (err: unknown) => err instanceof SessionClientError && isMobileCryptoUnavailableError(err),
  );
  assert.equal(secureBacking.entries.size, 0, "failed putControlKey must never write JWK or unverified refs");

  // 5d. Legacy JWK-exported record in SecureStore is REFUSED in production `requireNativeKeyHandle: true` mode!
  const legacyStore = new SecureStoreControlKeyStore({
    secureStore: createExpoSecureStorePort(secureBacking.moduleLike),
    requireNativeKeyHandle: false,
  });
  await legacyStore.verifyAvailability();
  const legacyEnrolled = await enrollMobileOwnerControlKey(legacyStore, scope, { label: "Legacy dev JWK key" });
  assert.ok(legacyEnrolled.metadata.keyId);
  assert.equal(
    [...secureBacking.entries.values()].some((v) => v.includes("privateKeyJwk")),
    true,
    "precondition: legacy non-production store wrote privateKeyJwk",
  );

  const keychain = createPersistentKeychainNativeModuleDouble({ backedByHardware: true });
  const prodHostOverLegacy = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: createExpoSecureStorePort(secureBacking.moduleLike),
    webBrowser: { async openAuthSessionAsync() { return { type: "cancel" }; } },
    goTrue: createMinimalGoTrue(),
    transport: createMinimalTransport(),
    nativeKeyHandleProvider: createNativeControlKeyHandleProvider(keychain.nativeModule),
    requireNativeKeyHandle: true,
  });
  t.after(() => prodHostOverLegacy.destroy());
  await prodHostOverLegacy.initialize();

  assert.equal(
    await prodHostOverLegacy.controlKeys.getControlKey(scope),
    null,
    "production requireNativeKeyHandle mode MUST refuse legacy JWK-exported SecureStore records",
  );

  // Re-enrolling under production mode replaces the legacy JWK entry cleanly with a native handle!
  const migrated = await prodHostOverLegacy.controlKeys.enrollControlKey(scope, { label: "Migrated Native SE" });
  assert.equal(migrated.privateKey.extractable, false);
  assert.equal(getNativeKeyHandleRef(migrated.privateKey), deriveControlKeyTag(scope, migrated.metadata.keyId));
  assert.equal(
    [...secureBacking.entries.values()].some((v) => v.includes("privateKeyJwk")),
    false,
    "re-enrolling in production mode must remove legacy JWK record from SecureStore",
  );
});

test("Native deleteKey failures propagate, retain cleanup records across cold relaunch, and complete cleanly on retry", async (t) => {
  const secureBacking = createPersistentSecureStoreBacking();
  const baseKeychain = createPersistentKeychainNativeModuleDouble({ backedByHardware: true });
  let failDeleteCount = 1;
  let deleteAttempts = 0;

  const flakyNativeModule: CommonSwarmControlKeyNativeModule = {
    generateNonExtractableP256Key: (tag) => baseKeychain.nativeModule.generateNonExtractableP256Key(tag),
    getNonExtractableP256Key: (tag) => baseKeychain.nativeModule.getNonExtractableP256Key(tag),
    signP256: (tag, preimageBase64) => baseKeychain.nativeModule.signP256(tag, preimageBase64),
    async deleteKey(tag) {
      deleteAttempts += 1;
      if (failDeleteCount > 0) {
        failDeleteCount -= 1;
        throw new Error("Simulated OS Keychain busy (-25308 errSecInteractionNotAllowed)");
      }
      return baseKeychain.nativeModule.deleteKey(tag);
    },
  };

  const scope = { origin: API_URL, userId: "user-signout-retry" };
  const makeHost = () =>
    new MobileHost({
      config: { apiUrl: API_URL, anonKey: ANON_KEY },
      secureStore: createExpoSecureStorePort(secureBacking.moduleLike),
      webBrowser: { async openAuthSessionAsync() { return { type: "cancel" }; } },
      goTrue: createMinimalGoTrue(),
      transport: createMinimalTransport(),
      nativeKeyHandleProvider: createNativeControlKeyHandleProvider(flakyNativeModule),
      requireNativeKeyHandle: true,
    });

  const host1 = makeHost();
  t.after(() => host1.destroy());
  await host1.initialize();

  const enrolled = await host1.controlKeys.enrollControlKey(scope, { label: "iPhone 16 Pro" });
  const expectedTag = deriveControlKeyTag(scope, enrolled.metadata.keyId);
  assert.equal(baseKeychain.keychainStorage.has(expectedTag), true);

  // 1. First clearAccount hits native deleteKey failure -> MUST propagate error, keep Keychain key ref,
  //    retain a durable cleanup record, and stop the key from being active for signing.
  await assert.rejects(
    () => host1.controlKeys.clearAccount(scope.userId),
    /errSecInteractionNotAllowed/,
  );
  assert.equal(deleteAttempts, 1);
  assert.equal(baseKeychain.keychainStorage.has(expectedTag), true, "key is still in OS Keychain after failed delete");
  assert.equal(
    await host1.controlKeys.getControlKey(scope),
    null,
    "signed-out key must no longer be active while awaiting cleanup retry",
  );
  const pendingBeforeRestart = host1.controlKeys.listPendingNativeDeletes();
  assert.equal(pendingBeforeRestart.length, 1);
  assert.equal(pendingBeforeRestart[0]!.keyId, enrolled.metadata.keyId);
  assert.equal(pendingBeforeRestart[0]!.keyHandleRef, expectedTag);

  // 2. Full cold relaunch -> retained cleanup record survives in SecureStore and retry finishes deletion cleanly.
  const host2 = makeHost();
  t.after(() => host2.destroy());
  await host2.initialize();

  const pendingAfterRestart = host2.controlKeys.listPendingNativeDeletes();
  assert.equal(pendingAfterRestart.length, 1);
  assert.equal(pendingAfterRestart[0]!.keyHandleRef, expectedTag);

  await host2.controlKeys.clearAccount(scope.userId);
  assert.equal(deleteAttempts, 2);
  assert.equal(baseKeychain.keychainStorage.has(expectedTag), false, "retried clearAccount must erase OS Keychain key");
  assert.equal(host2.controlKeys.listPendingNativeDeletes().length, 0);
  assert.equal(
    [...secureBacking.entries.values()].some((v) => v.includes(enrolled.metadata.keyId)),
    false,
    "stored control-key reference must be removed only after native deletion succeeds",
  );

  // 3. Corrupted SecureStore key payload falls back to manifest nativeKeyRefs to still erase the native key,
  //    and fails closed with storage_unavailable if both JSON and manifest ref are missing/corrupted.
  const enrolled2 = await host2.controlKeys.enrollControlKey(scope, { label: "Corrupt Recovery" });
  const tag2 = deriveControlKeyTag(scope, enrolled2.metadata.keyId);
  const rawStorageKey2 = [...secureBacking.entries.entries()].find(
    ([, v]) => v.includes(enrolled2.metadata.keyId) && v.includes('"privateKeyRef"'),
  )?.[0];
  assert.ok(rawStorageKey2);
  secureBacking.entries.set(rawStorageKey2, "{corrupted-json");

  const host3 = makeHost();
  t.after(() => host3.destroy());
  await host3.initialize();
  await host3.controlKeys.deleteControlKey(scope);
  assert.equal(baseKeychain.keychainStorage.has(tag2), false, "corrupted JSON payload still deletes native key via manifest backup ref");

  // Now corrupt BOTH payload JSON and remove manifest backup ref -> must refuse to silently drop corrupted record.
  const enrolled3 = await host3.controlKeys.enrollControlKey(scope, { label: "Unrecoverable Corrupt" });
  const rawStorageKey3 = [...secureBacking.entries.entries()].find(
    ([, v]) => v.includes(enrolled3.metadata.keyId) && v.includes('"privateKeyRef"'),
  )?.[0];
  const manifestKey = [...secureBacking.entries.entries()].find(
    ([, v]) => v.includes('"origins"') && v.includes(enrolled3.metadata.keyId),
  )?.[0];
  assert.ok(rawStorageKey3);
  assert.ok(manifestKey);
  secureBacking.entries.set(rawStorageKey3, "{corrupted-json-no-ref");
  const strippedManifest = JSON.parse(secureBacking.entries.get(manifestKey)!) as {
    version: 1;
    origins: Record<string, { nativeKeyRefs?: Record<string, string> }>;
  };
  for (const entry of Object.values(strippedManifest.origins)) {
    delete entry.nativeKeyRefs;
  }
  secureBacking.entries.set(manifestKey, JSON.stringify(strippedManifest));

  const host4 = makeHost();
  t.after(() => host4.destroy());
  await host4.initialize();
  await assert.rejects(
    () => host4.controlKeys.deleteControlKey(scope),
    (err: unknown) => err instanceof SessionClientError && err.code === "storage_unavailable",
  );
  assert.equal(secureBacking.entries.has(rawStorageKey3), true, "corrupted record must be retained on unrecoverable cleanup error");
});

/* ---------------- 6. Static Audit: Native Module Files, Production Wiring, Zero Node/Buffer, Hygiene ---------------- */

function walkTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkTsFiles(full, out);
    } else if (/\.(?:ts|tsx)$/.test(entry)) {
      out.push(full);
    }
  }
  return out;
}

test("Local Expo native module manifest, iOS Swift / Android Kotlin implementations, production adapter wiring, zero node:*/Buffer, and trademark hygiene", () => {
  // 1. Verify local Expo native module layout & expo-module.config.json autolinking declaration.
  const requiredPaths = [
    join(NATIVE_MOD_DIR, "expo-module.config.json"),
    join(NATIVE_MOD_DIR, "index.ts"),
    join(NATIVE_MOD_DIR, "ios/CommonSwarmControlKey.podspec"),
    join(NATIVE_MOD_DIR, "ios/CommonSwarmControlKeyModule.swift"),
    join(NATIVE_MOD_DIR, "android/build.gradle"),
    join(NATIVE_MOD_DIR, "android/src/main/AndroidManifest.xml"),
    join(NATIVE_MOD_DIR, "android/src/main/java/com/commonswarm/controlkey/CommonSwarmControlKeyModule.kt"),
  ];
  for (const p of requiredPaths) {
    assert.equal(existsSync(p), true, `missing expected native module file: ${p}`);
  }

  const modConfig = JSON.parse(readFileSync(join(NATIVE_MOD_DIR, "expo-module.config.json"), "utf8")) as {
    platforms: string[];
    ios: { modules: string[] };
    android: { modules: string[] };
  };
  assert.deepEqual(modConfig.platforms, ["ios", "android"]);
  assert.deepEqual(modConfig.ios.modules, ["CommonSwarmControlKeyModule"]);
  assert.deepEqual(modConfig.android.modules, ["com.commonswarm.controlkey.CommonSwarmControlKeyModule"]);

  // 2. Verify iOS Swift module strictly enforces Secure Enclave on physical iOS devices
  //    (zero software fallback under `#if !targetEnvironment(simulator)`), locks to
  //    AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY, and NEVER exports private keys.
  const swiftSrc = readFileSync(join(NATIVE_MOD_DIR, "ios/CommonSwarmControlKeyModule.swift"), "utf8");
  assert.match(swiftSrc, /Name\("CommonSwarmControlKey"\)/);
  assert.match(swiftSrc, /kSecAttrTokenIDSecureEnclave/);
  assert.match(swiftSrc, /kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly/);
  assert.match(swiftSrc, /kSecAttrKeyTypeECSECPrimeRandom/);
  assert.match(swiftSrc, /kSecAttrIsPermanent/);
  assert.match(swiftSrc, /ecdsaSignatureMessageX962SHA256/);
  assert.match(swiftSrc, /SecItemCopyMatching/);
  assert.match(swiftSrc, /SecItemDelete/);
  assert.doesNotMatch(swiftSrc, /SecKeyCopyExternalRepresentation\s*\(\s*privateKey/);
  assert.doesNotMatch(swiftSrc, /isUnsupportedHardware/, "physical iOS devices must never fall back to software Keychain keys");
  assert.match(swiftSrc, /#if !targetEnvironment\(simulator\)[\s\S]*?return \(seKey, true\)\s*#else/, "device build path must return Secure Enclave key or throw before #else simulator branch");
  assert.match(swiftSrc, /query\[kSecAttrTokenID as String\] = kSecAttrTokenIDSecureEnclave/, "device get/sign queries must restrict to Secure Enclave keys");

  // 3. Verify Android Kotlin module uses AndroidKeyStore + secp256r1 + SHA256withECDSA + StrongBox attempt.
  const kotlinSrc = readFileSync(
    join(NATIVE_MOD_DIR, "android/src/main/java/com/commonswarm/controlkey/CommonSwarmControlKeyModule.kt"),
    "utf8",
  );
  assert.match(kotlinSrc, /Name\("CommonSwarmControlKey"\)/);
  assert.match(kotlinSrc, /"AndroidKeyStore"/);
  assert.match(kotlinSrc, /ECGenParameterSpec\("secp256r1"\)/);
  assert.match(kotlinSrc, /PURPOSE_SIGN/);
  assert.match(kotlinSrc, /DIGEST_SHA256/);
  assert.match(kotlinSrc, /setIsStrongBoxBacked\(true\)/);
  assert.match(kotlinSrc, /SHA256withECDSA/);

  // 4. Verify production native-adapters.ts wires createProductionNativeKeyHandleProvider and requireNativeKeyHandle.
  const nativeAdaptersSrc = readFileSync(join(MOBILE_SRC_DIR, "native-adapters.ts"), "utf8");
  assert.match(nativeAdaptersSrc, /requireOptionalNativeModule/);
  assert.match(nativeAdaptersSrc, /export function createProductionNativeKeyHandleProvider\b/);
  assert.match(nativeAdaptersSrc, /nativeKeyHandleProvider:/);

  // 5. Zero node:*, zero Buffer, zero AsyncStorage/localStorage/sessionStorage across ALL TS/TSX under src/ and modules/!
  const allTsFiles = [...walkTsFiles(MOBILE_SRC_DIR), ...walkTsFiles(MOBILE_MODULES_DIR)];
  assert.ok(allTsFiles.some((f) => f.endsWith("commonswarm-control-key/index.ts")));
  for (const file of allTsFiles) {
    const src = readFileSync(file, "utf8");
    const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:/, `${file} must never import node:*`);
    assert.doesNotMatch(src, /import\s*\(\s*["']node:/, `${file} must never dynamically import node:*`);
    assert.doesNotMatch(src, /require\s*\(\s*["']node:/, `${file} must never require node:*`);
    assert.doesNotMatch(codeOnly, /\bBuffer\b/, `${file} must never reference Node Buffer`);
    assert.doesNotMatch(codeOnly, /\bAsyncStorage\b/, `${file} must never reference AsyncStorage`);
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${file} must never reference localStorage`);
    assert.doesNotMatch(codeOnly, /\bsessionStorage\b/, `${file} must never reference sessionStorage`);
  }

  // 6. Vetted MIT Expo 58 + stock runtime dependencies only (zero Clerk, zero AsyncStorage, zero external crypto libs).
  const mobilePkg = JSON.parse(readFileSync(join(MOBILE_ROOT, "package.json"), "utf8")) as {
    dependencies: Record<string, string>;
  };
  const depNames = Object.keys(mobilePkg.dependencies).sort();
  assert.deepEqual(depNames, [
    "@effect/atom-react",
    "@expo/ui",
    "@legendapp/list",
    "@pierre/diffs",
    "@pierre/highlights",
    "@react-navigation/bottom-tabs",
    "@react-navigation/elements",
    "@react-navigation/native",
    "@react-navigation/native-stack",
    "@tabler/icons-react-native",
    "clsx",
    "diff",
    "effect",
    "expo",
    "expo-application",
    "expo-asset",
    "expo-blur",
    "expo-clipboard",
    "expo-constants",
    "expo-device",
    "expo-file-system",
    "expo-font",
    "expo-glass-effect",
    "expo-haptics",
    "expo-image",
    "expo-linking",
    "expo-network",
    "expo-secure-store",
    "expo-splash-screen",
    "expo-sqlite",
    "expo-symbols",
    "expo-web-browser",
    "get-east-asian-width",
    "hast-util-sanitize",
    "jszip",
    "mdast-util-directive",
    "micromark-extension-directive",
    "micromark-util-character",
    "micromark-util-decode-string",
    "micromark-util-types",
    "pele",
    "property-information",
    "react",
    "react-native",
    "react-native-gesture-handler",
    "react-native-keyboard-controller",
    "react-native-reanimated",
    "react-native-safe-area-context",
    "react-native-screens",
    "react-native-svg",
    "react-native-worklets",
    "remark-gfm",
    "remark-math",
    "remark-parse",
    "remark-rehype",
    "tailwind-merge",
    "unbash",
    "unified",
    "uniwind",
    "yaml",
  ]);
  for (const dep of depNames) {
    assert.doesNotMatch(dep, /clerk|async-storage|crypto|keychain/i, `Disallowed mobile dependency: ${dep}`);
  }

  // 7. Trademark & OSS hygiene passes cleanly.
  const hygiene = checkShellTrademarkHygiene(SHELL_ROOT);
  assert.equal(hygiene.ok, true, `Trademark hygiene violations: ${JSON.stringify(hygiene.violations)}`);
});

test("Hermes crypto polyfill & relay Origin regressions: OS CSPRNG only (zero Math.random), partial WebCrypto + native verifyEd25519", async () => {
  const polyfillSrc = readFileSync(join(MOBILE_SRC_DIR, "lib/install-crypto-polyfill.ts"), "utf8");
  const polyfillCode = polyfillSrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(polyfillCode, /\bMath\.random\b/, "Crypto polyfill must never call Math.random()");
  assert.match(polyfillSrc, /getRandomBytes/);
  assert.match(polyfillSrc, /Blob\.prototype/);

  const swiftSrc = readFileSync(join(NATIVE_MOD_DIR, "ios/CommonSwarmControlKeyModule.swift"), "utf8");
  assert.match(swiftSrc, /SecRandomCopyBytes/);
  assert.match(swiftSrc, /import CryptoKit/);
  assert.match(swiftSrc, /AsyncFunction\("verifyEd25519"\)/);

  const kotlinSrc = readFileSync(
    join(NATIVE_MOD_DIR, "android/src/main/java/com/commonswarm/controlkey/CommonSwarmControlKeyModule.kt"),
    "utf8",
  );
  assert.match(kotlinSrc, /SecureRandom\(\)/);

  const hermesCrypto = {
    getRandomValues<T extends ArrayBufferView>(arr: T): T {
      const view = new Uint8Array(arr.buffer, arr.byteOffset, arr.byteLength);
      for (let i = 0; i < view.length; i += 1) view[i] = (i * 31 + 7) & 0xff;
      return arr;
    },
    subtle: {
      async digest(_alg: string, data: ArrayBuffer | ArrayBufferView): Promise<ArrayBuffer> {
        const bytes =
          data instanceof ArrayBuffer
            ? new Uint8Array(data)
            : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        return sha256BytesSync(bytes).buffer as ArrayBuffer;
      },
    },
  } as unknown as Crypto;

  let verifyCalled = false;
  const nativeProvider = createNativeControlKeyHandleProvider({
    async generateNonExtractableP256Key(tag: string) {
      return { keyHandleRef: tag, publicKeyP256: "", backedByHardware: true };
    },
    async getNonExtractableP256Key() {
      return null;
    },
    async signP256() {
      return "";
    },
    async deleteKey() {
      return true;
    },
    async verifyEd25519(pubB64: string, sigB64: string, msgB64: string) {
      verifyCalled = pubB64.length > 0 && sigB64.length > 0 && msgB64.length > 0;
      return verifyCalled;
    },
  });

  const provider = createMobileSessionCryptoProvider({
    crypto: hermesCrypto,
    nativeKeyHandleProvider: nativeProvider,
  });

  assert.equal(provider.randomBytes(16).byteLength, 16);
  assert.match(provider.randomUuid(), /^[0-9a-f-]{36}$/);
  assert.equal((await provider.sha256(new Uint8Array([1, 2, 3]))).byteLength, 32);
  assert.equal(
    await provider.verifyEd25519(
      new Uint8Array(32).fill(1),
      new Uint8Array(64).fill(2),
      new Uint8Array([9, 8, 7]),
    ),
    true,
  );
  assert.equal(verifyCalled, true);

  await assert.rejects(
    () =>
      provider.aesGcmEncrypt(
        new Uint8Array(32),
        new Uint8Array(12),
        new Uint8Array([1]),
        new Uint8Array(0),
      ),
    /WebCrypto/,
  );

  const nativeAdaptersSrc = readFileSync(join(MOBILE_SRC_DIR, "native-adapters.ts"), "utf8");
  assert.match(nativeAdaptersSrc, /createMobileRelayWebSocketFactory/);
  assert.match(nativeAdaptersSrc, /MOBILE_UNIVERSAL_LINK_ORIGIN/);
  assert.equal(MOBILE_UNIVERSAL_LINK_ORIGIN, "https://commonswarm.com");
});
