/**
 * Mobile Slice 1B security, CryptoKit PQ parity, fail-closed transport, and live
 * `account_auto` PQ E2EE v2 remote-stock hydration test suite.
 */
import { threadDestination } from "../apps/mobile/src/lib/mobile-inbox.ts";
import type { MobileStockDirectoryStatus } from "../apps/mobile/src/lib/mobile-stock-directory.ts";
import { testAuthorizeBuilder, testOAuthRedirect } from "./gotrue-fixture.ts";
import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes as nodeRandomBytes,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test, { type TestContext } from "node:test";
import {
  createHostHybridSignerV2,
  generateHostDeviceIdentity,
  generateHostDeviceIdentityPqV2,
  signHostDeviceAttestationV2,
} from "../../src/host/broker/crypto.ts";
import { verifyEnrollmentPopV2 } from "../../src/host/broker/pq-crypto.ts";
import {
  BrokerRelayE2eeV2Manager,
  PqCryptoError,
  RELAY_E2EE_V2_CAPABILITY,
  RELAY_STOCK_CAPABILITY,
  createRemoteOnlyStockFetch,
  createRemoteOnlyStockSocket,
  createStockPairing,
  createStockRemoteRegistry,
  decodeRelayV2InnerOwnerMessage,
  encodeRelayV2InnerOwnerMessage,
  parseOwnerControlKeyRow,
  pqDecodeBase64Url,
  remoteStockFetch,
  resolveControlKeyScope,
  webCryptoPqProvider,
  type RelayWebSocketLike,
  type RemoteStockEnvironment,
} from "../packages/session-client/src/index.ts";
import {
  createMobilePqCryptoProvider,
  createNativeControlKeyHandleProvider,
  type CommonSwarmControlKeyNativeModule,
} from "../apps/mobile/modules/commonswarm-control-key/index.ts";
import {
  MOBILE_KEYCHAIN_ACCESSIBILITY,
  MobileHost,
  SecureStoreControlKeyStore,
  createMobileStockHybridKeyAdapter,
  enrollMobileOwnerControlKey,
  mobileThreadWorkspace,
  startMobileStockDirectory,
  type MobileSecureStorePort,
} from "../apps/mobile/src/index.ts";
import type {
  EnvironmentTransportPort,
  GoTrueAuthPort,
  PinnedAccountContext,
} from "../packages/contracts/src/index.ts";

const SHELL_ROOT = resolve(import.meta.dirname, "..");
const API_URL = "https://api.commonswarm.com";
const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const WORKSPACE_A = "22222222-2222-4222-8222-222222222222";
const WORKSPACE_B = "33333333-3333-4333-8333-333333333333";
const BINDING_ID = "88888888-8888-4888-8888-888888888888";

function fakeJwt(payload: Record<string, unknown>): string {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64(payload)}.sig`;
}

const ANON_KEY = fakeJwt({ role: "anon", ref: "commonswarm" });

test("mobile workspace discovery requires an accessible, current, same-owner automatic thread", () => {
  const workspace = { workspaceId: WORKSPACE_A, role: "owner" as const, name: "Alpha", orgId: null };
  const device = {
    deviceId: "mac", ownerUserId: OWNER_ID, deviceGeneration: 1, controlKeyEpoch: 1,
    label: "Computer", lastSeenAt: null, identityPubEd25519: "key", secretBoxPubX25519: "box",
    secretBoxPubSig: "signature",
    accountIdentity: {
      deviceGeneration: 1, pairingMode: "account_auto" as const, identityPubEd25519: "key",
      identityPubMlDsa65: "pq", identityKeyId: "id", hybridFingerprintSha384: "digest",
      attestation: {}, publishedAt: null,
    },
  };
  const binding = {
    bindingId: BINDING_ID, bindingEpoch: 1, deviceId: "mac", deviceGeneration: 1,
    principalId: "thread-owner", primaryWorkspaceId: WORKSPACE_A, ownerUserId: OWNER_ID,
    engineThreadId: "thread-1", inboundPolicy: "owner_only" as const,
  };
  const agents = [{
    principal_id: binding.principalId, transport: "local", workspaces: [{ workspace_id: WORKSPACE_A }],
  }];
  const directory = { bindings: [binding], devices: [device] };
  assert.equal(mobileThreadWorkspace([workspace], OWNER_ID, directory, agents), WORKSPACE_A);
  const other = { ...workspace, workspaceId: WORKSPACE_B };
  const both = { devices: [device], bindings: [
    binding, { ...binding, primaryWorkspaceId: WORKSPACE_B, bindingId: "other" },
  ] };
  const shared = [{ ...agents[0], workspaces: [{ workspace_id: WORKSPACE_A }, { workspace_id: WORKSPACE_B }] }];
  assert.equal(mobileThreadWorkspace([workspace, other], OWNER_ID, both, shared), null);
  assert.equal(mobileThreadWorkspace([other, workspace], OWNER_ID, both, shared), null);
  assert.equal(mobileThreadWorkspace([other], OWNER_ID, both, shared), WORKSPACE_B);
  assert.equal(mobileThreadWorkspace([other, workspace], OWNER_ID, both, agents), WORKSPACE_A);
  assert.equal(mobileThreadWorkspace([], OWNER_ID, directory, agents), null);
  assert.equal(mobileThreadWorkspace([{ ...workspace, archivedAt: "removed" }], OWNER_ID, directory, agents), null);
  assert.equal(mobileThreadWorkspace([workspace], "other", directory, agents), null);
  for (const invalid of [
    { ...device, revokedAt: "removed" },
    { ...device, ownerUserId: "other" },
    { ...device, accountIdentity: null },
    { ...device, accountIdentity: { ...device.accountIdentity, pairingMode: "manual_sas" as const } },
    { ...device, accountIdentity: { ...device.accountIdentity, identityPubEd25519: "old-key" } },
    { ...device, accountIdentity: { ...device.accountIdentity, deviceGeneration: 2 } },
  ]) {
    assert.equal(mobileThreadWorkspace([workspace], OWNER_ID, { ...directory, devices: [invalid] }, agents), null);
  }
  for (const invalid of [
    { ...binding, revokedAt: "removed" },
    { ...binding, ownerUserId: "other" },
    { ...binding, engineThreadId: null },
    { ...binding, channelWakeOnly: true },
    { ...binding, wakeThreadMode: "new_thread" as const },
    { ...binding, deviceGeneration: 2 },
    { ...binding, primaryWorkspaceId: WORKSPACE_B },
  ]) {
    assert.equal(mobileThreadWorkspace([workspace], OWNER_ID, { ...directory, bindings: [invalid] }, agents), null);
  }
  for (const invalid of [
    { ...agents[0], revoked_at: "removed" },
    { ...agents[0], transport: "hosted_mcp" },
    { ...agents[0], workspaces: [{ workspace_id: WORKSPACE_A, revoked_at: "removed" }] },
    { ...agents[0], workspaces: [{ workspace_id: WORKSPACE_A, archived_at: "removed" }] },
    { ...agents[0], workspaces: [{ workspace_id: WORKSPACE_B }] },
  ]) {
    assert.equal(mobileThreadWorkspace([workspace], OWNER_ID, directory, [invalid]), null);
  }
});

/**
 * Node-backed simulation matching the exact base64 wire contract of
 * `CommonSwarmControlKeyModule.swift` (Apple CryptoKit + Secure Enclave/Keychain).
 */
function createMockSwiftCryptoKitModule(): {
  readonly mod: CommonSwarmControlKeyNativeModule;
  readonly keys: Map<string, { readonly privateKey: KeyObject; readonly publicKeyRaw65: Buffer }>;
} {
  const keys = new Map<string, { readonly privateKey: KeyObject; readonly publicKeyRaw65: Buffer }>();
  const p256SpkiPrefix = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");
  const ed25519SpkiPrefix = Buffer.from("302a300506032b6570032100", "hex");

  const mod: CommonSwarmControlKeyNativeModule = {
    async generateNonExtractableP256Key(tag: string) {
      const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
      const spkiDer = pair.publicKey.export({ type: "spki", format: "der" }) as Buffer;
      const raw65 = spkiDer.subarray(spkiDer.length - 65);
      keys.set(tag, { privateKey: pair.privateKey, publicKeyRaw65: Buffer.from(raw65) });
      return {
        keyHandleRef: tag,
        publicKeyP256: raw65.toString("base64url"),
        backedByHardware: true,
      };
    },
    async getNonExtractableP256Key(tag: string) {
      const rec = keys.get(tag);
      if (!rec) return null;
      return {
        keyHandleRef: tag,
        publicKeyP256: rec.publicKeyRaw65.toString("base64url"),
        backedByHardware: true,
      };
    },
    async signP256(tag: string, preimageBase64: string) {
      const rec = keys.get(tag);
      if (!rec) throw new Error(`Key not found: ${tag}`);
      const sig = nodeSign("sha256", Buffer.from(preimageBase64, "base64"), {
        key: rec.privateKey,
        dsaEncoding: "ieee-p1363",
      });
      return sig.toString("base64url");
    },
    async deleteKey(tag: string) {
      return keys.delete(tag);
    },
    getRandomBytes(count: number) {
      if (count <= 0 || count > 65536) throw new Error("Invalid count");
      return nodeRandomBytes(count).toString("base64");
    },
    async sha384(dataBase64: string) {
      return createHash("sha384").update(Buffer.from(dataBase64, "base64")).digest("base64");
    },
    async hkdfSha384(ikmBase64: string, saltBase64: string, infoBase64: string, lengthBytes: number) {
      if (lengthBytes < 1 || lengthBytes > 255 * 48) throw new Error("Invalid HKDF length");
      const out = hkdfSync(
        "sha384",
        Buffer.from(ikmBase64, "base64"),
        Buffer.from(saltBase64, "base64"),
        Buffer.from(infoBase64, "base64"),
        lengthBytes,
      );
      return Buffer.from(out).toString("base64");
    },
    async aes256GcmEncrypt(keyBase64: string, nonceBase64: string, plaintextBase64: string, aadBase64: string) {
      const key = Buffer.from(keyBase64, "base64");
      const nonce = Buffer.from(nonceBase64, "base64");
      const pt = Buffer.from(plaintextBase64, "base64");
      const aad = Buffer.from(aadBase64, "base64");
      const cipher = createCipheriv("aes-256-gcm", key, nonce);
      cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([ct, tag]).toString("base64");
    },
    async aes256GcmDecrypt(keyBase64: string, nonceBase64: string, ciphertextBase64: string, aadBase64: string) {
      const key = Buffer.from(keyBase64, "base64");
      const nonce = Buffer.from(nonceBase64, "base64");
      const raw = Buffer.from(ciphertextBase64, "base64");
      const aad = Buffer.from(aadBase64, "base64");
      if (raw.length < 16) throw new Error("Too short");
      const ct = raw.subarray(0, raw.length - 16);
      const tag = raw.subarray(raw.length - 16);
      const decipher = createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
      return pt.toString("base64");
    },
    async verifyEd25519(publicKeyBase64: string, signatureBase64: string, messageBase64: string) {
      const pub = Buffer.from(publicKeyBase64, "base64");
      const sig = Buffer.from(signatureBase64, "base64");
      const msg = Buffer.from(messageBase64, "base64");
      if (pub.length !== 32 || sig.length !== 64) return false;
      const keyObj = createPublicKey({
        key: Buffer.concat([ed25519SpkiPrefix, pub]),
        format: "der",
        type: "spki",
      });
      return nodeVerify(null, msg, keyObj, sig);
    },
    async verifyP256(publicKeyRaw65Base64: string, signatureP1363Base64: string, messageBase64: string) {
      const pub = Buffer.from(publicKeyRaw65Base64, "base64");
      const sig = Buffer.from(signatureP1363Base64, "base64");
      const msg = Buffer.from(messageBase64, "base64");
      if (pub.length !== 65 || pub[0] !== 0x04 || sig.length !== 64) return false;
      const keyObj = createPublicKey({
        key: Buffer.concat([p256SpkiPrefix, pub]),
        format: "der",
        type: "spki",
      });
      return nodeVerify("sha256", msg, { key: keyObj, dsaEncoding: "ieee-p1363" }, sig);
    },
  };

  return { mod, keys };
}

function createMemorySecureStore(options?: { readonly maxEntryBytes?: number }): {
  readonly port: MobileSecureStorePort;
  readonly entries: Map<string, string>;
} {
  const entries = new Map<string, string>();
  const port: MobileSecureStorePort = {
    isAvailable: () => true,
    isAvailableAsync: async () => true,
    getItem(key, opts) {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      return entries.get(key) ?? null;
    },
    setItem(key, value, opts) {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      if (options?.maxEntryBytes !== undefined) {
        assert.ok(
          value.length <= options.maxEntryBytes,
          `SecureStore entry ${key} exceeded ${options.maxEntryBytes} chars (${value.length})`,
        );
      }
      entries.set(key, value);
    },
    deleteItem(key, opts) {
      assert.equal(opts.keychainAccessible, MOBILE_KEYCHAIN_ACCESSIBILITY);
      entries.delete(key);
    },
  };
  return { port, entries };
}

test("Slice 1B Swift CryptoKit module contract & fail-closed createMobilePqCryptoProvider(null)", async () => {
  const swiftSrc = readFileSync(
    join(SHELL_ROOT, "apps/mobile/modules/commonswarm-control-key/ios/CommonSwarmControlKeyModule.swift"),
    "utf8",
  );
  for (const fnName of [
    'AsyncFunction("sha384")',
    'AsyncFunction("hkdfSha384")',
    'AsyncFunction("aes256GcmEncrypt")',
    'AsyncFunction("aes256GcmDecrypt")',
    'AsyncFunction("verifyP256")',
    'AsyncFunction("verifyEd25519")',
    "SHA384.hash",
    "HKDF<SHA384>.deriveKey",
    "AES.GCM.seal",
    "AES.GCM.open",
    "P256.Signing.PublicKey(x963Representation:",
    "P256.Signing.ECDSASignature(rawRepresentation:",
    "Data(base64Encoded: encoded, options: [])",
    "#if !targetEnvironment(simulator)",
  ]) {
    assert.ok(swiftSrc.includes(fnName), `Swift module missing required primitive/guard: ${fnName}`);
  }

  // Unavailable native module MUST fail closed on every PQ primitive (zero Math.random fallback).
  const unavailable = createMobilePqCryptoProvider(null);
  assert.throws(
    () => unavailable.randomBytes(32),
    (err: unknown) => err instanceof PqCryptoError && err.code === "provider_unavailable",
  );
  await assert.rejects(
    () => unavailable.sha384(new Uint8Array([1, 2, 3])),
    (err: unknown) => err instanceof PqCryptoError && err.code === "provider_unavailable",
  );
  await assert.rejects(
    () => unavailable.hkdfSha384(new Uint8Array(32), new Uint8Array(0), new Uint8Array(0), 32),
    (err: unknown) => err instanceof PqCryptoError && err.code === "provider_unavailable",
  );
  await assert.rejects(
    () => unavailable.aes256GcmEncrypt(new Uint8Array(32), new Uint8Array(12), new Uint8Array(4), new Uint8Array(0)),
    (err: unknown) => err instanceof PqCryptoError && err.code === "provider_unavailable",
  );
  await assert.rejects(
    () => unavailable.aes256GcmDecrypt(new Uint8Array(32), new Uint8Array(12), new Uint8Array(20), new Uint8Array(0)),
    (err: unknown) => err instanceof PqCryptoError && err.code === "provider_unavailable",
  );

  // Scoped `expo` mirror wrapper applies ONLY to apps/mobile/upstream/src/**, NEVER to authored code.
  const { createMobileOverlay } = await import("../apps/mobile/metro/upstream-overlay.mjs");
  const overlay = createMobileOverlay(SHELL_ROOT);
  const mirroredOrigin = join(SHELL_ROOT, "apps/mobile/upstream/src/components/ui/FilePreviewModal.tsx");
  const authoredOrigin = join(SHELL_ROOT, "apps/mobile/src/lib/install-crypto-polyfill.ts");
  const moduleOrigin = join(SHELL_ROOT, "apps/mobile/modules/commonswarm-control-key/index.ts");
  const mirroredExpo = overlay.resolveMobileModule("expo", mirroredOrigin, "ios");
  assert.ok(mirroredExpo?.filePath.endsWith("src/upstream-shims/_modules/expo-upstream-mirror.tsx"));
  assert.equal(overlay.resolveMobileModule("expo", authoredOrigin, "ios"), null);
  assert.equal(overlay.resolveMobileModule("expo", moduleOrigin, "ios"), null);

  // Unavailable UI control stub must never claim iOS protected data is unlocked.
  const expoMirrorSrc = readFileSync(
    join(SHELL_ROOT, "apps/mobile/src/upstream-shims/_modules/expo-upstream-mirror.tsx"),
    "utf8",
  );
  assert.ok(!expoMirrorSrc.includes("isProtectedDataAvailable: () => true"));
  assert.ok(expoMirrorSrc.includes("isProtectedDataAvailable: async () => false"));
});

test("Slice 1B Hermes PqCryptoProvider matches webCryptoPqProvider byte-for-byte across all PQ primitives", async () => {
  const { mod } = createMockSwiftCryptoKitModule();
  const mobilePq = createMobilePqCryptoProvider(mod);

  // 1. SHA-384 parity (empty, short, multi-block)
  for (const input of [
    new Uint8Array(0),
    new TextEncoder().encode("commonswarm-pq-v2-vector"),
    new Uint8Array(4096).fill(0x5a),
  ]) {
    const a = await mobilePq.sha384(input);
    const b = await webCryptoPqProvider.sha384(input);
    assert.deepEqual(a, b);
    assert.equal(a.byteLength, 48);
  }

  // 2. HKDF-SHA384 parity (non-empty salt, empty salt, 32/48/96 bytes)
  const ikm = new TextEncoder().encode("xwing-shared-secret-material-0123456789abcdef");
  const info = new TextEncoder().encode("cs-relay-v2-session-keys");
  for (const salt of [new Uint8Array(0), new TextEncoder().encode("transcript-hash-salt")]) {
    for (const len of [32, 48, 96]) {
      const a = await mobilePq.hkdfSha384(ikm, salt, info, len);
      const b = await webCryptoPqProvider.hkdfSha384(ikm, salt, info, len);
      assert.deepEqual(a, b);
    }
  }
  await assert.rejects(
    () => mobilePq.hkdfSha384(ikm, new Uint8Array(0), info, 0),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
  await assert.rejects(
    () => mobilePq.hkdfSha384(ikm, new Uint8Array(0), info, 255 * 48 + 1),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );

  // 3. AES-256-GCM cross-compatibility with WebCrypto (encrypt/decrypt in both directions + tamper rejection)
  const aesKey = mobilePq.randomBytes(32);
  const nonce = mobilePq.randomBytes(12);
  const aad = new TextEncoder().encode("aad:session-1:seq-0");
  for (const pt of [new Uint8Array(0), new TextEncoder().encode("hello PQ relay world")]) {
    const ctMobile = await mobilePq.aes256GcmEncrypt(aesKey, nonce, pt, aad);
    const ctWeb = await webCryptoPqProvider.aes256GcmEncrypt(aesKey, nonce, pt, aad);
    assert.deepEqual(ctMobile, ctWeb);
    assert.deepEqual(await webCryptoPqProvider.aes256GcmDecrypt(aesKey, nonce, ctMobile, aad), pt);
    assert.deepEqual(await mobilePq.aes256GcmDecrypt(aesKey, nonce, ctWeb, aad), pt);

    const tampered = new Uint8Array(ctMobile);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0x01;
    await assert.rejects(
      () => mobilePq.aes256GcmDecrypt(aesKey, nonce, tampered, aad),
      (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
    );
    await assert.rejects(
      () => mobilePq.aes256GcmDecrypt(aesKey, nonce, ctMobile, new TextEncoder().encode("wrong-aad")),
      (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
    );
  }

  // 4. P-256 and Ed25519 verify parity
  const msg = new TextEncoder().encode("signed-transcript-v2");
  const p256Pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiP256 = p256Pair.publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const rawPub65 = new Uint8Array(spkiP256.subarray(spkiP256.length - 65));
  const p256Sig = new Uint8Array(
    nodeSign("sha256", msg, { key: p256Pair.privateKey, dsaEncoding: "ieee-p1363" }),
  );
  assert.equal(await mobilePq.verifyP256(rawPub65, p256Sig, msg), true);
  assert.equal(await webCryptoPqProvider.verifyP256(rawPub65, p256Sig, msg), true);
  const badP256Sig = new Uint8Array(p256Sig);
  badP256Sig[0] = badP256Sig[0]! ^ 0xff;
  assert.equal(await mobilePq.verifyP256(rawPub65, badP256Sig, msg), false);
  assert.equal(await mobilePq.verifyP256(new Uint8Array(64), p256Sig, msg), false);

  const edPair = generateKeyPairSync("ed25519");
  const spkiEd = edPair.publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const rawEd32 = new Uint8Array(spkiEd.subarray(spkiEd.length - 32));
  const edSig = new Uint8Array(nodeSign(null, msg, edPair.privateKey));
  assert.equal(await mobilePq.verifyEd25519(rawEd32, edSig, msg), true);
  assert.equal(await mobilePq.verifyEd25519(rawEd32, new Uint8Array(64), msg), false);
});

test("Slice 1B fail-closed mobile stockFetch & stockSocket reject foreign URLs, bad markers, and stale scope with zero ambient egress", async (t) => {
  const registry = createStockRemoteRegistry();
  const stockFetch = createRemoteOnlyStockFetch(registry);
  const stockSocket = createRemoteOnlyStockSocket(registry);

  let ambientFetchCalls = 0;
  let ambientWsCalls = 0;
  const origFetch = globalThis.fetch;
  const origWs = globalThis.WebSocket;
  globalThis.fetch = (async () => {
    ambientFetchCalls += 1;
    throw new Error("ambient fetch must never be called");
  }) as typeof globalThis.fetch;
  globalThis.WebSocket = class {
    constructor() {
      ambientWsCalls += 1;
      throw new Error("ambient WebSocket must never be called");
    }
  } as unknown as typeof globalThis.WebSocket;
  t.after(() => {
    globalThis.fetch = origFetch;
    globalThis.WebSocket = origWs;
    registry.releaseRemoteStock();
  });

  // 1. Unregistered/foreign URLs MUST fail closed immediately.
  for (const badUrl of [
    "https://api.commonswarm.com/v1/read",
    "https://evil.example/.well-known/t3/environment",
    "https://stock-unregistered.stock.invalid/.well-known/t3/environment",
  ]) {
    await assert.rejects(() => stockFetch(badUrl), /stock environment is unavailable/i);
  }
  for (const badWs of [
    "wss://evil.example/ws",
    "wss://stock-unregistered.stock.invalid/ws",
  ]) {
    assert.throws(() => stockSocket(badWs), /stock environment is unavailable/i);
  }

  // 2. Register an active remote stock environment, then verify bad markers / credentials / stale scope all fail closed.
  let scopeCurrent = true;
  const pinned: PinnedAccountContext = {
    loginId: "login-fence",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: (ws) => scopeCurrent && (!ws || ws === WORKSPACE_A),
  };
  registry.updateRemoteStock(pinned, [
    {
      host: {
        deviceId: "91000000-0000-4000-8000-000000000001",
        deviceGeneration: 1,
        ownerUserId: OWNER_ID,
        label: "Mac mini",
        controlKeyEpoch: 1,
        lastSeenAt: new Date().toISOString(),
        identityPubEd25519: "",
        secretBoxPubX25519: "",
        secretBoxPubSig: "",
      },
      binding: {
        bindingId: BINDING_ID,
        bindingEpoch: 1,
        deviceId: "91000000-0000-4000-8000-000000000001",
        deviceGeneration: 1,
        ownerUserId: OWNER_ID,
        primaryWorkspaceId: WORKSPACE_A,
        principalId: "seat-1",
        engineThreadId: "thread-1",
        inboundPolicy: "owner_only",
      },
      options: {
        apiUrl: API_URL,
        anonKey: ANON_KEY,
        getAccessToken: async () => {
          throw new Error("bad requests must fail before opening relay");
        },
        relayE2eeV2: {
          workspaceId: WORKSPACE_A,
          deviceKeyId: "dk-1",
          expectedHostFingerprintSha384: "a".repeat(96),
          pinnedHostPublicKey: {
            suite: "ed25519+ml-dsa-65",
            classicalPublicKey: new Uint8Array(32),
            mlDsa65PublicKey: new Uint8Array(1952),
          },
          ownerSigner: {
            suite: "ecdsa-p256+ml-dsa-65",
            clientKeyId: "ck-1",
            signClassical: () => {
              throw new Error("should not sign");
            },
            mlDsa65SecretKey: new Uint8Array(4032),
          },
        },
      },
    },
  ]);

  const env = registry.remoteStockEnvironments()[0]!;
  assert.ok(env);

  // Missing bearer on /api/auth/* or mismatched bearer on ANY path MUST reject before opening relay.
  await assert.rejects(
    () => stockFetch(`${env.httpOrigin}/api/auth/websocket-ticket/rpc`),
    /stock environment is unavailable/i,
  );
  await assert.rejects(
    () =>
      stockFetch(`${env.httpOrigin}/api/auth/websocket-ticket/rpc`, {
        headers: { authorization: "Bearer wrong-marker" },
      }),
    /stock environment is unavailable/i,
  );
  await assert.rejects(
    () =>
      stockFetch(`${env.httpOrigin}/.well-known/t3/environment`, {
        headers: { authorization: "Bearer wrong-marker" },
      }),
    /stock environment is unavailable/i,
  );
  await assert.rejects(
    () => stockFetch(`${env.httpOrigin}/.well-known/t3/environment#fragment`),
    /stock environment is unavailable/i,
  );
  assert.throws(
    () => stockSocket(env.socketUrl, { headers: { authorization: "Bearer wrong-marker" } }),
    /stock environment is unavailable/i,
  );
  assert.throws(
    () => stockSocket(env.socketUrl, ["subproto"]),
    /stock environment is unavailable/i,
  );

  // Stale scope synchronously invalidates remoteStockEnvironments() and rejects both HTTP and WS.
  scopeCurrent = false;
  await assert.rejects(
    () =>
      stockFetch(`${env.httpOrigin}/.well-known/t3/environment`, {
        headers: { authorization: `Bearer ${env.marker}` },
      }),
    /stock environment is unavailable/i,
  );
  assert.throws(
    () => stockSocket(env.socketUrl, { headers: { authorization: `Bearer ${env.marker}` } }),
    /stock environment is unavailable/i,
  );

  assert.equal(ambientFetchCalls, 0);
  assert.equal(ambientWsCalls, 0);
});

test("Slice 1B mobile hybrid OS-Keychain storage chunks ML-DSA-65 <= 1400 chars, requires zero crypto.subtle, and wipes on clearScope", async () => {
  const { mod } = createMockSwiftCryptoKitModule();
  const { port, entries } = createMemorySecureStore({ maxEntryBytes: 1500 });
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const store = new SecureStoreControlKeyStore({
    secureStore: port,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });

  const adapter = createMobileStockHybridKeyAdapter(store, API_URL);
  const pinned: PinnedAccountContext = {
    loginId: "login-hybrid-1",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);

  // Generate + persist + unseal strictly via native Keychain handle + SecureStore chunks.
  const record = await adapter.generate(pinned, "mobile");
  await store.putControlKey(keyScope, record);

  const pub = await adapter.getHybridPublicKey(pinned, record);
  assert.ok(pub && pqDecodeBase64Url(pub, { exactBytes: 1952 }).byteLength === 1952);
  assert.equal(adapter.matchesLogin?.(pinned, record), true);
  assert.equal(adapter.matchesLogin?.({ ...pinned, loginId: "other-login" }, record), false);

  const secret = await adapter.unsealMlDsaSecret(pinned, record);
  assert.equal(secret.byteLength, 4032);
  secret.fill(0);

  // Cold store reload over the same SecureStore map restores both handle and ML-DSA-65 chunks.
  const reloadedStore = new SecureStoreControlKeyStore({
    secureStore: port,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });
  const reloadedAdapter = createMobileStockHybridKeyAdapter(reloadedStore, API_URL);
  const loadedRec = await reloadedStore.getControlKey(keyScope);
  assert.ok(loadedRec);
  assert.equal(await reloadedAdapter.getHybridPublicKey(pinned, loadedRec), pub);
  await assert.rejects(
    () => reloadedAdapter.unsealMlDsaSecret({ ...pinned, loginId: "other-login" }, loadedRec),
    /Pair this client/,
  );

  // clearScope wipes control key, native handle, AND all ML-DSA-65 Keychain chunks.
  await reloadedStore.clearScope(keyScope);
  assert.equal(entries.size, 0, "clearScope must wipe all SecureStore entries including ML-DSA-65 chunks");
});

test("Hermes accepts a verified account key at enrollment and cold start without browser SHA-384", async (t) => {
  const { mod } = createMockSwiftCryptoKitModule();
  const pqProvider = createMobilePqCryptoProvider(mod);
  const { port } = createMemorySecureStore();
  const pinned: PinnedAccountContext = {
    loginId: "mobile-same-account",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };
  // Reproduce the actual mobile bootstrap. Only SHA-256 is installed on crypto.subtle.
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  t.mock.method(crypto.subtle, "digest", (algorithm: AlgorithmIdentifier, bytes: BufferSource) => {
    if ((typeof algorithm === "string" ? algorithm : algorithm.name) !== "SHA-256") {
      throw new Error("Unsupported mobile subtle.digest algorithm");
    }
    return digest(algorithm, bytes);
  });
  const rows: Record<string, unknown>[] = [];
  const open = () => {
    const store = new SecureStoreControlKeyStore({
      secureStore: port,
      nativeKeyHandleProvider: createNativeControlKeyHandleProvider(mod),
      requireNativeKeyHandle: true,
    });
    return createStockPairing(
      { apiUrl: API_URL, anonKey: ANON_KEY },
      store,
      {
        read: async () => ({ keys: rows }) as never,
        command: async (_, request) => {
          const cmd = request.command as Record<string, unknown>;
          assert.equal(cmd.account_trust, true);
          const pq = cmd.pq_v2 as Record<string, unknown>;
          const key = {
            key_id: cmd.key_id, user_id: OWNER_ID, label: cmd.label, client_kind: cmd.client_kind,
            public_key_p256: cmd.public_key_p256, fingerprint_sha256: cmd.fingerprint_sha256,
            created_at: new Date().toISOString(), revoked_at: null,
            account_trusted_at: new Date().toISOString(), pq_protocol_floor: 2,
            pq_suite: pq.suite, pq_pubkey_ml_dsa_65: pq.ml_dsa_65_public_key,
            pq_hybrid_fingerprint_sha384: pq.hybrid_fingerprint_sha384,
          };
          rows.push(key);
          return { status: "committed", key } as never;
        },
      },
      {
        clientKind: "mobile",
        cryptoProvider: store.getCryptoProvider(),
        pqProvider,
        hybridKeyAdapter: createMobileStockHybridKeyAdapter(store, API_URL),
      },
    );
  };
  assert.equal((await open().ensureKey(pinned)).kind, "ready");
  assert.equal((await open().ensureKey(pinned)).kind, "ready");
  assert.equal(rows.length, 1, "a trusted phone must not register a second key on relaunch");
  const tampered = { ...rows[0], pq_hybrid_fingerprint_sha384: "0".repeat(96) };
  assert.equal(await parseOwnerControlKeyRow(tampered, undefined, pqProvider), null);
  rows[0]!.revoked_at = new Date().toISOString();
  assert.equal((await open().ensureKey(pinned)).kind, "key_revoked");
  assert.equal(rows.length, 1, "revocation must not trigger re-enrollment");
});

test("Slice 1B end-to-end mobile OAuth -> account_auto enrollment -> PQ E2EE v2 stock hydration -> synchronous scope-switch disposal", (t) => exerciseMobileRelay(t, "fresh"));
test("Slice 1B an enrolled phone connects automatically when the live workspace roster arrives", (t) => exerciseMobileRelay(t, "restored"));
test("Slice 1B sign-out cancels enrollment before a pending workspace load finishes", (t) => exerciseMobileRelay(t, "cancel"));

async function exerciseMobileRelay(t: TestContext, mode: "fresh" | "restored" | "cancel") {
  const { mod } = createMockSwiftCryptoKitModule();
  const mobilePq = createMobilePqCryptoProvider(mod);
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: secureStorePort } = createMemorySecureStore();

  // 1. Create a real PQ v2 host device identity + signed account_auto attestation.
  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostPqV2 = await generateHostDeviceIdentityPqV2(hostIdentity);
  const hostSigner = createHostHybridSignerV2({ identity: hostIdentity, pqV2: hostPqV2 });
  const nowMs = Date.now();
  const attestation = await signHostDeviceAttestationV2({
    identity: hostIdentity,
    pqV2: hostPqV2,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs - 1_000,
    expiresAtMs: nowMs + 86_400_000,
  });

  // 2. Cloud directory & control-key registry backing MobileHost.
  const registeredCloudKeys: Array<Record<string, unknown>> = [];
  let enrolledClientKind: string | null = null;
  let enrolledAccountTrust: boolean | null = null;
  let enrolledOwnerPqPub: Uint8Array | null = null;
  let enrolledOwnerP256Pub: Uint8Array | null = null;
  let enrolledHybridFp: string | null = null;
  let enrolledKeyId: string | null = null;

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: testAuthorizeBuilder(API_URL),
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: OWNER_ID }),
        refreshToken: "ref-mobile-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@commonswarm.test", displayName: "Owner" },
      };
    },
    async verifyUser() {
      return { id: OWNER_ID, email: "owner@commonswarm.test", displayName: "Owner" };
    },
    async refreshSession() {
      return {
        accessToken: fakeJwt({ sub: OWNER_ID }),
        refreshToken: "ref-mobile-1",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { id: OWNER_ID, email: "owner@commonswarm.test", displayName: "Owner" },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const readCalls: string[] = [];
  const commandCalls: string[] = [];
  const activeId = "55555555-5555-4555-8555-555555555555";
  const retiredId = "55555555-5555-4555-8555-555555555556";
  const previousId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbf112";
  const releaseRoster = Promise.withResolvers<void>();
  const enrolling = Promise.withResolvers<{ pending: Promise<void> }>();
  const firstDirectory = Promise.withResolvers<MobileStockDirectoryStatus>();
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: true,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async (_pinned, req) => {
      readCalls.push(String(req.resource));
      if (req.resource === "workspaces") {
        return {
          workspaces: [
            { workspace_id: WORKSPACE_B, name: "Beta", role: "owner" },
            { workspace_id: WORKSPACE_A, name: "Alpha", role: "owner" },
          ],
        } as never;
      }
      if (req.resource === "account_agents" || req.resource === "roster") {
        // Beta is first but its only automatic binding belongs to a removed agent.
        if (req.resource === "roster") await releaseRoster.promise;
        return { agents: [
          {
            principal_id: activeId, owner_user_id: OWNER_ID, transport: "local",
            workspaces: [{ workspace_id: WORKSPACE_A }],
          },
          {
            principal_id: retiredId, owner_user_id: OWNER_ID, transport: "local",
            revoked_at: "2026-12-01", workspaces: [{ workspace_id: WORKSPACE_B }],
          },
        ] } as never;
      }
      if (req.resource === "my_owner_control_keys") {
        return { keys: registeredCloudKeys } as never;
      }
      if (req.resource === "my_host_devices") {
        return {
          devices: [
            {
              device_id: previousId,
              device_generation: 1,
              owner_user_id: OWNER_ID,
              label: "Mac mini v0.3.28",
              identity_pubkey_ed25519: "previous-signing",
              secret_box_pubkey_x25519: "previous-box",
              secret_box_pubkey_sig: "previous-sig",
              control_key_epoch: 1,
              last_seen_at: "2020-01-01T00:00:00.000Z",
              created_at: "2020-01-01T00:00:00.000Z",
              pq_protocol_floor: 1,
            },
            {
              device_id: hostIdentity.deviceId,
              device_generation: 1,
              owner_user_id: OWNER_ID,
              label: "Mac mini v0.3.28",
              identity_pubkey_ed25519: hostIdentity.identityPubEd25519,
              secret_box_pubkey_x25519: hostIdentity.secretBoxPubX25519,
              secret_box_pubkey_sig: hostIdentity.secretBoxPubSig,
              control_key_epoch: 1,
              last_seen_at: new Date().toISOString(),
              revoked_at: null,
              capabilities: { relay_e2ee_v2: true },
              pq_protocol_floor: 2,
              pq_suite: "ed25519+ml-dsa-65",
              pq_identity_key_id: hostPqV2.identityKeyId,
              pq_identity_pubkey_ml_dsa_65: hostPqV2.identityPubMlDsa65,
              pq_kem_key_id: hostPqV2.kemKeyId,
              pq_kem_pubkey_xwing: hostPqV2.xwingPub,
              pq_hybrid_fingerprint_sha384: attestation.fingerprintSha384,
              pq_device_attestation_v2: attestation.carrier,
              account_identity: {
                pairing_mode: "account_auto",
                device_generation: 1,
                identity_pubkey_ed25519: hostIdentity.identityPubEd25519,
                identity_pubkey_ml_dsa_65: hostPqV2.identityPubMlDsa65,
                identity_key_id: hostPqV2.identityKeyId,
                hybrid_fingerprint_sha384: attestation.fingerprintSha384,
                attestation: attestation.carrier,
                published_at: new Date().toISOString(),
              },
            },
          ],
        } as never;
      }
      if (req.resource === "my_agent_thread_bindings") {
        return {
          bindings: [
            {
              binding_id: "88888888-8888-4888-8888-888888888883",
              binding_epoch: 5,
              device_id: previousId,
              device_generation: 1,
              owner_user_id: OWNER_ID,
              primary_workspace_id: WORKSPACE_A,
              principal_id: activeId,
              engine_thread_id: "thread-previous",
              inbound_policy: "owner_only",
            },
            ...[WORKSPACE_B, WORKSPACE_A].map((workspace, i) => ({
              binding_id: "88888888-8888-4888-8888-88888888888" + i,
              binding_epoch: 1,
              device_id: hostIdentity.deviceId,
              device_generation: 1,
              owner_user_id: OWNER_ID,
              primary_workspace_id: workspace,
              principal_id: retiredId,
              engine_thread_id: "stale-" + i,
              inbound_policy: "owner_only",
              revoked_at: null,
            })),
            {
              binding_id: BINDING_ID,
              binding_epoch: 1,
              device_id: hostIdentity.deviceId,
              device_generation: 1,
              owner_user_id: OWNER_ID,
              primary_workspace_id: WORKSPACE_A,
              principal_id: activeId,
              engine_thread_id: "thread-stock-1",
              inbound_policy: "owner_only",
              revoked_at: null,
            },
          ],
        } as never;
      }
      return {} as never;
    },
    command: async (_pinned, req) => {
      const cmd = req.command as Record<string, unknown>;
      commandCalls.push(String(cmd.kind));
      if (cmd.kind === "register_owner_control_key") {
        const pqV2 = cmd.pq_v2 as Record<string, unknown>;
        const enrollmentPop = pqV2.enrollment_pop as Record<string, unknown>;
        const expectedChallengeNonce = pqDecodeBase64Url(String(enrollmentPop.challenge_nonce), {
          exactBytes: 32,
        });
        // Cryptographically verify the mobile-signed hybrid enrollment PoP!
        const verified = await verifyEnrollmentPopV2({
          carrier: pqV2.enrollment_pop,
          expectedRole: "owner",
          expectedOwnerUserId: OWNER_ID,
          expectedTargetId: `account:${OWNER_ID}`,
          expectedKeyId: String(cmd.key_id),
          expectedChallengeNonce,
          nowMs: Date.now(),
        });
        assert.equal(verified.ok, true, `enrollment PoP verification failed: ${verified.ok ? "" : verified.reason}`);
        assert.equal(verified.fingerprintSha384, pqV2.hybrid_fingerprint_sha384);
        enrolledClientKind = String(cmd.client_kind);
        enrolledAccountTrust = cmd.account_trust === true;
        enrolledKeyId = String(cmd.key_id);
        enrolledHybridFp = String(pqV2.hybrid_fingerprint_sha384);
        enrolledOwnerP256Pub = pqDecodeBase64Url(String(cmd.public_key_p256), { exactBytes: 65 });
        enrolledOwnerPqPub = pqDecodeBase64Url(String(pqV2.ml_dsa_65_public_key), { exactBytes: 1952 });

        const row = {
          key_id: cmd.key_id,
          user_id: OWNER_ID,
          client_kind: cmd.client_kind,
          label: cmd.label,
          algorithm: "ecdsa-p256",
          public_key_p256: cmd.public_key_p256,
          fingerprint_sha256: cmd.fingerprint_sha256,
          created_at: new Date().toISOString(),
          revoked_at: null,
          account_trusted_at: new Date().toISOString(),
          pq_suite: pqV2.suite,
          pq_pubkey_ml_dsa_65: pqV2.ml_dsa_65_public_key,
          pq_hybrid_fingerprint_sha384: pqV2.hybrid_fingerprint_sha384,
        };
        registeredCloudKeys.push(row);
        return { status: "committed", key: row } as never;
      }
      return { status: "committed" } as never;
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  // 3. In-memory PQ E2EE v2 host relay responder (simulates Mac mini v0.3.28 broker).
  const brokerE2ee = new BrokerRelayE2eeV2Manager({ nowMs: () => Date.now() });

  const activeSockets: FakeRelaySocket[] = [];
  let wireFramesCount = 0;
  let observedRpcEcho = "";

  class FakeRelaySocket implements RelayWebSocketLike {
    readyState = 0;
    private readonly listeners = {
      open: [] as Array<() => void>,
      message: [] as Array<(ev: { readonly data: unknown }) => void>,
      close: [] as Array<(ev: { readonly code?: number; readonly reason?: string }) => void>,
      error: [] as Array<(ev: unknown) => void>,
    };
    private inboundChain = Promise.resolve();

    constructor() {
      activeSockets.push(this);
      queueMicrotask(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        for (const fn of [...this.listeners.open]) fn();
      });
    }

    private emitServer(payload: unknown): void {
      if (this.readyState !== 1) return;
      const data = typeof payload === "string" ? payload : JSON.stringify(payload);
      for (const fn of [...this.listeners.message]) fn({ data });
    }

    send(data: string): void {
      wireFramesCount += 1;
      this.inboundChain = this.inboundChain
        .then(() => this.handleClientFrame(data))
        .catch((err) => {
          console.error("[FakeRelaySocket] handleClientFrame error:", err);
          this.close(1011, String(err));
        });
    }

    private async handleClientFrame(raw: string): Promise<void> {
      const msg = JSON.parse(raw) as Record<string, unknown>;
      if (msg.type === "auth") {
        this.emitServer({
          type: "auth_ok",
          protocol: "cs-relay-v1",
          role: "viewer",
          lane: "owner",
          capabilities: [RELAY_E2EE_V2_CAPABILITY, RELAY_STOCK_CAPABILITY],
          expires_at_ms: Date.now() + 60_000,
          server_time_ms: Date.now(),
        });
        return;
      }

      if (msg.type === "RelayHelloV2") {
        const acc = await brokerE2ee.acceptClientHelloV2({
          rawHello: raw,
          authorizeHello: (hello) => {
            assert.equal(hello.routing.client_key_id, enrolledKeyId);
            return {
              pinnedOwnerPublicKey: {
                suite: "ecdsa-p256+ml-dsa-65",
                classicalPublicKey: enrolledOwnerP256Pub!,
                mlDsa65PublicKey: enrolledOwnerPqPub!,
              },
              expectedOwnerFingerprintSha384: enrolledHybridFp!,
              allowExistingEd25519OwnerProfile: false,
              trustSource: "bridge",
            };
          },
          hostSigner,
        });
        this.emitServer(JSON.stringify(acc.serverHello));
        this.emitServer(JSON.stringify(acc.serverFinished));
        return;
      }

      if (msg.type === "RelayRecordV2") {
        const { entry, result } = await brokerE2ee.handleInboundRecordV2({
          rawRecord: raw,
          revalidateAuthority: () => {},
        });
        if (result.kind !== "app") return;
        const inner = decodeRelayV2InnerOwnerMessage(result.plaintextBytes);
        if (inner.kind === "stock_request") {
          const outer = inner.payload as Record<string, unknown>;
          const reqId = String(outer.id ?? "");
          const method = String(outer.method ?? "");
          const reqPayload = (outer.payload as Record<string, unknown>) ?? {};
          const sendEncrypted = async (
            kind: "stock_response" | "stock_event",
            outPayload: Record<string, unknown>,
          ) => {
            const recs = await entry.session.encryptApplicationPayload(
              encodeRelayV2InnerOwnerMessage({
                kind,
                payload: outPayload,
              } as never),
            );
            for (const r of recs) {
              this.emitServer(r.serializedJson);
            }
          };

          if (method === "register") {
            const envId = `stock-${BINDING_ID}-1-1`;
            await sendEncrypted("stock_response", {
              id: reqId,
              ok: true,
              data: { reference: "ref-mobile-1", environmentId: envId },
            });
          } else if (method === "http") {
            const segments = (reqPayload.segments as string[]) ?? [];
            const path = "/" + segments.join("/");
            if (path === "/.well-known/t3/environment") {
              await sendEncrypted("stock_response", {
                id: reqId,
                ok: true,
                data: {
                  status: 200,
                  headers: [["content-type", "application/json"]],
                  body: JSON.stringify({
                    environmentId: `stock-${BINDING_ID}-1-1`,
                    label: "raw-host-label",
                  }),
                },
              });
            } else {
              await sendEncrypted("stock_response", {
                id: reqId,
                ok: true,
                data: {
                  status: 200,
                  headers: [["content-type", "application/json"]],
                  body: JSON.stringify({ authenticated: path === "/api/auth/session" }),
                },
              });
            }
          } else if (method === "open") {
            const socketId = String(reqPayload.id ?? "");
            await sendEncrypted("stock_response", { id: reqId, ok: true, data: {} });
            await sendEncrypted("stock_event", { id: socketId, kind: "open" });
          } else if (method === "send") {
            const socketId = String(reqPayload.id ?? "");
            const frame = String(reqPayload.frame ?? "");
            observedRpcEcho = frame;
            await sendEncrypted("stock_response", { id: reqId, ok: true, data: {} });
            await sendEncrypted("stock_event", {
              id: socketId,
              kind: "message",
              frame: JSON.stringify({
                _tag: "Exit",
                requestId: 1,
                exit: { _tag: "Success", value: { threads: ["thread-stock-1"] } },
              }),
            });
          } else {
            await sendEncrypted("stock_response", { id: reqId, ok: true, data: {} });
          }
        }
      }
    }

    close(code?: number, reason?: string): void {
      if (this.readyState === 3) return;
      this.readyState = 3;
      for (const fn of [...this.listeners.close]) fn({ code, reason });
    }

    addEventListener(type: "open" | "message" | "close" | "error", listener: (...args: any[]) => void): void {
      this.listeners[type].push(listener as never);
    }

    removeEventListener(type: "open" | "message" | "close" | "error", listener: (...args: any[]) => void): void {
      const list = this.listeners[type];
      const idx = list.indexOf(listener as never);
      if (idx >= 0) list.splice(idx, 1);
    }
  }

  // Mock relay ticket minting fetch (returns scoped ticket matching host + binding).
  const mockRelayFetch = (async (input: string | URL) => {
    const urlStr = String(input);
    if (urlStr.includes("mint_relay_ticket") || urlStr.includes("/functions/v1/")) {
      return new Response(
        JSON.stringify({
          ticket: "relay-ticket-tok",
          role: "viewer",
          lane: "owner",
          relay_url: "wss://api.commonswarm.com/relay/v1",
          device_id: hostIdentity.deviceId,
          device_generation: 1,
          control_key_epoch: 1,
          binding_id: BINDING_ID,
          binding_epoch: 1,
          expires_at: new Date(Date.now() + 60_000).toISOString(),
          ttl_seconds: 60,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }) as typeof globalThis.fetch;

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: secureStorePort,
    webBrowser: {
      async openAuthSessionAsync(url, redirectUrl) {
        const state = testOAuthRedirect(url).searchParams.get("state")!;
        return { type: "success", url: `${redirectUrl}?code=mobile-ok&state=${encodeURIComponent(state)}` };
      },
    },
    goTrue,
    transport,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
    agentDmFetch: mockRelayFetch,
    agentDmWebSocketFactory: () => new FakeRelaySocket(),
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });

  if (mode === "restored") {
    const pairing = createStockPairing(host.config, host.controlKeys, host.connection, {
      clientKind: "mobile",
      cryptoProvider: host.controlKeys.getCryptoProvider(),
      pqProvider: mobilePq,
      hybridKeyAdapter: createMobileStockHybridKeyAdapter(host.controlKeys, API_URL),
    });
    assert.equal((await pairing.ensureKey(host.accounts.pinContext()!)).kind, "ready");
  }
  const wait = host.waitForWorkspaceLoad.bind(host);
  t.mock.method(host, "waitForWorkspaceLoad", (signal?: AbortSignal) => {
    const pending = wait(signal);
    enrolling.resolve({ pending });
    return pending;
  });

  const registry = createStockRemoteRegistry();
  const stockFetch = createRemoteOnlyStockFetch(registry);
  const stockSocket = createRemoteOnlyStockSocket(registry);

  let latestEnvCount = 0;
  let lastStatus: unknown = null;
  const envReady = new Promise<void>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => {
      rejectReady(
        new Error(
          `Timed out waiting for remote stock env; reads=${JSON.stringify(readCalls)}; cmds=${JSON.stringify(commandCalls)}; status=${JSON.stringify(lastStatus)}`,
        ),
      );
    }, 5_000);
    const unsub = registry.observeRemoteStock(() => {
      latestEnvCount = registry.remoteStockEnvironments().length;
      if (latestEnvCount > 0) {
        clearTimeout(timer);
        unsub();
        resolveReady();
      }
    });
    t.after(() => {
      clearTimeout(timer);
      unsub();
    });
  });

  const delivery: string[] = [];
  const controller = startMobileStockDirectory({
    host,
    installThreadOutboxDelivery: () => {
      delivery.push("start");
      return () => {
        delivery.push("stop");
        throw new Error("Simulated worker cleanup failure");
      };
    },
    pqProvider: mobilePq,
    webSocketFactory: () => new FakeRelaySocket(),
    fetchFn: mockRelayFetch,
    relayUrl: "wss://api.commonswarm.com/relay/v1",
    registry,
    onStatusChange: (status) => {
      lastStatus = status;
      if (status.pairedCount > 0) firstDirectory.resolve(status);
    },
  });
  t.after(() => controller.stop());

  // An account-level hint never authorizes a registered thread. Wait until the
  // workspace roster arrives, then connect without tapping or a manual refresh.
  if (mode === "restored") {
    const beforeRoster = await Promise.race([firstDirectory.promise, envReady.then(() => null)]);
    assert.ok(beforeRoster);
    assert.deepEqual(beforeRoster.threads, []);
  } else {
    const attempt = await Promise.race([enrolling.promise, envReady]);
    assert.ok(attempt);
    assert.deepEqual(commandCalls, [], "enrollment must not invalidate a delayed roster");
    if (mode === "cancel") {
      controller.suspendForSignOut();
      await assert.rejects(attempt.pending, { code: "stale_context" });
      releaseRoster.resolve();
      await host.signOut();
      assert.deepEqual(commandCalls, []);
      assert.deepEqual(delivery, []);
      assert.deepEqual(registry.remoteStockEnvironments(), []);
      return;
    }
  }
  assert.deepEqual(host.controller.getState().roster, []);
  assert.deepEqual(registry.remoteStockEnvironments(), []);
  assert.equal(latestEnvCount, 0);
  assert.deepEqual(delivery, []);
  releaseRoster.resolve();
  await envReady;
  assert.deepEqual(commandCalls, ["register_owner_control_key"]);
  assert.deepEqual(delivery, ["start"]);
  assert.equal(host.getAuthStateSnapshot().activeWorkspaceId, WORKSPACE_A);
  assert.equal(host.rememberedWorkspaceId(), null, "a first-run hint is not an explicit choice");
  assert.deepEqual(registry.remoteStockEnvironments().map((row) => row.threadId), ["thread-stock-1"]);

  // Verify account_auto mobile enrollment happened with client_kind: "mobile" and account_trust: true!
  assert.equal(enrolledClientKind, "mobile");
  assert.equal(enrolledAccountTrust, true);

  const env = registry.remoteStockEnvironments()[0]!;
  assert.equal(env.label, "Mac mini v0.3.28");
  assert.ok(env.httpOrigin.endsWith(".stock.invalid"));

  // The stock tunnel allows session reads, but never a separate T3 socket ticket POST.
  const descRes = await stockFetch(`${env.httpOrigin}/.well-known/t3/environment`);
  assert.equal(descRes.status, 200);
  const descJson = (await descRes.json()) as { environmentId: string; label: string };
  assert.equal(descJson.label, "Mac mini v0.3.28");

  await assert.rejects(
    () => stockFetch(`${env.httpOrigin}/api/auth/websocket-ticket/rpc`, {
      method: "POST",
      headers: { authorization: `Bearer ${env.marker}` },
    }),
    /stock environment is unavailable/i,
  );
  const sessionRes = await stockFetch(`${env.httpOrigin}/api/auth/session`, {
    headers: { authorization: `Bearer ${env.marker}` },
  });
  assert.equal(sessionRes.status, 200);
  assert.deepEqual(await sessionRes.json(), { authenticated: true });

  // 5. Open tunneled stock RPC WebSocket and complete an encrypted RPC round-trip!
  const ws = stockSocket(env.socketUrl, {
    headers: { authorization: `Bearer ${env.marker}` },
  });
  const rpcReply = await new Promise<string>((resolveReply, rejectReply) => {
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ _tag: "Request", id: 1, tag: "orchestration.subscribeShell", payload: {} }));
    });
    ws.addEventListener("message", (ev: Event) => {
      resolveReply(String((ev as MessageEvent).data));
    });
    ws.addEventListener("close", () => {
      rejectReply(new Error("socket closed before reply"));
    });
  });
  assert.ok(observedRpcEcho.includes("orchestration.subscribeShell"));
  assert.ok(rpcReply.includes("thread-stock-1"));
  assert.ok(wireFramesCount >= 4, "expected encrypted v2 handshake + application frames on wire");

  const status = lastStatus as MobileStockDirectoryStatus;
  assert.equal(status.devices.find((row) => row.deviceId === hostIdentity.deviceId)?.activeBindings, 1);
  const previous = status.devices.find((row) => row.deviceId === previousId);
  assert.equal(previous?.olderInstallation, true);
  assert.equal(previous?.activeBindings, 1);
  assert.equal(status.hostCount, 1);
  assert.equal(status.pairedCount, 1);
  assert.deepEqual(status.threads.map((row) => row.threadId), ["thread-stock-1"]);
  const binding = status.threads[0]!;
  assert.equal(binding.threadId, "thread-stock-1");
  assert.deepEqual(threadDestination(binding, status.scopeKey, status, registry.remoteStockEnvironments()), {
    environmentId: env.id,
    threadId: "thread-stock-1",
  });

  // 6. Workspace switch synchronously disposes active remote stock relays and closes open stockSocket!
  let wsClosed = false;
  ws.addEventListener("close", () => {
    wsClosed = true;
  });
  await host.selectWorkspace(WORKSPACE_B);
  assert.deepEqual(delivery, ["start", "stop"]);
  assert.deepEqual(registry.remoteStockEnvironments(), []);
  assert.equal(threadDestination(binding, status.scopeKey, status, registry.remoteStockEnvironments()), null);
  assert.equal(wsClosed, true, "workspace switch must synchronously close active stockSocket");
  assert.ok(
    activeSockets.every((s) => s.readyState === 3),
    "workspace switch must synchronously dispose all active PQ relay sockets",
  );
  await assert.rejects(
    () => stockFetch(`${env.httpOrigin}/.well-known/t3/environment`),
    /stock environment is unavailable/i,
  );
}

test("Slice 1B pre-security review regression 1: clearAccount wipes hybrid ML-DSA-65 chunks + account pins, and unadopted/stale candidates are disposed", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const mobilePq = createMobilePqCryptoProvider(mod);
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port, entries } = createMemorySecureStore();

  const store = new SecureStoreControlKeyStore({
    secureStore: port,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });
  const adapter = createMobileStockHybridKeyAdapter(store, API_URL);
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);
  const pinned: PinnedAccountContext = {
    loginId: "login-wipe-1",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  // 1. Persist active hybrid control key, an extra orphaned hybrid key (manifest-tracked via hybridKeyIds),
  //    and an account_auto pinned host identity.
  const activeRec = await adapter.generate(pinned, "mobile");
  await store.putControlKey(keyScope, activeRec);

  const orphanCandidate = await adapter.generate(pinned, "mobile");
  assert.notEqual(orphanCandidate.metadata.keyId, activeRec.metadata.keyId);

  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostPqV2 = await generateHostDeviceIdentityPqV2(hostIdentity);
  const nowMs = Date.now();
  const attestation = await signHostDeviceAttestationV2({
    identity: hostIdentity,
    pqV2: hostPqV2,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs - 1_000,
    expiresAtMs: nowMs + 86_400_000,
  });
  const hostDeviceId = hostIdentity.deviceId;
  await store.commitAccountPinnedHost(
    keyScope,
    {
      deviceId: hostDeviceId,
      deviceGeneration: 1,
      identityPubEd25519: hostIdentity.identityPubEd25519,
      sasFingerprint: attestation.sasFingerprint,
      pinnedAt: new Date(nowMs).toISOString(),
      trustSource: "account",
      pqV2: {
        v: 2,
        suite: "ed25519+ml-dsa-65",
        identityKeyId: hostPqV2.identityKeyId,
        identityClassicalPk: hostIdentity.identityPubEd25519,
        identityMlDsa65Pk: hostPqV2.identityPubMlDsa65,
        kemKeyId: hostPqV2.kemKeyId,
        xwingPk: hostPqV2.xwingPub,
        hybridFingerprintSha384: attestation.fingerprintSha384,
      },
    },
    null,
  );
  assert.ok(await store.getAccountPinnedHost(keyScope, hostDeviceId));

  // Verify unadopted candidate cleanup via createIfAbsent race loser & disposeUnusedCandidate.
  const loserCandidate = await adapter.generate(pinned, "mobile");
  const createRes = await store.createIfAbsent(keyScope, loserCandidate, { shouldReplace: () => false });
  assert.equal(createRes.created, false);
  assert.equal(createRes.record.metadata.keyId, activeRec.metadata.keyId);
  assert.equal(store.getHybridMlDsaMeta(keyScope, loserCandidate.metadata.keyId), null);
  assert.equal(
    [...entries.keys()].some((k) => k.includes(loserCandidate.metadata.keyId)),
    false,
    "race-loser ML-DSA-65 chunks must be wiped immediately",
  );
  assert.equal(
    [...keys.keys()].some((k) => k.includes(loserCandidate.metadata.keyId)),
    false,
    "race-loser native P-256 handle must be deleted immediately",
  );

  // Also test stale-context cancellation during stock-pairing createOrAdoptLocalKey disposes candidate!
  let currentFlag = true;
  const stalePinned: PinnedAccountContext = {
    loginId: "login-stale-gen",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 2,
    isCurrent: () => currentFlag,
  };
  let generatedStaleKeyId = "";
  const wrappingAdapter = {
    ...adapter,
    async generate(p: PinnedAccountContext, ck: "web" | "desktop" | "mobile") {
      const rec = await adapter.generate(p, ck);
      generatedStaleKeyId = rec.metadata.keyId;
      currentFlag = false; // Scope invalidated right after generate(), before putControlKey!
      return rec;
    },
  };
  const pairing = createStockPairing(
    { apiUrl: API_URL, anonKey: ANON_KEY },
    store,
    {
      read: async () => ({ keys: [] }) as never,
      command: async () => ({ status: "committed" }) as never,
    },
    {
      clientKind: "mobile",
      cryptoProvider: store.getCryptoProvider(),
      pqProvider: mobilePq,
      hybridKeyAdapter: wrappingAdapter,
    },
  );
  const ensureRes = await pairing.ensureKey(stalePinned, { clientKind: "mobile" });
  assert.equal(ensureRes.kind, "stale_context");
  assert.ok(generatedStaleKeyId.length > 0);
  assert.equal(
    [...entries.keys()].some((k) => k.includes(generatedStaleKeyId)),
    false,
    "stale-context candidate ML-DSA-65 chunks must be disposed",
  );
  assert.equal(
    [...keys.keys()].some((k) => k.includes(generatedStaleKeyId)),
    false,
    "stale-context candidate native P-256 handle must be deleted",
  );

  // Dispose the orphan candidate's native handle (leaving its ML-DSA-65 chunks to prove clearAccount wipes hybridKeyIds too).
  assert.ok(store.getHybridMlDsaMeta(keyScope, orphanCandidate.metadata.keyId));

  // 2. Sign-out calls clearAccount(accountId) WITHOUT origin: must wipe active + orphan hybrid ML-DSA-65 chunks AND account_pinned_host!
  await store.clearAccount(OWNER_ID);
  assert.equal(await store.getAccountPinnedHost(keyScope, hostDeviceId), null);
  assert.equal(store.getHybridMlDsaMeta(keyScope, activeRec.metadata.keyId), null);
  assert.equal(store.getHybridMlDsaMeta(keyScope, orphanCandidate.metadata.keyId), null);
  assert.equal(entries.size, 0, `clearAccount left stranded SecureStore keys: ${JSON.stringify([...entries.keys()])}`);
});

test("Slice 1B pre-security review regression 2: suspendForSignOut blocks late poll repopulation and account switch mid-loadAccountOverview selects Account B workspace", async (t) => {
  const { mod } = createMockSwiftCryptoKitModule();
  const mobilePq = createMobilePqCryptoProvider(mod);
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: secureStorePort } = createMemorySecureStore();

  const OWNER_B = "77777777-7777-4777-8777-777777777777";
  const WORKSPACE_B_USER = "88888888-8888-4888-8888-888888888888";

  let activeSignInUser: { id: string; email: string; displayName: string } = {
    id: OWNER_ID,
    email: "owner-a@commonswarm.test",
    displayName: "Owner A",
  };

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: testAuthorizeBuilder(API_URL),
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: activeSignInUser.id }),
        refreshToken: `ref-${activeSignInUser.id}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { ...activeSignInUser },
      };
    },
    async verifyUser() {
      return { ...activeSignInUser };
    },
    async refreshSession() {
      return {
        accessToken: fakeJwt({ sub: activeSignInUser.id }),
        refreshToken: `ref-${activeSignInUser.id}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { ...activeSignInUser },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  let releaseUserAWorkspaces!: () => void;
  let userAWorkspacesStarted!: () => void;
  const userAWorkspacesGate = new Promise<void>((r) => {
    releaseUserAWorkspaces = r;
  });
  const userAWorkspacesStartedPromise = new Promise<void>((r) => {
    userAWorkspacesStarted = r;
  });

  let releaseSlowDevicesPoll!: () => void;
  let slowDevicesPollStarted!: () => void;
  let blockSlowDevicesPoll = false;
  const slowDevicesPollGate = new Promise<void>((r) => {
    releaseSlowDevicesPoll = r;
  });
  const slowDevicesPollStartedPromise = new Promise<void>((r) => {
    slowDevicesPollStarted = r;
  });

  const hostIdentity = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostPqV2 = await generateHostDeviceIdentityPqV2(hostIdentity);
  const nowMs = Date.now();
  const attestationB = await signHostDeviceAttestationV2({
    identity: hostIdentity,
    pqV2: hostPqV2,
    ownerUserId: OWNER_B,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs - 1_000,
    expiresAtMs: nowMs + 86_400_000,
  });

  const registeredKeysB: Array<Record<string, unknown>> = [];
  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: true,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async (pinned, req) => {
      if (req.resource === "workspaces") {
        if (pinned.userId === OWNER_ID) {
          userAWorkspacesStarted();
          await userAWorkspacesGate;
          return { workspaces: [{ workspace_id: WORKSPACE_A, name: "Alpha", role: "owner" }] } as never;
        }
        return { workspaces: [{ workspace_id: WORKSPACE_B_USER, name: "BetaB", role: "owner" }] } as never;
      }
      if (req.resource === "my_owner_control_keys") {
        return { keys: registeredKeysB } as never;
      }
      if (req.resource === "roster") {
        return { agents: [{
          principal_id: "55555555-5555-4555-8555-555555555555",
          owner_user_id: OWNER_B,
          transport: "local",
        }] } as never;
      }
      if (req.resource === "my_host_devices") {
        if (blockSlowDevicesPoll) {
          slowDevicesPollStarted();
          await slowDevicesPollGate;
        }
        return {
          devices: [
            {
              device_id: hostIdentity.deviceId,
              device_generation: 1,
              owner_user_id: OWNER_B,
              label: "Host B",
              identity_pubkey_ed25519: hostIdentity.identityPubEd25519,
              secret_box_pubkey_x25519: hostIdentity.secretBoxPubX25519,
              secret_box_pubkey_sig: hostIdentity.secretBoxPubSig,
              control_key_epoch: 1,
              last_seen_at: new Date().toISOString(),
              revoked_at: null,
              capabilities: { relay_e2ee_v2: true },
              pq_protocol_floor: 2,
              pq_suite: "ed25519+ml-dsa-65",
              pq_identity_key_id: hostPqV2.identityKeyId,
              pq_identity_pubkey_ml_dsa_65: hostPqV2.identityPubMlDsa65,
              pq_kem_key_id: hostPqV2.kemKeyId,
              pq_kem_pubkey_xwing: hostPqV2.xwingPub,
              pq_hybrid_fingerprint_sha384: attestationB.fingerprintSha384,
              pq_device_attestation_v2: attestationB.carrier,
              account_identity: {
                pairing_mode: "account_auto",
                device_generation: 1,
                identity_pubkey_ed25519: hostIdentity.identityPubEd25519,
                identity_pubkey_ml_dsa_65: hostPqV2.identityPubMlDsa65,
                identity_key_id: hostPqV2.identityKeyId,
                hybrid_fingerprint_sha384: attestationB.fingerprintSha384,
                attestation: attestationB.carrier,
                published_at: new Date().toISOString(),
              },
            },
          ],
        } as never;
      }
      if (req.resource === "my_agent_thread_bindings") {
        return {
          bindings: [
            {
              binding_id: BINDING_ID,
              binding_epoch: 1,
              device_id: hostIdentity.deviceId,
              device_generation: 1,
              owner_user_id: OWNER_B,
              primary_workspace_id: WORKSPACE_B_USER,
              principal_id: "55555555-5555-4555-8555-555555555555",
              engine_thread_id: "thread-b-1",
              inbound_policy: "owner_only",
              revoked_at: null,
            },
          ],
        } as never;
      }
      return {} as never;
    },
    command: async (_pinned, req) => {
      const cmd = req.command as Record<string, unknown>;
      if (cmd.kind === "register_owner_control_key") {
        const pqV2 = cmd.pq_v2 as Record<string, unknown>;
        const row = {
          key_id: cmd.key_id,
          user_id: OWNER_B,
          client_kind: cmd.client_kind,
          label: cmd.label,
          algorithm: "ecdsa-p256",
          public_key_p256: cmd.public_key_p256,
          fingerprint_sha256: cmd.fingerprint_sha256,
          created_at: new Date().toISOString(),
          revoked_at: null,
          account_trusted_at: new Date().toISOString(),
          pq_suite: pqV2.suite,
          pq_pubkey_ml_dsa_65: pqV2.ml_dsa_65_public_key,
          pq_hybrid_fingerprint_sha384: pqV2.hybrid_fingerprint_sha384,
        };
        registeredKeysB.push(row);
        return { status: "committed", key: row } as never;
      }
      return { status: "committed" } as never;
    },
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: secureStorePort,
    webBrowser: {
      async openAuthSessionAsync(url, redirectUrl) {
        const state = testOAuthRedirect(url).searchParams.get("state")!;
        return { type: "success", url: `${redirectUrl}?code=ok&state=${encodeURIComponent(state)}` };
      },
    },
    goTrue,
    transport,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });

  const registry = createStockRemoteRegistry();
  const delivery: string[] = [];
  const controller = startMobileStockDirectory({
    host,
    installThreadOutboxDelivery: () => {
      delivery.push("start");
      return () => {
        delivery.push("stop");
      };
    },
    pqProvider: mobilePq,
    webSocketFactory: () => {
      throw new Error("socket should not open during directory race test");
    },
    relayUrl: "wss://api.commonswarm.com/relay/v1",
    registry,
  });
  t.after(() => controller.stop());

  // Wait until Account A's loadAccountOverview() is actively in flight, then switch to Account B!
  await userAWorkspacesStartedPromise;
  blockSlowDevicesPoll = true;
  await host.signOut();
  activeSignInUser = { id: OWNER_B, email: "owner-b@commonswarm.test", displayName: "Owner B" };
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });

  // Wait until Account B auto-selects WORKSPACE_B_USER AND starts its slow directory poll!
  await slowDevicesPollStartedPromise;
  assert.equal(host.getAuthStateSnapshot().activeWorkspaceId, WORKSPACE_B_USER);
  releaseUserAWorkspaces();

  // Now call suspendForSignOut() while Account B's directory poll is still in flight, then resolve the late poll!
  controller.suspendForSignOut();
  releaseSlowDevicesPoll();
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(delivery, [], "a late poll after sign-out must not start delivery");
  assert.deepEqual(
    registry.remoteStockEnvironments(),
    [],
    "late directory poll resolution after suspendForSignOut must NEVER repopulate remoteStockRegistry",
  );

  // If sign-out failed and the user is still signed in, resumeIfSignedIn recovers cleanly!
  blockSlowDevicesPoll = false;
  const recovered = new Promise<void>((resolveReady, rejectReady) => {
    const timer = setTimeout(() => rejectReady(new Error("resumeIfSignedIn did not recover")), 3_000);
    const unsub = registry.observeRemoteStock(() => {
      if (registry.remoteStockEnvironments().length > 0) {
        clearTimeout(timer);
        unsub();
        resolveReady();
      }
    });
  });
  controller.resumeIfSignedIn();
  await recovered;
  assert.equal(registry.remoteStockEnvironments()[0]?.label, "Host B");
  assert.deepEqual(delivery, ["start"]);
  controller.suspendForSignOut();
  controller.stop();
  assert.deepEqual(delivery, ["start", "stop"]);
});

test("Slice 1B pre-security review regression 3: remoteStockFetch enforces post-registration isCurrent(connection) fence with zero HTTP invokes", async () => {
  const env: RemoteStockEnvironment = {
    id: `stock-${BINDING_ID}-1-1`,
    label: "Mac mini",
    httpOrigin: `https://stock-${BINDING_ID}-1-1.stock.invalid`,
    socketUrl: `wss://stock-${BINDING_ID}-1-1.stock.invalid/ws`,
    marker: "marker-post-reg",
    cacheEpoch: 0,
    connected: false,
  };

  let resolveReg!: (grant: { reference: string; environmentId: string }) => void;
  const registration = new Promise<{ reference: string; environmentId: string }>((r) => {
    resolveReg = r;
  });
  let current = true;
  let httpInvokes = 0;

  const fakeConn = {
    environment: env,
    target: {} as never,
    pinned: {} as never,
    relay: {
      invoke: async (method: string) => {
        if (method === "http") httpInvokes += 1;
        return { ok: true, data: { status: 200, headers: [], body: "{}" } };
      },
      onEvent: () => () => {},
      dispose: () => {},
    } as never,
    registration,
    assets: new Map(),
  };

  const url = new URL(`${env.httpOrigin}/.well-known/t3/environment`);
  const req = new Request(url.toString());
  const fetchPromise = remoteStockFetch(env, req, url, {
    openRemoteStock: () => fakeConn,
    isRemoteStockCurrent: () => current,
    requireBearerForAuthPaths: true,
  });

  // Scope switches / disposes while registration is still pending, then registration resolves late.
  current = false;
  resolveReg({ reference: "ref-stale", environmentId: env.id });

  await assert.rejects(() => fetchPromise, /stock environment is unavailable/i);
  assert.equal(httpInvokes, 0, "stale connection after registration must issue ZERO relay.invoke('http') calls");
});

test("Slice 1B security review R1 regression 1: crash mid-write after journal + partial ML-DSA-65 private chunks is discovered and wiped on restart", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: basePort, entries } = createMemorySecureStore();

  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);
  let pqcWrites = 0;
  let sawManifestBeforeFirstChunk = false;
  const crashPort: MobileSecureStorePort = {
    ...basePort,
    setItem(key, value, opts) {
      const isPrivateChunkValue =
        !value.startsWith("{") &&
        !value.startsWith("[") &&
        !value.startsWith("A".repeat(100)) &&
        value.length > 0;
      if (isPrivateChunkValue) {
        if (pqcWrites === 0) {
          // Verify manifest already journaled the keyId BEFORE the very first private chunk write!
          sawManifestBeforeFirstChunk = [...entries.values()].some(
            (v) => v.includes('"hybridKeyIds"') && v.includes('"crash-key-1"'),
          );
        }
        basePort.setItem(key, value, opts);
        pqcWrites += 1;
        if (pqcWrites === 2) {
          throw new Error("SIMULATED_PROCESS_CRASH_MID_CHUNK_WRITE");
        }
        return;
      }
      basePort.setItem(key, value, opts);
    },
  };

  const crashedStore = new SecureStoreControlKeyStore({
    secureStore: crashPort,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });

  // Directly write partial chunks via putHybridMlDsaKey (simulating a hard process kill before catch runs).
  const secretBytes = new Uint8Array(4032).fill(0x42);
  const pubStr = "A".repeat(2603);
  assert.throws(
    () =>
      crashedStore.putHybridMlDsaKey(keyScope, "crash-key-1", {
        loginId: "login-crash",
        publicKey: pubStr,
        secretKey: secretBytes,
      }),
    /SIMULATED_PROCESS_CRASH_MID_CHUNK_WRITE/,
  );
  assert.equal(
    sawManifestBeforeFirstChunk,
    true,
    "manifest hybridKeyIds MUST be persisted BEFORE the first private ML-DSA-65 chunk write",
  );
  // Confirm partial private chunks exist on disk while pqm meta was never written!
  assert.equal(pqcWrites, 2, "must have written 2 partial private chunks before simulated crash");
  assert.equal(crashedStore.getHybridMlDsaMeta(keyScope, "crash-key-1"), null);

  // Cold restart: fresh SecureStoreControlKeyStore on the same backing SecureStore discovers and wipes all partial chunks!
  const restartedStore = new SecureStoreControlKeyStore({
    secureStore: basePort,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });
  await restartedStore.clearAccountControlKeyState(OWNER_ID);
  assert.equal(entries.size, 0, `restarted clearAccountControlKeyState left entries: ${JSON.stringify([...entries.keys()])}`);
  assert.equal(keys.size, 0);
});

test("Slice 1B security review R1 regression 2: delayed putControlKey/createIfAbsent races cannot republish cleared state or displace winner, and failed candidate delete retries across restart", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const baseNativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: secureStorePort, entries } = createMemorySecureStore();

  let pausedKeyId: string | null = null;
  let pausedVerifyStarted: (() => void) | null = null;
  let releasePausedVerify: (() => void) | null = null;
  let failDeleteOnceForKeyId: string | null = null;

  const racingNativeProvider: typeof baseNativeProvider = {
    ...baseNativeProvider,
    async getNonExtractableP256Key(scope, keyId, keyHandleRef) {
      const result = await baseNativeProvider.getNonExtractableP256Key(scope, keyId, keyHandleRef);
      if (pausedKeyId !== null && keyId === pausedKeyId) {
        pausedVerifyStarted?.();
        await new Promise<void>((r) => {
          releasePausedVerify = r;
        });
      }
      return result;
    },
    async deleteKey(scope, keyId, keyHandleRef) {
      if (failDeleteOnceForKeyId !== null && keyId === failDeleteOnceForKeyId) {
        failDeleteOnceForKeyId = null;
        throw new Error("TRANSIENT_KEYCHAIN_DELETE_FAILURE");
      }
      return baseNativeProvider.deleteKey(scope, keyId, keyHandleRef);
    },
  };

  const store = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: racingNativeProvider,
    requireNativeKeyHandle: true,
  });
  const adapter = createMobileStockHybridKeyAdapter(store, API_URL);
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);
  const pinned: PinnedAccountContext = {
    loginId: "login-race-1",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  // (a) Pause native handle verification inside putControlKey while concurrent clearAccountControlKeyState runs.
  const delayedRec = await adapter.generate(pinned, "mobile");
  pausedKeyId = delayedRec.metadata.keyId;
  const verifyStartedA = new Promise<void>((r) => {
    pausedVerifyStarted = r;
  });
  const putPromise = store.putControlKey(keyScope, delayedRec);
  await verifyStartedA;

  // Concurrent sign-out clear runs and completes while putControlKey is still paused!
  await store.clearAccountControlKeyState(OWNER_ID);
  pausedKeyId = null;
  releasePausedVerify!();

  await assert.rejects(() => putPromise, /aborted by concurrent clear/i);
  assert.equal(await store.getControlKey(keyScope), null, "delayed putControlKey must NOT republish cleared key");
  assert.equal(store.getHybridMlDsaMeta(keyScope, delayedRec.metadata.keyId), null);
  assert.equal(entries.size, 0, "delayed putControlKey must leave zero SecureStore entries after abort");
  assert.equal(keys.size, 0, "delayed putControlKey must leave zero native P-256 handles after abort");

  // (b) Pause Candidate A inside createIfAbsent while Candidate B wins!
  const candA = await adapter.generate(pinned, "mobile");
  const candB = await adapter.generate(pinned, "mobile");
  pausedKeyId = candA.metadata.keyId;
  const verifyStartedCandA = new Promise<void>((r) => {
    pausedVerifyStarted = r;
  });
  const createAPromise = store.createIfAbsent(keyScope, candA, { shouldReplace: () => false });
  await verifyStartedCandA;

  // Candidate B runs to completion and wins while Candidate A is still verifying!
  const createBRes = await store.createIfAbsent(keyScope, candB, { shouldReplace: () => false });
  assert.equal(createBRes.created, true);
  assert.equal(createBRes.record.metadata.keyId, candB.metadata.keyId);

  // Release Candidate A: must NOT displace Candidate B and must dispose Candidate A cleanly!
  pausedKeyId = null;
  releasePausedVerify!();
  const createARes = await createAPromise;
  assert.equal(createARes.created, false);
  assert.equal(createARes.record.metadata.keyId, candB.metadata.keyId);
  assert.equal((await store.getControlKey(keyScope))?.metadata.keyId, candB.metadata.keyId);
  assert.equal(store.getHybridMlDsaMeta(keyScope, candA.metadata.keyId), null);
  assert.equal(
    [...keys.keys()].some((k) => k.includes(candA.metadata.keyId)),
    false,
    "displaced Candidate A native handle must be deleted",
  );

  // (c) Simulate failed disposeUnusedCandidate (native delete throws once) -> retryable cleanup persists across restart!
  const candC = await adapter.generate(pinned, "mobile");
  failDeleteOnceForKeyId = candC.metadata.keyId;
  await assert.rejects(
    () => adapter.disposeUnusedCandidate!(pinned, candC),
    /TRANSIENT_KEYCHAIN_DELETE_FAILURE/,
  );
  assert.ok(
    store.listPendingNativeDeletes().some((rec) => rec.keyId === candC.metadata.keyId),
    "failed candidate native delete must persist a PendingNativeKeyDeleteRecord",
  );

  // Construct fresh store after restart and flush pending native deletes -> completes cleanly!
  const restartedStore = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: racingNativeProvider,
    requireNativeKeyHandle: true,
  });
  assert.ok(restartedStore.listPendingNativeDeletes().some((rec) => rec.keyId === candC.metadata.keyId));
  await restartedStore.flushPendingNativeDeletes({ accountId: OWNER_ID });
  assert.equal(restartedStore.listPendingNativeDeletes().length, 0);
  assert.equal(
    [...keys.keys()].some((k) => k.includes(candC.metadata.keyId)),
    false,
    "restarted flushPendingNativeDeletes must delete the failed candidate's native handle",
  );
  // Winner B is still completely intact!
  assert.equal((await restartedStore.getControlKey(keyScope))?.metadata.keyId, candB.metadata.keyId);
});

test("Slice 1B security review R1 regression 3: D5 continuity preserves per-owner SAS & account_auto host pins across switchAccount, signOut, and signOutAll, while explicit clearAllAccounts wipes pins", async (t) => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const nativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: secureStorePort, entries } = createMemorySecureStore();

  const OWNER_B = "99999999-9999-4999-8999-999999999999";
  let currentOAuthUser = { id: OWNER_ID, email: "owner-a@commonswarm.test", displayName: "Owner A" };

  const goTrue: GoTrueAuthPort = {
    buildPkceAuthorizeUrl: testAuthorizeBuilder(API_URL),
    async exchangePkceCode() {
      return {
        accessToken: fakeJwt({ sub: currentOAuthUser.id }),
        refreshToken: `ref-${currentOAuthUser.id}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { ...currentOAuthUser },
      };
    },
    async verifyUser() {
      return { ...currentOAuthUser };
    },
    async refreshSession() {
      return {
        accessToken: fakeJwt({ sub: currentOAuthUser.id }),
        refreshToken: `ref-${currentOAuthUser.id}`,
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
        user: { ...currentOAuthUser },
      };
    },
    async signOutLocal() {
      return { revoked: true };
    },
  };

  const transport: EnvironmentTransportPort = {
    getCapabilities: () => ({
      supportsCloudWorkspaces: true,
      supportsRealtimeSignals: false,
      supportsLocalWorktrees: false,
      supportsInlineDiffs: true,
      supportsTerminal: false,
      supportsAcpProviders: false,
    }),
    connect: async () => {},
    disconnect: async () => {},
    read: async () => ({}) as never,
    command: async () => ({ status: "committed" }) as never,
    subscribeWorkspaceSignals: async () => ({ unsubscribe() {} }),
  };

  const host = new MobileHost({
    config: { apiUrl: API_URL, anonKey: ANON_KEY },
    secureStore: secureStorePort,
    webBrowser: {
      async openAuthSessionAsync(url, redirectUrl) {
        const state = testOAuthRedirect(url).searchParams.get("state")!;
        return { type: "success", url: `${redirectUrl}?code=ok&state=${encodeURIComponent(state)}` };
      },
    },
    goTrue,
    transport,
    nativeKeyHandleProvider: nativeProvider,
    requireNativeKeyHandle: true,
  });
  t.after(() => host.destroy());

  await host.initialize();
  await host.signInWithOAuth({ provider: "github", purpose: "signed-out" });
  const loginA = host.getAuthStateSnapshot().activeAccount!.loginId;

  const keyScopeA = resolveControlKeyScope(API_URL, OWNER_ID);
  const adapter = createMobileStockHybridKeyAdapter(host.controlKeys, API_URL);

  // Store private hybrid control key + client_seq + BOTH manual SAS pin AND account_auto PQ v2 pin for Owner A.
  const hostIdManual = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostIdAuto = generateHostDeviceIdentity({ deviceGeneration: 1 });
  const hostAutoPq = await generateHostDeviceIdentityPqV2(hostIdAuto);
  const nowMs = Date.now();
  const attestationAuto = await signHostDeviceAttestationV2({
    identity: hostIdAuto,
    pqV2: hostAutoPq,
    ownerUserId: OWNER_ID,
    controlKeyEpoch: 1,
    issuedAtMs: nowMs - 1_000,
    expiresAtMs: nowMs + 86_400_000,
  });

  const pinnedA = host.accounts.pinContext()!;
  const recA1 = await adapter.generate(pinnedA, "mobile");
  await host.controlKeys.putControlKey(keyScopeA, recA1);
  assert.equal(await host.controlKeys.nextClientSeq(keyScopeA, hostIdAuto.deviceId, recA1.metadata.keyId), 1);

  await host.controlKeys.putPinnedHost(keyScopeA, {
    deviceId: hostIdManual.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: hostIdManual.identityPubEd25519,
    sasFingerprint: "1111-2222",
    pinnedAt: new Date(nowMs).toISOString(),
  });
  await host.controlKeys.commitAccountPinnedHost(keyScopeA, {
    deviceId: hostIdAuto.deviceId,
    deviceGeneration: 1,
    identityPubEd25519: hostIdAuto.identityPubEd25519,
    sasFingerprint: attestationAuto.sasFingerprint,
    pinnedAt: new Date(nowMs).toISOString(),
    trustSource: "account",
    pqV2: {
      v: 2,
      suite: "ed25519+ml-dsa-65",
      identityKeyId: hostAutoPq.identityKeyId,
      identityClassicalPk: hostIdAuto.identityPubEd25519,
      identityMlDsa65Pk: hostAutoPq.identityPubMlDsa65,
      kemKeyId: hostAutoPq.kemKeyId,
      xwingPk: hostAutoPq.xwingPub,
      hybridFingerprintSha384: attestationAuto.fingerprintSha384,
    },
  });

  // Add Account B and switchAccount(A -> B): private keys + seq MUST erase; public pins MUST survive!
  currentOAuthUser = { id: OWNER_B, email: "owner-b@commonswarm.test", displayName: "Owner B" };
  await host.signInWithOAuth({ provider: "github", purpose: "add-account" });
  const loginB = host.getAuthStateSnapshot().activeAccount!.loginId;
  await host.switchAccount(loginA);
  // Re-generate for A so A has active private key right before switchAccount(A -> B).
  const recA2 = await adapter.generate(host.accounts.pinContext()!, "mobile");
  await host.controlKeys.putControlKey(keyScopeA, recA2);
  assert.equal(await host.controlKeys.nextClientSeq(keyScopeA, hostIdAuto.deviceId, recA2.metadata.keyId), 1);

  await host.switchAccount(loginB);
  assert.equal(await host.controlKeys.getControlKey(keyScopeA), null, "switchAccount must wipe outgoing private control key");
  assert.equal(host.controlKeys.getHybridMlDsaMeta(keyScopeA, recA2.metadata.keyId), null, "switchAccount must wipe ML-DSA-65 chunks");
  assert.equal(await host.controlKeys.getLastClientSeq(keyScopeA, hostIdAuto.deviceId, recA2.metadata.keyId), 0, "switchAccount must wipe client_seq");
  assert.equal(keys.size, 0, "switchAccount must delete outgoing native P-256 handle");
  assert.ok(await host.controlKeys.getPinnedHost(keyScopeA, hostIdManual.deviceId), "D5: switchAccount must preserve manual SAS pin");
  assert.ok(await host.controlKeys.getAccountPinnedHost(keyScopeA, hostIdAuto.deviceId), "D5: switchAccount must preserve account_auto pin");

  // Switch back to Owner A, re-enroll private key + seq, then run ordinary signOut(loginA):
  // private keys + seq MUST erase; public pins MUST STILL survive for same-owner return!
  await host.switchAccount(loginA);
  const recA3 = await adapter.generate(host.accounts.pinContext()!, "mobile");
  await host.controlKeys.putControlKey(keyScopeA, recA3);
  assert.equal(await host.controlKeys.nextClientSeq(keyScopeA, hostIdAuto.deviceId, recA3.metadata.keyId), 1);

  await host.signOut(loginA);
  assert.equal(await host.controlKeys.getControlKey(keyScopeA), null, "signOut must wipe private control key");
  assert.equal(host.controlKeys.getHybridMlDsaMeta(keyScopeA, recA3.metadata.keyId), null, "signOut must wipe ML-DSA-65 chunks");
  assert.equal(await host.controlKeys.getLastClientSeq(keyScopeA, hostIdAuto.deviceId, recA3.metadata.keyId), 0, "signOut must wipe client_seq");
  assert.equal(keys.size, 0, "signOut must delete native P-256 handle");
  assert.ok(await host.controlKeys.getPinnedHost(keyScopeA, hostIdManual.deviceId), "D5: signOut must preserve manual SAS pin");
  assert.ok(await host.controlKeys.getAccountPinnedHost(keyScopeA, hostIdAuto.deviceId), "D5: signOut must preserve account_auto pin");

  // Re-sign-in Owner A + enroll private keys for both Owner A and Owner B, then run signOutAll:
  // D5 requires signOutAll to wipe ALL private P-256 + ML-DSA-65 + client_seq across all accounts
  // while STILL preserving owner-scoped public SAS and account_auto pins!
  currentOAuthUser = { id: OWNER_ID, email: "owner-a@commonswarm.test", displayName: "Owner A" };
  await host.signInWithOAuth({ provider: "github", purpose: "add-account" });
  const keyScopeB = resolveControlKeyScope(API_URL, OWNER_B);
  const recA4 = await adapter.generate(host.accounts.pinContext()!, "mobile");
  await host.controlKeys.putControlKey(keyScopeA, recA4);
  assert.equal(await host.controlKeys.nextClientSeq(keyScopeA, hostIdAuto.deviceId, recA4.metadata.keyId), 1);

  await host.switchAccount(loginB);
  const recB1 = await adapter.generate(host.accounts.pinContext()!, "mobile");
  await host.controlKeys.putControlKey(keyScopeB, recB1);
  assert.equal(await host.controlKeys.nextClientSeq(keyScopeB, hostIdAuto.deviceId, recB1.metadata.keyId), 1);

  await host.signOutAll();
  assert.equal(await host.controlKeys.getControlKey(keyScopeA), null, "signOutAll must wipe Owner A private control key");
  assert.equal(await host.controlKeys.getControlKey(keyScopeB), null, "signOutAll must wipe Owner B private control key");
  assert.equal(host.controlKeys.getHybridMlDsaMeta(keyScopeA, recA4.metadata.keyId), null, "signOutAll must wipe Owner A ML-DSA-65 chunks");
  assert.equal(host.controlKeys.getHybridMlDsaMeta(keyScopeB, recB1.metadata.keyId), null, "signOutAll must wipe Owner B ML-DSA-65 chunks");
  assert.equal(await host.controlKeys.getLastClientSeq(keyScopeA, hostIdAuto.deviceId, recA4.metadata.keyId), 0, "signOutAll must wipe Owner A client_seq");
  assert.equal(await host.controlKeys.getLastClientSeq(keyScopeB, hostIdAuto.deviceId, recB1.metadata.keyId), 0, "signOutAll must wipe Owner B client_seq");
  assert.equal(keys.size, 0, "signOutAll must delete all native P-256 handles across accounts");
  assert.ok(await host.controlKeys.getPinnedHost(keyScopeA, hostIdManual.deviceId), "D5: signOutAll must preserve owner-scoped manual SAS pin");
  assert.ok(await host.controlKeys.getAccountPinnedHost(keyScopeA, hostIdAuto.deviceId), "D5: signOutAll must preserve owner-scoped account_auto pin");

  // Explicit clearAllAccounts performs full trust reset and wipes BOTH SAS and account_auto pins!
  await host.controlKeys.clearAllAccounts();
  assert.equal(await host.controlKeys.getPinnedHost(keyScopeA, hostIdManual.deviceId), null, "clearAllAccounts must wipe manual SAS pin");
  assert.equal(await host.controlKeys.getAccountPinnedHost(keyScopeA, hostIdAuto.deviceId), null, "clearAllAccounts must wipe account_auto pin");
  assert.equal(
    [...entries.keys()].some((k) => {
      const dk = k.startsWith("cs_v1_") ? Buffer.from(k.slice(6), "hex").toString("utf8") : k;
      return dk.startsWith("cs:ck:");
    }),
    false,
    "clearAllAccounts must leave zero control-key or host-pin entries in SecureStore",
  );
});

test("Slice 1B security review R2 regression: concurrent clear awaiting native delete never clobbers new manifest entries or strands private chunks/handles", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const baseNativeProvider = createNativeControlKeyHandleProvider(mod);
  const { port: secureStorePort, entries } = createMemorySecureStore();

  let pauseDeleteKeyId: string | null = null;
  let deletePaused: (() => void) | null = null;
  let releaseDelete: (() => void) | null = null;

  let pauseGenerateOnce = false;
  let generatePaused: (() => void) | null = null;
  let releaseGenerate: (() => void) | null = null;

  const racingProvider: typeof baseNativeProvider = {
    ...baseNativeProvider,
    async generateNonExtractableP256Key(scope, keyId) {
      const rec = await baseNativeProvider.generateNonExtractableP256Key(scope, keyId);
      if (pauseGenerateOnce) {
        pauseGenerateOnce = false;
        generatePaused?.();
        await new Promise<void>((r) => {
          releaseGenerate = r;
        });
      }
      return rec;
    },
    async deleteKey(scope, keyId, keyHandleRef) {
      if (pauseDeleteKeyId !== null && keyId === pauseDeleteKeyId) {
        pauseDeleteKeyId = null;
        deletePaused?.();
        await new Promise<void>((r) => {
          releaseDelete = r;
        });
      }
      return baseNativeProvider.deleteKey(scope, keyId, keyHandleRef);
    },
  };

  const store = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: racingProvider,
    requireNativeKeyHandle: true,
  });
  const adapter = createMobileStockHybridKeyAdapter(store, API_URL);
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);
  const pinned: PinnedAccountContext = {
    loginId: "login-r2-1",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  // (a) clearAccountControlKeyState awaits native deleteKey on oldRec while a new generate() starts mid-clear!
  const oldRec = await adapter.generate(pinned, "mobile");
  await store.putControlKey(keyScope, oldRec);

  pauseDeleteKeyId = oldRec.metadata.keyId;
  const deleteStarted = new Promise<void>((r) => {
    deletePaused = r;
  });
  const clearPromise = store.clearAccountControlKeyState(OWNER_ID);
  await deleteStarted;

  // Start a fresh generate() while clearPromise is paused inside wipeOriginSerialized's deleteKey await.
  const newGenPromise = adapter.generate({ ...pinned, loginId: "login-r2-2" }, "mobile");
  // Let generate() create its P-256 key and journal into the manifest before releasing oldRec's deleteKey.
  await new Promise((r) => setTimeout(r, 15));
  releaseDelete!();

  await clearPromise;
  const newRec = await newGenPromise;
  assert.notEqual(newRec.metadata.keyId, oldRec.metadata.keyId);
  // New candidate MUST still be journaled in manifest (not clobbered by stale wipeOriginSerialized snapshot)
  // AND its ML-DSA-65 chunks must be intact and discoverable by a subsequent clear!
  assert.ok(store.getHybridMlDsaMeta(keyScope, newRec.metadata.keyId));
  assert.ok(
    [...entries.values()].some((v) => v.includes('"hybridKeyIds"') && v.includes(newRec.metadata.keyId)),
    "wipeOriginSerialized must NOT clobber concurrently journaled newKeyId in manifest",
  );
  await store.clearAccountControlKeyState(OWNER_ID);
  assert.equal(entries.size, 0, "subsequent clear must discover and wipe every chunk of newRec");
  assert.equal(keys.size, 0, "subsequent clear must delete newRec native P-256 handle");

  // (b) generate() started BEFORE clearAccountControlKeyState (paused mid-generateNonExtractableP256Key):
  //     concurrent clear queues behind active issuance while synchronously bumping clear generation,
  //     keeping the manifest journal durable until issuance settles and disposes its native handle!
  pauseGenerateOnce = true;
  const genStarted = new Promise<void>((r) => {
    generatePaused = r;
  });
  const staleGenPromise = adapter.generate({ ...pinned, loginId: "login-r2-3" }, "mobile");
  await genStarted;

  // Concurrent clear starts while generate() is paused inside generateNonExtractableP256Key!
  const clearDuringGen = store.clearAccountControlKeyState(OWNER_ID);
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(
    [...entries.values()].some((v) => v.includes('"hybridKeyIds"') && v.includes('"nativeKeyRefs"')),
    "journal must remain durably persisted while paused native creation is in flight",
  );
  releaseGenerate!();

  await assert.rejects(() => staleGenPromise, /aborted by concurrent clear/i);
  await clearDuringGen;
  assert.equal(entries.size, 0, "aborted generate() must leave ZERO private chunks or manifest entries");
  assert.equal(keys.size, 0, "aborted generate() must leave ZERO native P-256 handles");
});

test("Slice 1B security review R2 native/JS boundary crash: pre-journaled deterministic tag and hybrid-only manifest entry both erase Keychain handle on cold restart", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const { port: secureStorePort, entries } = createMemorySecureStore();
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);

  // (a) Simulate a hard process exit RIGHT AFTER native Keychain creates the P-256 handle
  //     and BEFORE JS receives or records the returned ref (and without catch cleanup running).
  let createdTag = "";
  let sawPreJournaledTag = false;
  const crashingNativeMod: CommonSwarmControlKeyNativeModule = {
    ...mod,
    async generateNonExtractableP256Key(tag: string) {
      // Verify deterministic native tag is ALREADY persisted in the manifest BEFORE Keychain creates the key!
      sawPreJournaledTag = [...entries.values()].some(
        (v) => v.includes('"nativeKeyRefs"') && v.includes(tag),
      );
      await mod.generateNonExtractableP256Key(tag);
      createdTag = tag;
      // Simulate hard process exit: skip adapter catch by throwing from a direct provider call,
      // leaving the Keychain handle created while JS never saw the returned NativeKeyHandleRecord.
      throw new Error("SIMULATED_NATIVE_JS_BOUNDARY_CRASH");
    },
  };
  const crashingProvider = createNativeControlKeyHandleProvider(crashingNativeMod);
  const storeBeforeCrash = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: crashingProvider,
    requireNativeKeyHandle: true,
  });

  // Exercise the exact pre-journal sequence used by createMobileStockHybridKeyAdapter.generate()
  // without running JS catch cleanup (simulating OS SIGKILL right after native Keychain write).
  const crashedKeyId = "boundary-crash-key-1";
  const expectedRef = crashingProvider.deriveKeyHandleRef!(keyScope, crashedKeyId);
  storeBeforeCrash.journalHybridCandidate(keyScope, crashedKeyId, expectedRef);
  await assert.rejects(
    () => crashingProvider.generateNonExtractableP256Key(keyScope, crashedKeyId),
    /SIMULATED_NATIVE_JS_BOUNDARY_CRASH/,
  );
  assert.equal(sawPreJournaledTag, true, "deterministic native tag MUST be journaled BEFORE Keychain creates key");
  assert.equal(keys.size, 1, "native Keychain handle exists after simulated SIGKILL");
  assert.equal(createdTag, expectedRef);

  // Cold restart with clean production provider: clearAccountControlKeyState discovers and deletes Keychain handle!
  const cleanProvider = createNativeControlKeyHandleProvider(mod);
  const restartedStore = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: cleanProvider,
    requireNativeKeyHandle: true,
  });
  await restartedStore.clearAccountControlKeyState(OWNER_ID);
  assert.equal(keys.size, 0, "cold-start cleanup must delete the pre-journaled native Keychain handle");
  assert.equal(entries.size, 0);

  // (b) Hybrid-only manifest entry (hybridKeyIds present, nativeKeyRefs & keyIds absent):
  //     wipeOriginSerialized must STILL derive the deterministic tag via deriveKeyHandleRef and delete the Keychain handle!
  const hybridOnlyKeyId = "hybrid-only-crash-key-2";
  const derivedTag = cleanProvider.deriveKeyHandleRef!(keyScope, hybridOnlyKeyId);
  await mod.generateNonExtractableP256Key(derivedTag);
  assert.equal(keys.size, 1);
  // Journal ONLY hybridKeyIds (no nativeKeyRefs, no keyIds).
  restartedStore.journalHybridCandidate(keyScope, hybridOnlyKeyId);
  assert.equal(
    [...entries.values()].some((v) => v.includes('"nativeKeyRefs"')),
    false,
    "setup precondition: hybrid-only manifest entry has no nativeKeyRefs",
  );

  const restartedStore2 = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: cleanProvider,
    requireNativeKeyHandle: true,
  });
  await restartedStore2.clearAccountControlKeyState(OWNER_ID);
  assert.equal(keys.size, 0, "hybrid-only manifest entry must STILL erase its native Keychain handle via deriveKeyHandleRef");
  assert.equal(entries.size, 0);
});

test("Slice 1B security review R3 regression: enrollMobileOwnerControlKey serializes native issuance with concurrent clearAccountControlKeyState and clearScope", async () => {
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);

  for (const clearMode of ["clearAccountControlKeyState", "clearScope"] as const) {
    const { mod, keys } = createMockSwiftCryptoKitModule();
    const { port: secureStorePort, entries } = createMemorySecureStore();

    let enteredBeforeCreate!: () => void;
    const creationEntered = new Promise<void>((r) => {
      enteredBeforeCreate = r;
    });
    let releaseBeforeCreate!: () => void;
    const gateBeforeCreate = new Promise<void>((r) => {
      releaseBeforeCreate = r;
    });
    let crashSnapshot: {
      entries: Map<string, string>;
      keys: Map<string, { privateKey: KeyObject; publicKeyRaw: Uint8Array }>;
    } | null = null;
    let pendingTag = "";

    const delayedMod: CommonSwarmControlKeyNativeModule = {
      ...mod,
      async generateNonExtractableP256Key(tag: string) {
        pendingTag = tag;
        // Pause strictly BEFORE native Keychain handle exists!
        assert.equal(keys.size, 0, "native handle must NOT exist yet when pause begins");
        enteredBeforeCreate();
        await gateBeforeCreate;
        const created = await mod.generateNonExtractableP256Key(tag);
        // Capture a crash snapshot right after late native creation and before JS resumes.
        crashSnapshot = {
          entries: new Map(entries),
          keys: new Map(keys),
        };
        return created;
      },
    };

    const delayedProvider = createNativeControlKeyHandleProvider(delayedMod);
    const store = new SecureStoreControlKeyStore({
      secureStore: secureStorePort,
      nativeKeyHandleProvider: delayedProvider,
      requireNativeKeyHandle: true,
    });

    const enrollPromise = enrollMobileOwnerControlKey(store, keyScope, {
      keyId: `enroll-r3-${clearMode}`,
      label: "iPhone R3",
    });
    await creationEntered;

    // Trigger concurrent clear while native creation is still pending BEFORE handle exists.
    const clearPromise =
      clearMode === "clearAccountControlKeyState"
        ? store.clearAccountControlKeyState(OWNER_ID)
        : store.clearScope(keyScope);
    await new Promise((r) => setTimeout(r, 15));

    // Journal MUST remain durably persisted in the manifest while creation is pending so a
    // crash right after late native creation is recoverable on cold restart.
    assert.ok(
      [...entries.values()].some(
        (v) =>
          v.includes('"hybridKeyIds"') &&
          v.includes(`enroll-r3-${clearMode}`) &&
          v.includes(pendingTag),
      ),
      `${clearMode}: journal must NOT be removed while native creation is pending`,
    );

    releaseBeforeCreate();
    await assert.rejects(
      () => enrollPromise,
      /aborted by concurrent clear/i,
      `${clearMode}: enrollMobileOwnerControlKey must fail closed after concurrent clear`,
    );
    await clearPromise;

    // ZERO active control key published and ZERO native handle surviving in Keychain.
    assert.equal(
      await store.getControlKey(keyScope),
      null,
      `${clearMode}: zero active control key may be published after concurrent clear`,
    );
    assert.equal(keys.size, 0, `${clearMode}: zero native P-256 handle may survive in Keychain`);
    assert.equal(entries.size, 0, `${clearMode}: zero manifest or slot entries may remain`);

    // Verify cold-restart recovery on the snapshot captured right after late native creation:
    // even if the process was killed before JS resumed, cold cleanup erases the Keychain handle!
    assert.ok(crashSnapshot, `${clearMode}: crash snapshot must be captured after late creation`);
    assert.equal(crashSnapshot!.keys.size, 1, "crash snapshot contains the late-created native handle");
    const recoveryEntries = crashSnapshot!.entries;
    const recoveryKeys = crashSnapshot!.keys;
    const recoveryPort: MobileSecureStorePort = {
      getItem: (k) => recoveryEntries.get(k) ?? null,
      setItem: (k, v) => {
        recoveryEntries.set(k, v);
      },
      deleteItem: async (k) => {
        recoveryEntries.delete(k);
      },
      isAvailable: async () => true,
    };
    const recoveryMod: CommonSwarmControlKeyNativeModule = {
      ...mod,
      async deleteKey(tag: string) {
        recoveryKeys.delete(tag);
      },
      async getPublicKey(tag: string) {
        const rec = recoveryKeys.get(tag);
        if (!rec) return null;
        return {
          keyHandleRef: tag,
          publicKeyRawBase64: Buffer.from(rec.publicKeyRaw).toString("base64"),
          hardwareBacked: false,
        };
      },
    };
    const recoveryStore = new SecureStoreControlKeyStore({
      secureStore: recoveryPort,
      nativeKeyHandleProvider: createNativeControlKeyHandleProvider(recoveryMod),
      requireNativeKeyHandle: true,
    });
    await recoveryStore.clearAccountControlKeyState(OWNER_ID);
    assert.equal(
      recoveryKeys.size,
      0,
      `${clearMode}: cold-restart recovery must erase late-created native handle`,
    );
    assert.equal(recoveryEntries.size, 0);
  }
});

test("Slice 1B security review R3 regression: createMobileStockHybridKeyAdapter.generate() serializes native issuance with concurrent clear before handle exists", async () => {
  const { mod, keys } = createMockSwiftCryptoKitModule();
  const { port: secureStorePort, entries } = createMemorySecureStore();
  const keyScope = resolveControlKeyScope(API_URL, OWNER_ID);

  let enteredBeforeCreate!: () => void;
  const creationEntered = new Promise<void>((r) => {
    enteredBeforeCreate = r;
  });
  let releaseBeforeCreate!: () => void;
  const gateBeforeCreate = new Promise<void>((r) => {
    releaseBeforeCreate = r;
  });
  let pendingTag = "";
  let crashSnapshot: {
    entries: Map<string, string>;
    keys: Map<string, { privateKey: KeyObject; publicKeyRaw: Uint8Array }>;
  } | null = null;

  const delayedMod: CommonSwarmControlKeyNativeModule = {
    ...mod,
    async generateNonExtractableP256Key(tag: string) {
      pendingTag = tag;
      assert.equal(keys.size, 0, "native handle must NOT exist yet before delayed creation resumes");
      enteredBeforeCreate();
      await gateBeforeCreate;
      const created = await mod.generateNonExtractableP256Key(tag);
      crashSnapshot = {
        entries: new Map(entries),
        keys: new Map(keys),
      };
      return created;
    },
  };

  const store = new SecureStoreControlKeyStore({
    secureStore: secureStorePort,
    nativeKeyHandleProvider: createNativeControlKeyHandleProvider(delayedMod),
    requireNativeKeyHandle: true,
  });
  const adapter = createMobileStockHybridKeyAdapter(store, API_URL);
  const pinned: PinnedAccountContext = {
    loginId: "login-r3-hybrid",
    userId: OWNER_ID,
    workspaceId: WORKSPACE_A,
    viewGeneration: 1,
    isCurrent: () => true,
  };

  const genPromise = adapter.generate(pinned, "mobile");
  await creationEntered;

  // Concurrent clear runs BEFORE native handle exists!
  const clearPromise = store.clearAccountControlKeyState(OWNER_ID);
  await new Promise((r) => setTimeout(r, 15));

  // Journal MUST remain durably persisted in the manifest while creation is pending.
  assert.ok(
    [...entries.values()].some(
      (v) => v.includes('"hybridKeyIds"') && v.includes('"nativeKeyRefs"') && v.includes(pendingTag),
    ),
    "hybrid issuance journal must survive in manifest while delayed native creation is pending",
  );
  // Zero ML-DSA-65 chunks may have been written yet.
  assert.equal(
    [...entries.keys()].some((k) => k.startsWith("cs_pqc_")),
    false,
    "zero ML-DSA-65 private chunks may exist while native creation is pending",
  );

  releaseBeforeCreate();
  await assert.rejects(() => genPromise, /aborted by concurrent clear/i);
  await clearPromise;

  assert.equal(
    [...entries.keys()].some((k) => k.startsWith("cs_pqc_")),
    false,
    "zero ML-DSA-65 private chunks may be written after concurrent clear",
  );
  assert.equal(keys.size, 0, "zero native P-256 handle may survive after concurrent clear");
  assert.equal(entries.size, 0, "manifest must be clean after concurrent clear + disposal");

  // Cold-restart recovery from snapshot right after late native creation must erase the handle!
  assert.ok(crashSnapshot, "crash snapshot must exist");
  assert.equal(crashSnapshot!.keys.size, 1);
  const recoveryEntries = crashSnapshot!.entries;
  const recoveryKeys = crashSnapshot!.keys;
  const recoveryPort: MobileSecureStorePort = {
    getItem: (k) => recoveryEntries.get(k) ?? null,
    setItem: (k, v) => {
      recoveryEntries.set(k, v);
    },
    deleteItem: async (k) => {
      recoveryEntries.delete(k);
    },
    isAvailable: async () => true,
  };
  const recoveryMod: CommonSwarmControlKeyNativeModule = {
    ...mod,
    async deleteKey(tag: string) {
      recoveryKeys.delete(tag);
    },
  };
  const recoveryStore = new SecureStoreControlKeyStore({
    secureStore: recoveryPort,
    nativeKeyHandleProvider: createNativeControlKeyHandleProvider(recoveryMod),
    requireNativeKeyHandle: true,
  });
  await recoveryStore.clearAccountControlKeyState(OWNER_ID);
  assert.equal(recoveryKeys.size, 0, "cold-restart recovery must erase late-created hybrid native handle");
  assert.equal(recoveryEntries.size, 0);
});
