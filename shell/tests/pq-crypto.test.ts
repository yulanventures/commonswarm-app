/**
 * PQC Slice 0 Verification Suite for `@commonswarm/session-client` (`pq-crypto.ts`).
 *
 * Covers:
 * - Runtime portability & exact MIT `@noble/post-quantum@0.7.0` dependency/integrity pinning
 * - Official X-Wing draft revision 11 (Appendix C) deterministic test vectors (pk, ct, ss)
 * - Low-order / all-zero X25519 rejection, ML-KEM implicit rejection, and invalid-length rejection
 * - Canonical LP(x) binary encoding, strict base64url, strict decimal u64, strict JSON scanner
 * - H = SHA-384, K = HKDF-SHA-384, AES-256-GCM, and injectable PqCryptoProvider (Hermes/native)
 * - Hybrid signatures (Ed25519+ML-DSA-65 and ECDSA-P256+ML-DSA-65) and negative security tests
 * - All 8 canonical preimage builders & strict validators across Sections A, B, C, and D
 */
import assert from "node:assert/strict";
import { hkdfSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  PQ_AES_256_GCM_KEY_BYTES,
  PQ_AES_256_GCM_NONCE_BYTES,
  PQ_CLOUD_RECORD_DOMAIN_V2,
  PQ_DELEGATED_COMMAND_DOMAIN_V2,
  PQ_DEVICE_ATTESTATION_DOMAIN_V2,
  PQ_DEVICE_SCOPE_BINDING_SENTINEL,
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_KEM_SUITES_V2,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_SIGNATURE_BYTES,
  PQ_ML_KEM_768_CIPHERTEXT_BYTES,
  PQ_ML_KEM_768_PUBLIC_KEY_BYTES,
  PQ_OWNER_COMMAND_DOMAIN_V2,
  PQ_P256_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_VERSION_V2,
  PQ_RELAY_CLIENT_HELLO_DOMAIN_V2,
  PQ_RELAY_KDF_LABELS_V2,
  PQ_RELAY_RECORD_DOMAIN_V2,
  PQ_RELAY_SERVER_HELLO_DOMAIN_V2,
  PQ_SECRET_BOX_DOMAIN_V2,
  PQ_SHA384_BYTES,
  PQ_XWING_CIPHERTEXT_BYTES,
  PQ_XWING_PUBLIC_KEY_BYTES,
  PQ_XWING_SECRET_KEY_BYTES,
  PQ_XWING_SHARED_SECRET_BYTES,
  PqCryptoError,
  buildCloudRecordV2Aad,
  buildDelegatedCommandV2Preimage,
  buildDeviceAttestationV2Preimage,
  buildOwnerCommandV2Preimage,
  buildRelayClientHelloV2Preimage,
  buildRelayRecordV2Aad,
  buildRelayRecordV2Nonce,
  buildRelayServerHelloV2Preimage,
  buildSecretBoxV2Aad,
  computeRelayHandshakeV2TranscriptHash,
  deriveRelaySessionV2Keys,
  deriveSecretBoxV2Key,
  encodeHybridSignatureCarrierV2,
  formatStrictU64Decimal,
  isPqKemSuiteV2,
  isPqSigSuiteAllowedForRole,
  isPqSigSuiteV2,
  isPqVersionV2,
  mlDsa65GenerateKeyPair,
  mlDsa65GetPublicKey,
  mlDsa65Sign,
  mlDsa65Verify,
  parseDelegatedCommandV2CarrierJson,
  parseDeviceAttestationV2CarrierJson,
  parseHybridSignatureCarrierV2Json,
  parseOwnerCommandV2CarrierJson,
  parseSecretBoxV2EnvelopeJson,
  parseStrictJsonObject,
  parseStrictU64Decimal,
  pqAes256GcmDecrypt,
  pqAes256GcmEncrypt,
  pqAssertWellFormedUnicode,
  pqBytesToHex,
  pqComputeHybridKeyFingerprint,
  pqConstantTimeEqual,
  pqDecodeBase64Url,
  pqDecodeLpFields,
  pqDeriveKeyK,
  pqEncodeBase64Url,
  pqEncodeFields,
  pqEncodeLp,
  pqEncodeU64Be,
  pqHexToBytes,
  pqSha384,
  pqSignHybrid,
  pqTryDecodeBase64Url,
  pqUtf8Encode,
  pqVerifyHybrid,
  pqZeroBytes,
  sealSecretBoxV2,
  unsealSecretBoxV2,
  webCryptoPqProvider,
  xwingDecapsulate,
  xwingEncapsulate,
  xwingGenerateKeyPair,
  xwingGetPublicKey,
  type PqCryptoProvider,
  type PqHybridPublicKey,
  type PqHybridSignature,
} from "../packages/session-client/src/index.ts";

interface XWingVectorFixture {
  readonly source: string;
  readonly vectors: ReadonlyArray<{
    readonly seed: string;
    readonly sk: string;
    readonly pk: string;
    readonly eseed: string;
    readonly ct: string;
    readonly ss: string;
  }>;
}

const XWING_FIXTURE = JSON.parse(
  readFileSync(new URL("./fixtures/xwing-draft11-vectors.json", import.meta.url), "utf8"),
) as XWingVectorFixture;

const LOW_ORDER_X25519_POINTS_HEX = [
  "0000000000000000000000000000000000000000000000000000000000000000", // 0
  "0100000000000000000000000000000000000000000000000000000000000000", // 1
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // order 8
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", // order 8 (twist)
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p (= 0 mod p)
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1 (= 1 mod p)
  "0000000000000000000000000000000000000000000000000000000000000080", // 0 with bit 255 set
];

async function generateWebCryptoEd25519Pair(): Promise<{
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly privateKey: CryptoKey;
}> {
  const pair = (await globalThis.crypto.subtle.generateKey(
    { name: "Ed25519" },
    false,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey));
  assert.equal(rawPub.byteLength, PQ_ED25519_PUBLIC_KEY_BYTES);
  return { publicKey: rawPub, privateKey: pair.privateKey };
}

async function generateWebCryptoP256Pair(): Promise<{
  readonly publicKey: Uint8Array<ArrayBuffer>;
  readonly privateKey: CryptoKey;
}> {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign", "verify"],
  );
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", pair.publicKey));
  assert.equal(rawPub.byteLength, PQ_P256_PUBLIC_KEY_BYTES);
  assert.equal(rawPub[0], 0x04);
  return { publicKey: rawPub, privateKey: pair.privateKey };
}

/* ---------------- 1. Portability & Exact Dependency/Integrity Pinning ---------------- */

test("shared PQC modules contain zero Node-only imports, Buffer refs, localStorage, or em/en dashes", () => {
  const files = [
    new URL("../packages/session-client/src/pq-crypto.ts", import.meta.url),
    new URL("../../src/host/broker/pq-crypto.ts", import.meta.url),
  ];
  for (const fileUrl of files) {
    const content = readFileSync(fileUrl, "utf8");
    const codeOnly = content.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(codeOnly, /from\s+["']node:/, `${fileUrl.pathname} must not import node:*`);
    assert.doesNotMatch(
      codeOnly,
      /\bBuffer\.(?:from|concat|byteLength|alloc)\b/,
      `${fileUrl.pathname} must not rely on Node Buffer`,
    );
    assert.doesNotMatch(codeOnly, /\blocalStorage\b/, `${fileUrl.pathname} must not touch localStorage`);
    assert.doesNotMatch(content, /[\u2013\u2014]/, `${fileUrl.pathname} must not contain en/em dashes`);
  }
});

test("exact @noble/post-quantum@0.7.0 pin, transitive SHA-512 integrities, and THIRD_PARTY_NOTICES match", () => {
  const rootPkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
    dependencies: Record<string, string>;
  };
  const sessionPkg = JSON.parse(
    readFileSync(new URL("../packages/session-client/package.json", import.meta.url), "utf8"),
  ) as { dependencies: Record<string, string> };

  assert.equal(rootPkg.dependencies["@noble/post-quantum"], "0.7.0");
  assert.equal(sessionPkg.dependencies["@noble/post-quantum"], "0.7.0");

  const npmLock = JSON.parse(
    readFileSync(new URL("../../package-lock.json", import.meta.url), "utf8"),
  ) as { packages: Record<string, { version?: string; license?: string; integrity?: string }> };
  const pnpmLock = readFileSync(new URL("../pnpm-lock.yaml", import.meta.url), "utf8");
  const notices = readFileSync(new URL("../THIRD_PARTY_NOTICES.md", import.meta.url), "utf8");

  const expectedPins = [
    {
      name: "@noble/post-quantum",
      version: "0.7.0",
      integrity:
        "sha512-IH2tpuGV4vBMdpCCua2BN7EuUICtmGp6DlBMNBYAYcL6QQ7eHt85GjLyD7ZT6Qx/xgIPIMqsSLDGvYqOm8Vqag==",
    },
    {
      name: "@noble/curves",
      version: "2.3.0",
      integrity:
        "sha512-v7cY+4oWYPQszRj6ZFGzTVL7uP2TaLo1xMhWHzYC5wj0ZhOXQ5x+sBre8rF3hi8cAoi0bh1qXoovoOkdFtvqEg==",
    },
    {
      name: "@noble/hashes",
      version: "2.3.0",
      integrity:
        "sha512-oN+QwyX7VSHotibwubG3kpzbwKrfnyR6OOO+3Nk/53ADL7FmgHHz4TgrbaYKvvOw09u6QTx0oiH1cNCIOuN0CQ==",
    },
    {
      name: "@noble/ciphers",
      version: "2.3.0",
      integrity:
        "sha512-Clu/xdfgVTf9o7ngLOURaxePwR0j8sjclKEtVij10/jGulwFsPWCvvRgG/XjUVf8Nei+jLG6uwyXzUTGY1DQrw==",
    },
  ];

  for (const pin of expectedPins) {
    const entry = npmLock.packages[`node_modules/${pin.name}`];
    assert.ok(entry, `package-lock.json missing ${pin.name}`);
    assert.equal(entry.version, pin.version);
    assert.equal(entry.license, "MIT");
    assert.equal(entry.integrity, pin.integrity);
    assert.ok(
      pnpmLock.includes(`'${pin.name}@${pin.version}':`) && pnpmLock.includes(pin.integrity),
      `shell/pnpm-lock.yaml missing pinned integrity for ${pin.name}@${pin.version}`,
    );
    assert.ok(
      notices.includes(pin.name) && notices.includes(pin.version) && notices.includes(pin.integrity),
      `shell/THIRD_PARTY_NOTICES.md missing license/integrity pin for ${pin.name}@${pin.version}`,
    );
  }
});

/* ---------------- 2. X-Wing Draft Revision 11 Vectors & Edge Cases ---------------- */

test("X-Wing draft-11 matches all 3 official Appendix C deterministic test vectors byte-for-byte", () => {
  assert.equal(XWING_FIXTURE.vectors.length, 3);
  for (let i = 0; i < XWING_FIXTURE.vectors.length; i += 1) {
    const vec = XWING_FIXTURE.vectors[i]!;
    const seed = pqHexToBytes(vec.seed);
    const eseed = pqHexToBytes(vec.eseed);

    const kp = xwingGenerateKeyPair({ seed });
    assert.equal(kp.secretKey.byteLength, PQ_XWING_SECRET_KEY_BYTES);
    assert.equal(kp.publicKey.byteLength, PQ_XWING_PUBLIC_KEY_BYTES);
    assert.equal(pqBytesToHex(kp.secretKey), vec.sk, `vector ${i} sk mismatch`);
    assert.equal(pqBytesToHex(kp.publicKey), vec.pk, `vector ${i} pk mismatch`);
    assert.equal(pqBytesToHex(xwingGetPublicKey(kp.secretKey)), vec.pk, `vector ${i} getPublicKey mismatch`);

    const enc = xwingEncapsulate(kp.publicKey, { seed: eseed });
    assert.equal(enc.cipherText.byteLength, PQ_XWING_CIPHERTEXT_BYTES);
    assert.equal(enc.sharedSecret.byteLength, PQ_XWING_SHARED_SECRET_BYTES);
    assert.equal(pqBytesToHex(enc.cipherText), vec.ct, `vector ${i} ct mismatch`);
    assert.equal(pqBytesToHex(enc.sharedSecret), vec.ss, `vector ${i} encaps ss mismatch`);

    const decSs = xwingDecapsulate(enc.cipherText, kp.secretKey);
    assert.equal(decSs.byteLength, PQ_XWING_SHARED_SECRET_BYTES);
    assert.equal(pqBytesToHex(decSs), vec.ss, `vector ${i} decaps ss mismatch`);
  }
});

test("X-Wing rejects all-zero / low-order X25519 points, invalid lengths, and invalid ML-KEM pk, while preserving implicit rejection", () => {
  const kp = xwingGenerateKeyPair();
  const enc = xwingEncapsulate(kp.publicKey);
  assert.equal(pqConstantTimeEqual(xwingDecapsulate(enc.cipherText, kp.secretKey), enc.sharedSecret), true);

  // All Curve25519 low-order points rejected in BOTH encapsulate (pk_X) and decapsulate (ct_X)
  for (const hex of LOW_ORDER_X25519_POINTS_HEX) {
    const lowOrder = pqHexToBytes(hex);
    const badPk = new Uint8Array(kp.publicKey);
    badPk.set(lowOrder, PQ_ML_KEM_768_PUBLIC_KEY_BYTES);
    assert.throws(
      () => xwingEncapsulate(badPk),
      (err: unknown) => err instanceof PqCryptoError && err.code === "x25519_all_zero_shared_secret",
      `encapsulate must reject low-order pk_X ${hex}`,
    );

    const badCt = new Uint8Array(enc.cipherText);
    badCt.set(lowOrder, PQ_ML_KEM_768_CIPHERTEXT_BYTES);
    assert.throws(
      () => xwingDecapsulate(badCt, kp.secretKey),
      (err: unknown) => err instanceof PqCryptoError && err.code === "x25519_all_zero_shared_secret",
      `decapsulate must reject low-order ct_X ${hex}`,
    );
  }

  // ML-KEM-768 implicit rejection preserved on tampered ML-KEM ciphertext component
  const tamperedCt = new Uint8Array(enc.cipherText);
  tamperedCt[0] ^= 0x01;
  const implicit1 = xwingDecapsulate(tamperedCt, kp.secretKey);
  const implicit2 = xwingDecapsulate(tamperedCt, kp.secretKey);
  assert.equal(implicit1.byteLength, PQ_XWING_SHARED_SECRET_BYTES);
  assert.equal(pqConstantTimeEqual(implicit1, implicit2), true, "implicit rejection must be deterministic");
  assert.equal(
    pqConstantTimeEqual(implicit1, enc.sharedSecret),
    false,
    "tampered ML-KEM ciphertext must not recover sender shared secret",
  );

  // ML-KEM-768 FIPS 203 section 7.2 encapsulation key modulus check rejects coefficients >= 3329
  const badMlKemPk = new Uint8Array(kp.publicKey);
  badMlKemPk.fill(0xff, 0, 12);
  assert.throws(
    () => xwingEncapsulate(badMlKemPk),
    (err: unknown) => err instanceof PqCryptoError && err.code === "kem_failed",
  );

  // Invalid lengths rejected before crypto
  assert.throws(
    () => xwingGenerateKeyPair({ seed: new Uint8Array(31) }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
  assert.throws(
    () => xwingEncapsulate(new Uint8Array(PQ_XWING_PUBLIC_KEY_BYTES - 1)),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
  assert.throws(
    () => xwingEncapsulate(kp.publicKey, { seed: new Uint8Array(63) }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
  assert.throws(
    () => xwingDecapsulate(new Uint8Array(PQ_XWING_CIPHERTEXT_BYTES + 1), kp.secretKey),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
  assert.throws(
    () => xwingDecapsulate(enc.cipherText, new Uint8Array(33)),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_length",
  );
});

/* ---------------- 3. Canonical Encoding, Base64url, u64 & Strict JSON ---------------- */

test("LP(x) encoding, strict base64url, strict decimal u64, and strict JSON scanner enforce all invariants", () => {
  // LP(x) = u32be(len(x)) || x
  const lpEmpty = pqEncodeLp(new Uint8Array(0));
  assert.equal(pqBytesToHex(lpEmpty), "00000000");

  const encoded = pqEncodeFields([
    { kind: "utf8", value: "abc" },
    { kind: "bytes", value: new Uint8Array([0xde, 0xad]) },
    { kind: "u64", value: 0xffff_ffff_ffff_ffffn },
    { kind: "empty" },
  ]);
  assert.equal(
    pqBytesToHex(encoded),
    "00000003616263" + "00000002dead" + "00000008ffffffffffffffff" + "00000000",
  );
  const decoded = pqDecodeLpFields(encoded, 4);
  assert.equal(pqBytesToHex(decoded[0]!), "616263");
  assert.equal(pqBytesToHex(decoded[1]!), "dead");
  assert.equal(pqBytesToHex(decoded[2]!), "ffffffffffffffff");
  assert.equal(decoded[3]!.byteLength, 0);

  assert.throws(
    () => pqDecodeLpFields(encoded.subarray(0, encoded.byteLength - 1)),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
  );

  // Strict decimal u64
  assert.equal(parseStrictU64Decimal("0"), 0n);
  assert.equal(parseStrictU64Decimal("18446744073709551615"), 0xffff_ffff_ffff_ffffn);
  assert.equal(formatStrictU64Decimal(42n), "42");
  assert.equal(pqBytesToHex(pqEncodeU64Be("1")), "0000000000000001");
  for (const badU64 of ["", "00", "01", "-1", "+1", " 1", "1 ", "18446744073709551616", "1e2", 123]) {
    assert.throws(
      () => parseStrictU64Decimal(badU64),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_u64",
      `must reject invalid u64: ${String(badU64)}`,
    );
  }

  // Canonical unpadded base64url
  for (const sample of [new Uint8Array(0), new Uint8Array([0]), new Uint8Array([0, 1]), new Uint8Array([0, 1, 2, 255])]) {
    const b64u = pqEncodeBase64Url(sample);
    assert.deepEqual(pqDecodeBase64Url(b64u), sample);
  }
  assert.equal(pqTryDecodeBase64Url("AA=="), null); // padding forbidden
  assert.equal(pqTryDecodeBase64Url("AB"), null); // non-canonical trailing bits (0x00 -> "AA", not "AB")
  assert.equal(pqTryDecodeBase64Url("AAB"), null); // non-canonical trailing bits (0x0000 -> "AAA", not "AAB")
  assert.equal(pqTryDecodeBase64Url("A"), null); // rem === 1 forbidden
  assert.equal(pqTryDecodeBase64Url("+/=="), null); // standard base64 chars forbidden
  assert.throws(
    () => pqDecodeBase64Url(pqEncodeBase64Url(new Uint8Array(64)), { maxBytes: 32 }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "oversize_input",
  );

  // Closed enums
  assert.equal(isPqVersionV2(2), true);
  assert.equal(isPqVersionV2(1), false);
  assert.equal(isPqKemSuiteV2(PQ_KEM_SUITES_V2[0]), true);
  assert.equal(isPqKemSuiteV2("x25519-hkdf-sha256"), false);
  assert.equal(isPqSigSuiteV2("ed25519+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteV2("ecdsa-p256+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteV2("ecdsa-p256"), false);
  assert.equal(isPqSigSuiteAllowedForRole("host", "ed25519+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteAllowedForRole("host", "ecdsa-p256+ml-dsa-65"), false);
  assert.equal(isPqSigSuiteAllowedForRole("delegated", "ecdsa-p256+ml-dsa-65"), false);
  assert.equal(isPqSigSuiteAllowedForRole("owner", "ecdsa-p256+ml-dsa-65"), true);
  assert.equal(isPqSigSuiteAllowedForRole("owner", "ed25519+ml-dsa-65"), true);

  // Strict JSON carrier scanner
  const allowed = new Set(["a", "b"]);
  assert.deepEqual(
    parseStrictJsonObject('{"a":1,"b":"ok"}', { maxBytes: 128, allowedKeys: allowed, requiredKeys: allowed }),
    { a: 1, b: "ok" },
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":1,"a":2,"b":"ok"}', { maxBytes: 128, allowedKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "duplicate_json_key",
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":1,"\\u0061":2,"b":"ok"}', { maxBytes: 128, allowedKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "duplicate_json_key",
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":{"x":1,"x":2},"b":"ok"}', { maxBytes: 128, allowedKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "duplicate_json_key",
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":1,"b":"ok","extra":true}', { maxBytes: 128, allowedKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "unknown_json_field",
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":1}', { maxBytes: 128, allowedKeys: allowed, requiredKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "missing_json_field",
  );
  assert.throws(
    () => parseStrictJsonObject('{"a":1,"b":"1234567890"}', { maxBytes: 16, allowedKeys: allowed }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "oversize_input",
  );
});

/* ---------------- 4. H = SHA-384, K = HKDF-SHA-384, AES-256-GCM & Provider Hook ---------------- */

test("H = SHA-384, K = HKDF-SHA-384, AES-256-GCM, and injectable PqCryptoProvider match reference", async () => {
  // NIST SHA-384("abc")
  const abcHash = await pqSha384(pqUtf8Encode("abc"));
  assert.equal(abcHash.byteLength, PQ_SHA384_BYTES);
  assert.equal(
    pqBytesToHex(abcHash),
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
  );

  // K(label, th, ss, n) matches independent Node hkdfSync("sha384", ss, th, LP(label) || LP(th), n)
  const th = await pqSha384(pqUtf8Encode("transcript-fixture"));
  const ss = pqHexToBytes("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
  const label = PQ_RELAY_KDF_LABELS_V2.c2sKey;
  const info = pqEncodeFields([
    { kind: "utf8", value: label },
    { kind: "bytes", value: th },
  ]);
  for (const len of [4, 32, 48, 64]) {
    const derived = await pqDeriveKeyK(label, th, ss, len);
    const ref = new Uint8Array(hkdfSync("sha384", ss, th, info, len));
    assert.deepEqual(derived, ref, `K length ${len} must match Node hkdfSync("sha384")`);
  }

  // AES-256-GCM round-trip, AAD binding, tamper rejection, zeroing
  const key = webCryptoPqProvider.randomBytes(PQ_AES_256_GCM_KEY_BYTES);
  const nonce = webCryptoPqProvider.randomBytes(PQ_AES_256_GCM_NONCE_BYTES);
  const aad = pqUtf8Encode("aad-binding");
  const plaintext = pqUtf8Encode("top-secret-payload");
  const ct = await pqAes256GcmEncrypt({ key, nonce, plaintext, aad });
  assert.equal(ct.byteLength, plaintext.byteLength + 16);
  const pt = await pqAes256GcmDecrypt({ key, nonce, ciphertext: ct, aad });
  assert.deepEqual(pt, plaintext);

  await assert.rejects(
    () => pqAes256GcmDecrypt({ key, nonce, ciphertext: ct, aad: pqUtf8Encode("wrong-aad") }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
  );
  const badCt = new Uint8Array(ct);
  badCt[badCt.byteLength - 1] ^= 0x80;
  await assert.rejects(
    () => pqAes256GcmDecrypt({ key, nonce, ciphertext: badCt, aad }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
  );

  // Injectable provider hook (Hermes / native mobile adapter path)
  const calls: string[] = [];
  const spyProvider: PqCryptoProvider = {
    randomBytes(length) {
      calls.push(`randomBytes:${length}`);
      const out = new Uint8Array(new ArrayBuffer(length));
      out.fill(0x42);
      return out;
    },
    async sha384(data) {
      calls.push("sha384");
      return webCryptoPqProvider.sha384(data);
    },
    async hkdfSha384(ikm, salt, infoBytes, len) {
      calls.push(`hkdfSha384:${len}`);
      return webCryptoPqProvider.hkdfSha384(ikm, salt, infoBytes, len);
    },
    async aes256GcmEncrypt(k, n, p, a) {
      calls.push("aes256GcmEncrypt");
      return webCryptoPqProvider.aes256GcmEncrypt(k, n, p, a);
    },
    async aes256GcmDecrypt(k, n, c, a) {
      calls.push("aes256GcmDecrypt");
      return webCryptoPqProvider.aes256GcmDecrypt(k, n, c, a);
    },
    async verifyEd25519(pk, sig, msg) {
      calls.push("verifyEd25519");
      return webCryptoPqProvider.verifyEd25519(pk, sig, msg);
    },
    async verifyP256(pk, sig, msg) {
      calls.push("verifyP256");
      return webCryptoPqProvider.verifyP256(pk, sig, msg);
    },
  };
  const customKp = xwingGenerateKeyPair({ provider: spyProvider });
  const customEnc = xwingEncapsulate(customKp.publicKey, { provider: spyProvider });
  assert.equal(pqConstantTimeEqual(xwingDecapsulate(customEnc.cipherText, customKp.secretKey), customEnc.sharedSecret), true);
  await pqDeriveKeyK("hermes-label", th, customEnc.sharedSecret, 32, spyProvider);
  assert.deepEqual(calls, ["randomBytes:32", "randomBytes:64", "hkdfSha384:32"]);

  pqZeroBytes(key, nonce);
  assert.equal(key.every((b) => b === 0), true);
  assert.equal(nonce.every((b) => b === 0), true);
});

/* ---------------- 5. Hybrid Signatures & Negative Security Tests ---------------- */

test("hybrid Ed25519+ML-DSA-65 and ECDSA-P256+ML-DSA-65 sign/verify and fail closed on all negative cases", async () => {
  const message = pqUtf8Encode("commonswarm-hybrid-canonical-message");

  // 5a. Ed25519 + ML-DSA-65 (host & delegated & legacy Ed25519 owner)
  const edPair = await generateWebCryptoEd25519Pair();
  const dsaEd = mlDsa65GenerateKeyPair();
  assert.equal(dsaEd.publicKey.byteLength, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  assert.deepEqual(mlDsa65GetPublicKey(dsaEd.secretKey), dsaEd.publicKey);

  const pinnedEd: PqHybridPublicKey = {
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPair.publicKey,
    mlDsa65PublicKey: dsaEd.publicKey,
  };
  const sigEd = await pqSignHybrid({
    suite: "ed25519+ml-dsa-65",
    role: "host",
    message,
    signClassical: (m) => webCryptoPqProvider.signEd25519!(edPair.privateKey, m),
    mlDsa65SecretKey: dsaEd.secretKey,
  });
  assert.equal(sigEd.classicalSignature.byteLength, 64);
  assert.equal(sigEd.mlDsa65Signature.byteLength, PQ_ML_DSA_65_SIGNATURE_BYTES);
  assert.equal(await pqVerifyHybrid({ role: "host", pinnedPublicKey: pinnedEd, signature: sigEd, message }), true);

  // Role-specific hybrid fingerprint & SAS differ across roles even for identical keys
  const fpHost = await pqComputeHybridKeyFingerprint({
    role: "host",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPair.publicKey,
    mlDsa65PublicKey: dsaEd.publicKey,
  });
  const fpDelegated = await pqComputeHybridKeyFingerprint({
    role: "delegated",
    suite: "ed25519+ml-dsa-65",
    classicalPublicKey: edPair.publicKey,
    mlDsa65PublicKey: dsaEd.publicKey,
  });
  assert.equal(fpHost.fingerprintSha384.length, 96);
  assert.match(fpHost.sasFingerprint, /^[0-9a-f]{4}(?::[0-9a-f]{4}){7}$/);
  assert.notEqual(fpHost.fingerprintSha384, fpDelegated.fingerprintSha384);
  assert.notEqual(fpHost.sasFingerprint, fpDelegated.sasFingerprint);

  // 5b. ECDSA P-256 + ML-DSA-65 (owner hardware handle path)
  const p256Pair = await generateWebCryptoP256Pair();
  const dsaP256 = mlDsa65GenerateKeyPair();
  const pinnedP256: PqHybridPublicKey = {
    suite: "ecdsa-p256+ml-dsa-65",
    classicalPublicKey: p256Pair.publicKey,
    mlDsa65PublicKey: dsaP256.publicKey,
  };
  const sigP256 = await pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message,
    signClassical: (m) => webCryptoPqProvider.signP256!(p256Pair.privateKey, m),
    mlDsa65SecretKey: dsaP256.secretKey,
  });
  assert.equal(await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinnedP256, signature: sigP256, message }), true);

  // Negative 1: tampered classical signature
  const tamperedClassical: PqHybridSignature = {
    ...sigP256,
    classicalSignature: (() => {
      const b = new Uint8Array(sigP256.classicalSignature);
      b[0] ^= 0x01;
      return b;
    })(),
  };
  assert.equal(await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinnedP256, signature: tamperedClassical, message }), false);

  // Negative 2: tampered ML-DSA-65 signature
  const tamperedMlDsa: PqHybridSignature = {
    ...sigP256,
    mlDsa65Signature: (() => {
      const b = new Uint8Array(sigP256.mlDsa65Signature);
      b[100] ^= 0x01;
      return b;
    })(),
  };
  assert.equal(await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinnedP256, signature: tamperedMlDsa, message }), false);

  // Negative 3: swapped suite
  assert.equal(
    await pqVerifyHybrid({
      role: "owner",
      pinnedPublicKey: pinnedP256,
      signature: { ...sigP256, suite: "ed25519+ml-dsa-65" },
      message,
    }),
    false,
  );
  // Disallowed role-suite (P-256 not allowed for host or delegated)
  assert.equal(await pqVerifyHybrid({ role: "host", pinnedPublicKey: pinnedP256, signature: sigP256, message }), false);
  assert.equal(await pqVerifyHybrid({ role: "delegated", pinnedPublicKey: pinnedP256, signature: sigP256, message }), false);

  // Negative 4: missing component / wrong length
  assert.equal(
    await pqVerifyHybrid({
      role: "owner",
      pinnedPublicKey: pinnedP256,
      signature: { ...sigP256, mlDsa65Signature: new Uint8Array(0) },
      message,
    }),
    false,
  );
  assert.equal(
    await pqVerifyHybrid({
      role: "owner",
      pinnedPublicKey: pinnedP256,
      signature: { ...sigP256, classicalSignature: new Uint8Array(0) },
      message,
    }),
    false,
  );

  // Negative 5: JSON carrier parsing rejects malformed inputs BEFORE expensive verification
  let verifyCalls = 0;
  const countingProvider: PqCryptoProvider = {
    ...webCryptoPqProvider,
    async verifyP256(pk, sig, msg) {
      verifyCalls += 1;
      return webCryptoPqProvider.verifyP256(pk, sig, msg);
    },
    async verifyEd25519(pk, sig, msg) {
      verifyCalls += 1;
      return webCryptoPqProvider.verifyEd25519(pk, sig, msg);
    },
  };

  const validCarrier = encodeHybridSignatureCarrierV2(sigP256);
  const validCarrierJson = JSON.stringify(validCarrier);
  const parsedValid = parseHybridSignatureCarrierV2Json(validCarrierJson, {
    expectedSuite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
  });
  assert.equal(
    await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinnedP256, signature: parsedValid, message }, countingProvider),
    true,
  );
  assert.equal(verifyCalls, 1);

  const badCarriers: ReadonlyArray<{ readonly name: string; readonly json: string; readonly code: string }> = [
    {
      name: "missing ml_dsa_sig component",
      json: JSON.stringify({ suite: validCarrier.suite, classical_sig: validCarrier.classical_sig }),
      code: "missing_json_field",
    },
    {
      name: "unknown field",
      json: JSON.stringify({ ...validCarrier, extra: "injected" }),
      code: "unknown_json_field",
    },
    {
      name: "duplicate key",
      json: `{"suite":"${validCarrier.suite}","suite":"${validCarrier.suite}","classical_sig":"${validCarrier.classical_sig}","ml_dsa_sig":"${validCarrier.ml_dsa_sig}"}`,
      code: "duplicate_json_key",
    },
    {
      name: "unicode-escaped duplicate key",
      json: `{"suite":"${validCarrier.suite}","\\u0073uite":"${validCarrier.suite}","classical_sig":"${validCarrier.classical_sig}","ml_dsa_sig":"${validCarrier.ml_dsa_sig}"}`,
      code: "duplicate_json_key",
    },
    {
      name: "non-canonical padded base64url",
      json: JSON.stringify({ ...validCarrier, classical_sig: `${validCarrier.classical_sig}==` }),
      code: "invalid_base64url",
    },
    {
      name: "non-canonical trailing bits base64url",
      json: JSON.stringify({
        ...validCarrier,
        classical_sig: `${validCarrier.classical_sig.slice(0, -1)}B`,
      }),
      code: "invalid_base64url",
    },
    {
      name: "swapped suite in carrier",
      json: JSON.stringify({ ...validCarrier, suite: "ed25519+ml-dsa-65" }),
      code: "invalid_suite",
    },
    {
      name: "oversize carrier rejected before parse",
      json: JSON.stringify({ ...validCarrier, classical_sig: "A".repeat(20_000) }),
      code: "oversize_input",
    },
  ];

  for (const tc of badCarriers) {
    assert.throws(
      () =>
        parseHybridSignatureCarrierV2Json(tc.json, {
          expectedSuite: "ecdsa-p256+ml-dsa-65",
          role: "owner",
        }),
      (err: unknown) => err instanceof PqCryptoError && err.code === tc.code,
      `carrier negative "${tc.name}" must fail with ${tc.code}`,
    );
  }
  // Confirm zero extra verification calls happened on any malformed carrier!
  assert.equal(verifyCalls, 1);

  // Standalone ML-DSA-65 deterministic signing check
  const det1 = mlDsa65Sign(message, dsaEd.secretKey, { extraEntropy: false });
  const det2 = mlDsa65Sign(message, dsaEd.secretKey, { extraEntropy: false });
  assert.deepEqual(det1, det2);
  assert.equal(mlDsa65Verify(det1, message, dsaEd.publicKey), true);
  assert.equal(mlDsa65Verify(det1.subarray(0, det1.byteLength - 1), message, dsaEd.publicKey), false);
});

/* ---------------- 6. All 8 Canonical Preimages & Dark Building Blocks (A, B, C, D) ---------------- */

test("Section C: device attestation, owner command, and delegated command preimages & carriers match spec field order", async () => {
  const edPair = await generateWebCryptoEd25519Pair();
  const hostDsa = mlDsa65GenerateKeyPair();
  const hostKem = xwingGenerateKeyPair();

  // 6a. Device attestation (`commonswarm-device-pq-v2`, 13 LP fields)
  const devicePreimage = buildDeviceAttestationV2Preimage({
    suite: "ed25519+ml-dsa-65",
    owner_user_id: "user-1",
    device_id: "dev-1",
    device_generation: 2,
    control_key_epoch: 5,
    identity_key_id: "id-key-1",
    identity_classical_pk: edPair.publicKey,
    identity_ml_dsa_pk: hostDsa.publicKey,
    kem_key_id: "kem-key-1",
    xwing_pk: hostKem.publicKey,
    issued_at_ms: "1700000000000",
    expires_at_ms: "1700003600000",
  });
  const devFields = pqDecodeLpFields(devicePreimage, 13);
  assert.equal(new TextDecoder().decode(devFields[0]), PQ_DEVICE_ATTESTATION_DOMAIN_V2);
  assert.equal(new TextDecoder().decode(devFields[1]), "ed25519+ml-dsa-65");
  assert.equal(pqBytesToHex(devFields[4]!), "0000000000000002");
  assert.equal(devFields[7]!.byteLength, PQ_ED25519_PUBLIC_KEY_BYTES);
  assert.equal(devFields[8]!.byteLength, PQ_ML_DSA_65_PUBLIC_KEY_BYTES);
  assert.equal(devFields[10]!.byteLength, PQ_XWING_PUBLIC_KEY_BYTES);

  const devSig = await pqSignHybrid({
    suite: "ed25519+ml-dsa-65",
    role: "host",
    message: devicePreimage,
    signClassical: (m) => webCryptoPqProvider.signEd25519!(edPair.privateKey, m),
    mlDsa65SecretKey: hostDsa.secretKey,
  });
  const devCarrierJson = JSON.stringify({
    v: PQ_PROTOCOL_VERSION_V2,
    suite: "ed25519+ml-dsa-65",
    owner_user_id: "user-1",
    device_id: "dev-1",
    device_generation: "2",
    control_key_epoch: "5",
    identity_key_id: "id-key-1",
    identity_classical_pk: pqEncodeBase64Url(edPair.publicKey),
    identity_ml_dsa_pk: pqEncodeBase64Url(hostDsa.publicKey),
    kem_key_id: "kem-key-1",
    xwing_pk: pqEncodeBase64Url(hostKem.publicKey),
    issued_at_ms: "1700000000000",
    expires_at_ms: "1700003600000",
    signature: encodeHybridSignatureCarrierV2(devSig),
  });
  const parsedDev = parseDeviceAttestationV2CarrierJson(devCarrierJson);
  assert.deepEqual(buildDeviceAttestationV2Preimage(parsedDev.attestation), devicePreimage);
  assert.equal(
    await pqVerifyHybrid({
      role: "host",
      pinnedPublicKey: {
        suite: "ed25519+ml-dsa-65",
        classicalPublicKey: edPair.publicKey,
        mlDsa65PublicKey: hostDsa.publicKey,
      },
      signature: parsedDev.signature,
      message: devicePreimage,
    }),
    true,
  );

  // 6b. Owner command (`commonswarm-owner-command-pq-v2`, 18 LP fields, empty grant fields)
  const p256Pair = await generateWebCryptoP256Pair();
  const ownerDsa = mlDsa65GenerateKeyPair();
  const payloadBytes = pqUtf8Encode('{"kind":"turn","text":"hello"}');
  const ownerBuilt = await buildOwnerCommandV2Preimage({
    suite: "ecdsa-p256+ml-dsa-65",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: 1,
    control_key_epoch: 3,
    key_id: "owner-key-1",
    binding_id: PQ_DEVICE_SCOPE_BINDING_SENTINEL,
    binding_epoch: 0,
    session_id: "sess-1",
    command_id: "cmd-1",
    client_seq: 1,
    issued_at_ms: 1700000000000,
    expires_at_ms: 1700000060000,
    command_kind: "host_status_read",
    payload_bytes: payloadBytes,
  });
  const ownerFields = pqDecodeLpFields(ownerBuilt.preimage, 18);
  assert.equal(new TextDecoder().decode(ownerFields[0]), PQ_OWNER_COMMAND_DOMAIN_V2);
  assert.equal(ownerFields[7]!.byteLength, 0, "owner grant_id must be empty LP field");
  assert.equal(ownerFields[8]!.byteLength, 0, "owner grant_epoch must be empty LP field");
  assert.equal(new TextDecoder().decode(ownerFields[9]), "-");
  assert.equal(pqBytesToHex(ownerFields[10]!), "0000000000000000");
  assert.deepEqual(ownerFields[17], ownerBuilt.payloadHash);

  const ownerSig = await pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message: ownerBuilt.preimage,
    signClassical: (m) => webCryptoPqProvider.signP256!(p256Pair.privateKey, m),
    mlDsa65SecretKey: ownerDsa.secretKey,
  });
  const ownerCarrierJson = JSON.stringify({
    v: 2,
    suite: "ecdsa-p256+ml-dsa-65",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: "1",
    control_key_epoch: "3",
    key_id: "owner-key-1",
    binding_id: "-",
    binding_epoch: "0",
    session_id: "sess-1",
    command_id: "cmd-1",
    client_seq: "1",
    issued_at_ms: "1700000000000",
    expires_at_ms: "1700000060000",
    command_kind: "host_status_read",
    payload_b64u: pqEncodeBase64Url(payloadBytes),
    signature: encodeHybridSignatureCarrierV2(ownerSig),
  });
  const parsedOwner = parseOwnerCommandV2CarrierJson(ownerCarrierJson);
  assert.deepEqual((await buildOwnerCommandV2Preimage(parsedOwner.command)).preimage, ownerBuilt.preimage);

  // Reject device sentinel "-" with non-zero binding_epoch
  await assert.rejects(
    () =>
      buildOwnerCommandV2Preimage({
        ...parsedOwner.command,
        binding_id: "-",
        binding_epoch: 1,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_field",
  );

  // 6c. Delegated command (`commonswarm-delegated-command-pq-v2`, 18 LP fields, required grant fields)
  const delBuilt = await buildDelegatedCommandV2Preimage({
    suite: "ed25519+ml-dsa-65",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: 1,
    control_key_epoch: 3,
    key_id: "del-key-1",
    grant_id: "grant-1",
    grant_epoch: 4,
    binding_id: "bind-1",
    binding_epoch: 2,
    session_id: "sess-1",
    command_id: "cmd-2",
    client_seq: 9,
    issued_at_ms: 1700000000000,
    expires_at_ms: 1700000060000,
    command_kind: "thread_send",
    payload_bytes: payloadBytes,
  });
  const delFields = pqDecodeLpFields(delBuilt.preimage, 18);
  assert.equal(new TextDecoder().decode(delFields[0]), PQ_DELEGATED_COMMAND_DOMAIN_V2);
  assert.equal(new TextDecoder().decode(delFields[7]), "grant-1");
  assert.equal(pqBytesToHex(delFields[8]!), "0000000000000004");

  const delSig = await pqSignHybrid({
    suite: "ed25519+ml-dsa-65",
    role: "delegated",
    message: delBuilt.preimage,
    signClassical: (m) => webCryptoPqProvider.signEd25519!(edPair.privateKey, m),
    mlDsa65SecretKey: hostDsa.secretKey,
  });
  const delCarrierJson = JSON.stringify({
    v: 2,
    suite: "ed25519+ml-dsa-65",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: "1",
    control_key_epoch: "3",
    key_id: "del-key-1",
    grant_id: "grant-1",
    grant_epoch: "4",
    binding_id: "bind-1",
    binding_epoch: "2",
    session_id: "sess-1",
    command_id: "cmd-2",
    client_seq: "9",
    issued_at_ms: "1700000000000",
    expires_at_ms: "1700000060000",
    command_kind: "thread_send",
    payload_b64u: pqEncodeBase64Url(payloadBytes),
    signature: encodeHybridSignatureCarrierV2(delSig),
  });
  const parsedDel = parseDelegatedCommandV2CarrierJson(delCarrierJson);
  assert.deepEqual((await buildDelegatedCommandV2Preimage(parsedDel.command)).preimage, delBuilt.preimage);

  // Delegated command rejects P-256 suite
  assert.throws(
    () =>
      parseDelegatedCommandV2CarrierJson(
        delCarrierJson.replaceAll('"ed25519+ml-dsa-65"', '"ecdsa-p256+ml-dsa-65"'),
      ),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_role_suite",
  );
});

test("Section A: Secret Reply v2 AAD (16 LP fields), seal/unseal round-trip, and strict rejection", async () => {
  const hostKem = xwingGenerateKeyPair();
  const context = {
    suite: PQ_KEM_SUITES_V2[0],
    owner_user_id: "user-owner",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: 2,
    control_key_epoch: 7,
    binding_id: "bind-1",
    binding_epoch: 3,
    thread_id: "thread-1",
    request_id: "req-1",
    sender_key_id: "owner-key-1",
    kem_key_id: "host-kem-1",
    recipient_public_key: hostKem.publicKey,
  } as const;

  const secretPlaintext = pqUtf8Encode('{"request_id":"req-1","values":{"API_KEY":"s3cr3t"}}');
  const envelope = await sealSecretBoxV2({ context, plaintext: secretPlaintext });
  assert.equal(envelope.v, 2);
  assert.equal(envelope.suite, PQ_KEM_SUITES_V2[0]);

  const parsedEnvelope = parseSecretBoxV2EnvelopeJson(JSON.stringify(envelope));
  const aad = buildSecretBoxV2Aad({
    ...context,
    kem_ct: parsedEnvelope.kem_ct,
    nonce: parsedEnvelope.nonce,
  });
  const aadFields = pqDecodeLpFields(aad, 16);
  assert.equal(new TextDecoder().decode(aadFields[0]), PQ_SECRET_BOX_DOMAIN_V2);
  assert.equal(aadFields[13]!.byteLength, PQ_XWING_PUBLIC_KEY_BYTES);
  assert.equal(aadFields[14]!.byteLength, PQ_XWING_CIPHERTEXT_BYTES);
  assert.equal(aadFields[15]!.byteLength, PQ_AES_256_GCM_NONCE_BYTES);

  // Key derivation check
  const ss = xwingDecapsulate(parsedEnvelope.kem_ct, hostKem.secretKey);
  const key = await deriveSecretBoxV2Key(aad, ss);
  assert.equal(key.byteLength, 32);

  // Round-trip unseal
  const recovered = await unsealSecretBoxV2({
    envelope: parsedEnvelope,
    context,
    recipientSecretKey: hostKem.secretKey,
  });
  assert.deepEqual(recovered, secretPlaintext);

  // Tampered outer context (e.g. swapped request_id or binding_epoch) fails authentication
  await assert.rejects(
    () =>
      unsealSecretBoxV2({
        envelope: parsedEnvelope,
        context: { ...context, request_id: "req-other" },
        recipientSecretKey: hostKem.secretKey,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
  );

  // Tampered ML-KEM ciphertext hits implicit rejection -> generic aead_failed
  const tamperedKemCt = new Uint8Array(parsedEnvelope.kem_ct);
  tamperedKemCt[0] ^= 0x01;
  await assert.rejects(
    () =>
      unsealSecretBoxV2({
        envelope: { ...parsedEnvelope, kem_ct: tamperedKemCt },
        context,
        recipientSecretKey: hostKem.secretKey,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
  );

  // Reject v=1 downgrade in v2 parser
  assert.throws(
    () => parseSecretBoxV2EnvelopeJson(JSON.stringify({ ...envelope, v: 1 })),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_version",
  );
});

test("Section B: Relay v2 client/server hello transcripts, 4 disjoint directional keys, Finished & record AAD", async () => {
  const clientEphemeral = xwingGenerateKeyPair();
  const sessionId = webCryptoPqProvider.randomBytes(32);
  const clientRandom = webCryptoPqProvider.randomBytes(32);
  const serverRandom = webCryptoPqProvider.randomBytes(32);

  const clientHello = {
    suite: PQ_KEM_SUITES_V2[0],
    owner_user_id: "user-1",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: 1,
    control_key_epoch: 2,
    binding_id: "bind-1",
    binding_epoch: 1,
    session_id: sessionId,
    client_key_id: "owner-key-1",
    device_key_id: "host-id-1",
    client_random: clientRandom,
    client_ephemeral_xwing_pk: clientEphemeral.publicKey,
  } as const;

  const clientPreimage = buildRelayClientHelloV2Preimage(clientHello);
  const clientFields = pqDecodeLpFields(clientPreimage, 14);
  assert.equal(new TextDecoder().decode(clientFields[0]), PQ_RELAY_CLIENT_HELLO_DOMAIN_V2);
  assert.equal(clientFields[13]!.byteLength, PQ_XWING_PUBLIC_KEY_BYTES);

  const serverEnc = xwingEncapsulate(clientEphemeral.publicKey);
  const serverPreimage = buildRelayServerHelloV2Preimage({
    clientHello,
    server_random: serverRandom,
    kem_ct: serverEnc.cipherText,
  });
  const serverFields = pqDecodeLpFields(serverPreimage, 17);
  assert.equal(new TextDecoder().decode(serverFields[0]), PQ_RELAY_CLIENT_HELLO_DOMAIN_V2);
  assert.equal(new TextDecoder().decode(serverFields[14]), PQ_RELAY_SERVER_HELLO_DOMAIN_V2);
  assert.equal(serverFields[15]!.byteLength, 32);
  assert.equal(serverFields[16]!.byteLength, PQ_XWING_CIPHERTEXT_BYTES);

  const th = await computeRelayHandshakeV2TranscriptHash({
    clientHello,
    server_random: serverRandom,
    kem_ct: serverEnc.cipherText,
  });
  assert.equal(th.byteLength, PQ_SHA384_BYTES);

  const clientSs = xwingDecapsulate(serverEnc.cipherText, clientEphemeral.secretKey);
  const serverKeys = await deriveRelaySessionV2Keys(th, serverEnc.sharedSecret);
  const clientKeys = await deriveRelaySessionV2Keys(th, clientSs);

  assert.deepEqual(clientKeys.c2sKey, serverKeys.c2sKey);
  assert.deepEqual(clientKeys.s2cKey, serverKeys.s2cKey);
  assert.deepEqual(clientKeys.c2sNoncePrefix, serverKeys.c2sNoncePrefix);
  assert.deepEqual(clientKeys.s2cNoncePrefix, serverKeys.s2cNoncePrefix);
  // Directional keys and nonce prefixes are strictly disjoint
  assert.equal(pqConstantTimeEqual(clientKeys.c2sKey, clientKeys.s2cKey), false);
  assert.equal(pqConstantTimeEqual(clientKeys.c2sNoncePrefix, clientKeys.s2cNoncePrefix), false);

  // Seq 0 reserved for Finished (plaintext === th)
  const c2sFinishedNonce = buildRelayRecordV2Nonce(clientKeys.c2sNoncePrefix, 0);
  assert.equal(c2sFinishedNonce.byteLength, 12);
  assert.equal(pqBytesToHex(c2sFinishedNonce.subarray(4)), "0000000000000000");

  const c2sFinishedAad = buildRelayRecordV2Aad({
    th,
    session_id: sessionId,
    direction: "c2s",
    seq: 0,
    outer_type: "finished",
  });
  const finishedFields = pqDecodeLpFields(c2sFinishedAad, 9);
  assert.equal(new TextDecoder().decode(finishedFields[0]), PQ_RELAY_RECORD_DOMAIN_V2);
  assert.equal(finishedFields[7]!.byteLength, 0, "non-chunk chunk_index must be empty");
  assert.equal(finishedFields[8]!.byteLength, 0, "non-chunk chunk_total must be empty");

  const c2sFinishedCt = await pqAes256GcmEncrypt({
    key: clientKeys.c2sKey,
    nonce: c2sFinishedNonce,
    plaintext: th,
    aad: c2sFinishedAad,
  });
  const verifiedFinished = await pqAes256GcmDecrypt({
    key: serverKeys.c2sKey,
    nonce: c2sFinishedNonce,
    ciphertext: c2sFinishedCt,
    aad: c2sFinishedAad,
  });
  assert.equal(pqConstantTimeEqual(verifiedFinished, th), true);

  // Chunked record AAD binds chunk_index & chunk_total and rejects invalid bounds
  const chunkAad = buildRelayRecordV2Aad({
    th,
    session_id: sessionId,
    direction: "s2c",
    seq: 1,
    outer_type: "snapshot_chunk",
    stream_id: "stream-1",
    chunk_index: 0,
    chunk_total: 4,
  });
  const chunkFields = pqDecodeLpFields(chunkAad, 9);
  assert.equal(pqBytesToHex(chunkFields[7]!), "0000000000000000");
  assert.equal(pqBytesToHex(chunkFields[8]!), "0000000000000004");

  assert.throws(
    () =>
      buildRelayRecordV2Aad({
        th,
        session_id: sessionId,
        direction: "s2c",
        seq: 1,
        outer_type: "snapshot_chunk",
        chunk_index: 4,
        chunk_total: 4,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_field",
  );
  assert.throws(
    () =>
      buildRelayRecordV2Aad({
        th,
        session_id: sessionId,
        direction: "s2c",
        seq: 1,
        outer_type: "snapshot_chunk",
        chunk_index: 0,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_field",
  );
});

test("Section D: Cloud record v2 AAD (7 LP fields) prevents cross-workspace / cross-column substitution", async () => {
  const aadA = buildCloudRecordV2Aad({
    workspace_id: "ws-a",
    table: "signals",
    record_id: "sig-1",
    column: "body",
    data_revision: 12,
    key_version: 1,
  });
  const fields = pqDecodeLpFields(aadA, 7);
  assert.equal(new TextDecoder().decode(fields[0]), PQ_CLOUD_RECORD_DOMAIN_V2);
  assert.equal(new TextDecoder().decode(fields[1]), "ws-a");
  assert.equal(pqBytesToHex(fields[5]!), "000000000000000c");
  assert.equal(pqBytesToHex(fields[6]!), "0000000000000001");

  const dek = webCryptoPqProvider.randomBytes(32);
  const nonce = webCryptoPqProvider.randomBytes(12);
  const plaintext = pqUtf8Encode("workspace-confidential-note");
  const ct = await pqAes256GcmEncrypt({ key: dek, nonce, plaintext, aad: aadA });
  assert.deepEqual(await pqAes256GcmDecrypt({ key: dek, nonce, ciphertext: ct, aad: aadA }), plaintext);

  const aadOtherWs = buildCloudRecordV2Aad({
    workspace_id: "ws-b",
    table: "signals",
    record_id: "sig-1",
    column: "body",
    data_revision: 12,
    key_version: 1,
  });
  await assert.rejects(
    () => pqAes256GcmDecrypt({ key: dek, nonce, ciphertext: ct, aad: aadOtherWs }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "aead_failed",
  );

  assert.throws(
    () =>
      buildCloudRecordV2Aad({
        workspace_id: "ws-a",
        table: "signals",
        record_id: "sig-1",
        column: "body",
        data_revision: 0,
        key_version: 0,
      }),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_field",
  );
});

/* ---------------- 7. Security Regressions: Unpaired Surrogates & Cross-Await Snapshots ---------------- */

test("rejects unpaired UTF-16 surrogates in direct strings and JSON escapes while accepting valid surrogate pairs", async () => {
  const loneHigh = `id-${String.fromCharCode(0xd800)}`;
  const loneHighFollowedByAscii = `id-${String.fromCharCode(0xd800)}a`;
  const loneLow = `id-${String.fromCharCode(0xdc00)}`;
  const reversedPair = `id-${String.fromCharCode(0xdc00, 0xd800)}`;

  for (const malformed of [loneHigh, loneHighFollowedByAscii, loneLow, reversedPair]) {
    assert.throws(
      () => pqAssertWellFormedUnicode(malformed),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
    assert.throws(
      () => pqUtf8Encode(malformed),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
    assert.throws(
      () => pqEncodeFields([{ kind: "utf8", value: malformed }]),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
    assert.throws(
      () =>
        buildCloudRecordV2Aad({
          workspace_id: malformed,
          table: "signals",
          record_id: "rec-1",
          column: "body",
          data_revision: 1,
          key_version: 1,
        }),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
    assert.throws(
      () =>
        buildRelayRecordV2Aad({
          th: new Uint8Array(PQ_SHA384_BYTES),
          session_id: new Uint8Array(32),
          direction: "c2s",
          seq: 1,
          outer_type: "delta",
          stream_id: malformed,
        }),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
    await assert.rejects(
      () => pqDeriveKeyK(malformed, new Uint8Array(PQ_SHA384_BYTES), new Uint8Array(32), 32),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
    );
  }

  // Reject unpaired surrogates via JSON \uD800..\uDFFF escapes in values and keys
  const allowed = new Set(["a", "b"]);
  for (const badJson of [
    '{"a":"bad-\\uD800","b":"ok"}',
    '{"a":"bad-\\uDBFFx","b":"ok"}',
    '{"a":"bad-\\uDC00","b":"ok"}',
    '{"a":"bad-\\uDC00\\uD800","b":"ok"}',
    '{"\\uD800":"bad-key"}',
    `{"a":"${loneHigh}","b":"ok"}`,
  ]) {
    assert.throws(
      () => parseStrictJsonObject(badJson, { maxBytes: 256, allowedKeys: allowed }),
      (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
      `JSON parser must reject unpaired surrogate in ${badJson}`,
    );
  }

  // Valid supplementary Unicode characters (valid surrogate pairs: emoji U+1F680 and math bold A U+1D400)
  const rocketDirect = "cmd-\uD83D\uDE80-\uD835\uDC00";
  assert.doesNotThrow(() => pqAssertWellFormedUnicode(rocketDirect));
  assert.deepEqual(
    pqDecodeLpFields(pqEncodeFields([{ kind: "utf8", value: rocketDirect }]), 1)[0],
    new TextEncoder().encode(rocketDirect),
  );

  // Valid surrogate pairs via JSON \uD83D\uDE80\uD835\uDC00 escapes
  const parsedValidJson = parseStrictJsonObject(
    '{"a":"cmd-\\uD83D\\uDE80-\\uD835\\uDC00","b":"ok"}',
    { maxBytes: 256, allowedKeys: allowed, requiredKeys: allowed },
  );
  assert.equal(parsedValidJson.a, rocketDirect);

  // Valid surrogate pair in canonical command preimage & carrier
  const p256Pair = await generateWebCryptoP256Pair();
  const ownerDsa = mlDsa65GenerateKeyPair();
  const payload = pqUtf8Encode('{"text":"ok"}');
  const validCmd = await buildOwnerCommandV2Preimage({
    suite: "ecdsa-p256+ml-dsa-65",
    workspace_id: "ws-\uD83D\uDE80",
    device_id: "dev-1",
    device_generation: 1,
    control_key_epoch: 1,
    key_id: "key-\uD835\uDC00",
    binding_id: "-",
    binding_epoch: 0,
    session_id: "sess-1",
    command_id: rocketDirect,
    client_seq: 1,
    issued_at_ms: 1700000000000,
    expires_at_ms: 1700000060000,
    command_kind: "host_status_read",
    payload_bytes: payload,
  });
  const sig = await pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message: validCmd.preimage,
    signClassical: (m) => webCryptoPqProvider.signP256!(p256Pair.privateKey, m),
    mlDsa65SecretKey: ownerDsa.secretKey,
  });
  const escapedCarrierJson = JSON.stringify({
    v: 2,
    suite: "ecdsa-p256+ml-dsa-65",
    workspace_id: "ws-PLACEHOLDER_ROCKET",
    device_id: "dev-1",
    device_generation: "1",
    control_key_epoch: "1",
    key_id: "key-PLACEHOLDER_MATH",
    binding_id: "-",
    binding_epoch: "0",
    session_id: "sess-1",
    command_id: "cmd-PLACEHOLDER_ROCKET-PLACEHOLDER_MATH",
    client_seq: "1",
    issued_at_ms: "1700000000000",
    expires_at_ms: "1700000060000",
    command_kind: "host_status_read",
    payload_b64u: pqEncodeBase64Url(payload),
    signature: encodeHybridSignatureCarrierV2(sig),
  })
    .replaceAll("PLACEHOLDER_ROCKET", "\\uD83D\\uDE80")
    .replaceAll("PLACEHOLDER_MATH", "\\uD835\\uDC00");

  const parsedCarrier = parseOwnerCommandV2CarrierJson(escapedCarrierJson);
  assert.deepEqual((await buildOwnerCommandV2Preimage(parsedCarrier.command)).preimage, validCmd.preimage);

  // Reject escaped lone surrogate in command_id inside carrier JSON
  const badCarrierJson = escapedCarrierJson.replace("\\uD83D\\uDE80", "\\uD83D");
  assert.throws(
    () => parseOwnerCommandV2CarrierJson(badCarrierJson),
    (err: unknown) => err instanceof PqCryptoError && err.code === "invalid_encoding",
  );
});

test("pqSignHybrid and pqVerifyHybrid snapshot mutable buffers before the first await", async () => {
  const p256Pair = await generateWebCryptoP256Pair();
  const dsaPair = mlDsa65GenerateKeyPair();
  const pinned: PqHybridPublicKey = {
    suite: "ecdsa-p256+ml-dsa-65",
    classicalPublicKey: p256Pair.publicKey,
    mlDsa65PublicKey: dsaPair.publicKey,
  };

  // 1. pqSignHybrid: mutate caller message, ML-DSA secret key, extraEntropy, AND callback's message copy while paused
  const originalMsg = pqUtf8Encode("entry-time-canonical-message-A");
  const mutableMsg = new Uint8Array(originalMsg);
  const mutableSk = new Uint8Array(dsaPair.secretKey);
  const mutableEntropy = new Uint8Array(32).fill(0x11);

  let releaseSign!: () => void;
  const signGate = new Promise<void>((resolve) => {
    releaseSign = resolve;
  });
  let signEntered!: () => void;
  const signEnteredPromise = new Promise<void>((resolve) => {
    signEntered = resolve;
  });

  const signPromise = pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message: mutableMsg,
    mlDsa65SecretKey: mutableSk,
    extraEntropy: mutableEntropy,
    signClassical: async (isolatedMsg) => {
      signEntered();
      await signGate;
      const classicalSig = await webCryptoPqProvider.signP256!(p256Pair.privateKey, isolatedMsg);
      // Even if callback mutates its own message buffer, ML-DSA must still sign untouched snapshot
      isolatedMsg.fill(0xee);
      return classicalSig;
    },
  });

  await signEnteredPromise;
  // Mutate all caller buffers while classical await is suspended
  mutableMsg.fill(0xaa);
  mutableSk.fill(0xbb);
  mutableEntropy.fill(0xcc);
  releaseSign();

  const hybridSig = await signPromise;
  assert.equal(
    await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinned, signature: hybridSig, message: originalMsg }),
    true,
    "both hybrid components must verify against entry-time message bytes",
  );
  assert.equal(
    await pqVerifyHybrid({ role: "owner", pinnedPublicKey: pinned, signature: hybridSig, message: mutableMsg }),
    false,
    "hybrid signature must not verify against post-await mutated message bytes",
  );

  // 2. pqVerifyHybrid (valid entry-time buffers mutated during await -> still returns true)
  const verifyMsgBuf = new Uint8Array(originalMsg);
  const verifyPk: PqHybridPublicKey = {
    suite: "ecdsa-p256+ml-dsa-65",
    classicalPublicKey: new Uint8Array(p256Pair.publicKey),
    mlDsa65PublicKey: new Uint8Array(dsaPair.publicKey),
  };
  const verifySig: PqHybridSignature = {
    suite: "ecdsa-p256+ml-dsa-65",
    classicalSignature: new Uint8Array(hybridSig.classicalSignature),
    mlDsa65Signature: new Uint8Array(hybridSig.mlDsa65Signature),
  };

  let releaseVerify1!: () => void;
  const verifyGate1 = new Promise<void>((resolve) => {
    releaseVerify1 = resolve;
  });
  let verifyEntered1!: () => void;
  const verifyEnteredPromise1 = new Promise<void>((resolve) => {
    verifyEntered1 = resolve;
  });
  const pausedProvider1: PqCryptoProvider = {
    ...webCryptoPqProvider,
    async verifyP256(pk, sig, msg) {
      verifyEntered1();
      await verifyGate1;
      const ok = await webCryptoPqProvider.verifyP256(pk, sig, msg);
      // Mutate provider-received buffer too; ML-DSA must still verify untouched entry-time snapshot
      msg.fill(0xdd);
      return ok;
    },
  };

  const verifyPromise1 = pqVerifyHybrid(
    { role: "owner", pinnedPublicKey: verifyPk, signature: verifySig, message: verifyMsgBuf },
    pausedProvider1,
  );
  await verifyEnteredPromise1;
  verifyMsgBuf.fill(0x99);
  verifyPk.classicalPublicKey.fill(0x88);
  verifyPk.mlDsa65PublicKey.fill(0x77);
  verifySig.classicalSignature.fill(0x66);
  verifySig.mlDsa65Signature.fill(0x55);
  releaseVerify1();

  assert.equal(
    await verifyPromise1,
    true,
    "pqVerifyHybrid must verify strictly against entry-time snapshots when caller mutates buffers mid-await",
  );

  // 3. pqVerifyHybrid split-input forgery defense:
  // Entry time: message = msgA, classicalSig = valid(msgA), mlDsaSig = valid(msgB) (INVALID for msgA).
  // While classical verify is paused, attacker mutates message in-place to msgB.
  // Must STILL return false!
  const msgA = pqUtf8Encode("message-A-for-classical-0000");
  const msgB = pqUtf8Encode("message-B-for-postquantum-11");
  assert.equal(msgA.byteLength, msgB.byteLength);

  const sigOnA = await pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message: msgA,
    signClassical: (m) => webCryptoPqProvider.signP256!(p256Pair.privateKey, m),
    mlDsa65SecretKey: dsaPair.secretKey,
  });
  const sigOnB = await pqSignHybrid({
    suite: "ecdsa-p256+ml-dsa-65",
    role: "owner",
    message: msgB,
    signClassical: (m) => webCryptoPqProvider.signP256!(p256Pair.privateKey, m),
    mlDsa65SecretKey: dsaPair.secretKey,
  });

  const attackMsgBuf = new Uint8Array(msgA);
  const splitSig: PqHybridSignature = {
    suite: "ecdsa-p256+ml-dsa-65",
    classicalSignature: new Uint8Array(sigOnA.classicalSignature),
    mlDsa65Signature: new Uint8Array(sigOnB.mlDsa65Signature),
  };

  let releaseAttack!: () => void;
  const attackGate = new Promise<void>((resolve) => {
    releaseAttack = resolve;
  });
  let attackEntered!: () => void;
  const attackEnteredPromise = new Promise<void>((resolve) => {
    attackEntered = resolve;
  });
  const pausedAttackProvider: PqCryptoProvider = {
    ...webCryptoPqProvider,
    async verifyP256(pk, sig, msg) {
      attackEntered();
      await attackGate;
      return webCryptoPqProvider.verifyP256(pk, sig, msg);
    },
  };

  const attackPromise = pqVerifyHybrid(
    { role: "owner", pinnedPublicKey: pinned, signature: splitSig, message: attackMsgBuf },
    pausedAttackProvider,
  );
  await attackEnteredPromise;
  // Swap attackMsgBuf from msgA to msgB mid-await to try to make ML-DSA pass on msgB
  attackMsgBuf.set(msgB);
  releaseAttack();

  assert.equal(
    await attackPromise,
    false,
    "pqVerifyHybrid must reject split-message mutation attack across classical await",
  );
});

test("17. Slice 0 hardening: pqSignHybrid captures validated suite and options before awaiting classical signer", async () => {
  const edPair = await generateWebCryptoEd25519Pair();
  const dsaPair = mlDsa65GenerateKeyPair();
  const entryMessage = pqUtf8Encode("entry-time-canonical-bytes-0001");
  const mutableMsg = new Uint8Array(entryMessage);
  const entryEntropy = new Uint8Array(32).fill(0x5a);
  const mutableEntropy = new Uint8Array(entryEntropy);

  let enteredClassical!: () => void;
  const enteredPromise = new Promise<void>((resolve) => {
    enteredClassical = resolve;
  });
  let releaseClassical!: () => void;
  const releaseGate = new Promise<void>((resolve) => {
    releaseClassical = resolve;
  });

  const mutableParams: {
    suite: "ed25519+ml-dsa-65" | "ecdsa-p256+ml-dsa-65";
    role: "host";
    message: Uint8Array;
    signClassical: (message: Uint8Array) => Promise<Uint8Array>;
    mlDsa65SecretKey: Uint8Array;
    extraEntropy: Uint8Array;
  } = {
    suite: "ed25519+ml-dsa-65",
    role: "host",
    message: mutableMsg,
    signClassical: async (msg) => {
      enteredClassical();
      await releaseGate;
      return webCryptoPqProvider.signEd25519!(edPair.privateKey, msg);
    },
    mlDsa65SecretKey: dsaPair.secretKey,
    extraEntropy: mutableEntropy,
  };

  const signPromise = pqSignHybrid(mutableParams);
  await enteredPromise;

  // Mutate caller options object, message buffer, and entropy buffer mid-await!
  mutableParams.suite = "ecdsa-p256+ml-dsa-65";
  mutableMsg.fill(0xff);
  mutableEntropy.fill(0x00);
  releaseClassical();

  const signed = await signPromise;
  assert.equal(
    signed.suite,
    "ed25519+ml-dsa-65",
    "pqSignHybrid must return the entry-time validated suite, not a mid-await mutated params.suite",
  );

  // Both classical and ML-DSA-65 signatures must verify over the entry-time canonical bytes.
  const verified = await pqVerifyHybrid({
    role: "host",
    pinnedPublicKey: {
      suite: "ed25519+ml-dsa-65",
      classicalPublicKey: edPair.publicKey,
      mlDsa65PublicKey: dsaPair.publicKey,
    },
    signature: signed,
    message: entryMessage,
  });
  assert.equal(verified, true, "both hybrid components must verify over entry-time bytes");

  // Also verify buildOwnerCommandV2Preimage captures params.suite before awaiting sha384.
  let enteredHash!: () => void;
  const enteredHashPromise = new Promise<void>((resolve) => {
    enteredHash = resolve;
  });
  let releaseHash!: () => void;
  const releaseHashGate = new Promise<void>((resolve) => {
    releaseHash = resolve;
  });
  const pausedHashProvider: PqCryptoProvider = {
    ...webCryptoPqProvider,
    async sha384(data) {
      enteredHash();
      await releaseHashGate;
      return webCryptoPqProvider.sha384(data);
    },
  };
  const ownerPayload = pqUtf8Encode('{"kind":"status"}');
  const mutableOwnerCmd: {
    suite: "ecdsa-p256+ml-dsa-65" | "ed25519+ml-dsa-65";
    workspace_id: string;
    device_id: string;
    device_generation: number;
    control_key_epoch: number;
    key_id: string;
    binding_id: string;
    binding_epoch: number;
    session_id: string;
    command_id: string;
    client_seq: number;
    issued_at_ms: number;
    expires_at_ms: number;
    command_kind: string;
    payload_bytes: Uint8Array;
  } = {
    suite: "ecdsa-p256+ml-dsa-65",
    workspace_id: "ws-1",
    device_id: "dev-1",
    device_generation: 1,
    control_key_epoch: 1,
    key_id: "key-1",
    binding_id: "-",
    binding_epoch: 0,
    session_id: "sess-1",
    command_id: "cmd-1",
    client_seq: 1,
    issued_at_ms: 1700000000000,
    expires_at_ms: 1700000060000,
    command_kind: "host_status_read",
    payload_bytes: new Uint8Array(ownerPayload),
  };

  const preimagePromise = buildOwnerCommandV2Preimage(mutableOwnerCmd, pausedHashProvider);
  await enteredHashPromise;
  mutableOwnerCmd.suite = "ed25519+ml-dsa-65";
  mutableOwnerCmd.payload_bytes.fill(0xaa);
  releaseHash();
  const built = await preimagePromise;
  const fields = pqDecodeLpFields(built.preimage, 18);
  assert.equal(new TextDecoder().decode(fields[1]), "ecdsa-p256+ml-dsa-65");
  assert.deepEqual(built.payloadHash, await webCryptoPqProvider.sha384(ownerPayload));
});
