/**
 * Client-side PQC Slice A: Dark Secret Reply v2 (`commonswarm-secret-box-v2`) for
 * `@commonswarm/session-client` (Web, Electron Desktop, Expo React Native / Hermes).
 *
 * Re-exports the browser-safe shared protocol module from `src/host/broker/secret-reply-v2.ts`
 * and adds pinned-host attestation verification, independent KEM rotation support, single-use
 * per-request recipient key verification, and strict v1 downgrade refusal.
 *
 * Security invariants:
 * - Zero Node-only imports (`node:*`, `Buffer`) and zero `localStorage` access.
 * - A v2 pin (`protocolFloor === 2` or `pinnedHost.pqV2`), persisted floor 2, pending single-use
 *   v2 recipient key, or v2-required profile NEVER accepts or falls back to v1, even if the host
 *   directory omits the v2 key or the crypto backend fails.
 * - Host KEM key rotation (`kem_key_id`, `xwing_pk`) under the SAME locally pinned hybrid host
 *   identity (`ed25519+ml-dsa-65`) succeeds silently once both signatures verify; any change to
 *   the host's hybrid identity keys is refused until owner-authorized re-pinning.
 * - Every async helper captures validated inputs and copies mutable buffers BEFORE the first `await`.
 */
export * from "../../../../src/host/broker/secret-reply-v2.ts";

import {
  PQ_ED25519_PUBLIC_KEY_BYTES,
  PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_PROTOCOL_FLOOR_HYBRID_V2,
  PqCryptoError,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqToArrayBufferBytes,
  verifyDeviceAttestationV2,
  webCryptoPqProvider,
  type PqCryptoProvider,
  type PqHybridPublicKey,
  type PqKemSuiteV2,
  type PqProtocolFloor,
  type SecretBoxV2Envelope,
} from "./pq-crypto.ts";
import {
  SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
  SecretReplyV2Error,
  sealSecretReplyV2,
  verifyDevicePublicBundleV2,
  verifyPendingSecretSingleUseRecipientV2,
  type DevicePublicBundleV2,
  type PendingSecretSingleUseRecipientV2,
} from "../../../../src/host/broker/secret-reply-v2.ts";
import {
  sealSecretBoxForHost,
  webCryptoSessionProvider,
  type SessionCryptoProvider,
} from "./crypto.ts";
import {
  SessionClientError,
  type HostDeviceDescriptor,
  type PendingSecret,
  type PinnedHostIdentity,
  type SealedSecretBox,
} from "./types.ts";

const SHA384_HEX_RE = /^[0-9a-f]{96}$/;

export type HostSecretReplyMode = "v1" | "v2";

/**
 * Determine whether Secret Reply v2 is strictly required for this host/request.
 * Once v2 is pinned, floor-2 is persisted, a v2-required profile is active, or the pending
 * request carries a single-use v2 recipient key, v1 is NEVER allowed.
 */
export function resolveHostSecretReplyMode(params: {
  readonly pinnedHost?: PinnedHostIdentity | null;
  readonly persistedFloor?: PqProtocolFloor;
  readonly devicePqProtocolFloor?: 1 | 2;
  readonly requireV2?: boolean;
  readonly pendingSecret?: PendingSecret | null;
}): HostSecretReplyMode {
  if (
    params.requireV2 === true ||
    params.persistedFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 ||
    params.devicePqProtocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 ||
    params.pinnedHost?.protocolFloor === PQ_PROTOCOL_FLOOR_HYBRID_V2 ||
    params.pinnedHost?.pqV2 !== undefined ||
    params.pendingSecret?.pqRecipientV2 !== undefined
  ) {
    return "v2";
  }
  return "v1";
}

export interface VerifiedHostSecretRecipientV2 {
  readonly kind: "host_kem" | "single_use";
  readonly suite: PqKemSuiteV2;
  readonly kemKeyId: string;
  readonly recipientPublicKey: Uint8Array<ArrayBuffer>;
  readonly controlKeyEpoch: number;
  readonly expiresAtMs: number;
  readonly hybridFingerprintSha384: string;
}

export interface VerifyHostRecipientForSecretReplyV2Params {
  readonly pinnedHost: PinnedHostIdentity;
  readonly persistedFloor?: PqProtocolFloor;
  readonly ownerUserId: string;
  readonly device: HostDeviceDescriptor;
  readonly devicePublicBundleV2?: DevicePublicBundleV2 | string | null;
  readonly pendingSecret?: PendingSecret | null;
  readonly requestId: string;
  readonly minControlKeyEpoch?: number;
  readonly nowMs?: number;
}

function decodePinnedHostHybridKeyOrThrow(pinnedHost: PinnedHostIdentity): {
  readonly hybridPublicKey: PqHybridPublicKey;
  readonly identityKeyId: string;
  readonly hybridFingerprintSha384: string;
} {
  const pqPin = pinnedHost.pqV2;
  if (!pqPin || pqPin.v !== 2 || pqPin.suite !== "ed25519+ml-dsa-65") {
    throw new SessionClientError(
      "protocol_downgrade_refused",
      "Secret reply v2 requires a locally pinned hybrid-PQ v2 host identity; refusing fallback to v1.",
      403,
    );
  }
  const normalizedFp = pqPin.hybridFingerprintSha384.trim().toLowerCase();
  if (!pqPin.identityKeyId || !SHA384_HEX_RE.test(normalizedFp)) {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Pinned hybrid-PQ v2 host identity metadata is incomplete or malformed.",
      403,
    );
  }
  try {
    const classicalPublicKey = pqDecodeBase64Url(pqPin.identityClassicalPk, {
      exactBytes: PQ_ED25519_PUBLIC_KEY_BYTES,
      fieldName: "pinnedHost.pqV2.identityClassicalPk",
    });
    const mlDsa65PublicKey = pqDecodeBase64Url(pqPin.identityMlDsa65Pk, {
      exactBytes: PQ_ML_DSA_65_PUBLIC_KEY_BYTES,
      fieldName: "pinnedHost.pqV2.identityMlDsa65Pk",
    });
    return {
      hybridPublicKey: {
        suite: "ed25519+ml-dsa-65",
        classicalPublicKey,
        mlDsa65PublicKey,
      },
      identityKeyId: pqPin.identityKeyId,
      hybridFingerprintSha384: normalizedFp,
    };
  } catch {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Pinned hybrid-PQ v2 host public keys failed decoding.",
      403,
    );
  }
}

/**
 * Verify the host's attested X-Wing recipient key (single-use per-request key if provided on
 * `pendingSecret`, otherwise the host's versioned `DevicePublicBundleV2` / `attestationCarrier`)
 * against the client's locally pinned hybrid-PQ v2 host identity.
 *
 * Fails closed and NEVER falls back to v1 when the directory omits v2 keys, the attestation fails,
 * host identity changes without owner re-pinning, or the PQ crypto provider fails.
 */
export async function verifyHostRecipientForSecretReplyV2(
  params: VerifyHostRecipientForSecretReplyV2Params,
  pqProvider: PqCryptoProvider = webCryptoPqProvider,
): Promise<VerifiedHostSecretRecipientV2> {
  // Capture all validated inputs into local constants BEFORE the first await.
  const pinnedHost = params.pinnedHost;
  const ownerUserId = params.ownerUserId.trim().toLowerCase();
  const device = params.device;
  const deviceId = device.deviceId.trim().toLowerCase();
  const deviceGeneration = device.deviceGeneration;
  const requestId = params.requestId;
  const nowMs = params.nowMs ?? Date.now();
  const minControlKeyEpoch = params.minControlKeyEpoch;
  const deviceRevoked = device.revokedAt !== null && device.revokedAt !== undefined;
  const singleUseCarrier: PendingSecretSingleUseRecipientV2 | undefined =
    params.pendingSecret?.pqRecipientV2;
  const explicitBundle = params.devicePublicBundleV2;
  const directoryPqV2 = device.pqV2 ?? null;

  if (!ownerUserId || !deviceId || !requestId) {
    throw new SessionClientError("invalid_request", "Missing owner, device, or request context for v2 secret reply.", 400);
  }
  if (deviceRevoked) {
    throw new SessionClientError("forbidden", "Cannot seal secret reply for a revoked host device.", 403);
  }
  if (pinnedHost.deviceId.trim().toLowerCase() !== deviceId || pinnedHost.deviceGeneration !== deviceGeneration) {
    throw new SessionClientError(
      "missing_pinned_host",
      "Locally pinned host identity does not match target device or generation.",
      403,
    );
  }

  const { hybridPublicKey, identityKeyId, hybridFingerprintSha384 } =
    decodePinnedHostHybridKeyOrThrow(pinnedHost);

  // 1. Single-use per-request attested recipient key (mandatory when present on PendingSecret).
  if (singleUseCarrier !== undefined) {
    const verifiedSingleUse = await verifyPendingSecretSingleUseRecipientV2(
      {
        recipient: singleUseCarrier,
        expectedRequestId: requestId,
        expectedOwnerUserId: ownerUserId,
        expectedDeviceId: deviceId,
        expectedIdentityKeyId: identityKeyId,
        minDeviceGeneration: pinnedHost.deviceGeneration,
        ...(minControlKeyEpoch !== undefined ? { minControlKeyEpoch } : {}),
        pinnedHostPublicKey: hybridPublicKey,
        expectedHybridFingerprintSha384: hybridFingerprintSha384,
        revoked: deviceRevoked,
        nowMs,
      },
      pqProvider,
    );
    if (!verifiedSingleUse.ok) {
      throw new SessionClientError(
        "pq_attestation_failed",
        `Single-use v2 secret recipient key failed hybrid attestation (${verifiedSingleUse.reason}); refusing to seal.`,
        403,
      );
    }
    const controlKeyEpoch = Number(verifiedSingleUse.recipient.attestation.control_key_epoch);
    const expiresAtMs = Number(verifiedSingleUse.recipient.expires_at_ms);
    if (!Number.isSafeInteger(controlKeyEpoch) || !Number.isSafeInteger(expiresAtMs)) {
      throw new SessionClientError("pq_attestation_failed", "Single-use v2 recipient metadata out of safe range.", 403);
    }
    return {
      kind: "single_use",
      suite: verifiedSingleUse.recipient.suite,
      kemKeyId: verifiedSingleUse.recipient.kem_key_id,
      recipientPublicKey: pqToArrayBufferBytes(verifiedSingleUse.recipient.xwing_pk),
      controlKeyEpoch,
      expiresAtMs,
      hybridFingerprintSha384: verifiedSingleUse.fingerprintSha384,
    };
  }

  // 2. Versioned DevicePublicBundleV2 (explicitly passed or from host directory).
  const candidateBundle = explicitBundle ?? directoryPqV2?.devicePublicBundleV2 ?? null;
  if (candidateBundle !== null && candidateBundle !== undefined) {
    const verifiedBundle = await verifyDevicePublicBundleV2(
      {
        ...(typeof candidateBundle === "string"
          ? { rawJson: candidateBundle }
          : { bundle: candidateBundle }),
        expectedOwnerUserId: ownerUserId,
        expectedDeviceId: deviceId,
        expectedIdentityKeyId: identityKeyId,
        minDeviceGeneration: pinnedHost.deviceGeneration,
        ...(minControlKeyEpoch !== undefined ? { minControlKeyEpoch } : {}),
        pinnedHostPublicKey: hybridPublicKey,
        expectedHybridFingerprintSha384: hybridFingerprintSha384,
        revoked: deviceRevoked,
        nowMs,
      },
      pqProvider,
    );
    if (!verifiedBundle.ok) {
      throw new SessionClientError(
        "pq_attestation_failed",
        `Host DevicePublicBundleV2 failed hybrid attestation (${verifiedBundle.reason}); refusing fallback to v1.`,
        403,
      );
    }
    if (directoryPqV2) {
      const verifiedXwingB64u = pqEncodeBase64Url(verifiedBundle.bundle.xwing_pk);
      if (
        directoryPqV2.kemKeyId !== verifiedBundle.bundle.kem_key_id ||
        directoryPqV2.xwingPk !== verifiedXwingB64u ||
        directoryPqV2.identityKeyId !== verifiedBundle.bundle.identity_key_id ||
        directoryPqV2.hybridFingerprintSha384.toLowerCase() !== verifiedBundle.fingerprintSha384
      ) {
        throw new SessionClientError(
          "pq_attestation_failed",
          "Host directory PQ v2 fields disagree with verified DevicePublicBundleV2.",
          403,
        );
      }
    }
    const controlKeyEpoch = Number(verifiedBundle.bundle.control_key_epoch);
    const expiresAtMs = Number(verifiedBundle.bundle.kem_expires_at_ms);
    if (!Number.isSafeInteger(controlKeyEpoch) || !Number.isSafeInteger(expiresAtMs)) {
      throw new SessionClientError("pq_attestation_failed", "Host DevicePublicBundleV2 numeric fields out of safe range.", 403);
    }
    return {
      kind: "host_kem",
      suite: verifiedBundle.bundle.kem_suite,
      kemKeyId: verifiedBundle.bundle.kem_key_id,
      recipientPublicKey: pqToArrayBufferBytes(verifiedBundle.bundle.xwing_pk),
      controlKeyEpoch,
      expiresAtMs,
      hybridFingerprintSha384: verifiedBundle.fingerprintSha384,
    };
  }

  // 3. Host directory `pqV2.attestationCarrier` (Slice C attested carrier).
  const attestationCarrier = directoryPqV2?.attestationCarrier ?? null;
  if (!directoryPqV2 || !attestationCarrier) {
    throw new SessionClientError(
      "protocol_downgrade_refused",
      "Host directory omitted attested v2 X-Wing recipient key; refusing fallback to v1.",
      403,
    );
  }

  const verifiedAtt = await verifyDeviceAttestationV2(
    {
      carrier: attestationCarrier,
      expectedOwnerUserId: ownerUserId,
      expectedDeviceId: deviceId,
      minDeviceGeneration: pinnedHost.deviceGeneration,
      ...(minControlKeyEpoch !== undefined ? { minControlKeyEpoch } : {}),
      pinnedHostPublicKey: hybridPublicKey,
      expectedHybridFingerprintSha384: hybridFingerprintSha384,
      revoked: deviceRevoked,
      nowMs,
    },
    pqProvider,
  );
  if (!verifiedAtt.ok) {
    throw new SessionClientError(
      "pq_attestation_failed",
      `Host v2 KEM attestation failed (${verifiedAtt.reason}); refusing fallback to v1.`,
      403,
    );
  }
  if (verifiedAtt.attestation.identity_key_id !== identityKeyId) {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Host attestation identity_key_id does not match locally pinned host identity.",
      403,
    );
  }
  const verifiedXwingB64u = pqEncodeBase64Url(verifiedAtt.attestation.xwing_pk);
  if (
    directoryPqV2.kemKeyId !== verifiedAtt.attestation.kem_key_id ||
    directoryPqV2.xwingPk !== verifiedXwingB64u ||
    directoryPqV2.identityKeyId !== verifiedAtt.attestation.identity_key_id ||
    directoryPqV2.hybridFingerprintSha384.toLowerCase() !== verifiedAtt.fingerprintSha384
  ) {
    throw new SessionClientError(
      "pq_attestation_failed",
      "Host directory PQ v2 metadata disagrees with verified DeviceAttestationV2Carrier.",
      403,
    );
  }
  const controlKeyEpoch = Number(verifiedAtt.attestation.control_key_epoch);
  const expiresAtMs = Number(verifiedAtt.attestation.expires_at_ms);
  if (!Number.isSafeInteger(controlKeyEpoch) || !Number.isSafeInteger(expiresAtMs)) {
    throw new SessionClientError("pq_attestation_failed", "Host attestation numeric metadata out of safe range.", 403);
  }
  return {
    kind: "host_kem",
    suite: SECRET_REPLY_V2_DEFAULT_KEM_SUITE,
    kemKeyId: verifiedAtt.attestation.kem_key_id,
    recipientPublicKey: pqToArrayBufferBytes(verifiedAtt.attestation.xwing_pk),
    controlKeyEpoch,
    expiresAtMs,
    hybridFingerprintSha384: verifiedAtt.fingerprintSha384,
  };
}

export interface SealSecretBoxV2ForHostParams {
  readonly pinnedHost: PinnedHostIdentity;
  readonly persistedFloor?: PqProtocolFloor;
  readonly ownerUserId: string;
  readonly workspaceId: string;
  readonly device: HostDeviceDescriptor;
  readonly devicePublicBundleV2?: DevicePublicBundleV2 | string | null;
  readonly pendingSecret?: PendingSecret | null;
  readonly controlKeyEpoch: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly threadId: string;
  readonly requestId: string;
  readonly senderKeyId: string;
  readonly values: Readonly<Record<string, string>>;
  readonly nowMs?: number;
  readonly encapsSeed?: Uint8Array;
  readonly nonce?: Uint8Array;
}

/**
 * Verify the host's hybrid-attested X-Wing recipient key against the locally pinned v2 identity
 * and seal `{ request_id, values }` into a `SecretBoxV2Envelope` (`commonswarm-secret-box-v2`).
 *
 * Strictly fails closed on missing directory v2 key, attestation failure, or crypto backend
 * failure; NEVER falls back to v1.
 */
export async function sealSecretBoxV2ForHost(
  params: SealSecretBoxV2ForHostParams,
  pqProvider: PqCryptoProvider = webCryptoPqProvider,
): Promise<SecretBoxV2Envelope> {
  // Capture all mutable inputs into local constants BEFORE the first await.
  const ownerUserId = params.ownerUserId;
  const workspaceId = params.workspaceId;
  const deviceId = params.device.deviceId.toLowerCase();
  const deviceGeneration = params.device.deviceGeneration;
  const controlKeyEpoch = params.controlKeyEpoch;
  const bindingId = params.bindingId;
  const bindingEpoch = params.bindingEpoch;
  const threadId = params.threadId;
  const requestId = params.requestId;
  const senderKeyId = params.senderKeyId;
  const valuesCopy: Record<string, string> = { ...params.values };
  const encapsSeedCopy =
    params.encapsSeed !== undefined ? pqToArrayBufferBytes(params.encapsSeed) : undefined;
  const nonceCopy =
    params.nonce !== undefined ? pqToArrayBufferBytes(params.nonce) : undefined;

  const validBindingScope =
    bindingId === "-"
      ? bindingEpoch === 0
      : Boolean(bindingId) && Number.isSafeInteger(bindingEpoch) && bindingEpoch >= 1;
  if (!validBindingScope || !workspaceId || !threadId || !requestId || !senderKeyId) {
    throw new SessionClientError("invalid_request", "Missing required secret-box v2 binding/thread metadata.", 400);
  }
  if (!Number.isSafeInteger(controlKeyEpoch) || controlKeyEpoch < 0) {
    throw new SessionClientError("invalid_request", "controlKeyEpoch must be a non-negative safe integer.", 400);
  }

  const recipient = await verifyHostRecipientForSecretReplyV2(
    {
      pinnedHost: params.pinnedHost,
      ...(params.persistedFloor !== undefined ? { persistedFloor: params.persistedFloor } : {}),
      ownerUserId,
      device: params.device,
      ...(params.devicePublicBundleV2 !== undefined
        ? { devicePublicBundleV2: params.devicePublicBundleV2 }
        : {}),
      ...(params.pendingSecret !== undefined ? { pendingSecret: params.pendingSecret } : {}),
      requestId,
      ...(params.nowMs === undefined ? {} : { nowMs: params.nowMs }),
    },
    pqProvider,
  );

  try {
    return await sealSecretReplyV2(
      {
        suite: recipient.suite,
        ownerUserId,
        workspaceId,
        deviceId,
        deviceGeneration,
        controlKeyEpoch,
        bindingId,
        bindingEpoch,
        threadId,
        requestId,
        senderKeyId,
        kemKeyId: recipient.kemKeyId,
        recipientPublicKey: recipient.recipientPublicKey,
        values: valuesCopy,
        ...(encapsSeedCopy !== undefined ? { encapsSeed: encapsSeedCopy } : {}),
        ...(nonceCopy !== undefined ? { nonce: nonceCopy } : {}),
      },
      pqProvider,
    );
  } catch (err) {
    if (err instanceof SessionClientError) throw err;
    if (err instanceof SecretReplyV2Error) {
      throw new SessionClientError(
        err.code === "protocol_downgrade_refused" ? "protocol_downgrade_refused" : "invalid_request",
        err.message,
        err.httpStatus,
      );
    }
    if (err instanceof PqCryptoError) {
      throw new SessionClientError("invalid_crypto_key", err.message, 500);
    }
    throw new SessionClientError(
      "invalid_crypto_key",
      err instanceof Error ? err.message : "PQ secret-box v2 sealing failed.",
      500,
    );
  }
}

export interface SealSecretBoxWithDowngradeGuardParams {
  readonly pinnedHost: PinnedHostIdentity;
  readonly persistedFloor?: PqProtocolFloor;
  readonly requireV2?: boolean;
  readonly ownerUserId: string;
  readonly workspaceId: string;
  readonly device: HostDeviceDescriptor;
  readonly devicePublicBundleV2?: DevicePublicBundleV2 | string | null;
  readonly pendingSecret?: PendingSecret | null;
  readonly controlKeyEpoch: number;
  readonly bindingId: string;
  readonly bindingEpoch: number;
  readonly threadId: string;
  readonly requestId: string;
  readonly senderKeyId: string;
  readonly values: Readonly<Record<string, string>>;
  readonly nowMs?: number;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly pqProvider?: PqCryptoProvider;
}

/**
 * Unified secret-reply sealing entry point with strict v2 downgrade refusal:
 * - If the host is pinned at v2, has persisted floor 2, carries `device.pqProtocolFloor === 2`,
 *   has a single-use v2 pending recipient key, or `requireV2 === true`: seals strictly with
 *   `sealSecretBoxV2ForHost` and NEVER falls back to v1.
 * - Otherwise preserves legacy v1 `sealSecretBoxForHost` unchanged.
 */
export async function sealSecretBoxWithDowngradeGuard(
  params: SealSecretBoxWithDowngradeGuardParams,
): Promise<SealedSecretBox | SecretBoxV2Envelope> {
  const mode = resolveHostSecretReplyMode({
    pinnedHost: params.pinnedHost,
    ...(params.persistedFloor !== undefined ? { persistedFloor: params.persistedFloor } : {}),
    ...(params.device.pqProtocolFloor !== undefined
      ? { devicePqProtocolFloor: params.device.pqProtocolFloor }
      : {}),
    ...(params.requireV2 !== undefined ? { requireV2: params.requireV2 } : {}),
    ...(params.pendingSecret !== undefined ? { pendingSecret: params.pendingSecret } : {}),
  });

  if (mode === "v2") {
    return sealSecretBoxV2ForHost(
      {
        pinnedHost: params.pinnedHost,
        ...(params.persistedFloor !== undefined ? { persistedFloor: params.persistedFloor } : {}),
        ownerUserId: params.ownerUserId,
        workspaceId: params.workspaceId,
        device: params.device,
        ...(params.devicePublicBundleV2 !== undefined
          ? { devicePublicBundleV2: params.devicePublicBundleV2 }
          : {}),
        ...(params.pendingSecret !== undefined ? { pendingSecret: params.pendingSecret } : {}),
        controlKeyEpoch: params.controlKeyEpoch,
        bindingId: params.bindingId,
        bindingEpoch: params.bindingEpoch,
        threadId: params.threadId,
        requestId: params.requestId,
        senderKeyId: params.senderKeyId,
        values: params.values,
        ...(params.nowMs !== undefined ? { nowMs: params.nowMs } : {}),
      },
      params.pqProvider ?? webCryptoPqProvider,
    );
  }

  return sealSecretBoxForHost(
    {
      pinnedDeviceIdentityPubEd25519: params.pinnedHost.identityPubEd25519,
      brokerX25519Pub: params.device.secretBoxPubX25519,
      x25519AttestationSig: params.device.secretBoxPubSig,
      deviceId: params.device.deviceId.toLowerCase(),
      deviceGeneration: params.device.deviceGeneration,
      bindingId: params.bindingId,
      bindingEpoch: params.bindingEpoch,
      requestId: params.requestId,
      keyId: params.senderKeyId,
      values: params.values,
    },
    params.cryptoProvider ?? webCryptoSessionProvider,
  );
}
