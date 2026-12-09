import type { PinnedAccountContext } from "../../../../packages/contracts/src/auth.ts";
import type { PublicShellConfig } from "../../../../packages/contracts/src/security.ts";
import { stockRecord } from "../../../../packages/contracts/src/stock-scope.ts";
import type { ShellConnectionManager } from "../../../../packages/runtime/src/index.ts";
import {
  generateOwnerControlKeyPair, type ControlKeyStore, type StoredControlKeyRecord, webCryptoSessionProvider,
} from "../../../../packages/session-client/src/crypto.ts";
import {
  parseOwnerControlKeyRow, pinHostDeviceIdentityV2, resolveControlKeyScope,
} from "../../../../packages/session-client/src/owner-pairing.ts";
import {
  buildRelayClientHelloV2Preimage, mlDsa65GenerateKeyPair, pqDecodeBase64Url, pqEncodeBase64Url, pqSignHybrid, signEnrollmentPopV2,
} from "../../../../packages/session-client/src/pq-crypto.ts";
import type { HostDeviceDescriptor } from "../../../../packages/session-client/src/types.ts";
import type { StockRelayPairing } from "../upstream-shims/lib/stock-remote.ts";

function requireCurrent(pinned: PinnedAccountContext): void {
  if (!pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) throw new Error("Workspace changed.");
}

export function createStockPairing(config: PublicShellConfig, store: ControlKeyStore, connection: ShellConnectionManager) {
  const scope = (pinned: PinnedAccountContext) => resolveControlKeyScope(config.apiUrl, pinned.userId);
  const readKey = async (pinned: PinnedAccountContext) => {
    requireCurrent(pinned);
    const record = await store.getControlKey(scope(pinned));
    requireCurrent(pinned);
    return record?.wrappedHybridKey?.loginId === pinned.loginId ? record : null;
  };
  const keyIsActive = async (pinned: PinnedAccountContext, key: StoredControlKeyRecord, signal?: AbortSignal) => {
    const result = await connection.read(pinned, { resource: "my_owner_control_keys" }, signal);
    requireCurrent(pinned);
    const rows = result.keys ?? result.control_keys;
    if (!Array.isArray(rows)) throw new Error("Control key directory is unavailable.");
    return rows.some(raw => {
      const row = stockRecord(raw);
      return row?.key_id === key.metadata.keyId && row.user_id === pinned.userId &&
        row.revoked_at === null && row.public_key_p256 === key.metadata.publicKeyP256 &&
        row.pq_pubkey_ml_dsa_65 === key.wrappedHybridKey?.publicKey;
    });
  };
  const isActive = async (pinned: PinnedAccountContext, signal?: AbortSignal) => {
    const key = await readKey(pinned);
    return key ? keyIsActive(pinned, key, signal) : false;
  };
  const unseal = async (pinned: PinnedAccountContext, record: StoredControlKeyRecord) => {
    requireCurrent(pinned);
    const wrapped = record.wrappedHybridKey;
    if (!wrapped || wrapped.loginId !== pinned.loginId || wrapped.wrappingKey.extractable) throw new Error("Pair this client.");
    const secret = new Uint8Array(await crypto.subtle.decrypt({
      name: "AES-GCM", iv: wrapped.iv,
      additionalData: new TextEncoder().encode(JSON.stringify([pinned.loginId, record.metadata.keyId])),
    }, wrapped.wrappingKey, wrapped.ciphertext));
    if (!pinned.isCurrent(pinned.workspaceId)) {
      secret.fill(0);
      throw new Error("Workspace changed.");
    }
    return secret;
  };

  const resolve: StockRelayPairing = async (host, pinned) => {
    requireCurrent(pinned);
    if (host.revokedAt || host.ownerUserId !== pinned.userId) return null;
    const [record, identity] = await Promise.all([readKey(pinned), store.getPinnedHost(scope(pinned), host.deviceId)]);
    requireCurrent(pinned);
    const pin = identity?.pqV2;
    if (!pinned.workspaceId || !record || !pin || identity.protocolFloor !== 2 ||
        identity.deviceGeneration !== host.deviceGeneration || identity.identityPubEd25519 !== host.identityPubEd25519 ||
        (host.pqV2 && (pin.identityKeyId !== host.pqV2.identityKeyId ||
          pin.hybridFingerprintSha384 !== host.pqV2.hybridFingerprintSha384))) return null;
    return {
      workspaceId: pinned.workspaceId,
      deviceKeyId: pin.identityKeyId,
      expectedHostFingerprintSha384: pin.hybridFingerprintSha384,
      pinnedHostPublicKey: {
        suite: pin.suite,
        classicalPublicKey: pqDecodeBase64Url(pin.identityClassicalPk, { exactBytes: 32 }),
        mlDsa65PublicKey: pqDecodeBase64Url(pin.identityMlDsa65Pk, { exactBytes: 1952 }),
      },
      ownerSigner: {
        suite: "ecdsa-p256+ml-dsa-65",
        clientKeyId: record.metadata.keyId,
        signHello: async (hello) => {
          if (hello.owner_user_id !== pinned.userId || hello.workspace_id !== pinned.workspaceId ||
              hello.device_id !== host.deviceId || BigInt(hello.device_generation) !== BigInt(host.deviceGeneration) ||
              BigInt(hello.control_key_epoch) !== BigInt(host.controlKeyEpoch) || hello.device_key_id !== pin.identityKeyId ||
              hello.client_key_id !== record.metadata.keyId || hello.binding_id === "-") throw new Error("Stock scope changed.");
          const secret = await unseal(pinned, record);
          try {
            const signed = await pqSignHybrid({
              suite: "ecdsa-p256+ml-dsa-65", role: "owner", message: buildRelayClientHelloV2Preimage(hello),
              signClassical: message => webCryptoSessionProvider.signP256(record.privateKey, message),
              mlDsa65SecretKey: secret,
            });
            requireCurrent(pinned);
            return signed;
          } finally {
            secret.fill(0);
          }
        },
      },
      checkLiveAuthority: () => pinned.isCurrent(pinned.workspaceId),
    };
  };

  async function pair(input: {
    pinned: PinnedAccountContext;
    host: HostDeviceDescriptor;
    attestationCarrier: unknown;
    hostSas: string;
    challenge: string;
    clientKind: "web" | "desktop";
  }) {
    const { pinned, host } = input;
    requireCurrent(pinned);
    const nonce = pqDecodeBase64Url(input.challenge, { exactBytes: 32 });
    if (host.ownerUserId !== pinned.userId || host.revokedAt) throw new Error("Host changed.");
    await pinHostDeviceIdentityV2({
      apiUrl: config.apiUrl, pinned, controlKeyStore: store, expectedHost: host,
      attestationCarrier: input.attestationCarrier, expectedHybridSasFingerprint: input.hostSas,
    });
    requireCurrent(pinned);
    const saved = await readKey(pinned);
    const prior = saved && await keyIsActive(pinned, saved) ? saved : null;
    let record = prior;
    if (!record) {
      const generated = await generateOwnerControlKeyPair(undefined, { clientKind: input.clientKind });
      const pair = mlDsa65GenerateKeyPair();
      try {
        const wrappingKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt({
          name: "AES-GCM", iv,
          additionalData: new TextEncoder().encode(JSON.stringify([pinned.loginId, generated.metadata.keyId])),
        }, wrappingKey, pair.secretKey);
        record = {
          metadata: generated.metadata, privateKey: generated.privateKey, publicKey: generated.publicKey,
          wrappedHybridKey: { wrappingKey, iv, ciphertext, loginId: pinned.loginId, publicKey: pqEncodeBase64Url(pair.publicKey) },
        };
      } finally {
        pair.secretKey.fill(0);
      }
    }
    const { metadata, privateKey, wrappedHybridKey } = record;
    if (!wrappedHybridKey) throw new Error("Pair this client.");
    const secret = await unseal(pinned, record);
    const now = Date.now();
    const proof = await signEnrollmentPopV2({
      pop: {
        role: "owner", suite: "ecdsa-p256+ml-dsa-65", owner_user_id: pinned.userId,
        target_id: host.deviceId, key_id: metadata.keyId,
        classical_pk: pqDecodeBase64Url(metadata.publicKeyP256, { exactBytes: 65 }),
        ml_dsa_pk: pqDecodeBase64Url(wrappedHybridKey.publicKey, { exactBytes: 1952 }),
        challenge_nonce: nonce, issued_at_ms: now, expires_at_ms: now + 300_000,
      },
      signClassical: message => webCryptoSessionProvider.signP256(privateKey, message),
      mlDsa65SecretKey: secret,
    }).finally(() => secret.fill(0));
    requireCurrent(pinned);
    const result = await connection.command<Record<string, unknown>>(pinned, {
      commandId: crypto.randomUUID(), workspaceId: "account", scope: "account",
      command: {
        kind: "register_owner_control_key", client_kind: metadata.clientKind, label: input.clientKind === "desktop" ? "Desktop" : "Web browser",
        key_id: metadata.keyId, public_key_p256: metadata.publicKeyP256, fingerprint_sha256: metadata.fingerprintSha256,
        pq_v2: {
          suite: proof.pop.suite, ml_dsa_65_public_key: wrappedHybridKey.publicKey,
          enrollment_pop: proof.carrier, hybrid_fingerprint_sha384: proof.fingerprintSha384,
        },
      },
    });
    const registered = await parseOwnerControlKeyRow(result.key);
    requireCurrent(pinned);
    if (registered?.keyId !== metadata.keyId || registered.userId !== pinned.userId || registered.revokedAt ||
        registered.pqV2?.hybridFingerprintSha384 !== proof.fingerprintSha384) throw new Error("Could not register the control key.");
    if (!prior) await store.putControlKey(scope(pinned), record);
    requireCurrent(pinned);
    return { proof: proof.carrier, sas: proof.sasFingerprint };
  }

  return { resolve, pair, isActive };
}
