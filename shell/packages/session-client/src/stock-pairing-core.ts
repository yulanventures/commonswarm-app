import type {
  ExclusiveLockPort,
  PinnedAccountContext,
  PublicShellConfig,
} from "../../contracts/src/index.ts";
import { stockRecord } from "../../contracts/src/stock-scope.ts";
import {
  generateOwnerControlKeyPair,
  signOwnerCommandV2Envelope,
  webCryptoSessionProvider,
  type ControlKeyStore,
  type SessionCryptoProvider,
  type StoredControlKeyRecord,
} from "./crypto.ts";
import {
  parseOwnerControlKeyRow,
  pinHostDeviceIdentityV2,
  pinHostIdentityFromDirectory,
  resolveControlKeyScope,
  type CloudOwnerControlKeyDescriptor,
  type PinHostIdentityFromDirectoryResult,
} from "./owner-pairing.ts";
import {
  buildRelayClientHelloV2Preimage,
  mlDsa65GenerateKeyPair,
  pqDecodeBase64Url,
  pqEncodeBase64Url,
  pqSignHybrid,
  signEnrollmentPopV2,
  webCryptoPqProvider,
  type PqCryptoProvider,
} from "./pq-crypto.ts";
import { RelaySessionClient, type RelayWebSocketFactory } from "./relay-client.ts";
import type { RelayE2eeV2ClientConfig } from "./relay-e2ee-v2.ts";
import type {
  RemoteHostUpdateAck,
  StockRelayPairingResult,
} from "./stock-remote-registry.ts";
import type {
  HostDeviceDescriptor,
  OwnerControlKeyClientKind,
  PinnedHostIdentity,
} from "./types.ts";

export const AUTO_PAIR_BACKOFF_BASE_MS = 2_000;
export const AUTO_PAIR_BACKOFF_MAX_MS = 60_000;

export function nextAutoPairBackoffMs(consecutiveFailures: number): number {
  if (consecutiveFailures <= 0) return 0;
  const step = Math.min(5, consecutiveFailures - 1);
  return Math.min(AUTO_PAIR_BACKOFF_MAX_MS, AUTO_PAIR_BACKOFF_BASE_MS * 2 ** step);
}

export type StockPairingClientKind = Extract<
  OwnerControlKeyClientKind,
  "web" | "desktop" | "mobile"
>;

export type EnsureOwnerKeyResult =
  | {
      readonly kind: "ready";
      readonly record: StoredControlKeyRecord;
      readonly cloudKey: CloudOwnerControlKeyDescriptor;
      readonly accountTrusted: boolean;
    }
  | {
      readonly kind: "sign_in_required";
      readonly record: StoredControlKeyRecord | null;
      readonly cloudKey: CloudOwnerControlKeyDescriptor | null;
      readonly reason: "fresh_auth_required";
    }
  | {
      readonly kind: "key_revoked";
      readonly keyId: string;
    }
  | { readonly kind: "device_limit" }
  | {
      readonly kind: "manual_pairing_required";
      readonly record: StoredControlKeyRecord | null;
      readonly cloudKey: CloudOwnerControlKeyDescriptor | null;
      readonly reason: "legacy_cloud";
    }
  | { readonly kind: "stale_context" };

export interface StockPairingConnectionPort {
  read<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: { readonly resource: string },
    signal?: AbortSignal,
  ): Promise<T>;
  command<T = Record<string, unknown>>(
    pinned: PinnedAccountContext,
    request: {
      readonly commandId: string;
      readonly workspaceId: string;
      readonly scope?: "workspace" | "account";
      readonly command: Record<string, unknown>;
    },
    signal?: AbortSignal,
  ): Promise<T>;
}

/**
 * Platform-specific hybrid P-256 + ML-DSA-65 owner key generation and unsealing adapter.
 *
 * - Web/Desktop default: WebCrypto non-extractable AES-GCM wrapping key stored in IndexedDB.
 * - Mobile (Hermes): hardware/Keychain P-256 handle (`CommonSwarmControlKey`) plus chunked
 *   OS-Keychain-encrypted ML-DSA-65 secret key in `SecureStoreControlKeyStore`.
 */
export interface StockHybridKeyAdapter {
  generate(
    pinned: PinnedAccountContext,
    clientKind: StockPairingClientKind,
  ): Promise<StoredControlKeyRecord>;
  matchesLogin?(pinned: PinnedAccountContext, record: StoredControlKeyRecord): boolean;
  getHybridPublicKey(
    pinned: PinnedAccountContext,
    record: StoredControlKeyRecord,
  ): Promise<string | null>;
  unsealMlDsaSecret(
    pinned: PinnedAccountContext,
    record: StoredControlKeyRecord,
  ): Promise<Uint8Array>;
  disposeUnusedCandidate?(
    pinned: PinnedAccountContext,
    candidate: StoredControlKeyRecord,
  ): Promise<void>;
}

export interface CreateStockPairingOptions {
  readonly locks?: ExclusiveLockPort | null;
  readonly clientKind?: StockPairingClientKind;
  readonly cryptoProvider?: SessionCryptoProvider;
  readonly pqProvider?: PqCryptoProvider;
  readonly hybridKeyAdapter?: StockHybridKeyAdapter;
  readonly awaitScopeErasure?: (userId: string) => Promise<void>;
  readonly onCloudKeysObserved?: (
    userId: string,
    keys: readonly CloudOwnerControlKeyDescriptor[],
  ) => void;
  readonly nowMs?: () => number;
}

export interface ResolveStockPairingOptions {
  readonly keyStatus?: EnsureOwnerKeyResult;
  readonly pinResult?: PinHostIdentityFromDirectoryResult;
}

function defaultLabelForClientKind(clientKind: StockPairingClientKind): string {
  if (clientKind === "desktop") return "Desktop";
  if (clientKind === "mobile") return "Mobile";
  return "Web browser";
}

function isPinnedCurrent(pinned: PinnedAccountContext): boolean {
  return pinned.workspaceId ? pinned.isCurrent(pinned.workspaceId) : pinned.isCurrent();
}

function requireCurrent(pinned: PinnedAccountContext): void {
  if (!pinned.workspaceId || !pinned.isCurrent(pinned.workspaceId)) {
    throw new Error("Workspace changed.");
  }
}

function defaultLocksPort(): ExclusiveLockPort | null {
  try {
    if (
      typeof navigator !== "undefined" &&
      navigator.locks &&
      typeof navigator.locks.request === "function"
    ) {
      return {
        request: <T,>(name: string, fn: () => Promise<T>): Promise<T> =>
          navigator.locks.request(name, { mode: "exclusive" }, () => fn()),
      };
    }
  } catch {
    // Fall through to null when Web Locks is unavailable.
  }
  return null;
}

function extractCommandErrorDetails(err: unknown): {
  readonly status?: number;
  readonly code?: string;
  readonly isStale: boolean;
} {
  if (!err || typeof err !== "object") return { isStale: false };
  const rec = err as {
    readonly name?: unknown;
    readonly status?: unknown;
    readonly httpStatus?: unknown;
    readonly code?: unknown;
    readonly serverCode?: unknown;
    readonly error?: unknown;
  };
  const status =
    typeof rec.status === "number"
      ? rec.status
      : typeof rec.httpStatus === "number"
        ? rec.httpStatus
        : undefined;
  const rawCode =
    typeof rec.serverCode === "string" && rec.serverCode.trim().length > 0
      ? rec.serverCode.trim()
      : typeof rec.code === "string" && rec.code.trim().length > 0
        ? rec.code.trim()
        : typeof rec.error === "string" && rec.error.trim().length > 0
          ? rec.error.trim()
          : undefined;
  const isStale = rec.name === "StaleContextError" || rawCode === "stale_context";
  return {
    ...(status !== undefined ? { status } : {}),
    ...(rawCode !== undefined ? { code: rawCode } : {}),
    isStale,
  };
}

function cloudKeyMatchesLocal(
  cloudKey: CloudOwnerControlKeyDescriptor,
  local: StoredControlKeyRecord,
  localMlDsaPublicKey: string | null,
  ownerUserId: string,
): boolean {
  return (
    cloudKey.keyId === local.metadata.keyId.toLowerCase() &&
    cloudKey.userId === ownerUserId.toLowerCase() &&
    cloudKey.publicKeyP256 === local.metadata.publicKeyP256 &&
    Boolean(localMlDsaPublicKey && cloudKey.pqV2?.publicKeyMlDsa65 === localMlDsaPublicKey)
  );
}

type PinEvaluation =
  | "none"
  | "matches"
  | "needs_gen_advance"
  | "v1_compatible"
  | "identity_changed";

function evaluatePinAgainstHost(
  pin: PinnedHostIdentity | null,
  host: HostDeviceDescriptor,
): PinEvaluation {
  if (!pin) return "none";
  if (host.deviceGeneration < pin.deviceGeneration) {
    return "identity_changed";
  }
  if (host.identityPubEd25519 !== pin.identityPubEd25519) {
    return "identity_changed";
  }
  if (pin.protocolFloor !== 2 || !pin.pqV2) {
    return "v1_compatible";
  }
  const pq = pin.pqV2;
  if (pq.identityClassicalPk !== host.identityPubEd25519) {
    return "identity_changed";
  }
  if (
    host.pqV2 &&
    (pq.identityKeyId !== host.pqV2.identityKeyId ||
      pq.hybridFingerprintSha384.toLowerCase() !== host.pqV2.hybridFingerprintSha384.toLowerCase())
  ) {
    return "identity_changed";
  }
  if (host.accountIdentity) {
    const ai = host.accountIdentity;
    if (ai.deviceGeneration < pin.deviceGeneration) {
      return "identity_changed";
    }
    if (
      ai.identityPubEd25519 !== pq.identityClassicalPk ||
      ai.identityPubMlDsa65 !== pq.identityMlDsa65Pk ||
      ai.identityKeyId !== pq.identityKeyId ||
      ai.hybridFingerprintSha384.toLowerCase() !== pq.hybridFingerprintSha384.toLowerCase()
    ) {
      return "identity_changed";
    }
    const att = stockRecord(ai.attestation);
    if (att) {
      if (typeof att.kem_key_id === "string" && att.kem_key_id !== pq.kemKeyId) {
        return "identity_changed";
      }
      if (typeof att.xwing_pk === "string" && att.xwing_pk !== pq.xwingPk) {
        return "identity_changed";
      }
      if (typeof att.suite === "string" && att.suite !== pq.suite) {
        return "identity_changed";
      }
    }
  }
  if (host.deviceGeneration === pin.deviceGeneration) {
    return "matches";
  }
  // Host generation advanced (> pin.deviceGeneration):
  // Only safe to advance automatically if accountIdentity proves the exact same hybrid keys.
  if (host.accountIdentity && host.accountIdentity.deviceGeneration === host.deviceGeneration) {
    return "needs_gen_advance";
  }
  return "identity_changed";
}

function createWebCryptoHybridKeyAdapter(
  cryptoProvider: SessionCryptoProvider,
  nowMs: () => number,
): StockHybridKeyAdapter {
  return {
    async generate(pinned, clientKind) {
      const generated = await generateOwnerControlKeyPair(undefined, {
        clientKind,
        label: defaultLabelForClientKind(clientKind),
        now: nowMs,
        provider: cryptoProvider,
      });
      const mlDsaPair = mlDsa65GenerateKeyPair();
      try {
        const wrappingKey = await crypto.subtle.generateKey(
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        );
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ciphertext = await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: new TextEncoder().encode(
              JSON.stringify([pinned.loginId, generated.metadata.keyId]),
            ),
          },
          wrappingKey,
          mlDsaPair.secretKey,
        );
        return {
          metadata: generated.metadata,
          privateKey: generated.privateKey,
          publicKey: generated.publicKey,
          wrappedHybridKey: {
            wrappingKey,
            iv,
            ciphertext,
            loginId: pinned.loginId,
            publicKey: pqEncodeBase64Url(mlDsaPair.publicKey),
          },
        };
      } finally {
        mlDsaPair.secretKey.fill(0);
      }
    },
    matchesLogin(pinned, record) {
      return record.wrappedHybridKey?.loginId === pinned.loginId;
    },
    async getHybridPublicKey(pinned, record) {
      const wrapped = record.wrappedHybridKey;
      if (!wrapped || wrapped.loginId !== pinned.loginId) return null;
      return wrapped.publicKey;
    },
    async unsealMlDsaSecret(pinned, record) {
      if (!isPinnedCurrent(pinned)) throw new Error("Workspace changed.");
      const wrapped = record.wrappedHybridKey;
      if (!wrapped || wrapped.loginId !== pinned.loginId || wrapped.wrappingKey.extractable) {
        throw new Error("Pair this client.");
      }
      const secret = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: wrapped.iv,
            additionalData: new TextEncoder().encode(
              JSON.stringify([pinned.loginId, record.metadata.keyId]),
            ),
          },
          wrapped.wrappingKey,
          wrapped.ciphertext,
        ),
      );
      if (!isPinnedCurrent(pinned)) {
        secret.fill(0);
        throw new Error("Workspace changed.");
      }
      return secret;
    },
  };
}

export function createStockPairing(
  config: PublicShellConfig,
  store: ControlKeyStore,
  connection: StockPairingConnectionPort,
  options: CreateStockPairingOptions = {},
) {
  const locks = options.locks !== undefined ? options.locks : defaultLocksPort();
  const defaultClientKind: StockPairingClientKind = options.clientKind ?? "web";
  const cryptoProvider: SessionCryptoProvider = options.cryptoProvider ?? webCryptoSessionProvider;
  const pqProvider: PqCryptoProvider = options.pqProvider ?? webCryptoPqProvider;
  const nowMs = options.nowMs ?? (() => Date.now());
  const hybridAdapter: StockHybridKeyAdapter =
    options.hybridKeyAdapter ?? createWebCryptoHybridKeyAdapter(cryptoProvider, nowMs);
  const inFlightEnsureByLogin = new Map<string, {
    pinned: PinnedAccountContext;
    signal: AbortSignal | undefined;
    clientKind: StockPairingClientKind;
    accountTrust: boolean;
    result: Promise<EnsureOwnerKeyResult>;
  }>();

  const scope = (pinned: PinnedAccountContext) => resolveControlKeyScope(config.apiUrl, pinned.userId);

  const readKey = async (pinned: PinnedAccountContext): Promise<StoredControlKeyRecord | null> => {
    if (!isPinnedCurrent(pinned)) return null;
    const record = await store.getControlKey(scope(pinned));
    if (!isPinnedCurrent(pinned) || !record) return null;
    const hybridPub = await hybridAdapter.getHybridPublicKey(pinned, record);
    if (!isPinnedCurrent(pinned)) return null;
    return hybridPub ? record : null;
  };

  const fetchParsedCloudKeys = async (
    pinned: PinnedAccountContext,
    signal?: AbortSignal,
  ): Promise<readonly CloudOwnerControlKeyDescriptor[] | null> => {
    const result = await connection.read(pinned, { resource: "my_owner_control_keys" }, signal);
    if (!isPinnedCurrent(pinned)) return null;
    const rows = result.keys ?? result.control_keys;
    if (!Array.isArray(rows)) throw new Error("Control key directory is unavailable.");
    const parsed = await Promise.all(
      rows.map((raw) => parseOwnerControlKeyRow(raw, cryptoProvider, pqProvider)),
    );
    if (!isPinnedCurrent(pinned)) return null;
    const ownerLower = pinned.userId.toLowerCase();
    const owned = parsed.filter(
      (row): row is CloudOwnerControlKeyDescriptor => row !== null && row.userId === ownerLower,
    );
    options.onCloudKeysObserved?.(pinned.userId, owned);
    return owned;
  };

  const keyIsActive = async (
    pinned: PinnedAccountContext,
    key: StoredControlKeyRecord,
    signal?: AbortSignal,
  ) => {
    const hybridPub = await hybridAdapter.getHybridPublicKey(pinned, key);
    const result = await connection.read(pinned, { resource: "my_owner_control_keys" }, signal);
    requireCurrent(pinned);
    const rows = result.keys ?? result.control_keys;
    if (!Array.isArray(rows)) throw new Error("Control key directory is unavailable.");
    return rows.some((raw) => {
      const row = stockRecord(raw);
      return (
        row?.key_id === key.metadata.keyId &&
        row.user_id === pinned.userId &&
        row.revoked_at === null &&
        row.public_key_p256 === key.metadata.publicKeyP256 &&
        Boolean(hybridPub && row.pq_pubkey_ml_dsa_65 === hybridPub)
      );
    });
  };

  const isActive = async (pinned: PinnedAccountContext, signal?: AbortSignal) => {
    requireCurrent(pinned);
    const key = await readKey(pinned);
    requireCurrent(pinned);
    return key ? keyIsActive(pinned, key, signal) : false;
  };

  /**
   * Generate a hybrid P-256 + ML-DSA-65 owner key and persist it FIRST via `createIfAbsent`
   * before any cloud registration so crashes never create orphan cloud rows and racing tabs
   * adopt the winning key instead of registering duplicates.
   */
  const createOrAdoptLocalKey = async (
    pinned: PinnedAccountContext,
    clientKind: StockPairingClientKind,
    opts: { readonly replaceExisting: boolean },
  ): Promise<{ readonly record: StoredControlKeyRecord; readonly created: boolean } | null> => {
    if (!isPinnedCurrent(pinned)) return null;
    const candidate = await hybridAdapter.generate(pinned, clientKind);
    const disposeCandidate = async () => {
      await hybridAdapter.disposeUnusedCandidate?.(pinned, candidate).catch(() => {});
    };
    if (!isPinnedCurrent(pinned)) {
      await disposeCandidate();
      return null;
    }
    const keyScope = scope(pinned);
    const shouldReplace = (existing: StoredControlKeyRecord) =>
      opts.replaceExisting ||
      (hybridAdapter.matchesLogin
        ? !hybridAdapter.matchesLogin(pinned, existing)
        : existing.wrappedHybridKey?.loginId !== pinned.loginId);
    if (typeof store.createIfAbsent === "function") {
      let res: { readonly record: StoredControlKeyRecord; readonly created: boolean };
      try {
        res = await store.createIfAbsent(keyScope, candidate, { shouldReplace });
      } catch (err) {
        await disposeCandidate();
        throw err;
      }
      if (!res.created && res.record.metadata.keyId !== candidate.metadata.keyId) {
        await disposeCandidate();
      }
      if (!isPinnedCurrent(pinned)) {
        if (res.created) {
          await disposeCandidate();
        }
        return null;
      }
      return res;
    }
    try {
      const existing = await store.getControlKey(keyScope);
      if (!isPinnedCurrent(pinned)) {
        await disposeCandidate();
        return null;
      }
      if (existing !== null && !shouldReplace(existing)) {
        const existingPub = await hybridAdapter.getHybridPublicKey(pinned, existing);
        if (existingPub) {
          if (existing.metadata.keyId !== candidate.metadata.keyId) {
            await disposeCandidate();
          }
          return { record: existing, created: false };
        }
      }
      await store.putControlKey(keyScope, candidate);
      if (!isPinnedCurrent(pinned)) {
        await disposeCandidate();
        return null;
      }
      return { record: candidate, created: true };
    } catch (err) {
      await disposeCandidate();
      throw err;
    }
  };

  const signAndRegisterControlKey = async (input: {
    readonly pinned: PinnedAccountContext;
    readonly record: StoredControlKeyRecord;
    readonly clientKind: StockPairingClientKind;
    readonly targetId: string;
    readonly challengeNonce: Uint8Array;
    readonly accountTrust: boolean;
    readonly signal?: AbortSignal;
  }) => {
    const { pinned, record, clientKind, targetId, challengeNonce, accountTrust, signal } = input;
    const { metadata, privateKey } = record;
    const hybridPublicKey = await hybridAdapter.getHybridPublicKey(pinned, record);
    if (!hybridPublicKey) throw new Error("Pair this client.");
    const secret = await hybridAdapter.unsealMlDsaSecret(pinned, record);
    const now = nowMs();
    const proof = await signEnrollmentPopV2(
      {
        pop: {
          role: "owner",
          suite: "ecdsa-p256+ml-dsa-65",
          owner_user_id: pinned.userId,
          target_id: targetId,
          key_id: metadata.keyId,
          classical_pk: pqDecodeBase64Url(metadata.publicKeyP256, { exactBytes: 65 }),
          ml_dsa_pk: pqDecodeBase64Url(hybridPublicKey, { exactBytes: 1952 }),
          challenge_nonce: challengeNonce,
          issued_at_ms: now,
          expires_at_ms: now + 300_000,
        },
        signClassical: (message) => cryptoProvider.signP256(privateKey, message),
        mlDsa65SecretKey: secret,
      },
      pqProvider,
    ).finally(() => secret.fill(0));
    if (!isPinnedCurrent(pinned)) return null;

    const commandBody: Record<string, unknown> = {
      kind: "register_owner_control_key",
      client_kind: metadata.clientKind ?? clientKind,
      label: metadata.label ?? defaultLabelForClientKind(clientKind),
      key_id: metadata.keyId,
      public_key_p256: metadata.publicKeyP256,
      fingerprint_sha256: metadata.fingerprintSha256,
      pq_v2: {
        suite: proof.pop.suite,
        ml_dsa_65_public_key: hybridPublicKey,
        enrollment_pop: proof.carrier,
        hybrid_fingerprint_sha384: proof.fingerprintSha384,
      },
      ...(accountTrust ? { account_trust: true } : {}),
    };
    const result = await connection.command<Record<string, unknown>>(
      pinned,
      {
        commandId: crypto.randomUUID(),
        workspaceId: "account",
        scope: "account",
        command: commandBody,
      },
      signal,
    );
    if (!isPinnedCurrent(pinned)) return null;
    const registered = await parseOwnerControlKeyRow(result.key, cryptoProvider, pqProvider);
    if (!isPinnedCurrent(pinned)) return null;
    if (
      !registered ||
      registered.keyId !== metadata.keyId.toLowerCase() ||
      registered.userId !== pinned.userId.toLowerCase() ||
      registered.revokedAt !== null ||
      registered.pqV2?.hybridFingerprintSha384 !== proof.fingerprintSha384
    ) {
      throw new Error("Could not register the control key.");
    }
    return { proof, registered };
  };

  const runWithLoginLock = async <T,>(loginId: string, fn: () => Promise<T>): Promise<T> => {
    if (locks) {
      return locks.request(`commonswarm:shell:v1:ensure-key:${loginId}`, fn);
    }
    return fn();
  };

  const ensureKey = (
    pinned: PinnedAccountContext,
    ensureOptions?: {
      readonly clientKind?: StockPairingClientKind;
      readonly accountTrust?: boolean;
      readonly signal?: AbortSignal;
    },
  ): Promise<EnsureOwnerKeyResult> => {
    const clientKind = ensureOptions?.clientKind ?? defaultClientKind;
    const accountTrust = ensureOptions?.accountTrust ?? true;
    const signal = ensureOptions?.signal;
    if (signal?.aborted || !isPinnedCurrent(pinned)) {
      return Promise.resolve({ kind: "stale_context" });
    }
    const existing = inFlightEnsureByLogin.get(pinned.loginId);
    if (existing) {
      if (existing.pinned.userId === pinned.userId && existing.pinned.viewGeneration === pinned.viewGeneration &&
          existing.pinned.workspaceId === pinned.workspaceId && existing.clientKind === clientKind &&
          existing.accountTrust === accountTrust && !existing.signal?.aborted && isPinnedCurrent(existing.pinned)) {
        return existing.result;
      }
      // An old view may still hold the login lock. Serialize with it, then
      // recheck this caller's scope and the stored key. Never inherit the old
      // view's cancellation or turn a manual request into automatic trust.
      const resume = () => ensureKey(pinned, ensureOptions);
      return existing.result.then(resume, resume);
    }

    const run = (async (): Promise<EnsureOwnerKeyResult> => {
      if (options.awaitScopeErasure) {
        await options.awaitScopeErasure(pinned.userId);
      }
      if (!isPinnedCurrent(pinned)) return { kind: "stale_context" };

      return runWithLoginLock(pinned.loginId, async (): Promise<EnsureOwnerKeyResult> => {
        if (!isPinnedCurrent(pinned)) return { kind: "stale_context" };

        const attemptRegisterAccountTrusted = async (
          record: StoredControlKeyRecord,
          existingCloudKey: CloudOwnerControlKeyDescriptor | null,
        ): Promise<EnsureOwnerKeyResult> => {
          try {
            const challengeNonce = pqProvider.randomBytes(32);
            const res = await signAndRegisterControlKey({
              pinned,
              record,
              clientKind,
              targetId: `account:${pinned.userId.toLowerCase()}`,
              challengeNonce,
              accountTrust,
              signal,
            });
            if (!res || !isPinnedCurrent(pinned)) {
              return { kind: "stale_context" };
            }
            const trusted = Boolean(res.registered.accountTrustedAt);
            if (accountTrust && !trusted) {
              return {
                kind: "manual_pairing_required",
                record,
                cloudKey: res.registered,
                reason: "legacy_cloud",
              };
            }
            return {
              kind: "ready",
              record,
              cloudKey: res.registered,
              accountTrusted: trusted,
            };
          } catch (err) {
            if (!isPinnedCurrent(pinned)) {
              return { kind: "stale_context" };
            }
            const details = extractCommandErrorDetails(err);
            if (details.isStale) {
              return { kind: "stale_context" };
            }
            if (details.code === "fresh_auth_required") {
              return {
                kind: "sign_in_required",
                record,
                cloudKey: existingCloudKey,
                reason: "fresh_auth_required",
              };
            }
            if (details.code === "control_key_limit") {
              return { kind: "device_limit" };
            }
            if (details.code === "control_key_revoked") {
              return { kind: "key_revoked", keyId: record.metadata.keyId.toLowerCase() };
            }
            if (
              accountTrust &&
              details.status === 400 &&
              (details.code === "invalid_request" ||
                details.code === "unknown_field" ||
                details.code === "invalid_command")
            ) {
              return {
                kind: "manual_pairing_required",
                record,
                cloudKey: existingCloudKey,
                reason: "legacy_cloud",
              };
            }
            throw err;
          }
        };

        const evaluateExistingRecord = async (
          record: StoredControlKeyRecord,
        ): Promise<EnsureOwnerKeyResult> => {
          const [cloudKeys, localMlDsaPublicKey] = await Promise.all([
            fetchParsedCloudKeys(pinned, signal),
            hybridAdapter.getHybridPublicKey(pinned, record),
          ]);
          if (!cloudKeys || !isPinnedCurrent(pinned)) return { kind: "stale_context" };
          const keyIdLower = record.metadata.keyId.toLowerCase();
          const cloudRow = cloudKeys.find((row) => row.keyId === keyIdLower) ?? null;

          if (cloudRow && cloudRow.revokedAt !== null) {
            return { kind: "key_revoked", keyId: keyIdLower };
          }
          if (cloudRow) {
            if (!cloudKeyMatchesLocal(cloudRow, record, localMlDsaPublicKey, pinned.userId)) {
              return { kind: "key_revoked", keyId: keyIdLower };
            }
            if (cloudRow.accountTrustedAt) {
              return {
                kind: "ready",
                record,
                cloudKey: cloudRow,
                accountTrusted: true,
              };
            }
            if (!accountTrust) {
              return {
                kind: "ready",
                record,
                cloudKey: cloudRow,
                accountTrusted: false,
              };
            }
            return attemptRegisterAccountTrusted(record, cloudRow);
          }

          return attemptRegisterAccountTrusted(record, null);
        };

        const existingLocal = await readKey(pinned);
        if (!isPinnedCurrent(pinned)) return { kind: "stale_context" };
        if (existingLocal) {
          return evaluateExistingRecord(existingLocal);
        }

        const stored = await createOrAdoptLocalKey(pinned, clientKind, { replaceExisting: false });
        if (!stored || !isPinnedCurrent(pinned)) return { kind: "stale_context" };

        if (!stored.created) {
          return evaluateExistingRecord(stored.record);
        }

        return attemptRegisterAccountTrusted(stored.record, null);
      });
    })();

    inFlightEnsureByLogin.set(pinned.loginId, { pinned, signal, clientKind, accountTrust, result: run });
    const forgetFlight = () => {
      if (inFlightEnsureByLogin.get(pinned.loginId)?.result === run) {
        inFlightEnsureByLogin.delete(pinned.loginId);
      }
    };
    // The coordinator handles rejection. Avoid creating a second rejected promise in cleanup.
    void run.then(forgetFlight, forgetFlight);
    return run;
  };

  const pinHost = async (
    host: HostDeviceDescriptor,
    pinned: PinnedAccountContext,
  ): Promise<PinHostIdentityFromDirectoryResult> => {
    if (!isPinnedCurrent(pinned)) {
      return { kind: "refused", reason: "stale_context" };
    }
    return pinHostIdentityFromDirectory({
      apiUrl: config.apiUrl,
      pinned,
      expectedWorkspaceId: pinned.workspaceId,
      device: host,
      controlKeyStore: store,
      cryptoProvider,
      pqProvider,
      nowMs,
    });
  };

  const buildRelayConfig = (
    host: HostDeviceDescriptor,
    pinned: PinnedAccountContext,
    identity: PinnedHostIdentity,
    record: StoredControlKeyRecord,
    relayOptions?: {
      readonly deviceScoped?: boolean;
      readonly onSessionEstablished?: (detail: { readonly sessionId: string }) => void;
    },
  ): RelayE2eeV2ClientConfig => {
    const pin = identity.pqV2!;
    const deviceScoped = relayOptions?.deviceScoped === true;
    return {
      workspaceId: pinned.workspaceId!,
      deviceKeyId: pin.identityKeyId,
      expectedHostFingerprintSha384: pin.hybridFingerprintSha384,
      pinnedHostPublicKey: {
        suite: pin.suite,
        classicalPublicKey: pqDecodeBase64Url(pin.identityClassicalPk, { exactBytes: 32 }),
        mlDsa65PublicKey: pqDecodeBase64Url(pin.identityMlDsa65Pk, { exactBytes: 1952 }),
      },
      pqProvider,
      ownerSigner: {
        suite: "ecdsa-p256+ml-dsa-65",
        clientKeyId: record.metadata.keyId,
        signHello: async (hello) => {
          const validScope = deviceScoped
            ? hello.binding_id === "-" && BigInt(hello.binding_epoch) === 0n
            : hello.binding_id !== "-";
          if (
            hello.owner_user_id !== pinned.userId ||
            hello.workspace_id !== pinned.workspaceId ||
            hello.device_id !== host.deviceId ||
            BigInt(hello.device_generation) !== BigInt(host.deviceGeneration) ||
            BigInt(hello.control_key_epoch) !== BigInt(host.controlKeyEpoch) ||
            hello.device_key_id !== pin.identityKeyId ||
            hello.client_key_id !== record.metadata.keyId ||
            !validScope
          ) {
            throw new Error("Stock scope changed.");
          }
          const secret = await hybridAdapter.unsealMlDsaSecret(pinned, record);
          try {
            const signed = await pqSignHybrid({
              suite: "ecdsa-p256+ml-dsa-65",
              role: "owner",
              message: buildRelayClientHelloV2Preimage(hello),
              signClassical: (message) => cryptoProvider.signP256(record.privateKey, message),
              mlDsa65SecretKey: secret,
            });
            requireCurrent(pinned);
            return signed;
          } finally {
            secret.fill(0);
          }
        },
      },
      ...(relayOptions?.onSessionEstablished
        ? { onSessionEstablished: relayOptions.onSessionEstablished }
        : {}),
      checkLiveAuthority: () => pinned.isCurrent(pinned.workspaceId),
    };
  };

  const resolve = async (
    host: HostDeviceDescriptor,
    pinned: PinnedAccountContext,
    resolveOptions?: ResolveStockPairingOptions,
  ): Promise<StockRelayPairingResult> => {
    requireCurrent(pinned);
    if (host.revokedAt || host.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase()) {
      return { kind: "manual_pairing_required" };
    }
    const keyScope = scope(pinned);
    const [record, sasPin, accountPin] = await Promise.all([
      readKey(pinned),
      store.getPinnedHost(keyScope, host.deviceId),
      store.getAccountPinnedHost
        ? store.getAccountPinnedHost(keyScope, host.deviceId)
        : Promise.resolve(null),
    ]);
    requireCurrent(pinned);

    const keyStatus = resolveOptions?.keyStatus;
    const pinResult = resolveOptions?.pinResult;

    const effectiveSasPin = sasPin && sasPin.trustSource !== "account" ? sasPin : null;
    const effectiveAccountPin = accountPin ?? (sasPin?.trustSource === "account" ? sasPin : null);

    const sasEval = evaluatePinAgainstHost(effectiveSasPin, host);
    const accountEval = evaluatePinAgainstHost(effectiveAccountPin, host);

    if (
      sasEval === "identity_changed" ||
      accountEval === "identity_changed" ||
      pinResult?.kind === "identity_changed" ||
      (pinResult?.kind === "refused" && pinResult.reason === "lower_device_generation")
    ) {
      return {
        kind: "identity_changed",
        ...(pinResult?.kind === "identity_changed" ? { reason: pinResult.reason } : {}),
      };
    }

    if (keyStatus?.kind === "stale_context") {
      throw new Error("Account or workspace context changed.");
    }
    if (keyStatus?.kind === "key_revoked") {
      return { kind: "key_revoked" };
    }

    const keyUsableForSas =
      record !== null &&
      (keyStatus === undefined ||
        keyStatus.kind === "ready" ||
        (keyStatus.kind === "sign_in_required" && keyStatus.cloudKey !== null) ||
        (keyStatus.kind === "manual_pairing_required" && keyStatus.cloudKey !== null));

    if (effectiveSasPin && sasEval === "matches" && keyUsableForSas) {
      return {
        kind: "ready",
        config: buildRelayConfig(host, pinned, effectiveSasPin, record),
        trustSource: "sas",
      };
    }

    if (!host.accountIdentity) {
      return { kind: "host_update_required" };
    }

    if (host.accountIdentity.pairingMode === "manual_sas") {
      return { kind: "manual_pairing_required" };
    }

    if (keyStatus?.kind === "sign_in_required") {
      return { kind: "sign_in_required" };
    }
    if (keyStatus?.kind === "device_limit") {
      return { kind: "device_limit" };
    }
    if (keyStatus?.kind === "manual_pairing_required") {
      return { kind: "manual_pairing_required" };
    }
    if (keyStatus?.kind === "ready" && !keyStatus.accountTrusted) {
      return { kind: "sign_in_required" };
    }
    if (pinResult?.kind === "refused") {
      return { kind: "manual_pairing_required" };
    }

    if (
      keyStatus?.kind === "ready" &&
      keyStatus.accountTrusted &&
      record !== null &&
      effectiveAccountPin &&
      accountEval === "matches"
    ) {
      return {
        kind: "ready",
        config: buildRelayConfig(host, pinned, effectiveAccountPin, record),
        trustSource: "account",
      };
    }

    return { kind: "pending" };
  };

  async function pair(input: {
    pinned: PinnedAccountContext;
    host: HostDeviceDescriptor;
    attestationCarrier: unknown;
    hostSas: string;
    challenge: string;
    clientKind: StockPairingClientKind;
  }) {
    const { pinned, host } = input;
    requireCurrent(pinned);
    const nonce = pqDecodeBase64Url(input.challenge, { exactBytes: 32 });
    if (host.ownerUserId !== pinned.userId || host.revokedAt) throw new Error("Host changed.");
    await pinHostDeviceIdentityV2({
      apiUrl: config.apiUrl,
      pinned,
      controlKeyStore: store,
      expectedHost: host,
      attestationCarrier: input.attestationCarrier,
      expectedHybridSasFingerprint: input.hostSas,
      cryptoProvider,
      pqProvider,
      nowMs,
    });
    requireCurrent(pinned);
    const saved = await readKey(pinned);
    const prior = saved && (await keyIsActive(pinned, saved)) ? saved : null;
    let record = prior;
    if (!record) {
      const createdOrAdopted = await createOrAdoptLocalKey(pinned, input.clientKind, {
        replaceExisting: Boolean(saved),
      });
      requireCurrent(pinned);
      if (!createdOrAdopted) throw new Error("Workspace changed.");
      record = createdOrAdopted.record;
    }
    const registered = await signAndRegisterControlKey({
      pinned,
      record,
      clientKind: input.clientKind,
      targetId: host.deviceId,
      challengeNonce: nonce,
      accountTrust: false,
    });
    requireCurrent(pinned);
    if (!registered) throw new Error("Workspace changed.");
    return { proof: registered.proof.carrier, sas: registered.proof.sasFingerprint };
  }

  async function sendHostUpdate(input: {
    readonly pinned: PinnedAccountContext;
    readonly host: HostDeviceDescriptor;
    readonly targetVersion: string;
    readonly getAccessToken: (context: PinnedAccountContext) => Promise<string>;
    readonly webSocketFactory?: RelayWebSocketFactory;
    readonly mainProcessAuth?: boolean;
    readonly relayUrl?: string;
    readonly allowInsecureLoopbackForTests?: boolean;
    readonly commandTimeoutMs?: number;
  }): Promise<RemoteHostUpdateAck> {
    const { pinned, host } = input;
    requireCurrent(pinned);
    const targetVersion = input.targetVersion.trim();
    if (!/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(targetVersion)) {
      throw new Error("Host update target version must be an exact x.y.z semver string.");
    }
    if (host.revokedAt || host.ownerUserId.toLowerCase() !== pinned.userId.toLowerCase()) {
      throw new Error("Only the host owner can trigger host updates.");
    }
    const workspaceId = pinned.workspaceId;
    if (!workspaceId) {
      throw new Error("An active workspace context is required to update a host.");
    }
    const keyScope = scope(pinned);
    const [record, sasPin, accountPin] = await Promise.all([
      readKey(pinned),
      store.getPinnedHost(keyScope, host.deviceId),
      store.getAccountPinnedHost
        ? store.getAccountPinnedHost(keyScope, host.deviceId)
        : Promise.resolve(null),
    ]);
    requireCurrent(pinned);
    if (!record) {
      throw new Error("No active owner control key is available to sign host.update.");
    }
    const effectiveSasPin = sasPin && sasPin.trustSource !== "account" ? sasPin : null;
    const effectiveAccountPin = accountPin ?? (sasPin?.trustSource === "account" ? sasPin : null);
    const matchedPin =
      evaluatePinAgainstHost(effectiveSasPin, host) === "matches"
        ? effectiveSasPin
        : evaluatePinAgainstHost(effectiveAccountPin, host) === "matches"
          ? effectiveAccountPin
          : null;
    if (!matchedPin?.pqV2) {
      throw new Error("Host identity is not pinned for owner-signed updates.");
    }

    let establishedSessionId: string | null = null;
    const relayConfig = buildRelayConfig(host, pinned, matchedPin, record, {
      deviceScoped: true,
      onSessionEstablished: ({ sessionId }) => {
        establishedSessionId = sessionId;
      },
    });
    const commandTimeoutMs = input.commandTimeoutMs ?? 120_000;
    const client = new RelaySessionClient({
      apiUrl: config.apiUrl,
      anonKey: config.anonKey,
      ...(input.relayUrl ? { relayUrl: input.relayUrl } : {}),
      ...(input.allowInsecureLoopbackForTests ? { allowInsecureLoopbackForTests: true } : {}),
      pinned,
      expectedWorkspaceId: workspaceId,
      target: { lane: "owner", deviceId: host.deviceId },
      getAccessToken: input.getAccessToken,
      ...(input.webSocketFactory ? { webSocketFactory: input.webSocketFactory } : {}),
      ...(input.mainProcessAuth ? { mainProcessAuth: true } : {}),
      autoReconnect: false,
      sendHelloOnConnect: false,
      preferLocalDirect: false,
      commandTimeoutMs,
      relayE2eeV2: relayConfig,
    });

    try {
      await client.connect();
      requireCurrent(pinned);
      if (!establishedSessionId) {
        throw new Error("Relay E2EE v2 session did not establish before signing host.update.");
      }
      const clientSeq = await store.nextClientSeq(keyScope, host.deviceId, record.metadata.keyId);
      requireCurrent(pinned);
      const issuedAtMs = nowMs();
      const expiresAtMs = issuedAtMs + 30_000;
      const commandId = crypto.randomUUID();
      const canonicalPayloadUtf8 = JSON.stringify({ target_version: targetVersion });
      const secret = await hybridAdapter.unsealMlDsaSecret(pinned, record);
      let signedCarrier;
      try {
        const signed = await signOwnerCommandV2Envelope(
          {
            suite: "ecdsa-p256+ml-dsa-65",
            workspaceId,
            deviceId: host.deviceId.toLowerCase(),
            deviceGeneration: host.deviceGeneration,
            controlKeyEpoch: host.controlKeyEpoch,
            keyId: record.metadata.keyId,
            bindingId: "-",
            bindingEpoch: 0,
            sessionId: establishedSessionId,
            commandId,
            clientSeq,
            issuedAtMs,
            expiresAtMs,
            commandKind: "host.update",
            canonicalPayloadUtf8,
            signClassical: (message) => cryptoProvider.signP256(record.privateKey, message),
            mlDsa65SecretKey: secret,
          },
          pqProvider,
        );
        signedCarrier = signed.carrier;
      } finally {
        secret.fill(0);
      }
      requireCurrent(pinned);
      const result = await client.sendOwnerCommand(signedCarrier, { timeoutMs: commandTimeoutMs });
      const ack = result.ack;
      if (ack.ok !== true || ack.updated !== true || ack.target_version !== targetVersion) {
        throw new Error("Host did not confirm the requested CLI update.");
      }
      return {
        ok: true,
        commandId: result.commandId,
        fromVersion: typeof ack.from_version === "string" ? ack.from_version : "",
        targetVersion,
        restartScheduled: ack.restart_scheduled === true,
        ...(typeof ack.restart_mode === "string" ? { restartMode: ack.restart_mode } : {}),
      };
    } finally {
      client.dispose();
    }
  }

  return { ensureKey, pinHost, resolve, pair, isActive, sendHostUpdate };
}

export type StockPairingController = ReturnType<typeof createStockPairing>;

export interface StockAutoPairingCoordinatorOptions {
  readonly clientKind?: StockPairingClientKind;
  readonly nowMs?: () => number;
}

export interface StockAutoPairingSyncResult {
  readonly keyStatus: EnsureOwnerKeyResult | undefined;
  readonly resolvedByDeviceId: ReadonlyMap<string, StockRelayPairingResult>;
  readonly pairedConfigsByDeviceId: ReadonlyMap<string, RelayE2eeV2ClientConfig>;
  readonly pairingStatesByDeviceId: ReadonlyMap<string, StockRelayPairingResult["kind"]>;
}

interface EnsureAttemptMemo {
  result?: EnsureOwnerKeyResult;
  blocked: boolean;
  consecutiveFailures: number;
  nextRetryAtMs: number;
}

interface PinAttemptMemo {
  result?: PinHostIdentityFromDirectoryResult;
  blocked: boolean;
  consecutiveFailures: number;
  nextRetryAtMs: number;
}

const BLOCKED_KEY_STATES = new Set<EnsureOwnerKeyResult["kind"]>([
  "sign_in_required",
  "key_revoked",
  "device_limit",
  "manual_pairing_required",
]);

export function createStockAutoPairingCoordinator(
  pairing: Pick<StockPairingController, "ensureKey" | "pinHost" | "resolve">,
  options: StockAutoPairingCoordinatorOptions = {},
) {
  const nowMs = options.nowMs ?? (() => Date.now());
  const clientKind: StockPairingClientKind = options.clientKind ?? "web";
  let trackedLoginId: string | null = null;
  let ensureMemo: EnsureAttemptMemo = { blocked: false, consecutiveFailures: 0, nextRetryAtMs: 0 };
  const pinMemos = new Map<string, PinAttemptMemo>();

  const reset = () => {
    ensureMemo = { blocked: false, consecutiveFailures: 0, nextRetryAtMs: 0 };
    pinMemos.clear();
  };

  const resetForLoginIfChanged = (loginId: string) => {
    if (trackedLoginId !== loginId) {
      trackedLoginId = loginId;
      reset();
    }
  };

  const pinMemoKey = (loginId: string, host: HostDeviceDescriptor): string | null => {
    const ai = host.accountIdentity;
    if (!ai) return null;
    const att = stockRecord(ai.attestation);
    const kemKeyId = typeof att?.kem_key_id === "string" ? att.kem_key_id : "";
    const xwingPk = typeof att?.xwing_pk === "string" ? att.xwing_pk : "";
    return `${loginId}:${host.deviceId.toLowerCase()}:${ai.deviceGeneration}:${ai.identityKeyId}:${ai.hybridFingerprintSha384.toLowerCase()}:${kemKeyId}:${xwingPk}:${ai.publishedAt ?? ""}`;
  };

  const sync = async (
    hosts: readonly HostDeviceDescriptor[],
    pinned: PinnedAccountContext,
    optionsArg?: { readonly localDeviceId?: string | null; readonly signal?: AbortSignal },
  ): Promise<StockAutoPairingSyncResult> => {
    resetForLoginIfChanged(pinned.loginId);
    const localDeviceId = optionsArg?.localDeviceId ?? null;
    const signal = optionsArg?.signal;
    const now = nowMs();

    if (!ensureMemo.blocked && ensureMemo.result?.kind !== "ready" && now >= ensureMemo.nextRetryAtMs) {
      try {
        const keyResult = await pairing.ensureKey(pinned, { clientKind, signal });
        if (!isPinnedCurrent(pinned) || signal?.aborted || keyResult.kind === "stale_context") {
          return {
            keyStatus: undefined,
            resolvedByDeviceId: new Map(),
            pairedConfigsByDeviceId: new Map(),
            pairingStatesByDeviceId: new Map(),
          };
        }
        ensureMemo = {
          result: keyResult,
          blocked: BLOCKED_KEY_STATES.has(keyResult.kind),
          consecutiveFailures: 0,
          nextRetryAtMs: 0,
        };
      } catch {
        const nextFailures = ensureMemo.consecutiveFailures + 1;
        ensureMemo = {
          result: ensureMemo.result,
          blocked: false,
          consecutiveFailures: nextFailures,
          nextRetryAtMs: nowMs() + nextAutoPairBackoffMs(nextFailures),
        };
      }
    }

    const keyStatus = ensureMemo.result;
    const resolvedByDeviceId = new Map<string, StockRelayPairingResult>();
    const pairedConfigsByDeviceId = new Map<string, RelayE2eeV2ClientConfig>();
    const pairingStatesByDeviceId = new Map<string, StockRelayPairingResult["kind"]>();

    await Promise.all(
      hosts.map(async (host) => {
        if (host.deviceId === localDeviceId) return;
        let pinResult: PinHostIdentityFromDirectoryResult | undefined;
        const pKey =
          host.accountIdentity?.pairingMode === "account_auto"
            ? pinMemoKey(pinned.loginId, host)
            : null;
        if (pKey) {
          const existingMemo = pinMemos.get(pKey) ?? {
            blocked: false,
            consecutiveFailures: 0,
            nextRetryAtMs: 0,
          };
          const pinNow = nowMs();
          if (
            !existingMemo.blocked &&
            existingMemo.result?.kind !== "pinned" &&
            pinNow >= existingMemo.nextRetryAtMs
          ) {
            try {
              const res = await pairing.pinHost(host, pinned);
              if (!isPinnedCurrent(pinned) || signal?.aborted) return;
              const isBlocked = res.kind === "identity_changed" || res.kind === "refused";
              pinMemos.set(pKey, {
                result: res,
                blocked: isBlocked,
                consecutiveFailures: 0,
                nextRetryAtMs: 0,
              });
              pinResult = res;
            } catch {
              const nextFailures = existingMemo.consecutiveFailures + 1;
              pinMemos.set(pKey, {
                result: existingMemo.result,
                blocked: false,
                consecutiveFailures: nextFailures,
                nextRetryAtMs: nowMs() + nextAutoPairBackoffMs(nextFailures),
              });
              pinResult = existingMemo.result;
            }
          } else {
            pinResult = existingMemo.result;
          }
        }

        if (!isPinnedCurrent(pinned) || signal?.aborted) return;
        const resolved = await pairing
          .resolve(host, pinned, { keyStatus, pinResult })
          .catch((): StockRelayPairingResult => ({ kind: "pending" }));
        if (!isPinnedCurrent(pinned) || signal?.aborted) return;
        resolvedByDeviceId.set(host.deviceId, resolved);
        pairingStatesByDeviceId.set(host.deviceId, resolved.kind);
        if (resolved.kind === "ready") {
          pairedConfigsByDeviceId.set(host.deviceId, resolved.config);
        }
      }),
    );

    return {
      keyStatus,
      resolvedByDeviceId,
      pairedConfigsByDeviceId,
      pairingStatesByDeviceId,
    };
  };

  return {
    sync,
    retry: reset,
    reset,
    getEnsureState: () => ({ ...ensureMemo }),
  };
}
