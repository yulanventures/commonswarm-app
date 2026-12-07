/**
 * Client-side PQC Slice B: Dark Owner Relay End-to-End Session v2 (`cs-relay-v1` v2 encrypted record)
 * for `@commonswarm/session-client` (Web, Electron Desktop, Expo React Native / Hermes).
 *
 * Re-exports the browser-safe shared protocol module from `src/host/broker/relay-e2ee-v2.ts`
 * (zero `node:*`, `Buffer`, or `localStorage` dependencies) and provides the opt-in client
 * configuration contract for `RelaySessionClient`.
 */
export * from "../../../../src/host/broker/relay-e2ee-v2.ts";

import type { PqCryptoProvider, PqHybridPublicKey } from "./pq-crypto.ts";
import type {
  RelayE2eeV2OwnerHybridSigner,
  RelayE2eeV2SessionLimits,
  RelayRekeyTriggerReason,
} from "../../../../src/host/broker/relay-e2ee-v2.ts";

/**
 * Opt-in dark configuration for establishing a Relay E2EE v2 session inside `RelaySessionClient`.
 * When omitted, `RelaySessionClient` runs existing v1 owner-lane framing with zero behavior change.
 */
export interface RelayE2eeV2ClientConfig {
  /** Workspace ID bound into the signed Client Hello transcript (UUID, or "-" for device-scoped). */
  readonly workspaceId: string;
  /** Locally pinned host hybrid identity key ID (`device_key_id`). */
  readonly deviceKeyId: string;
  /** Locally pinned host hybrid public key (`ed25519+ml-dsa-65`). */
  readonly pinnedHostPublicKey: PqHybridPublicKey;
  /** Locally pinned host SHA-384 hybrid identity fingerprint (96 lowercase hex chars). */
  readonly expectedHostFingerprintSha384: string;
  /** Owner hybrid signer (`ecdsa-p256+ml-dsa-65` or existing Ed25519 owner profile). */
  readonly ownerSigner: RelayE2eeV2OwnerHybridSigner;
  /** Optional PQC crypto provider override (defaults to `webCryptoPqProvider`). */
  readonly pqProvider?: PqCryptoProvider;
  /** Optional tighter session limits (strictly clamped <= hard spec ceilings). */
  readonly limits?: Partial<RelayE2eeV2SessionLimits>;
  /**
   * Optional live authority callback checked BEFORE and AFTER inbound decryption and BEFORE
   * outbound encryption (e.g., to fail closed immediately on pin/revocation/epoch changes).
   * Return `false` or throw to fail-closed close the v2 session with zero dispatch.
   */
  readonly checkLiveAuthority?: () => boolean;
  /** Optional callback invoked when a v2 session finishes mutual `seq = 0` Finished. */
  readonly onSessionEstablished?: (detail: {
    readonly sessionId: string;
    readonly deviceId: string;
    readonly bindingId: string;
  }) => void;
  /** Optional callback invoked when a rekey threshold (15 min / 2^20 records / 1 GiB) triggers. */
  readonly onRekeyRequired?: (detail: {
    readonly sessionId: string;
    readonly reason: RelayRekeyTriggerReason;
  }) => void;
}
