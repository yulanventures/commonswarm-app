/**
 * Shared fixture for the host side account trust pairing tests: a real HostBroker with a fake
 * clock, one key approved on the host (`local_sas`), one key the account vouches for (`account`),
 * and helpers that mint producer tickets, open Relay E2EE v2 sessions and sign owner commands.
 */

import assert from "node:assert/strict";
import { createPrivateKey, randomBytes, randomUUID, sign as nodeSign } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  EngineAdapter,
  type EngineTransport,
  HostBroker,
  RELAY_TICKET_AUDIENCE,
  RELAY_TICKET_ISSUER,
  computeEngineThreadIdSha256,
  createDefaultHostPolicy,
  generateHostDeviceIdentity,
  generateOwnerControlKeyHybridP256V2,
  generateRelayTicketSigningKey,
  pqDecodeBase64Url,
  signEnrollmentPopV2,
  signOwnerCommandV2,
  signRelayTicketJwt,
  type BrokerOutboundEvent,
  type HostBrokerOptions,
  type HostDeviceIdentity,
  type HybridControlKeyPairV2,
} from "../../src/host/index.js";
import type { HostPairingMode, HostProfile } from "../../src/host/broker/policy.js";
import {
  completeRelayServerHelloV2,
  createRelayClientHelloV2,
  encodeRelayV2InnerOwnerMessage,
  type RelayE2eeV2Session,
} from "../../src/host/broker/relay-e2ee-v2.js";

export const OWNER_ID = "11111111-1111-4111-8111-111111111111";
export const OTHER_OWNER_ID = "99999999-9999-4999-8999-999999999999";
export const WORKSPACE_ID = "22222222-2222-4222-8222-222222222222";
export const PRINCIPAL_ID = "44444444-4444-4444-8444-444444444444";
export const BINDING_ID = "88888888-8888-4888-8888-888888888888";
export const THREAD_ID = "thr-account-trust-1";

const tempDirs: string[] = [];
/** Shared by every fixture, so a broker reopened on the same state directory never sees a replay. */
let nextClientSeq = 100;

export function makeTempDir(prefix = "cs-acct-"): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), prefix)));
  chmodSync(dir, 0o700);
  tempDirs.push(dir);
  return dir;
}

export function removeTempDirs(): void {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
}

export async function waitFor(predicate: () => boolean, timeoutMs = 6_000, label = "condition"): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.fail(`Timed out after ${timeoutMs}ms waiting for ${label}.`);
}

export class RecordingEngineTransport implements EngineTransport {
  readonly calls: Array<{ readonly method: string; readonly params: Record<string, unknown> }> = [];

  async call<TResult = unknown>(method: string, params: Record<string, unknown>): Promise<TResult> {
    this.calls.push({ method, params });
    if (method === "orchestration.getThreadProjection") {
      const threadId = String(params.threadId ?? THREAD_ID);
      return {
        thread: {
          id: threadId,
          projectId: "proj-local",
          providerInstanceId: "codex",
          runtimeMode: "approval-required",
          interactionMode: "default",
          modelSelection: { instanceId: "codex", model: "gpt-6.2" },
        },
        runs: [],
        messages: [],
        runtimeRequests: [],
        turnItems: [],
        subagents: [],
        providerSessions: [],
      } as TResult;
    }
    return { ok: true, method, commandId: params.commandId } as TResult;
  }

  async subscribe(): Promise<() => Promise<void>> {
    return async () => {};
  }

  count(method: string): number {
    return this.calls.filter((c) => c.method === method).length;
  }
}

export interface OwnerSigner {
  readonly suite: HybridControlKeyPairV2["suite"];
  readonly clientKeyId: string;
  readonly signClassical: (message: Uint8Array) => Uint8Array;
  readonly mlDsa65SecretKey: Uint8Array;
}

export function makeOwnerSigner(key: HybridControlKeyPairV2): OwnerSigner {
  const privKey = createPrivateKey({ key: key.privateKeyJwk, format: "jwk" });
  return {
    suite: key.suite,
    clientKeyId: key.keyId,
    signClassical: (message) =>
      new Uint8Array(nodeSign("sha256", message, { key: privKey, dsaEncoding: "ieee-p1363" })),
    mlDsa65SecretKey: pqDecodeBase64Url(key.mlDsa65SecretKey, { exactBytes: 4032 }),
  };
}

/** Public key material exactly as `POST /host/control-keys` returns it. */
export function cloudMaterialFor(key: HybridControlKeyPairV2): Record<string, unknown> {
  return {
    key_id: key.keyId,
    client_kind: "desktop",
    public_key_p256: key.publicKey,
    fingerprint_sha256: key.fingerprintSha256,
    pq_protocol_floor: 2,
    pq_suite: "ecdsa-p256+ml-dsa-65",
    pq_pubkey_ml_dsa_65: key.mlDsa65PublicKey,
    pq_hybrid_fingerprint_sha384: key.hybridFingerprintSha384,
  };
}

export interface TicketOverrides {
  readonly controlKeyEpoch?: number;
  readonly activeControlKeyIds?: readonly string[];
  /** `null` leaves the claim out, as a cloud that predates it does. */
  readonly controlKeyPins?: Readonly<Record<string, unknown>> | unknown | null;
  readonly ownerUserId?: string;
  readonly deviceGeneration?: number;
  readonly ttlSec?: number;
  readonly bindings?: readonly Record<string, unknown>[];
}

export interface AccountTrustFixtureOptions {
  /** Omit for "the runtime could not tell": pass `null`. Default is `standard`. */
  readonly hostProfile?: HostProfile | null | string;
  readonly pairingMode?: HostPairingMode;
  readonly stateDir?: string;
  readonly identity?: HostDeviceIdentity;
  readonly accountAuthorityWaitMs?: number;
  readonly brokerOptions?: Partial<HostBrokerOptions>;
  readonly skipSasKey?: boolean;
  readonly sasKey?: HybridControlKeyPairV2;
  readonly accountKey?: HybridControlKeyPairV2;
  readonly relayKey?: ReturnType<typeof generateRelayTicketSigningKey>;
  readonly clock?: { now: number };
}

export async function setupAccountTrustFixture(options: AccountTrustFixtureOptions = {}) {
  const stateDir = options.stateDir ?? makeTempDir("cs-acct-broker-");
  const relayKey = options.relayKey ?? generateRelayTicketSigningKey("kid-acct-1");
  const identity = options.identity ?? generateHostDeviceIdentity({ deviceGeneration: 1 });
  const clock = options.clock ?? { now: 1_765_000_000_000 };
  const outbound: BrokerOutboundEvent[] = [];
  const engineTransport = new RecordingEngineTransport();
  const hostProfile = options.hostProfile === undefined ? "standard" : options.hostProfile;

  const broker = new HostBroker({
    stateDir,
    ownerUserId: OWNER_ID,
    identity,
    engineAdapter: new EngineAdapter({ transport: engineTransport }),
    relayTicketVerifyJwks: { keys: [relayKey.publicJwk] },
    enableRelayE2eeV2: true,
    nowMs: () => clock.now,
    accountAuthorityWaitMs: options.accountAuthorityWaitMs ?? 0,
    onOutboundEvent: (event) => outbound.push(event),
    ...(hostProfile !== null ? { hostProfile: hostProfile as HostProfile } : {}),
    ...options.brokerOptions,
  });
  // Recording outbound frames into `outbound[]` is not a live relay bridge. Unless a test opts into
  // bridge waiting (`accountAuthorityWaitMs > 0`) or sets its own probe, report no bridge attached so
  // `refreshProducerTicketViaBridge` returns immediately instead of waiting on an unref'd 5s timer.
  if (!(options.accountAuthorityWaitMs && options.accountAuthorityWaitMs > 0)) {
    broker.setBridgeAttachmentProbe(() => false);
  }
  broker.updateLocalPolicy({
    ...createDefaultHostPolicy(options.pairingMode ? { pairing_mode: options.pairingMode } : undefined),
    allowed_workspace_roots: [stateDir],
  });
  const pqV2 = await broker.ensureHostIdentityPqV2();

  const sasKey = options.sasKey ?? (await generateOwnerControlKeyHybridP256V2());
  const accountKey = options.accountKey ?? (await generateOwnerControlKeyHybridP256V2());

  const approveLocally = async (key: HybridControlKeyPairV2, label = "Approved on this host") => {
    const signer = makeOwnerSigner(key);
    const challenge = new Uint8Array(randomBytes(32));
    const pop = await signEnrollmentPopV2({
      pop: {
        role: "owner",
        suite: key.suite,
        owner_user_id: OWNER_ID,
        target_id: identity.deviceId,
        key_id: key.keyId,
        classical_pk: pqDecodeBase64Url(key.publicKey, { exactBytes: 65 }),
        ml_dsa_pk: pqDecodeBase64Url(key.mlDsa65PublicKey, { exactBytes: 1952 }),
        challenge_nonce: challenge,
        issued_at_ms: clock.now,
        expires_at_ms: clock.now + 60_000,
      },
      signClassical: signer.signClassical,
      mlDsa65SecretKey: signer.mlDsa65SecretKey,
    });
    return broker.approveControlKeyV2({
      key_id: key.keyId,
      label,
      enrollmentPopCarrier: pop.carrier,
      expectedChallengeNonce: challenge,
    });
  };
  if (!options.skipSasKey && !broker.getTrustedControlKeys().some((k) => k.key_id === sasKey.keyId)) {
    await approveLocally(sasKey);
  }

  if (!broker.getLocalBindings().some((b) => b.binding_id === BINDING_ID)) {
    await broker.addOrUpdateLocalBinding({
      binding_id: BINDING_ID,
      binding_epoch: 1,
      workspace_id: WORKSPACE_ID,
      principal_id: PRINCIPAL_ID,
      engine_env_id: "env-local",
      engine_project_id: "proj-local",
      engine_thread_id: THREAD_ID,
      inbound_policy: "owner_only",
      workspace_root: stateDir,
      provider: "codex",
    });
  }

  const pinsFor = (...keys: HybridControlKeyPairV2[]): Record<string, string> =>
    Object.fromEntries(keys.map((k) => [k.keyId, k.hybridFingerprintSha384]));

  let ticketCounter = 0;
  const mintTicket = (overrides: TicketOverrides = {}): string => {
    const iat = Math.floor(clock.now / 1000);
    ticketCounter += 1;
    const pins = overrides.controlKeyPins === undefined ? pinsFor(accountKey) : overrides.controlKeyPins;
    return signRelayTicketJwt(
      {
        iss: RELAY_TICKET_ISSUER,
        aud: RELAY_TICKET_AUDIENCE,
        jti: `prod-${ticketCounter}-${randomUUID()}`,
        role: "producer",
        device_id: identity.deviceId,
        device_generation: overrides.deviceGeneration ?? identity.deviceGeneration,
        owner_user_id: overrides.ownerUserId ?? OWNER_ID,
        control_key_epoch: overrides.controlKeyEpoch ?? 1,
        active_control_key_ids: overrides.activeControlKeyIds ?? [sasKey.keyId, accountKey.keyId],
        ...(pins !== null ? { control_key_pins: pins } : {}),
        bindings: overrides.bindings ?? [
          {
            binding_id: BINDING_ID,
            binding_epoch: 1,
            workspace_id: WORKSPACE_ID,
            principal_id: PRINCIPAL_ID,
            engine_thread_id_sha256: computeEngineThreadIdSha256("env-local", THREAD_ID),
          },
        ],
        iat,
        exp: iat + (overrides.ttlSec ?? 60),
      } as unknown as Parameters<typeof signRelayTicketJwt>[0],
      relayKey,
    );
  };

  const pinnedHostPublicKey = {
    suite: "ed25519+ml-dsa-65" as const,
    classicalPublicKey: pqDecodeBase64Url(identity.identityPubEd25519, { exactBytes: 32 }),
    mlDsa65PublicKey: pqDecodeBase64Url(pqV2.identityPubMlDsa65, { exactBytes: 1952 }),
  };

  const makeHello = (key: HybridControlKeyPairV2, controlKeyEpoch = 1) =>
    createRelayClientHelloV2({
      owner_user_id: OWNER_ID,
      workspace_id: WORKSPACE_ID,
      device_id: identity.deviceId,
      device_generation: identity.deviceGeneration,
      control_key_epoch: controlKeyEpoch,
      binding_id: BINDING_ID,
      binding_epoch: 1,
      device_key_id: pqV2.identityKeyId,
      signer: makeOwnerSigner(key),
      nowMs: clock.now,
    });

  /** Run the whole handshake for `key`. Rejects when the broker refuses the key. */
  const establish = async (key: HybridControlKeyPairV2, controlKeyEpoch = 1) => {
    const hello = await makeHello(key, controlKeyEpoch);
    const accepted = await broker.handleRelayHelloV2(hello.wireFrame, { trustSource: "bridge" });
    const clientSession = await completeRelayServerHelloV2({
      pendingState: hello.pendingState,
      rawServerHello: accepted.server_hello,
      pinnedHostPublicKey,
      expectedHostFingerprintSha384: pqV2.hybridFingerprintSha384,
      nowMs: () => clock.now,
    });
    const finished = await clientSession.decryptRecord(accepted.server_finished);
    assert.equal(finished.kind, "finished");
    const clientFinished = await clientSession.buildFinishedRecord();
    const brokerFinished = await broker.handleRelayRecordV2(clientFinished.wireFrame, { trustSource: "bridge" });
    assert.equal(brokerFinished.kind, "finished");
    return { clientSession, sessionId: accepted.session_id, helloWireFrame: hello.wireFrame, key };
  };

  const signCommand = async (
    key: HybridControlKeyPairV2,
    params: {
      readonly sessionId: string;
      readonly commandKind?: string;
      readonly payload?: Record<string, unknown>;
      readonly controlKeyEpoch?: number;
      readonly deviceScope?: boolean;
    },
  ) => {
    const signer = makeOwnerSigner(key);
    nextClientSeq += 1;
    const signed = await signOwnerCommandV2({
      command: {
        suite: key.suite,
        workspace_id: WORKSPACE_ID,
        device_id: identity.deviceId,
        device_generation: identity.deviceGeneration,
        control_key_epoch: params.controlKeyEpoch ?? 1,
        key_id: key.keyId,
        binding_id: params.deviceScope ? "-" : BINDING_ID,
        binding_epoch: params.deviceScope ? 0 : 1,
        session_id: params.sessionId,
        command_id: `cmd-${randomUUID()}`,
        client_seq: nextClientSeq,
        issued_at_ms: clock.now,
        expires_at_ms: clock.now + 30_000,
        command_kind: params.commandKind ?? "turn.start",
        payload_bytes: new TextEncoder().encode(JSON.stringify(params.payload ?? { text: "hello from the owner" })),
      },
      signClassical: signer.signClassical,
      mlDsa65SecretKey: signer.mlDsa65SecretKey,
    });
    return signed.carrier;
  };

  /** A privileged operation inside an open session: a signed `turn.start` owner command. */
  const sendTurn = async (pair: { clientSession: RelayE2eeV2Session; sessionId: string; key: HybridControlKeyPairV2 }) => {
    const carrier = await signCommand(pair.key, { sessionId: pair.sessionId });
    const records = await pair.clientSession.encryptApplicationPayload(
      encodeRelayV2InnerOwnerMessage({ kind: "owner_command", envelope: carrier as unknown as Record<string, unknown> }),
    );
    let last: Awaited<ReturnType<HostBroker["handleRelayRecordV2"]>> | undefined;
    for (const record of records) {
      last = await broker.handleRelayRecordV2(record.wireFrame, { trustSource: "bridge" });
    }
    return last!;
  };

  /** A privileged operation outside a session: a signed command straight to the broker. */
  const sendCommand = async (
    key: HybridControlKeyPairV2,
    overrides: { readonly controlKeyEpoch?: number; readonly payload?: Record<string, unknown> } = {},
  ) => {
    const carrier = await signCommand(key, {
      sessionId: `sess-${randomUUID()}`,
      controlKeyEpoch: overrides.controlKeyEpoch,
      payload: overrides.payload,
    });
    return broker.handleRemoteOwnerCommandV2(JSON.stringify(carrier));
  };

  /** Accept a ticket that pins the account key and hand the broker its public bytes. */
  const admitAccountKey = async (overrides: TicketOverrides = {}) => {
    await broker.acceptProducerTicket(mintTicket(overrides));
    return broker.submitControlKeyMaterial([cloudMaterialFor(accountKey)]);
  };

  /** Reading the stats also runs the broker's lazy sweep, so this can close what it reports on. */
  const sessionIsOpen = (sessionId: string) => broker.getRelayE2eeV2Stats().activeSessionIds.includes(sessionId);
  /** True once the broker announced the close. Reads only what was emitted: no sweep is triggered. */
  const closeWasAnnounced = (sessionId: string) =>
    outbound.some(
      (ev) => ev.lane === "control" && ev.frame.type === "relay_v2_session_closed" && ev.frame.session_id === sessionId,
    );
  const dispatchCount = () => engineTransport.count("orchestration.dispatchCommand");

  return {
    stateDir,
    relayKey,
    identity,
    pqV2,
    clock,
    outbound,
    engineTransport,
    broker,
    sasKey,
    accountKey,
    approveLocally,
    pinsFor,
    mintTicket,
    pinnedHostPublicKey,
    makeHello,
    establish,
    signCommand,
    sendTurn,
    sendCommand,
    admitAccountKey,
    sessionIsOpen,
    closeWasAnnounced,
    dispatchCount,
  };
}

export type AccountTrustFixture = Awaited<ReturnType<typeof setupAccountTrustFixture>>;

export function brokerErrorCode(err: unknown): string | undefined {
  return (err as { code?: string } | null)?.code;
}
