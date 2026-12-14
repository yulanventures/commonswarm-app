import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test, { type TestContext } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import {
  parseAccountControlKeyMaterial, verifyAccountControlKeyMaterial,
} from "../../src/host/broker/control-key-authority.ts";
import {
  createHostHybridSignerV2, generateHostDeviceIdentity, generateHostDeviceIdentityPqV2, signHostDeviceAttestationV2,
} from "../../src/host/broker/crypto.ts";
import { parseCommandPayload, stripSecretsFromIpcResponse } from "../apps/desktop/src/ipc-guard.ts";
import { bootstrapWebShell } from "../apps/web/src/bootstrap.ts";
import type { DesktopAuthStateSnapshot, DesktopShellBridge } from "../apps/web/src/desktop-bridge.ts";
import { buildOwnerHostDirectory } from "../apps/web/src/company/host-directory-view.ts";
import { createStockAutoPairingCoordinator } from "../apps/web/src/company/stock-pairing.ts";
import { resolveControlKeyScope } from "../packages/session-client/src/owner-pairing.ts";
import { pqDecodeBase64Url, verifyEnrollmentPopV2 } from "../packages/session-client/src/pq-crypto.ts";
import {
  BrokerRelayE2eeV2Manager, completeRelayServerHelloV2, createRelayClientHelloV2,
} from "../packages/session-client/src/relay-e2ee-v2.ts";

const apiUrl = "https://api.commonswarm.com";
const anon = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url"),
  "fixture",
].join(".");

// Use the packaged renderer's real account adapter and key store. Only the main-process
// IPC replies are fixtures. In particular the renderer cannot read the account's bearer.
async function desktop(t: TestContext, options: {
  readonly workspaceId?: string;
  readonly signedOut?: boolean;
  readonly holdFiles?: Promise<void>;
  readonly holdRoster?: Promise<void>;
  readonly refuseTrust?: boolean;
} = {}) {
  const original = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { configurable: true, value: {
    querySelector: (selector: string) => selector.includes("anon-key") ? { content: anon }
      : selector.includes("commonswarm:url") ? { content: apiUrl } : null,
  } });
  t.after(() => {
    if (original) Object.defineProperty(globalThis, "document", original);
    else Reflect.deleteProperty(globalThis, "document");
  });
  const userId = randomUUID();
  const loginId = randomUUID();
  const now = new Date().toISOString();
  const account = { userId, loginId, email: "person@example.com", label: "Owner", addedAt: now, lastUsedAt: now };
  const snapshot = (viewGeneration: number, activeWorkspaceId: string | null = null): DesktopAuthStateSnapshot =>
    ({ accounts: [account], activeAccount: account, activeWorkspaceId, viewGeneration });
  const signedOut = { accounts: [], activeAccount: null, activeWorkspaceId: null, viewGeneration: 0 };
  const rows: Record<string, unknown>[] = [];
  const requests: Parameters<DesktopShellBridge["command"]>[0][] = [];
  const registered = Promise.withResolvers<void>();
  const filesStarted = Promise.withResolvers<void>();
  const rosterStarted = Promise.withResolvers<void>();
  const requestedWorkspaces: unknown[] = [];
  let update!: Parameters<DesktopShellBridge["onStateChanged"]>[0];
  const bridge = {
    onStateChanged(listener) { update = listener; return () => {}; },
    getAuthState: async () => ({ ok: true, data: options.signedOut ? signedOut : snapshot(1, options.workspaceId) }),
    getCapabilities: async () => ({ ok: true, data: {} }),
    setActiveWorkspace: async ({ context, workspaceId }) =>
      ({ ok: true, data: snapshot(context.viewGeneration + 1, workspaceId) }),
    read: async ({ resource, payload }) => {
      if (resource === "workspace_bootstrap") {
        requestedWorkspaces.push(payload?.workspace_id);
        const workspace_id = options.workspaceId;
        return { ok: true, data: {
          workspaces: workspace_id ? [{ workspace_id, name: "Studio", role: "owner" }] : [],
          workspace_id,
        } };
      }
      if (resource === "roster") {
        rosterStarted.resolve();
        await options.holdRoster;
        return { ok: true, data: { agents: [{
          principal_id: "thread", owner_user_id: userId, name: "Studio", transport: "local", is_thread_agent: true,
        }] } };
      }
      if (resource === "files") {
        filesStarted.resolve();
        await options.holdFiles;
        return { ok: true, data: { files: [{ file_id: "kept", name: "brief.md" }] } };
      }
      if (resource === "my_owner_control_keys") return { ok: true, data: stripSecretsFromIpcResponse({ keys: rows }) };
      return { ok: true, data: { items: [], todos: [] } };
    },
    command: async (payload) => {
      const request = parseCommandPayload(payload);
      requests.push(request);
      const { command } = request;
      if (options.refuseTrust) {
        return { ok: false, error: { code: "fresh_auth_required", status: 401, message: "Sign in again." } };
      }
      const tuple = command.pq_v2 as Record<string, unknown>;
      const carrier = tuple.enrollment_pop as Record<string, unknown>;
      const proof = await verifyEnrollmentPopV2({
        carrier, expectedRole: "owner", expectedOwnerUserId: userId, expectedTargetId: "account:" + userId,
        expectedKeyId: String(command.key_id),
        expectedChallengeNonce: pqDecodeBase64Url(String(carrier.challenge_nonce), { exactBytes: 32 }),
        nowMs: Date.now(),
      });
      if (!proof.ok) throw new Error("Bad client proof");
      const row = {
        user_id: userId, key_id: command.key_id, label: command.label, client_kind: command.client_kind,
        public_key_p256: command.public_key_p256, fingerprint_sha256: command.fingerprint_sha256,
        created_at: now, account_trusted_at: now, revoked_at: null, pq_protocol_floor: 2,
        pq_suite: tuple.suite, pq_pubkey_ml_dsa_65: tuple.ml_dsa_65_public_key,
        pq_hybrid_fingerprint_sha384: proof.fingerprintSha384,
      };
      rows.push(row);
      registered.resolve();
      return { ok: true, data: stripSecretsFromIpcResponse({ key: row }) };
    },
  } as DesktopShellBridge;
  const boot = await bootstrapWebShell({ capturedCallbackUrl: null, desktopBridge: bridge });
  assert.equal(boot.status, "ready");
  const { runtime } = boot;
  t.after(() => {
    runtime.invitations.destroy();
    runtime.controller.destroy();
    runtime.accounts.destroy();
  });
  assert.ok(runtime.stockPairing);
  const coordinator = createStockAutoPairingCoordinator(runtime.stockPairing, { clientKind: "desktop" });
  const waitForKey = async () => {
    const scope = resolveControlKeyScope(apiUrl, userId);
    for (let attempt = 0; attempt < 100; attempt++) {
      await delay(10);
      const key = await runtime.controlKeyStore!.getControlKey(scope);
      if (key) return key;
    }
    assert.fail("Desktop did not persist a key during startup.");
  };
  return { runtime, userId, rows, requests, coordinator, snapshot, update, registered, filesStarted, rosterStarted, waitForKey, requestedWorkspaces };
}

test("Desktop restores the last workspace only for the same login and forgets it on sign-out", async (t) => {
  const workspaceId = randomUUID();
  const f = await desktop(t, { workspaceId });
  await f.filesStarted.promise;
  const login = f.snapshot(1).activeAccount!.loginId;
  assert.equal(f.runtime.lastView?.getAccountView(login)?.lastWorkspaceId, workspaceId);
  // The main process still owns this login as we leave it and return.
  f.update({ ...f.snapshot(2), activeAccount: null });
  f.update(f.snapshot(3));
  for (let attempt = 0; attempt < 100 && f.requestedWorkspaces.length < 2; attempt++) await delay(5);
  assert.deepEqual(f.requestedWorkspaces, [workspaceId, workspaceId]);
  f.update({ accounts: [], activeAccount: null, activeWorkspaceId: null, viewGeneration: 5 });
  assert.equal(f.runtime.lastView?.getAccountView(login), null);
});

test("Desktop signs in before workspace creation and automatically uses that key for another computer", { timeout: 5000 }, async (t) => {
  const fixture = await desktop(t, { signedOut: true });
  const { runtime, userId, requests, coordinator } = fixture;
  assert.equal(runtime.accounts.pinContext(), null);
  assert.equal(requests.length, 0);
  fixture.update(fixture.snapshot(1));
  await fixture.registered.promise;
  const request = requests[0]!;
  assert.equal(request.context.workspaceId, null);
  assert.equal(request.scope, "account");
  assert.equal(request.command.kind, "register_owner_control_key");
  assert.equal(request.command.client_kind, "desktop");
  assert.equal(request.command.account_trust, true);
  const workspaceId = randomUUID();
  fixture.update(fixture.snapshot(2, workspaceId));
  const pinned = runtime.accounts.pinContext()!;
  assert.equal(await runtime.stockPairing!.isActive(pinned), true);
  const localDeviceId = randomUUID();
  const first = await coordinator.sync([], pinned, { localDeviceId });
  assert.equal(first.keyStatus?.kind, "ready");
  assert.equal(first.pairedConfigsByDeviceId.size, 0);

  const identity = generateHostDeviceIdentity();
  const pqV2 = await generateHostDeviceIdentityPqV2(identity);
  const attestation = await signHostDeviceAttestationV2({
    identity, pqV2, ownerUserId: userId, controlKeyEpoch: 1,
    issuedAtMs: Date.now(), expiresAtMs: Date.now() + 60_000,
  });
  const { deviceId, deviceGeneration, identityPubEd25519, secretBoxPubX25519, secretBoxPubSig } = identity;
  const laptop = {
    ownerUserId: userId, deviceId, deviceGeneration, identityPubEd25519, secretBoxPubX25519, secretBoxPubSig,
    label: "Laptop", controlKeyEpoch: 1, lastSeenAt: new Date().toISOString(), pqProtocolFloor: 1 as const,
    accountIdentity: {
      deviceGeneration, identityPubEd25519, identityPubMlDsa65: pqV2.identityPubMlDsa65,
      hybridFingerprintSha384: attestation.fingerprintSha384, identityKeyId: pqV2.identityKeyId,
      attestation: { ...attestation.carrier }, pairingMode: "account_auto" as const, publishedAt: new Date().toISOString(),
    },
  };
  const second = await coordinator.sync([laptop], pinned, { localDeviceId });
  const binding = {
    ownerUserId: userId, deviceId, deviceGeneration, principalId: randomUUID(), primaryWorkspaceId: workspaceId,
    bindingId: randomUUID(), bindingEpoch: 1, engineThreadId: "native-thread", inboundPolicy: "owner_only" as const,
  };
  const { pairedTargets } = buildOwnerHostDirectory({
    ownerUserId: userId, workspaceId, devices: [laptop], bindings: [binding], localDeviceId,
    pairedConfigsByDeviceId: second.pairedConfigsByDeviceId,
    pairingStatesByDeviceId: second.pairingStatesByDeviceId,
  });
  assert.equal(pairedTargets.length, 1);
  const target = pairedTargets[0]!;
  assert.equal(target.host.label, "Laptop");
  assert.equal(target.binding.engineThreadId, "native-thread");
  const { wireFrame, pendingState } = await createRelayClientHelloV2({
    owner_user_id: userId, workspace_id: workspaceId, device_id: deviceId, device_generation: deviceGeneration,
    control_key_epoch: 1, binding_id: binding.bindingId, binding_epoch: 1,
    device_key_id: target.config.deviceKeyId, signer: target.config.ownerSigner,
  });
  assert.equal(wireFrame.client_key_id, request.command.key_id);
  assert.equal(requests.length, 1, "adding a computer must not register another client");

  // The laptop receives only the registered public bytes and the account's fingerprint.
  const row = fixture.rows[0]!;
  const material = parseAccountControlKeyMaterial(row, new Date().toISOString());
  assert.ok(material);
  const verified = await verifyAccountControlKeyMaterial(material);
  assert.ok(verified);
  assert.equal(verified.fingerprintSha384, row.pq_hybrid_fingerprint_sha384);
  const broker = new BrokerRelayE2eeV2Manager();
  t.after(() => { broker.closeAll("done"); });
  const accepted = await broker.acceptClientHelloV2({
    rawHello: wireFrame,
    authorizeHello: () => ({
      pinnedOwnerPublicKey: {
        suite: material.suite,
        classicalPublicKey: pqDecodeBase64Url(material.classical_public_key, { exactBytes: 65 }),
        mlDsa65PublicKey: pqDecodeBase64Url(material.ml_dsa_65_public_key, { exactBytes: 1952 }),
      },
      expectedOwnerFingerprintSha384: verified.fingerprintSha384,
      allowExistingEd25519OwnerProfile: false, trustSource: "bridge", keyTrustSource: "account",
    }),
    hostSigner: createHostHybridSignerV2({ identity, pqV2 }),
  });
  const session = await completeRelayServerHelloV2({
    pendingState, rawServerHello: accepted.serverHello,
    pinnedHostPublicKey: target.config.pinnedHostPublicKey,
    expectedHostFingerprintSha384: target.config.expectedHostFingerprintSha384,
  });
  t.after(() => session.close("done"));
  assert.equal((await session.decryptRecord(accepted.serverFinished)).kind, "finished");
  const clientFinished = await session.buildFinishedRecord();
  await broker.handleInboundRecordV2({
    rawRecord: clientFinished.serializedJson,
    revalidateAuthority: (entry) => assert.equal(entry.keyTrustSource, "account"),
  });
  assert.equal(broker.hasActiveSessionForBinding(binding.bindingId, binding.bindingEpoch), true);
});

test("A first Desktop with an empty directory registers without cancelling slow workspace reads", { timeout: 5000 }, async (t) => {
  const files = Promise.withResolvers<void>();
  const { runtime, coordinator, requests, waitForKey, filesStarted } = await desktop(t, {
    workspaceId: randomUUID(), holdFiles: files.promise,
  });
  await filesStarted.promise;
  assert.equal(runtime.controller.getState().listsLoaded, true, "the workspace can already paint");
  const pinned = runtime.accounts.pinContext()!;
  const syncing = coordinator.sync([], pinned);
  await waitForKey();
  assert.equal(requests.length, 0, "the registration command must not race the initial files read");
  files.resolve();
  const first = await syncing;
  assert.equal(first.keyStatus?.kind, "ready");
  assert.equal(requests.length, 1);
  assert.equal(runtime.controller.getState().files[0]?.fileId, "kept");
});

test("switching workspace during first enrollment keeps a late roster and discards the old scope", { timeout: 5000 }, async (t) => {
  const files = Promise.withResolvers<void>();
  const roster = Promise.withResolvers<void>();
  const { runtime, coordinator, requests, waitForKey, filesStarted, rosterStarted, registered } = await desktop(t, {
    workspaceId: randomUUID(), holdFiles: files.promise, holdRoster: roster.promise,
  });
  await filesStarted.promise;
  const first = runtime.accounts.pinContext()!;
  const old = coordinator.sync([], first);
  await waitForKey();
  const nextId = randomUUID();
  const changing = runtime.controller.selectWorkspace(nextId, { directoryFirst: true });
  const current = runtime.accounts.pinContext()!;
  assert.equal(current.workspaceId, nextId);
  const syncing = coordinator.sync([], current);
  files.resolve();
  await rosterStarted.promise;
  await old;
  assert.equal(requests.length, 0, "no registration in the departed workspace");
  await Promise.race([registered.promise, delay(100)]);
  const racedRoster = requests.length;
  roster.resolve();
  await changing;
  const ready = await syncing;
  assert.equal(racedRoster, 0, "registration must leave the new roster in flight");
  assert.equal(ready.keyStatus?.kind, "ready");
  assert.equal(requests.length, 1);
  assert.equal(runtime.controller.getState().roster[0]?.principalId, "thread");
  assert.equal(runtime.controller.getState().roster[0]?.isThreadAgent, true);
});

test("Closing a directory during startup cancels deferred trust and a later sync reuses the key", { timeout: 5000 }, async (t) => {
  const files = Promise.withResolvers<void>();
  const { runtime, coordinator, requests, waitForKey, filesStarted } = await desktop(t, {
    workspaceId: randomUUID(), holdFiles: files.promise,
  });
  await filesStarted.promise;
  const pinned = runtime.accounts.pinContext()!;
  const stop = new AbortController();
  const syncing = coordinator.sync([], pinned, { signal: stop.signal });
  const original = await waitForKey();
  stop.abort();
  assert.equal((await syncing).keyStatus?.kind, undefined, "the old login lock is released before the files arrive");
  assert.equal(requests.length, 0);
  files.resolve();
  assert.equal((await coordinator.sync([], pinned)).keyStatus?.kind, "ready");
  assert.equal(requests.length, 1);
  assert.equal(requests[0]!.command.key_id, original.metadata.keyId);
});

test("Desktop preserves a stale primary sign-in without granting control or looping", { timeout: 5000 }, async (t) => {
  const { runtime, coordinator, requests, filesStarted } = await desktop(t, {
    workspaceId: randomUUID(), refuseTrust: true,
  });
  await filesStarted.promise;
  const pinned = runtime.accounts.pinContext()!;
  for (let i = 0; i < 2; i++) {
    const result = await coordinator.sync([], pinned);
    assert.equal(result.keyStatus?.kind, "sign_in_required");
    assert.equal(result.pairedConfigsByDeviceId.size, 0);
  }
  assert.equal(requests.length, 1);
  assert.equal(runtime.controller.getState().authRecoveryRequired, false);
});
