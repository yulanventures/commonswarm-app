import assert from "node:assert/strict";
import { test } from "node:test";
import {
  openRemoteStock, releaseRemoteStock, remoteStockEnvironments, updateRemoteStock, type StockHostTarget,
} from "../apps/web/src/upstream-shims/lib/stock-remote.ts";
import type { PinnedAccountContext } from "../packages/contracts/src/auth.ts";

test("stock registrations follow paired host ownership, real heartbeat age, and the live account fence", async (t) => {
  t.after(() => releaseRemoteStock());
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  let login = "account-a";
  const a: PinnedAccountContext = {
    loginId: login, userId: "owner-a", workspaceId: "workspace-a", viewGeneration: 1, isCurrent: () => login === "account-a",
  };
  const b: PinnedAccountContext = {
    loginId: "account-b", userId: "owner-b", workspaceId: "workspace-b", viewGeneration: 2, isCurrent: () => login === "account-b",
  };
  const target = (pinned: PinnedAccountContext, id: string, lastSeenAt: string | null): StockHostTarget => ({
    host: {
      deviceId: id, deviceGeneration: 1, ownerUserId: pinned.userId, label: id, controlKeyEpoch: 1, lastSeenAt,
      identityPubEd25519: "", secretBoxPubX25519: "", secretBoxPubSig: "",
    },
    binding: {
      bindingId: `binding-${id}`, bindingEpoch: 1, deviceId: id, deviceGeneration: 1,
      ownerUserId: pinned.userId, primaryWorkspaceId: pinned.workspaceId!, principalId: `seat-${id}`,
      engineThreadId: `thread-${id}`, inboundPolicy: "owner_only",
    },
    options: {
      apiUrl: "https://api.commonswarm.com", anonKey: "fixture-anon",
      getAccessToken: async () => { throw new Error("Directory reads must not open a relay."); },
      relayE2eeV2: {
        workspaceId: pinned.workspaceId!, deviceKeyId: id, expectedHostFingerprintSha384: "fixture",
        pinnedHostPublicKey: {
          suite: "ed25519+ml-dsa-65", classicalPublicKey: new Uint8Array(), mlDsa65PublicKey: new Uint8Array(),
        },
        ownerSigner: {
          suite: "ecdsa-p256+ml-dsa-65", clientKeyId: "fixture",
          signClassical: () => { throw new Error("Directory reads must not use signing keys."); },
          mlDsa65SecretKey: new Uint8Array(),
        },
      },
    },
  });
  const fresh = target(a, "recent-host", new Date(now).toISOString());
  const sleeping = target(a, "sleeping-host", new Date(Date.now() - 5 * 60_000).toISOString());
  const other = target(b, "unrelated-host", null);
  updateRemoteStock(a, [fresh, fresh, sleeping, other, {
    ...fresh, host: { ...fresh.host, deviceId: "foreign-generation", deviceGeneration: 2 },
  }]);
  assert.deepEqual(remoteStockEnvironments().map(row => [row.label, row.presence]), [
    ["recent-host", "connecting"], ["sleeping-host", "offline"],
  ]);
  const marker = remoteStockEnvironments()[0]?.marker;
  now += 90_001;
  updateRemoteStock(a, [fresh, sleeping]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.presence), ["offline", "offline"]);
  updateRemoteStock(a, [target(a, fresh.host.deviceId, new Date(now).toISOString()), sleeping]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.presence), ["connecting", "offline"]);
  assert.equal(remoteStockEnvironments()[0]?.marker, marker);
  login = "account-b";
  assert.deepEqual(remoteStockEnvironments(), []);
  updateRemoteStock(a, [fresh]);
  assert.deepEqual(remoteStockEnvironments(), []);
  updateRemoteStock(b, [other]);
  assert.deepEqual(remoteStockEnvironments().map(row => row.label), ["unrelated-host"]);
  assert.notEqual(remoteStockEnvironments()[0]?.marker, marker);

  // Closing an open remote tunnel marks the host offline and rotates its marker immediately
  // so platform.ts invalidates any cached snapshot without waiting for a directory refresh.
  const openedEnv = remoteStockEnvironments()[0]!;
  const beforeCloseMarker = openedEnv.marker;
  const conn = openRemoteStock(openedEnv);
  await conn.registration.catch(() => {});
  conn.relay.dispose();
  assert.equal(remoteStockEnvironments()[0]?.presence, "offline");
  assert.notEqual(remoteStockEnvironments()[0]?.marker, beforeCloseMarker);
});
