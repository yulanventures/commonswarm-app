import assert from "node:assert/strict";
import { test } from "node:test";
import {
  shellDraftsStorageKey,
  shellDraftsStoragePrefix,
  shellRegistryLockName,
  type ExclusiveLockPort,
  type GoTrueAuthPort,
  type ShellSessionTokens,
} from "../packages/contracts/src/index.ts";
import {
  COMPOSER_DRAFT_MAX_BUCKET_BYTES,
  COMPOSER_DRAFT_MAX_CHARS,
  COMPOSER_DRAFT_MAX_ENTRIES_PER_ACCOUNT,
  ComposerDraftStore,
  ShellAccountManager,
  createInProcessLockPort,
  type DraftStoragePort,
  type StagedChatAttachment,
} from "../packages/runtime/src/index.ts";

const TEST_API_URL = "https://api.commonswarm.com";
const TEST_ANON_KEY = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig";

function createMemoryDraftStorage(options: { readonly failSet?: () => boolean } = {}): DraftStoragePort & {
  readonly data: Map<string, string>;
} {
  const data = new Map<string, string>();
  return {
    data,
    getItem(key) {
      return data.has(key) ? data.get(key)! : null;
    },
    setItem(key, value) {
      if (options.failSet?.()) {
        throw new Error("QuotaExceededError");
      }
      data.set(key, value);
    },
    removeItem(key) {
      data.delete(key);
    },
    keys() {
      return [...data.keys()];
    },
  };
}

function fakeGoTrue(): GoTrueAuthPort {
  return {
    buildPkceAuthorizeUrl: () => `${TEST_API_URL}/auth/v1/authorize`,
    exchangePkceCode: async () => {
      throw new Error("unused");
    },
    verifyUser: async () => {
      throw new Error("unused");
    },
    refreshSession: async () => {
      throw new Error("unused");
    },
    signOutLocal: async () => ({ revoked: true }),
  };
}

function fakeTokens(userId: string, email: string): ShellSessionTokens {
  return {
    accessToken: `access-${userId}`,
    refreshToken: `refresh-${userId}`,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
    user: { id: userId, email, displayName: email.split("@")[0] ?? userId },
  };
}

function createManager(storage: DraftStoragePort, locks: ExclusiveLockPort = createInProcessLockPort()): ShellAccountManager {
  return new ShellAccountManager({
    config: { apiUrl: TEST_API_URL, anonKey: TEST_ANON_KEY },
    goTrue: fakeGoTrue(),
    storage,
    locks,
    registeredCallbackUrls: ["https://commonswarm.com/app"],
  });
}

function fakeStaged(id: string): StagedChatAttachment {
  return {
    id,
    uploadId: `u-${id}`,
    stageCommandId: `c-${id}`,
    file: new File(["hello"], `${id}.txt`, { type: "text/plain" }),
    name: `${id}.txt`,
    contentType: "text/plain",
    sizeBytes: 5,
    isImage: false,
  };
}

/**
 * Lock wrapper that can pause a single lock acquisition on `targetLockName` right after acquiring
 * the exclusive lock (before the body executes) so multi-tab lock-contention races are deterministic.
 */
function createGateableLockPort(base: ExclusiveLockPort): {
  readonly port: ExclusiveLockPort;
  armPauseOnNext(lockName: string): { readonly entered: Promise<void>; release(): void };
} {
  let pending: {
    readonly lockName: string;
    onEntered: () => void;
    gate: Promise<void>;
  } | null = null;

  return {
    armPauseOnNext(lockName: string) {
      let onEntered!: () => void;
      const entered = new Promise<void>((resolve) => {
        onEntered = resolve;
      });
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      pending = { lockName, onEntered, gate };
      return { entered, release };
    },
    port: {
      request<T>(name: string, fn: () => Promise<T>): Promise<T> {
        return base.request(name, async () => {
          if (pending && pending.lockName === name) {
            const armed = pending;
            pending = null;
            armed.onEntered();
            await armed.gate;
          }
          return fn();
        });
      },
    },
  };
}

test("composer drafts: isolates per account, workspace, and surface under commonswarm:shell:v1: namespace", async () => {
  const storage = createMemoryDraftStorage();
  const locks = createInProcessLockPort();
  const accounts = createManager(storage, locks);
  const accA = await accounts.commitSignedInSession(fakeTokens("user-a", "a@example.com"));
  const accB = await accounts.commitSignedInSession(fakeTokens("user-b", "b@example.com"));

  const store = new ComposerDraftStore({ originHash: accounts.originHash, storage, accounts });

  const aCh = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:ch-1" };
  const aThread = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "thread:sig-1" };
  const aDm = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "conversation:dm-1" };
  const aWs2 = { loginId: accA.loginId, workspaceId: "ws-2", surfaceKey: "channel:ch-1" };
  const bCh = { loginId: accB.loginId, workspaceId: "ws-1", surfaceKey: "channel:ch-1" };

  const agent = { kind: "agent" as const, id: "original", name: "Builder", hostLabel: "Private host" };
  store.setDraft(aCh, "channel draft for @Builder in ws-1", [agent]);
  store.setDraft(aThread, "thread reply draft for A");
  store.setDraft(aDm, "DM draft for A");
  store.setDraft(aWs2, "channel draft for A in ws-2");
  store.setDraft(bCh, "channel draft for B in ws-1");
  await store.flush();

  // Draft keys live strictly under commonswarm:shell:v1:drafts:<originHash>:<loginId>.
  const draftKeys = [...storage.data.keys()]
    .filter((key) => key.startsWith(shellDraftsStoragePrefix(accounts.originHash)))
    .sort();
  assert.deepEqual(
    draftKeys,
    [shellDraftsStorageKey(accounts.originHash, accA.loginId), shellDraftsStorageKey(accounts.originHash, accB.loginId)].sort(),
  );
  assert.ok(draftKeys.every((k) => k.startsWith("commonswarm:shell:v1:drafts:")));

  // New store instance over same storage restores every surface cleanly without cross-bleed.
  const reloaded = new ComposerDraftStore({ originHash: accounts.originHash, storage, accounts });
  assert.equal(reloaded.getDraft(aCh), "channel draft for @Builder in ws-1");
  assert.deepEqual(reloaded.readDraft(aCh)?.mentions, [{ kind: "agent", id: "original", name: "Builder" }]);
  assert.equal(reloaded.readDraft(aThread)?.mentions, undefined);
  assert.doesNotMatch(JSON.stringify([...storage.data.values()]), /Private host/);
  assert.equal(reloaded.getDraft(aThread), "thread reply draft for A");
  assert.equal(reloaded.getDraft(aDm), "DM draft for A");
  assert.equal(reloaded.getDraft(aWs2), "channel draft for A in ws-2");
  assert.equal(reloaded.getDraft(bCh), "channel draft for B in ws-1");

  // Clearing a draft removes it, and clearing the last draft for an account removes the storage key completely.
  reloaded.clearDraft(bCh);
  await reloaded.flush();
  assert.equal(reloaded.getDraft(bCh), "");
  assert.equal(storage.data.has(shellDraftsStorageKey(accounts.originHash, accB.loginId)), false);
  // Account A is untouched.
  assert.equal(reloaded.getDraft(aCh), "channel draft for @Builder in ws-1");
});

test("composer drafts: fails closed to memory-only when unbound, ignores blank/invalid scopes, and prevents prototype pollution", async () => {
  const storage = createMemoryDraftStorage();
  // Unbound store (no accounts coordinator) must NEVER write to durable storage.
  const unbound = new ComposerDraftStore({ originHash: "orig", storage });
  unbound.setDraft({ loginId: "unowned-login", workspaceId: "ws-1", surfaceKey: "channel:c1" }, "memory only");
  await unbound.flush();
  assert.equal(storage.data.size, 0, "unbound draft store must never touch durable storage");
  assert.equal(unbound.getDraft({ loginId: "unowned-login", workspaceId: "ws-1", surfaceKey: "channel:c1" }), "memory only");

  const accounts = createManager(storage);
  const accA = await accounts.commitSignedInSession(fakeTokens("user-a", "a@example.com"));
  const store = new ComposerDraftStore({ originHash: accounts.originHash, storage, accounts });

  const valid = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:c1" };
  store.setDraft(valid, "   \n\t  ");
  // Syntactically valid but unowned loginId is refused immediately.
  store.setDraft({ loginId: "syntactically-valid-not-owned", workspaceId: "ws-1", surfaceKey: "channel:c1" }, "nope");
  // Invalid scopes fail closed as no-ops.
  store.setDraft({ loginId: "", workspaceId: "ws-1", surfaceKey: "channel:c1" }, "nope");
  store.setDraft({ loginId: "a:b", workspaceId: "ws-1", surfaceKey: "channel:c1" }, "nope");
  store.setDraft({ loginId: accA.loginId, workspaceId: "", surfaceKey: "channel:c1" }, "nope");
  store.setDraft({ loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:\0bad" }, "nope");
  await store.flush();

  const draftKeys = [...storage.data.keys()].filter((k) => k.startsWith(shellDraftsStoragePrefix(accounts.originHash)));
  assert.deepEqual(draftKeys, []);
  assert.equal(store.getDraft(valid), "");

  // Prototype-like surface names work safely as plain data inside array entries without polluting Object.prototype.
  const protoScope = { loginId: accA.loginId, workspaceId: "__proto__", surfaceKey: "constructor" };
  store.setDraft(protoScope, "safe text");
  await store.flush();
  assert.equal(store.getDraft(protoScope), "safe text");
  assert.equal(({} as Record<string, unknown>).constructor, Object);
});

test("composer drafts: enforces character cap, LRU entry cap, and serialized UTF-8 byte cap", async () => {
  const storage = createMemoryDraftStorage();
  const accounts = createManager(storage);
  const acc1 = await accounts.commitSignedInSession(fakeTokens("user-1", "u1@example.com"));
  const acc2 = await accounts.commitSignedInSession(fakeTokens("user-2", "u2@example.com"));

  let clock = 1_000;
  const store = new ComposerDraftStore({
    originHash: accounts.originHash,
    storage,
    accounts,
    now: () => (clock += 10),
    limits: { maxDraftChars: 100, maxEntriesPerAccount: 3, maxBucketBytes: 512 },
  });

  // Character cap (never splits a surrogate pair at boundary).
  const emojiOver = `${"a".repeat(99)}\u{1F680}tail`;
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:emoji" }, emojiOver);
  await store.flush();
  const clamped = store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:emoji" });
  assert.equal(clamped.length, 99, "high surrogate at boundary must not be left unpaired");
  assert.equal(clamped, "a".repeat(99));

  // Entry cap evicts oldest LRU entries while retaining most recently updated entries.
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c1" }, "one");
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c2" }, "two");
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c3" }, "three");
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c1" }, "one-updated");
  store.setDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c4" }, "four");
  await store.flush();

  assert.equal(store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:emoji" }), "");
  assert.equal(store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c2" }), "");
  assert.equal(store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c3" }), "three");
  assert.equal(store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c1" }), "one-updated");
  assert.equal(store.getDraft({ loginId: acc1.loginId, workspaceId: "w1", surfaceKey: "channel:c4" }), "four");

  // Serialized UTF-8 byte cap is strictly enforced even with multi-byte text.
  const tight = new ComposerDraftStore({
    originHash: accounts.originHash,
    storage,
    accounts,
    limits: { maxDraftChars: 500, maxEntriesPerAccount: 10, maxBucketBytes: 300 },
  });
  tight.setDraft({ loginId: acc2.loginId, workspaceId: "w1", surfaceKey: "channel:c1" }, "x".repeat(120));
  tight.setDraft({ loginId: acc2.loginId, workspaceId: "w1", surfaceKey: "channel:c2" }, "🚀".repeat(120));
  await tight.flush();
  assert.equal(tight.getDraft({ loginId: acc2.loginId, workspaceId: "w1", surfaceKey: "channel:c1" }), "");
  const kept = tight.getDraft({ loginId: acc2.loginId, workspaceId: "w1", surfaceKey: "channel:c2" });
  assert.ok(kept.length > 0 && kept.length < 240);

  // Default constants stay sensible and bounded.
  assert.equal(COMPOSER_DRAFT_MAX_CHARS, 16_000);
  assert.equal(COMPOSER_DRAFT_MAX_ENTRIES_PER_ACCOUNT, 50);
  assert.equal(COMPOSER_DRAFT_MAX_BUCKET_BYTES, 128 * 1024);
});

test("composer drafts: corrupt JSON, invalid schema, and QuotaExceededError fail safe without throwing", async () => {
  const authStorage = createMemoryDraftStorage();
  const accounts = createManager(authStorage);
  const accA = await accounts.commitSignedInSession(fakeTokens("user-a", "a@example.com"));

  let quotaFail = false;
  const draftStorage = createMemoryDraftStorage({ failSet: () => quotaFail });
  const key = shellDraftsStorageKey(accounts.originHash, accA.loginId);
  draftStorage.data.set(key, "{not valid json");
  const store = new ComposerDraftStore({ originHash: accounts.originHash, storage: draftStorage, accounts });
  const scope = { loginId: accA.loginId, workspaceId: "w1", surfaceKey: "channel:c1" };
  assert.equal(store.getDraft(scope), "");
  assert.equal(draftStorage.data.has(key), false, "corrupt bucket should be removed");

  draftStorage.data.set(key, JSON.stringify({ v: 99, entries: [] }));
  assert.equal(store.getDraft(scope), "");
  assert.equal(draftStorage.data.has(key), false, "unknown schema version should be removed");

  // Storage throwing QuotaExceededError degrades cleanly to in-memory without throwing or losing the draft in-visit.
  store.setDraft(scope, "initial");
  await store.flush();
  quotaFail = true;
  store.setDraft(scope, "edited under quota pressure");
  await store.flush();
  assert.equal(store.getDraft(scope), "edited under quota pressure");

  // When storage recovers, durable write resumes cleanly.
  quotaFail = false;
  store.setDraft(scope, "recovered");
  await store.flush();
  assert.equal(
    new ComposerDraftStore({ originHash: accounts.originHash, storage: draftStorage, accounts }).getDraft(scope),
    "recovered",
  );
});

test("composer drafts: staged binary attachments stay strictly memory-only and purge on account switch & sign-out", async () => {
  const authStorage = createMemoryDraftStorage();
  const draftStorage = createMemoryDraftStorage();
  const accounts = createManager(authStorage);

  const accA = await accounts.commitSignedInSession(fakeTokens("user-a", "a@example.com"));
  const accB = await accounts.commitSignedInSession(fakeTokens("user-b", "b@example.com"));
  await accounts.switchAccount(accA.loginId);

  // Seed an orphan draft key from a previously removed account before binding.
  const orphanKey = shellDraftsStorageKey(accounts.originHash, "orphan-login-old");
  draftStorage.data.set(orphanKey, JSON.stringify({ v: 1, entries: [{ w: "w1", s: "channel:c1", t: "stale", u: 1 }] }));

  const drafts = new ComposerDraftStore({ originHash: accounts.originHash, storage: draftStorage, accounts });

  // Startup bind immediately sweeps orphan draft buckets.
  assert.equal(draftStorage.data.has(orphanKey), false);

  const scopeA = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:c1" };
  const scopeB = { loginId: accB.loginId, workspaceId: "ws-1", surfaceKey: "channel:c1" };
  drafts.setDraft(scopeA, "Account A draft");
  drafts.setStaged(scopeA, [fakeStaged("att-a")]);
  drafts.setDraft(scopeB, "Account B draft");
  await drafts.flush();

  // Binary File objects are NEVER serialized into localStorage.
  assert.doesNotMatch(draftStorage.data.get(shellDraftsStorageKey(accounts.originHash, accA.loginId)) ?? "", /att-a\.txt/);
  assert.equal(drafts.getStaged(scopeA).length, 1);

  // Switching from Account A -> Account B clears Account A's in-memory staged files while preserving A's isolated text bucket.
  await accounts.switchAccount(accB.loginId);
  assert.equal(drafts.getStaged(scopeA).length, 0, "staged files must purge on account switch");
  assert.equal(drafts.getDraft(scopeB), "Account B draft");
  assert.equal(drafts.getDraft(scopeA), "Account A draft");

  // Single-account signOut(accA) erases ONLY Account A's persisted bucket and memory state, leaving Account B intact.
  await accounts.signOut(accA.loginId);
  assert.equal(draftStorage.data.has(shellDraftsStorageKey(accounts.originHash, accA.loginId)), false);
  assert.equal(drafts.getDraft(scopeA), "");
  assert.equal(draftStorage.data.has(shellDraftsStorageKey(accounts.originHash, accB.loginId)), true);
  assert.equal(drafts.getDraft(scopeB), "Account B draft");

  // Re-authenticating the same user (user-b) replaces its loginId and erases the old loginId's draft bucket.
  const oldLoginB = accB.loginId;
  const reauthedB = await accounts.commitSignedInSession(fakeTokens("user-b", "b@example.com"));
  assert.notEqual(reauthedB.loginId, oldLoginB);
  assert.equal(draftStorage.data.has(shellDraftsStorageKey(accounts.originHash, oldLoginB)), false);

  // Plant a draft under reauthedB and an unowned leftover key, then run signOutAll(): every key under origin prefix vanishes.
  const scopeReB = { loginId: reauthedB.loginId, workspaceId: "ws-1", surfaceKey: "thread:r1" };
  drafts.setDraft(scopeReB, "Thread draft before signOutAll");
  drafts.setStaged(scopeReB, [fakeStaged("att-b")]);
  await drafts.flush();
  const strayKey = shellDraftsStorageKey(accounts.originHash, "stray-login");
  draftStorage.data.set(strayKey, JSON.stringify({ v: 1, entries: [{ w: "w1", s: "channel:c1", t: "stray", u: 2 }] }));

  await accounts.signOutAll();
  const remainingOriginDraftKeys = [...draftStorage.data.keys()].filter((k) =>
    k.startsWith(shellDraftsStoragePrefix(accounts.originHash)),
  );
  assert.deepEqual(remainingOriginDraftKeys, []);
  assert.equal(drafts.getDraft(scopeReB), "");
  assert.equal(drafts.getStaged(scopeReB).length, 0);
});

test("composer drafts (multi-tab regression): stale tab cannot recreate a signed-out or replaced login bucket, even before storage-event delivery", async () => {
  // Two independent tabs sharing ONLY durable storage and exclusive locks — zero storage events delivered between them.
  const sharedStorage = createMemoryDraftStorage();
  const baseLocks = createInProcessLockPort();
  const gateLocks = createGateableLockPort(baseLocks);

  const accountsTabA = createManager(sharedStorage, gateLocks.port);
  const accountsTabB = createManager(sharedStorage, gateLocks.port);

  const accA = await accountsTabA.commitSignedInSession(fakeTokens("user-a", "a@example.com"));
  const accB = await accountsTabA.commitSignedInSession(fakeTokens("user-b", "b@example.com"));
  await accountsTabA.switchAccount(accA.loginId);
  await accountsTabB.restorePersistedAccount();

  const draftsTabA = new ComposerDraftStore({ originHash: accountsTabA.originHash, storage: sharedStorage, accounts: accountsTabA });
  const draftsTabB = new ComposerDraftStore({ originHash: accountsTabB.originHash, storage: sharedStorage, accounts: accountsTabB });

  const scopeA1 = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:c1" };
  const scopeA2 = { loginId: accA.loginId, workspaceId: "ws-1", surfaceKey: "channel:c2" };
  const scopeB1 = { loginId: accB.loginId, workspaceId: "ws-1", surfaceKey: "channel:c1" };
  draftsTabA.setDraft(scopeA1, "initial draft 1");
  draftsTabA.setDraft(scopeA2, "initial draft 2");
  draftsTabA.setDraft(scopeB1, "account B draft");
  await draftsTabA.flush();

  const keyA = shellDraftsStorageKey(accountsTabA.originHash, accA.loginId);
  const keyB = shellDraftsStorageKey(accountsTabA.originHash, accB.loginId);
  assert.equal(sharedStorage.data.has(keyA), true);
  assert.equal(sharedStorage.data.has(keyB), true);

  // 1. Lock-contention race during Tab B signOut(accA):
  // Pause Tab B inside the registry lock BEFORE writeOwnershipUnlocked so Tab A's synchronous
  // hasDurableOwnership(accA) still sees `true` and queues both setDraft AND clearDraft behind the lock.
  const registryLock = shellRegistryLockName(accountsTabA.originHash);
  const signOutPause = gateLocks.armPauseOnNext(registryLock);
  const signOutPromise = accountsTabB.signOut(accA.loginId);
  await signOutPause.entered;

  // Stale Tab A attempts both setDraft and clearDraft BEFORE Tab B finishes signOut and with ZERO storage events!
  draftsTabA.setDraft(scopeA1, "stale tab plaintext that must never land on disk");
  draftsTabA.clearDraft(scopeA2);

  // Release Tab B to finish ownership removal, slot deletion, and locked draft erasure.
  signOutPause.release();
  await signOutPromise;
  await draftsTabA.flush();

  assert.equal(sharedStorage.data.has(keyA), false, "stale tab must not recreate signed-out login bucket after lock handoff");
  assert.equal(draftsTabA.getDraft(scopeA1), "", "stale tab must purge in-memory pending draft on denied ownership");
  assert.equal(sharedStorage.data.has(keyB), true, "other signed-in account bucket stays intact");

  // Also prove post-signOut stale Tab A calls (still with zero storage event delivered) fail closed immediately.
  draftsTabA.setDraft(scopeA1, "post-signout stale write");
  draftsTabA.clearDraft(scopeA2);
  await draftsTabA.flush();
  assert.equal(sharedStorage.data.has(keyA), false, "post-signout stale tab cannot recreate bucket");

  // 2. Lock-contention race during Tab B same-user re-auth (commitSignedInSession replacing accB.loginId):
  const reauthPause = gateLocks.armPauseOnNext(registryLock);
  const reauthPromise = accountsTabB.commitSignedInSession(fakeTokens("user-b", "b@example.com"));
  await reauthPause.entered;

  // Stale Tab A still holds accB.loginId and writes while Tab B is mid-replacement.
  draftsTabA.setDraft(scopeB1, "stale replaced login draft");
  reauthPause.release();
  const replacedB = await reauthPromise;
  await draftsTabA.flush();

  assert.notEqual(replacedB.loginId, accB.loginId);
  assert.equal(sharedStorage.data.has(keyB), false, "stale tab must not recreate replaced login bucket");

  // 3. Reverse lock ordering: Tab A acquires registry lock first to write, while Tab B's signOutAll queues behind it.
  const scopeNewB = { loginId: replacedB.loginId, workspaceId: "ws-1", surfaceKey: "thread:t1" };
  const keyNewB = shellDraftsStorageKey(accountsTabA.originHash, replacedB.loginId);
  const tabAWritePause = gateLocks.armPauseOnNext(registryLock);
  draftsTabA.setDraft(scopeNewB, "written right before signOutAll");
  await tabAWritePause.entered;

  // Tab B starts signOutAll while Tab A holds the lock; then Tab A completes its write and Tab B wipes inside the lock.
  const signOutAllPromise = accountsTabB.signOutAll();
  // Queue a second stale Tab A write that will run AFTER signOutAll releases the lock.
  draftsTabA.setDraft({ loginId: replacedB.loginId, workspaceId: "ws-1", surfaceKey: "thread:t2" }, "queued after signOutAll");
  tabAWritePause.release();
  await Promise.all([signOutAllPromise, draftsTabA.flush()]);

  assert.equal(sharedStorage.data.has(keyNewB), false, "signOutAll must erase in-flight write and fence queued stale write");
  const leftover = [...sharedStorage.data.keys()].filter((k) => k.startsWith(shellDraftsStoragePrefix(accountsTabA.originHash)));
  assert.deepEqual(leftover, [], "zero draft buckets remain on disk after concurrent signOutAll");
  assert.equal(draftsTabB.getDraft(scopeNewB), "");
});
