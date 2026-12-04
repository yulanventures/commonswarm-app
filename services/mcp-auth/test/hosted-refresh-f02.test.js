import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { test } from "node:test";
import { exportJWK, generateKeyPair } from "jose";

import { createAdminHttpHandler } from "../src/admin-http.js";
import { ADMIN_RESOURCE } from "../src/admin-policy.generated.js";
import { createConsentOrchestrator } from "../src/consent.js";
import { createInteractionHandler } from "../src/interactions.js";
import { createPostgresAdapter, ROTATION_REPLAY_FIELD } from "../src/postgres-adapter.js";
import { createMcpProvider, ISSUER, RESOURCE } from "../src/provider.js";
import { verifiedSignIn } from "./fixtures/verified-sign-in.js";

function sha256b64url(value) {
  return createHash("sha256").update(value, "utf8").digest("base64url");
}

/**
 * Minimal transactional PostgreSQL simulator for hosted MCP refresh tests.
 * Supports BEGIN / SAVEPOINT / RELEASE SAVEPOINT / ROLLBACK TO SAVEPOINT / COMMIT / ROLLBACK,
 * MVCC snapshot isolation between connections, and blocking family FOR UPDATE locks.
 */
function createMockHostedPgPool({ ownerUserId, clientId, hostedGrantId, providerGrantId, onUpsertRefreshToken, failReplayUpdate, maxConnections = Infinity } = {}) {
  let committedArtifacts = new Map(); // key: `${model}:${artifact_id_hash}` -> row
  let committedTombstones = new Set(); // grant_id
  let committedBindings = new Map([[providerGrantId, {
    provider_grant_id: providerGrantId,
    resource: RESOURCE,
    grant_class: "hosted_mcp",
    owner_user_id: ownerUserId,
    client_id: clientId,
    connection_id: hostedGrantId,
    hosted_grant_id: hostedGrantId,
  }]]);

  // Real async lock queue per lock key (`client:<id>`, `family:<id>`) held until COMMIT/ROLLBACK.
  const lockHolders = new Map(); // key -> { ownerClient, waiters: Array<() => void> }
  let nextProcessId = 100;
  let commitCount = 0;
  let rollbackCount = 0;
  let activeConnections = 0;
  let maxObservedConnections = 0;
  const poolWaiters = [];

  async function checkoutSlot() {
    while (activeConnections >= maxConnections) {
      await new Promise((resolve) => { poolWaiters.push(resolve); });
    }
    activeConnections += 1;
    if (activeConnections > maxObservedConnections) maxObservedConnections = activeConnections;
  }
  function releaseSlot() {
    activeConnections -= 1;
    const next = poolWaiters.shift();
    if (next) next();
  }

  async function acquireLock(client, key) {
    let entry = lockHolders.get(key);
    if (!entry) {
      entry = { ownerClient: client, waiters: [] };
      lockHolders.set(key, entry);
      client._locks.add(key);
      return;
    }
    if (entry.ownerClient === client) return;
    await new Promise((resolve) => {
      entry.waiters.push(resolve);
    });
    entry.ownerClient = client;
    client._locks.add(key);
  }

  function releaseAllLocks(client) {
    for (const key of client._locks) {
      const entry = lockHolders.get(key);
      if (!entry || entry.ownerClient !== client) continue;
      const next = entry.waiters.shift();
      if (next) {
        entry.ownerClient = null;
        next();
      } else {
        lockHolders.delete(key);
      }
    }
    client._locks.clear();
  }

  function cloneState(artifacts, tombstones) {
    return {
      artifacts: new Map([...artifacts.entries()].map(([k, v]) => [k, structuredClone(v)])),
      tombstones: new Set(tombstones),
    };
  }

  function makeClient() {
    const client = {
      processID: ++nextProcessId,
      _inTx: false,
      _txArtifacts: null,
      _txTombstones: null,
      _savepoints: [],
      _locks: new Set(),
      _released: false,
      release() {
        if (this._inTx) {
          this._inTx = false;
          this._txArtifacts = null;
          this._txTombstones = null;
          this._savepoints = [];
          releaseAllLocks(this);
        }
        if (!this._released) {
          this._released = true;
          releaseSlot();
        }
      },
      async query(sql, values = []) {
        const text = sql.replace(/\s+/gu, " ").trim();
        if (text === "BEGIN") {
          this._inTx = true;
          this._txArtifacts = null;
          this._txTombstones = null;
          this._savepoints = [];
          return { rows: [], rowCount: 0 };
        }
        if (text === "COMMIT") {
          if (this._inTx && this._txArtifacts) {
            committedArtifacts = this._txArtifacts;
            committedTombstones = this._txTombstones;
          }
          commitCount += 1;
          this._inTx = false;
          this._txArtifacts = null;
          this._txTombstones = null;
          this._savepoints = [];
          releaseAllLocks(this);
          return { rows: [], rowCount: 0 };
        }
        if (text === "ROLLBACK") {
          rollbackCount += 1;
          this._inTx = false;
          this._txArtifacts = null;
          this._txTombstones = null;
          this._savepoints = [];
          releaseAllLocks(this);
          return { rows: [], rowCount: 0 };
        }
        if (text.startsWith("SAVEPOINT ")) {
          const name = text.slice("SAVEPOINT ".length);
          const snap = cloneState(this._txArtifacts ?? committedArtifacts, this._txTombstones ?? committedTombstones);
          this._savepoints.push({ name, snap });
          return { rows: [], rowCount: 0 };
        }
        if (text.startsWith("RELEASE SAVEPOINT ")) {
          const name = text.slice("RELEASE SAVEPOINT ".length);
          const idx = this._savepoints.findLastIndex((s) => s.name === name);
          if (idx >= 0) this._savepoints.splice(idx, 1);
          return { rows: [], rowCount: 0 };
        }
        if (text.startsWith("ROLLBACK TO SAVEPOINT ")) {
          const name = text.slice("ROLLBACK TO SAVEPOINT ".length);
          const idx = this._savepoints.findLastIndex((s) => s.name === name);
          if (idx >= 0) {
            const { snap } = this._savepoints[idx];
            this._txArtifacts = snap.artifacts;
            this._txTombstones = snap.tombstones;
            this._savepoints.splice(idx);
          }
          return { rows: [], rowCount: 0 };
        }

        // READ COMMITTED: if this tx has not mutated yet, read latest committed snapshot.
        const getArtifacts = () => this._inTx ? (this._txArtifacts ?? committedArtifacts) : committedArtifacts;
        const getTombstones = () => this._inTx ? (this._txTombstones ?? committedTombstones) : committedTombstones;
        const ensureWritable = () => {
          if (!this._inTx) return { artifacts: committedArtifacts, tombstones: committedTombstones };
          if (!this._txArtifacts) {
            const cloned = cloneState(committedArtifacts, committedTombstones);
            this._txArtifacts = cloned.artifacts;
            this._txTombstones = cloned.tombstones;
          }
          return { artifacts: this._txArtifacts, tombstones: this._txTombstones };
        };

        if (text.includes("to_regclass(")) {
          return { rows: [{ relation: "commonswarm_oauth.provider_grant_resources" }], rowCount: 1 };
        }
        if (text.includes("FROM commonswarm_oauth.provider_grant_resources")) {
          const b = committedBindings.get(values[0]);
          return { rows: b ? [structuredClone(b)] : [], rowCount: b ? 1 : 0 };
        }
        if (text.includes("FROM commonswarm_oauth.registered_clients WHERE client_id=$1 FOR UPDATE")) {
          await acquireLock(this, `client:${values[0]}`);
          return { rows: [{ client_id: values[0] }], rowCount: 1 };
        }
        if (text.includes("commonswarm_oauth.lock_hosted_client_streams")) {
          await acquireLock(this, `streams:${values[0]}`);
          const rows = [...committedBindings.values()].filter((b) => b.client_id === values[0]);
          return { rows: structuredClone(rows), rowCount: rows.length };
        }
        if (text.includes("commonswarm_oauth.lock_hosted_family")) {
          const [family] = values;
          await acquireLock(this, `family:${family}`);
          const binding = committedBindings.get(family);
          const active = !getTombstones().has(family);
          return {
            rows: [{
              grant_id: binding?.hosted_grant_id ?? hostedGrantId,
              state: active ? "active" : "revoked",
              active,
              connection_expires_at: null,
              connection_expired_at: null,
            }],
            rowCount: 1,
          };
        }
        if (text.includes("pg_advisory_xact_lock")) {
          await acquireLock(this, `advisory:${values[0]}`);
          return { rows: [{}], rowCount: 1 };
        }
        if (text.startsWith("INSERT INTO commonswarm_oauth.refresh_family_tombstones")) {
          const { tombstones } = ensureWritable();
          tombstones.add(values[0]);
          return { rows: [], rowCount: 1 };
        }
        if (text.startsWith("SELECT 1 FROM commonswarm_oauth.refresh_family_tombstones")) {
          const has = getTombstones().has(values[0]);
          return { rows: has ? [{ "?column?": 1 }] : [], rowCount: has ? 1 : 0 };
        }
        if (text.startsWith("DELETE FROM commonswarm_oauth.provider_artifacts WHERE grant_id = $1")) {
          const { artifacts } = ensureWritable();
          let deleted = 0;
          for (const [k, row] of [...artifacts.entries()]) {
            if (row.grant_id === values[0]) {
              artifacts.delete(k);
              deleted += 1;
            }
          }
          return { rows: [], rowCount: deleted };
        }
        if (text.startsWith("DELETE FROM commonswarm_oauth.provider_artifacts WHERE model=$1 AND artifact_id_hash=$2")) {
          const { artifacts } = ensureWritable();
          const had = artifacts.delete(`${values[0]}:${values[1]}`);
          return { rows: [], rowCount: had ? 1 : 0 };
        }
        if (text.includes("SELECT ($1::timestamptz > clock_timestamp() - make_interval(secs => $2)) AS within")) {
          const consumedAt = values[0];
          const secs = Number(values[1]);
          const within = consumedAt !== null && consumedAt !== undefined &&
            new Date(consumedAt).getTime() > Date.now() - secs * 1000;
          return { rows: [{ within }], rowCount: 1 };
        }
        if (text.includes("SELECT ($1::timestamptz IS NULL")) {
          const exp = values[0];
          const live = exp === null || exp === undefined || new Date(exp).getTime() > Date.now();
          return { rows: [{ live }], rowCount: 1 };
        }
        if (text.includes("SELECT 1 FROM commonswarm_oauth.provider_artifacts WHERE model='RefreshToken' AND artifact_id_hash=$1 AND grant_id=$2 AND consumed_at IS NULL")) {
          const row = getArtifacts().get(`RefreshToken:${values[0]}`);
          const ok = Boolean(
            row && row.grant_id === values[1] && row.consumed_at === null &&
            (row.expires_at === null || new Date(row.expires_at).getTime() > Date.now()),
          );
          return { rows: ok ? [{ "?column?": 1 }] : [], rowCount: ok ? 1 : 0 };
        }
        if (text.includes("SELECT *, consumed_at > clock_timestamp() - make_interval(secs => $3) AS within FROM commonswarm_oauth.provider_artifacts")) {
          const row = getArtifacts().get(`${values[0]}:${values[1]}`);
          if (!row) return { rows: [], rowCount: 0 };
          const secs = Number(values[2]);
          const within = row.consumed_at !== null &&
            new Date(row.consumed_at).getTime() > Date.now() - secs * 1000;
          return { rows: [{ ...structuredClone(row), within }], rowCount: 1 };
        }
        if (text.includes("FROM commonswarm_oauth.provider_artifacts WHERE model='Grant' AND artifact_id_hash=$1")) {
          const row = getArtifacts().get(`Grant:${values[0]}`);
          return { rows: row ? [structuredClone(row)] : [], rowCount: row ? 1 : 0 };
        }
        if (text.includes("FROM commonswarm_oauth.provider_artifacts WHERE model=$1 AND artifact_id_hash=$2")) {
          const row = getArtifacts().get(`${values[0]}:${values[1]}`);
          return { rows: row ? [structuredClone(row)] : [], rowCount: row ? 1 : 0 };
        }
        if (text.startsWith("UPDATE commonswarm_oauth.provider_artifacts SET payload=payload || jsonb_build_object")) {
          if (failReplayUpdate && failReplayUpdate()) {
            return { rows: [], rowCount: 0 };
          }
          const { artifacts } = ensureWritable();
          const key = `${values[0]}:${values[1]}`;
          const row = artifacts.get(key);
          if (!row || row.consumed_at === null || Object.hasOwn(row.payload, values[2])) {
            return { rows: [], rowCount: 0 };
          }
          row.payload = { ...row.payload, [values[2]]: JSON.parse(values[3]) };
          row.updated_at = new Date();
          return { rows: [], rowCount: 1 };
        }
        if (text.startsWith("UPDATE commonswarm_oauth.provider_artifacts AS artifact SET consumed_at=clock_timestamp()")) {
          const { artifacts, tombstones } = ensureWritable();
          const key = `${values[0]}:${values[1]}`;
          const row = artifacts.get(key);
          if (!row || row.consumed_at !== null) return { rows: [], rowCount: 0 };
          if (row.expires_at !== null && new Date(row.expires_at).getTime() <= Date.now()) return { rows: [], rowCount: 0 };
          if (row.grant_id && tombstones.has(row.grant_id)) return { rows: [], rowCount: 0 };
          row.consumed_at = new Date();
          row.updated_at = row.consumed_at;
          return { rows: [{ grant_id: row.grant_id }], rowCount: 1 };
        }
        if (text.startsWith("UPDATE commonswarm_oauth.provider_artifacts SET payload=$2::jsonb,expires_at=$3")) {
          const { artifacts } = ensureWritable();
          const row = artifacts.get(`Grant:${values[0]}`);
          if (!row || row.consumed_at !== null) return { rows: [], rowCount: 0 };
          row.payload = JSON.parse(values[1]);
          row.expires_at = values[2];
          return { rows: [], rowCount: 1 };
        }
        if (text.startsWith("UPDATE commonswarm_oauth.provider_artifacts SET payload=$3::jsonb,expires_at=$4")) {
          const { artifacts } = ensureWritable();
          const row = artifacts.get(`${values[0]}:${values[1]}`);
          if (!row || row.consumed_at !== null) return { rows: [], rowCount: 0 };
          row.payload = JSON.parse(values[2]);
          row.expires_at = values[3];
          return { rows: [], rowCount: 1 };
        }
        if (text.startsWith("INSERT INTO commonswarm_oauth.provider_artifacts")) {
          if (values[0] === "RefreshToken" && onUpsertRefreshToken) {
            await onUpsertRefreshToken({ hash: values[1], payload: JSON.parse(values[2]) });
          }
          const { artifacts } = ensureWritable();
          const key = `${values[0]}:${values[1]}`;
          const prev = artifacts.get(key);
          artifacts.set(key, {
            model: values[0],
            artifact_id_hash: values[1],
            payload: JSON.parse(values[2]),
            grant_id: values[3],
            uid: values[4],
            user_code_hash: values[5],
            expires_at: values[6],
            consumed_at: prev ? prev.consumed_at : null,
            created_at: prev ? prev.created_at : new Date(),
            updated_at: new Date(),
          });
          return { rows: [], rowCount: 1 };
        }
        throw new Error(`Unhandled mock SQL: ${text}`);
      },
    };
    return client;
  }

  return {
    async connect() {
      await checkoutSlot();
      return makeClient();
    },
    async query(sql, values) {
      await checkoutSlot();
      const c = makeClient();
      try { return await c.query(sql, values); }
      finally { c.release(); }
    },
    seedHostedGrantAndRefreshToken({ refreshToken, familyId = providerGrantId, grantId = hostedGrantId, owner = ownerUserId, client = clientId }) {
      committedBindings.set(familyId, {
        provider_grant_id: familyId,
        resource: RESOURCE,
        grant_class: "hosted_mcp",
        owner_user_id: owner,
        client_id: client,
        connection_id: grantId,
        hosted_grant_id: grantId,
      });
      committedArtifacts.set(`Grant:${sha256b64url(familyId)}`, {
        model: "Grant",
        artifact_id_hash: sha256b64url(familyId),
        payload: {
          jti: familyId,
          kind: "Grant",
          accountId: owner,
          clientId: client,
          openid: { scope: "openid offline_access" },
          resources: { [RESOURCE]: "mcp" },
        },
        grant_id: null,
        uid: null,
        user_code_hash: null,
        expires_at: null,
        consumed_at: null,
        created_at: new Date(),
        updated_at: new Date(),
      });
      committedArtifacts.set(`RefreshToken:${sha256b64url(refreshToken)}`, {
        model: "RefreshToken",
        artifact_id_hash: sha256b64url(refreshToken),
        payload: {
          kind: "RefreshToken",
          accountId: owner,
          clientId: client,
          grantId: familyId,
          gty: "authorization_code",
          scope: "openid offline_access mcp",
          resource: RESOURCE,
          expiresWithSession: false,
          iat: Math.floor(Date.now() / 1000),
          iiat: Math.floor(Date.now() / 1000),
        },
        grant_id: familyId,
        uid: null,
        user_code_hash: null,
        expires_at: null,
        consumed_at: null,
        created_at: new Date(),
        updated_at: new Date(),
      });
    },
    getArtifact(model, id) { return committedArtifacts.get(`${model}:${sha256b64url(id)}`); },
    tombstoned(familyId = providerGrantId) { return committedTombstones.has(familyId); },
    stats() { return { commitCount, rollbackCount, artifactCount: committedArtifacts.size, tombstones: committedTombstones.size, activeConnections, maxObservedConnections }; },
  };
}

async function makeTestProvider(pool, clientId, providerGrantId, { registrationStore, wrapAdapter, beforeConsume, allowedClients, providerGrantActive, wrapAdminHttp = false } = {}) {
  const { privateKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...await exportJWK(privateKey), alg: "ES256", use: "sig", kid: "test-f02-key" };
  const baseAdapter = createPostgresAdapter(pool, beforeConsume ? { beforeConsume } : undefined);
  const adapter = wrapAdapter ? wrapAdapter(baseAdapter) : baseAdapter;
  const clients = new Set(allowedClients ?? [clientId]);
  const provider = await createMcpProvider({
    adapter,
    ...(registrationStore ? { registrationStore } : {}),
    jwks: { keys: [jwk] },
    providerGrantResource: async (id) => id === providerGrantId || clients.size > 1 ? RESOURCE : undefined,
    providerGrantActive: providerGrantActive ?? (async (id) => !pool.tombstoned(id)),
    fetch: async (url) => clients.has(String(url))
      ? Response.json({
        application_type: "web",
        client_id: String(url),
        client_name: "F-02 Test Client",
        grant_types: ["authorization_code", "refresh_token"],
        id_token_signed_response_alg: "ES256",
        redirect_uris: ["https://client.example/oauth/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      })
      : new Response("not found", { status: 404 }),
  });
  const baseCallback = provider.callback();
  const callback = wrapAdminHttp
    ? createAdminHttpHandler({ handler: baseCallback, runtimePool: pool, issuerPool: null })
    : baseCallback;
  async function postToken(params) {
    const raw = new URLSearchParams(params).toString();
    const req = Readable.from([Buffer.from(raw, "utf8")]);
    req.method = "POST";
    req.url = "/token";
    req.headers = {
      host: new URL(ISSUER).host,
      "x-forwarded-proto": "https",
      "content-type": "application/x-www-form-urlencoded",
      "content-length": String(Buffer.byteLength(raw)),
    };
    req.socket = { encrypted: true };
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: {},
      body: "",
      writable: true,
      headersSent: false,
      destroyed: false,
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      getHeader(k) { return this.headers[k.toLowerCase()]; },
      removeHeader(k) { delete this.headers[k.toLowerCase()]; },
      writeHead(status, headers = {}) {
        this.statusCode = status;
        for (const [k, v] of Object.entries(headers)) this.setHeader(k, v);
      },
      write(chunk) { this.body += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk); return true; },
      end(chunk = "") {
        if (chunk) this.write(chunk);
        this.headersSent = true;
        this.emit("finish");
      },
    });
    await callback(req, res);
    return { status: res.statusCode, body: res.body ? JSON.parse(res.body) : {} };
  }
  return { provider, postToken };
}

test("F-02: concurrent identical hosted refresh during consume->upsert->remember window waits on family lock and returns the same 200 without killing family", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-concurrent.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  let reachedUpsert;
  const atUpsert = new Promise((resolve) => { reachedUpsert = resolve; });
  let releaseUpsert;
  const upsertGate = new Promise((resolve) => { releaseUpsert = resolve; });
  let gateArmed = true;

  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
    onUpsertRefreshToken: async () => {
      if (!gateArmed) return;
      gateArmed = false;
      reachedUpsert();
      await upsertGate;
    },
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });
  let markUsedCalls = 0;
  const registrationStore = {
    async find() { return undefined; },
    async upsert() {},
    async destroy() {},
    async markUsed(id) {
      markUsedCalls += 1;
      // Acquire the exact same registered_clients FOR UPDATE lock on a separate pool connection;
      // this would deadlock if the hosted refresh transaction had not already committed.
      const c = await pool.connect();
      try {
        await c.query("BEGIN");
        await c.query("SELECT client_id FROM commonswarm_oauth.registered_clients WHERE client_id=$1 FOR UPDATE", [id]);
        await c.query("COMMIT");
      } finally { c.release(); }
    },
  };
  const { postToken } = await makeTestProvider(pool, clientId, providerGrantId, { registrationStore });

  const params = {
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: rt1,
    resource: RESOURCE,
  };

  // Start R1; hold it AFTER consume(rt1) and inside upsert(rt2), BEFORE commit & rememberHostedRotation.
  const r1Promise = postToken(params);
  await Promise.race([
    atUpsert,
    r1Promise.then((res) => { throw new Error(`R1 finished before upsert: ${JSON.stringify(res)}`); }),
  ]);

  // Send R2 with identical rt1 while R1 is mid-rotation (previously triggered reuse detection -> family kill).
  let r2Settled = false;
  const r2Promise = postToken(params).then((res) => {
    r2Settled = true;
    return res;
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(r2Settled, false, "R2 must block on R1's family FOR UPDATE lock instead of seeing half-rotated state");

  releaseUpsert();
  const [r1, r2] = await Promise.all([r1Promise, r2Promise]);
  assert.equal(r1.status, 200, JSON.stringify(r1.body));
  assert.equal(r2.status, 200, JSON.stringify(r2.body));
  assert.equal(r2.body.refresh_token, r1.body.refresh_token, "R2 must receive the exact sealed successor from R1");
  assert.equal(r2.body.access_token, r1.body.access_token);
  assert.equal(pool.tombstoned(), false, "concurrent identical retry must never tombstone the live grant family");
  assert.equal(markUsedCalls, 1, "registrationStore.markUsed ran cleanly after rotation commit without deadlock");

  const storedRt1 = pool.getArtifact("RefreshToken", rt1);
  assert.ok(storedRt1?.consumed_at, "rt1 is consumed");
  assert.ok(Object.hasOwn(storedRt1.payload, ROTATION_REPLAY_FIELD), "sealed replay committed atomically with consumption");

  // Positive control: successor rt2 rotates cleanly to rt3; subsequent replay of rt1 now triggers genuine reuse revocation.
  const r3 = await postToken({ ...params, refresh_token: r1.body.refresh_token });
  assert.equal(r3.status, 200, JSON.stringify(r3.body));
  assert.notEqual(r3.body.refresh_token, r1.body.refresh_token);

  const staleReuse = await postToken(params);
  assert.equal(staleReuse.status, 400);
  assert.equal(staleReuse.body.error, "invalid_grant");
  assert.equal(pool.tombstoned(), true, "reuse after successor is used must still tombstone the family");
  const afterTombstone = await postToken({ ...params, refresh_token: r3.body.refresh_token });
  assert.equal(afterTombstone.status, 400);
});

test("F-02: mid-rotation error between consume(rt1) and upsert(rt2) rolls back consumption so rt1 is not permanently lost", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-crash.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  let failFirstUpsert = true;
  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
    onUpsertRefreshToken: async () => {
      if (failFirstUpsert) {
        failFirstUpsert = false;
        throw new Error("simulated DB failure after consume(rt1)");
      }
    },
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });
  let markUsedCalls = 0;
  const registrationStore = {
    async find() { return undefined; },
    async upsert() {},
    async destroy() {},
    async markUsed(id) {
      markUsedCalls += 1;
      // Acquire the exact same registered_clients FOR UPDATE lock on a separate pool connection;
      // this would deadlock if the hosted refresh transaction had not already committed.
      const c = await pool.connect();
      try {
        await c.query("BEGIN");
        await c.query("SELECT client_id FROM commonswarm_oauth.registered_clients WHERE client_id=$1 FOR UPDATE", [id]);
        await c.query("COMMIT");
      } finally { c.release(); }
    },
  };
  const { postToken } = await makeTestProvider(pool, clientId, providerGrantId, { registrationStore });

  const params = {
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: rt1,
    resource: RESOURCE,
  };

  const failed = await postToken(params);
  assert.notEqual(failed.status, 200, "failed rotation must not return 200");
  assert.equal(pool.tombstoned(), false, "failed rotation must not tombstone family");
  assert.equal(pool.getArtifact("RefreshToken", rt1)?.consumed_at, null, "consume(rt1) must roll back when successor upsert fails");
  assert.ok(pool.stats().rollbackCount >= 1, "hosted rotation transaction rolled back");

  // Retry succeeds because rt1 was not lost.
  const recovered = await postToken(params);
  assert.equal(recovered.status, 200, JSON.stringify(recovered.body));
  assert.ok(recovered.body.refresh_token && recovered.body.refresh_token !== rt1);

  // Changed scope fingerprint must never receive the sealed replay.
  const changedScope = await postToken({ ...params, scope: "openid" });
  assert.equal(changedScope.status, 400);
  assert.equal(changedScope.body.refresh_token, undefined);
});

test("F-02: JSON consent failure reports inactive:false after activate_hosted_mcp_grant succeeded, and inactive:true when activation did not complete", async () => {
  const USER = "10000000-0000-4000-8000-000000000001";
  const W1 = "20000000-0000-4000-8000-000000000001";
  const GRANT = "30000000-0000-4000-8000-000000000001";
  const evidence = verifiedSignIn({ userId: USER });

  async function runCase({ failBeforeActivate }) {
    const completed = [];
    const progress = {
      async isComplete(_interaction, step) { return completed.some((s) => s.commandId === step.commandId); },
      async start() {},
      async complete(_interaction, step) { completed.push({ ...step, complete: true }); },
      async fail() {},
      async list() { return completed; },
    };
    const consentOrchestrator = createConsentOrchestrator({
      progress,
      command: async (body) => {
        if (failBeforeActivate && body.command.kind === "consent_hosted_mcp_workspace") {
          return { status: 409, body: { ok: false } };
        }
        return { status: 200, body: { ok: true } };
      },
    });
    const handler = createInteractionHandler({
      provider: {
        interactionDetails: async () => ({
          uid: "interaction-f02",
          params: {
            client_id: "https://client.example/oauth.json",
            redirect_uri: "https://client.example/callback",
            resource: RESOURCE,
            scope: "openid mcp",
            code_challenge: "a".repeat(43),
            state: "oauth-state",
          },
          prompt: { name: "consent", details: {} },
          session: { accountId: USER },
        }),
        Grant: Object.assign(
          class FakeGrant {
            addOIDCScope() {}
            addResourceScope() {}
            async save() { return "provider-grant-f02"; }
          },
          {
            adapter: {
              promoteHostedGrant: async () => {
                throw new Error("simulated promoteHostedGrant failure after activate");
              },
            },
            find: async () => undefined,
          },
        ),
        Client: { find: async () => ({ clientName: "F-02 App", redirectUris: ["https://client.example/callback"] }) },
      },
      store: {
        pool: evidence.pool,
        requireSession: async () => ({ ...evidence.browserSession }),
        bindInteraction: async () => ({
          user_id: USER,
          client_id: "https://client.example/oauth.json",
          selected_workspace_ids: [W1],
          provider_grant_id: null,
          commonswarm_grant_id: GRANT,
        }),
        consumeConsent: async () => ({
          client_id: "https://client.example/oauth.json",
          selected_workspace_ids: [W1],
          provider_grant_id: null,
          commonswarm_grant_id: GRANT,
        }),
        bindProviderGrant: async (_uid, providerGrantId, grantId) => ({
          provider_grant_id: providerGrantId,
          commonswarm_grant_id: grantId,
        }),
        issueConsentToken: async () => ({ token: "csrf-next", selectionVersion: 1 }),
      },
      gotrue: {},
      consentOrchestrator,
      workspaceReader: async () => [{ id: W1, name: "Workspace One" }],
      allowedOrigins: new Set([ISSUER]),
      callbackUrl: `${ISSUER}/oauth/callback/gotrue`,
    });

    const req = Readable.from([Buffer.from(JSON.stringify({
      csrf_token: "csrf-token-long-enough",
      selection_version: 0,
      home_workspace_id: W1,
    }))]);
    req.method = "POST";
    req.headers = {
      cookie: "__Host-cswarm-oauth=browser-session-long-enough",
      "content-type": "application/json",
      origin: ISSUER,
      "x-cswarm-csrf": "csrf-token-long-enough",
    };
    const res = {
      headers: {},
      status: 0,
      body: "",
      setHeader(name, value) { this.headers[name] = value; },
      writeHead(status, headers = {}) { this.status = status; Object.assign(this.headers, headers); },
      end(body = "") { this.body += body; },
    };
    await handler(req, res, new URL(`${ISSUER}/interaction/interaction-f02/consent`));
    return { status: res.status, body: JSON.parse(res.body) };
  }

  const postActivation = await runCase({ failBeforeActivate: false });
  assert.equal(postActivation.status, 502, JSON.stringify(postActivation.body));
  assert.equal(postActivation.body.error, "consent_incomplete");
  assert.equal(postActivation.body.inactive, false, "must not claim inactive:true when activate_hosted_mcp_grant succeeded");
  assert.ok(postActivation.body.succeeded.some((s) => s.kind === "activate"));

  const preActivation = await runCase({ failBeforeActivate: true });
  assert.equal(preActivation.status, 502, JSON.stringify(preActivation.body));
  assert.equal(preActivation.body.error, "consent_incomplete");
  assert.equal(preActivation.body.inactive, true, "control: pre-activation failure remains inactive:true");
});

test("F-02 security review witness: second identical request paused AFTER initial replay miss still replays under the lookup lock without killing family; changed-scope request paused after miss still triggers reuse fence", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-post-miss.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });

  let probeCount = 0;
  let r2Missed;
  const atR2Miss = new Promise((resolve) => { r2Missed = resolve; });
  let releaseR2;
  const r2Gate = new Promise((resolve) => { releaseR2 = resolve; });
  let r3Missed;
  const atR3Miss = new Promise((resolve) => { r3Missed = resolve; });
  let releaseR3;
  const r3Gate = new Promise((resolve) => { releaseR3 = resolve; });

  const { provider, postToken } = await makeTestProvider(pool, clientId, providerGrantId, {
    wrapAdapter: (base) => (model) => {
      const inner = base(model);
      if (model !== "RefreshToken") return inner;
      return {
        ...inner,
        async replayHostedRotation(arg) {
          const result = await inner.replayHostedRotation(arg);
          probeCount += 1;
          if (probeCount === 1) {
            // R2: probed while rt1 is still unconsumed (miss!), now pause BEFORE provider RefreshToken.find(rt1).
            assert.equal(result, undefined, "R2 must genuinely miss initial replay probe while rt1 is unconsumed");
            r2Missed();
            await r2Gate;
          } else if (probeCount === 2) {
            // R3 (changed scope): also misses while rt1 is still unconsumed, paused BEFORE RefreshToken.find(rt1).
            assert.equal(result, undefined, "R3 must genuinely miss initial replay probe while rt1 is unconsumed");
            r3Missed();
            await r3Gate;
          }
          return result;
        },
      };
    },
  });

  const replayedEvents = [];
  provider.on("grant.replayed", (ctx) => { replayedEvents.push(ctx.state.replayedClientId); });

  const params = {
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: rt1,
    resource: RESOURCE,
  };

  // Start R2 (identical) and R3 (changed scope) so BOTH miss initial replayHostedRotation while rt1 is unconsumed.
  const r2Promise = postToken(params);
  await atR2Miss;
  const r3Promise = postToken({ ...params, scope: "openid" });
  await atR3Miss;

  // Now R1 arrives, rotates rt1 -> rt2, seals replay, and commits while R2 and R3 are paused post-miss!
  const r1 = await postToken(params);
  assert.equal(r1.status, 200, JSON.stringify(r1.body));
  assert.ok(r1.body.refresh_token && r1.body.refresh_token !== rt1);

  // Resume identical R2 into oidc-provider RefreshToken.find(rt1): must classify replay under the lookup lock!
  releaseR2();
  const r2 = await r2Promise;
  assert.equal(r2.status, 200, JSON.stringify(r2.body));
  assert.equal(r2.body.refresh_token, r1.body.refresh_token, "post-miss identical retry must return the exact sealed successor");
  assert.equal(r2.body.access_token, r1.body.access_token);
  assert.deepEqual(replayedEvents, [clientId], "grant.replayed emitted for lookup-lock replay");
  assert.equal(pool.tombstoned(), false, "post-miss identical retry must NEVER tombstone the live family");

  // Negative control: resume changed-scope R3 into RefreshToken.find(rt1) -> fingerprint mismatch under the same lock
  // must fall through to oidc-provider reuse detection and tombstone the family!
  releaseR3();
  const r3 = await r3Promise;
  assert.equal(r3.status, 400, JSON.stringify(r3.body));
  assert.equal(r3.body.error, "invalid_grant");
  assert.equal(r3.body.refresh_token, undefined);
  assert.equal(pool.tombstoned(), true, "changed-scope post-miss retry must still trigger reuse revocation");
});

test("F-02 security review witness: commitHostedRefreshRotation aborts instead of committing if rememberHostedRotation returns false while replay is enabled", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-remember-false.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  let denyFirstReplayWrite = true;
  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
    failReplayUpdate: () => {
      if (denyFirstReplayWrite) {
        denyFirstReplayWrite = false;
        return true;
      }
      return false;
    },
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });
  const { postToken } = await makeTestProvider(pool, clientId, providerGrantId);

  const params = {
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: rt1,
    resource: RESOURCE,
  };

  const rollbacksBefore = pool.stats().rollbackCount;
  const failed = await postToken(params);
  assert.notEqual(failed.status, 200, "rotation must fail instead of committing when rememberHostedRotation returns false");
  assert.ok(pool.stats().rollbackCount > rollbacksBefore, "held rotation transaction must roll back");
  assert.equal(pool.getArtifact("RefreshToken", rt1)?.consumed_at, null, "rt1 consumption must be rolled back");
  assert.equal(pool.tombstoned(), false);

  // Subsequent healthy attempt succeeds cleanly and seals replay.
  const ok = await postToken(params);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(Object.hasOwn(pool.getArtifact("RefreshToken", rt1).payload, ROTATION_REPLAY_FIELD));
});

test("F-02 security review witness: both requests pass lookup before winner consumes -> identical CAS loser replays 200 under family lock; changed-scope CAS loser refuses 400", async () => {
  // 1. Identical requests R1 and R2 both complete RefreshToken.find(rt1) while unconsumed and meet at beforeConsume.
  {
    const ownerUserId = randomUUID();
    const hostedGrantId = randomUUID();
    const providerGrantId = `pg_${randomUUID()}`;
    const clientId = "https://f02-cas-replay.example/oauth.json";
    const rt1 = `rt1_${randomUUID()}`;

    const pool = createMockHostedPgPool({ ownerUserId, clientId, hostedGrantId, providerGrantId });
    pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });

    const entered = [];
    let releaseFirst;
    const firstGate = new Promise((resolve) => { releaseFirst = resolve; });
    let releaseSecond;
    const secondGate = new Promise((resolve) => { releaseSecond = resolve; });
    let bothAtConsume;
    const ready = new Promise((resolve) => { bothAtConsume = resolve; });

    const { provider, postToken } = await makeTestProvider(pool, clientId, providerGrantId, {
      beforeConsume: async ({ model, processId }) => {
        if (model !== "RefreshToken") return;
        const order = entered.push(processId);
        if (order === 2) bothAtConsume();
        await (order === 1 ? firstGate : secondGate);
      },
    });
    const replayedEvents = [];
    provider.on("grant.replayed", (ctx) => { replayedEvents.push(ctx.state.replayedClientId); });

    const params = { client_id: clientId, grant_type: "refresh_token", refresh_token: rt1, resource: RESOURCE };
    const r1Promise = postToken(params);
    const r2Promise = postToken(params);
    await ready;
    assert.equal(new Set(entered).size, 2, "both requests passed lookup and reached consume on separate connections");

    // Let R1 win consume, upsert rt2, seal replay, and commit FIRST while R2 is still parked post-lookup at consume.
    releaseFirst();
    const r1 = await r1Promise;
    assert.equal(r1.status, 200, JSON.stringify(r1.body));

    // Now release CAS loser R2 into consume: must classify committed replay under family lock and return the exact 200.
    releaseSecond();
    const r2 = await r2Promise;
    assert.equal(r2.status, 200, JSON.stringify(r2.body));
    assert.equal(r2.body.refresh_token, r1.body.refresh_token, "identical CAS loser must receive the exact sealed successor");
    assert.equal(r2.body.access_token, r1.body.access_token);
    assert.deepEqual(replayedEvents, [clientId]);
    assert.equal(pool.tombstoned(), false);
  }

  // 2. Negative control: changed-scope request R3 passes lookup alongside R1 before R1 consumes -> CAS loser must still refuse 400!
  {
    const ownerUserId = randomUUID();
    const hostedGrantId = randomUUID();
    const providerGrantId = `pg_${randomUUID()}`;
    const clientId = "https://f02-cas-mismatch.example/oauth.json";
    const rt1 = `rt1_${randomUUID()}`;

    const pool = createMockHostedPgPool({ ownerUserId, clientId, hostedGrantId, providerGrantId });
    pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });

    let entered = 0;
    let firstAtConsume;
    const firstReady = new Promise((resolve) => { firstAtConsume = resolve; });
    let bothAtConsume;
    const ready = new Promise((resolve) => { bothAtConsume = resolve; });
    let releaseWinner;
    const winnerGate = new Promise((resolve) => { releaseWinner = resolve; });
    let releaseLoser;
    const loserGate = new Promise((resolve) => { releaseLoser = resolve; });

    const { postToken } = await makeTestProvider(pool, clientId, providerGrantId, {
      beforeConsume: async ({ model }) => {
        if (model !== "RefreshToken") return;
        entered += 1;
        const mine = entered;
        if (mine === 1) firstAtConsume();
        if (mine === 2) bothAtConsume();
        await (mine === 1 ? winnerGate : loserGate);
      },
    });

    const params = { client_id: clientId, grant_type: "refresh_token", refresh_token: rt1, resource: RESOURCE };
    const r1Promise = postToken(params);
    await firstReady;
    const r3Promise = postToken({ ...params, scope: "openid" });
    await ready;

    releaseWinner();
    const r1 = await r1Promise;
    assert.equal(r1.status, 200, JSON.stringify(r1.body));

    releaseLoser();
    const r3 = await r3Promise;
    assert.equal(r3.status, 400, JSON.stringify(r3.body));
    assert.equal(r3.body.error, "invalid_grant");
    assert.equal(r3.body.refresh_token, undefined);
    assert.equal(pool.tombstoned(), false, "CAS loser refusal preserves the winning family");
  }
});

test("F-02 pool-reentry witness: hosted refresh completes on a 1-connection pool and at full pool capacity with concurrent independent families (zero self-deadlock)", async () => {
  // 1. Strict 1-connection pool (maxConnections: 1) WITH a pool-using providerGrantActive fallback.
  //    Previously self-deadlocked in upsert -> requireBoundContext and extraTokenClaims -> providerGrantActive!
  {
    const ownerUserId = randomUUID();
    const hostedGrantId = randomUUID();
    const providerGrantId = `pg_${randomUUID()}`;
    const clientId = "https://f02-one-conn.example/oauth.json";
    const rt1 = `rt1_${randomUUID()}`;

    const pool = createMockHostedPgPool({
      ownerUserId,
      clientId,
      hostedGrantId,
      providerGrantId,
      maxConnections: 1,
    });
    pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });

    let fallbackPoolCalls = 0;
    const { postToken } = await makeTestProvider(pool, clientId, providerGrantId, {
      // If extraTokenClaims ever hit providerGrantActive on the pool while consume held the 1 connection,
      // this pool.query() would block forever on maxConnections: 1!
      providerGrantActive: async (id) => {
        fallbackPoolCalls += 1;
        await pool.query("SELECT 1 FROM commonswarm_oauth.refresh_family_tombstones WHERE grant_id=$1", [id]);
        return !pool.tombstoned(id);
      },
    });

    const params = { client_id: clientId, grant_type: "refresh_token", refresh_token: rt1, resource: RESOURCE };
    const res = await Promise.race([
      postToken(params),
      new Promise((_, reject) => setTimeout(() => reject(new Error("1-connection pool self-deadlock")), 2000)),
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.ok(res.body.refresh_token && res.body.refresh_token !== rt1);
    assert.equal(fallbackPoolCalls, 0, "extraTokenClaims must check grant liveness on held client without touching pool");
    assert.equal(pool.stats().maxObservedConnections, 1);
    assert.equal(pool.stats().activeConnections, 0, "client released after commit");
    assert.ok(Object.hasOwn(pool.getArtifact("RefreshToken", rt1).payload, ROTATION_REPLAY_FIELD));
  }

  // 2. N concurrent independent-family rotations occupying 100% of a size-N pool (maxConnections: 2).
  {
    const ownerA = randomUUID(), grantA = randomUUID(), famA = `pg_a_${randomUUID()}`;
    const ownerB = randomUUID(), grantB = randomUUID(), famB = `pg_b_${randomUUID()}`;
    const clientA = "https://f02-cap-a.example/oauth.json";
    const clientB = "https://f02-cap-b.example/oauth.json";
    const rtA = `rtA_${randomUUID()}`;
    const rtB = `rtB_${randomUUID()}`;

    let atUpsertCount = 0;
    let bothAtUpsert;
    const bothReady = new Promise((resolve) => { bothAtUpsert = resolve; });
    let releaseBoth;
    const gate = new Promise((resolve) => { releaseBoth = resolve; });

    const pool = createMockHostedPgPool({
      ownerUserId: ownerA,
      clientId: clientA,
      hostedGrantId: grantA,
      providerGrantId: famA,
      maxConnections: 2,
      onUpsertRefreshToken: async () => {
        atUpsertCount += 1;
        if (atUpsertCount === 2) bothAtUpsert();
        await gate;
      },
    });
    pool.seedHostedGrantAndRefreshToken({ refreshToken: rtA, familyId: famA, grantId: grantA, owner: ownerA, client: clientA });
    pool.seedHostedGrantAndRefreshToken({ refreshToken: rtB, familyId: famB, grantId: grantB, owner: ownerB, client: clientB });

    const { postToken } = await makeTestProvider(pool, clientA, famA, {
      allowedClients: [clientA, clientB],
      providerGrantActive: async (id) => {
        await pool.query("SELECT 1 FROM commonswarm_oauth.refresh_family_tombstones WHERE grant_id=$1", [id]);
        return !pool.tombstoned(id);
      },
    });

    const pA = postToken({ client_id: clientA, grant_type: "refresh_token", refresh_token: rtA, resource: RESOURCE });
    const pB = postToken({ client_id: clientB, grant_type: "refresh_token", refresh_token: rtB, resource: RESOURCE });
    await Promise.race([
      bothReady,
      new Promise((_, reject) => setTimeout(() => reject(new Error("concurrent rotations deadlocked before upsert")), 2000)),
    ]);
    assert.equal(pool.stats().activeConnections, 2, "pool is 100% occupied by both held rotation transactions");

    releaseBoth();
    const [resA, resB] = await Promise.race([
      Promise.all([pA, pB]),
      new Promise((_, reject) => setTimeout(() => reject(new Error("pool-capacity concurrent rotations deadlocked")), 2000)),
    ]);
    assert.equal(resA.status, 200, JSON.stringify(resA.body));
    assert.equal(resB.status, 200, JSON.stringify(resB.body));
    assert.equal(pool.stats().activeConnections, 0);
  }
});

test("F-02 atomicity decoupling witness: non-replay-eligible hosted refresh still rotates atomically without sealing replay", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-nonreplay.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  let failFirstUpsert = true;
  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
    maxConnections: 1,
    onUpsertRefreshToken: async () => {
      if (failFirstUpsert) {
        failFirstUpsert = false;
        throw new Error("simulated failure during non-replay-eligible hosted refresh");
      }
    },
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });
  const { postToken } = await makeTestProvider(pool, clientId, providerGrantId);

  // Extra unsupported parameter (`extra=1`) disqualifies replayShape (`eligible === false`),
  // yet oidc-provider accepts the refresh — atomicity must still hold!
  const params = { client_id: clientId, grant_type: "refresh_token", refresh_token: rt1, resource: RESOURCE, extra: "1" };
  const failed = await postToken(params);
  assert.notEqual(failed.status, 200);
  assert.equal(pool.getArtifact("RefreshToken", rt1)?.consumed_at, null, "non-replay-eligible rotation still rolls back consume(rt1) on upsert error");

  const ok = await postToken(params);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(ok.body.refresh_token && ok.body.refresh_token !== rt1);
  assert.equal(Object.hasOwn(pool.getArtifact("RefreshToken", rt1).payload, ROTATION_REPLAY_FIELD), false, "non-replay-eligible rotation does not write replay entry");
  assert.equal(pool.stats().activeConnections, 0);
});

test("F-02 production createAdminHttpHandler witness: concurrent identical hosted refresh returns [200, 200], 1-connection pool succeeds, and admin resource stays outside hosted tx", async () => {
  const ownerUserId = randomUUID();
  const hostedGrantId = randomUUID();
  const providerGrantId = `pg_${randomUUID()}`;
  const clientId = "https://f02-admin-ingress.example/oauth.json";
  const rt1 = `rt1_${randomUUID()}`;

  const pool = createMockHostedPgPool({
    ownerUserId,
    clientId,
    hostedGrantId,
    providerGrantId,
  });
  pool.seedHostedGrantAndRefreshToken({ refreshToken: rt1 });

  let waiting = 0;
  let releaseBarrier;
  const barrier = new Promise((resolve) => { releaseBarrier = resolve; });
  let hostedTxCalls = 0;

  const { postToken } = await makeTestProvider(pool, clientId, providerGrantId, {
    wrapAdminHttp: true,
    beforeConsume: async ({ model }) => {
      if (model !== "RefreshToken") return;
      waiting += 1;
      if (waiting === 2) releaseBarrier();
      await barrier;
    },
    wrapAdapter: (base) => (model) => {
      const inner = base(model);
      if (model !== "RefreshToken") return inner;
      return {
        ...inner,
        withHostedRefreshTransaction(fn, replay) {
          hostedTxCalls += 1;
          return inner.withHostedRefreshTransaction(fn, replay);
        },
      };
    },
  });

  // 1. Concurrent identical hosted refreshes routed through createAdminHttpHandler (which attaches ADMIN_TOKEN_INGRESS on every POST /token)
  //    MUST both enter withHostedRefreshTransaction and return identical [200, 200] without tombstoning.
  const params = { client_id: clientId, grant_type: "refresh_token", refresh_token: rt1, resource: RESOURCE };
  const raced = await Promise.all([postToken(params), postToken(params)]);
  assert.equal(hostedTxCalls, 2, "both non-admin refresh requests through createAdminHttpHandler must run inside withHostedRefreshTransaction");
  assert.deepEqual(raced.map(({ status }) => status), [200, 200], JSON.stringify(raced));
  assert.equal(raced[1].body.refresh_token, raced[0].body.refresh_token);
  assert.equal(raced[1].body.access_token, raced[0].body.access_token);
  assert.equal(pool.tombstoned(), false);

  // 2. Admin resource refresh routed through createAdminHttpHandler MUST NOT enter withHostedRefreshTransaction.
  const priorCalls = hostedTxCalls;
  const adminAttempt = await postToken({
    client_id: clientId,
    grant_type: "refresh_token",
    refresh_token: raced[0].body.refresh_token,
    resource: ADMIN_RESOURCE,
  });
  assert.notEqual(adminAttempt.status, 200);
  assert.equal(hostedTxCalls, priorCalls, "admin resource refresh must never enter hosted refresh transaction scope");

  // 3. 1-connection pool routed through createAdminHttpHandler rotates both replay-eligible
  //    and non-replay-eligible (extra param) hosted refreshes without pool self-deadlock.
  {
    const onePool = createMockHostedPgPool({
      ownerUserId,
      clientId,
      hostedGrantId,
      providerGrantId,
      maxConnections: 1,
    });
    const rtSingle = `rt_single_${randomUUID()}`;
    onePool.seedHostedGrantAndRefreshToken({ refreshToken: rtSingle });
    let oneTxCalls = 0;
    const { postToken: postOne } = await makeTestProvider(onePool, clientId, providerGrantId, {
      wrapAdminHttp: true,
      wrapAdapter: (base) => (model) => {
        const inner = base(model);
        if (model !== "RefreshToken") return inner;
        return {
          ...inner,
          withHostedRefreshTransaction(fn, replay) {
            oneTxCalls += 1;
            return inner.withHostedRefreshTransaction(fn, replay);
          },
        };
      },
    });
    const rOne = await Promise.race([
      postOne({ client_id: clientId, grant_type: "refresh_token", refresh_token: rtSingle, resource: RESOURCE }),
      new Promise((_, reject) => setTimeout(() => reject(new Error("1-connection createAdminHttpHandler replay refresh deadlocked")), 2000)),
    ]);
    assert.equal(rOne.status, 200, JSON.stringify(rOne.body));
    assert.equal(oneTxCalls, 1);

    const rExtra = await Promise.race([
      postOne({ client_id: clientId, grant_type: "refresh_token", refresh_token: rOne.body.refresh_token, resource: RESOURCE, extra: "1" }),
      new Promise((_, reject) => setTimeout(() => reject(new Error("1-connection createAdminHttpHandler non-replay refresh deadlocked")), 2000)),
    ]);
    assert.equal(rExtra.status, 200, JSON.stringify(rExtra.body));
    assert.equal(oneTxCalls, 2);
    assert.equal(onePool.stats().activeConnections, 0);
  }
});
