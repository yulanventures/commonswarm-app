import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { createServer as createNetServer } from "node:net";
import { test } from "node:test";

import { createIssuerPool, createPool } from "../src/config.js";
import { InteractionStore } from "../src/interaction-store.js";
import { createLogger } from "../src/logger.js";

function pgMessage(type, payload) {
  const header = Buffer.alloc(5);
  header.write(type, 0, 1, "ascii");
  header.writeInt32BE(4 + payload.length, 1);
  return Buffer.concat([header, payload]);
}

function pgAuthOkAndReady() {
  const authOk = Buffer.alloc(4);
  authOk.writeInt32BE(0, 0);
  return Buffer.concat([
    pgMessage("R", authOk),
    pgMessage("Z", Buffer.from("I", "ascii")),
  ]);
}

function pgCommandComplete(tag, txStatus) {
  return Buffer.concat([
    pgMessage("C", Buffer.from(`${tag}\0`, "utf8")),
    pgMessage("Z", Buffer.from(txStatus, "ascii")),
  ]);
}

function pgSingleTextRow(columnName, value) {
  const colName = Buffer.from(`${columnName}\0`, "utf8");
  const colMeta = Buffer.alloc(18);
  colMeta.writeInt32BE(0, 0);
  colMeta.writeInt16BE(0, 4);
  colMeta.writeInt32BE(25, 6); // text OID
  colMeta.writeInt16BE(-1, 10);
  colMeta.writeInt32BE(-1, 12);
  colMeta.writeInt16BE(0, 16);
  const rowDescCount = Buffer.alloc(2);
  rowDescCount.writeInt16BE(1, 0);

  const valBuf = Buffer.from(value, "utf8");
  const dataRowHeader = Buffer.alloc(6);
  dataRowHeader.writeInt16BE(1, 0);
  dataRowHeader.writeInt32BE(valBuf.length, 2);

  return Buffer.concat([
    pgMessage("T", Buffer.concat([rowDescCount, colName, colMeta])),
    pgMessage("D", Buffer.concat([dataRowHeader, valBuf])),
    pgCommandComplete("SELECT 1", "I"),
  ]);
}

function pgFatal57P01(message) {
  return pgMessage(
    "E",
    Buffer.from(`SFATAL\0VFATAL\0C57P01\0M${message}\0\0`, "utf8"),
  );
}

function createFakePgClientClass(createdClients, { onQuery } = {}) {
  return class FakePgClient extends EventEmitter {
    constructor(options) {
      super();
      this.id = createdClients.length + 1;
      this._queryable = true;
      this._ending = false;
      this.connectionParameters = {
        host: options?.host,
        user: options?.user,
        password: options?.password,
        database: options?.database,
      };
      this.ended = false;
      this.statements = [];
      createdClients.push(this);
    }
    connect(cb) {
      if (cb) queueMicrotask(() => cb(null, this));
      return Promise.resolve(this);
    }
    query(sql, values, cb) {
      const callback = typeof values === "function" ? values : cb;
      this.statements.push(sql);
      const custom = onQuery?.(this, sql, values);
      const result = custom ?? { rows: [{ client_id: this.id, sql }], rowCount: 1 };
      if (callback) queueMicrotask(() => callback(null, result));
      return Promise.resolve(result);
    }
    end(cb) {
      this.ended = true;
      this._ending = true;
      this._queryable = false;
      if (cb) queueMicrotask(() => cb(null));
      return Promise.resolve();
    }
  };
}

test("createPool and createIssuerPool handle idle pg.Pool errors without crashing or leaking connectionParameters", async (t) => {
  const lines = [];
  const logger = createLogger((line) => lines.push(line));
  const secretRuntimePassword = "synthetic-runtime-db-password-never-log";
  const secretIssuerPassword = "synthetic-issuer-db-password-never-log";
  const config = {
    database: {
      host: "127.0.0.1",
      port: 5432,
      database: "postgres",
      user: "oauth_runtime",
      password: secretRuntimePassword,
      application_name: "commonswarm-mcp-auth",
      max: 2,
    },
    adminIssuer: {
      user: "oauth_admin_issuer",
      password: secretIssuerPassword,
    },
  };

  const runtimePool = createPool(config, { logger, poolName: "runtime" });
  const issuerPool = createIssuerPool(config, { logger, poolName: "admin_issuer" });
  t.after(async () => {
    await issuerPool?.end();
    await runtimePool.end();
  });

  assert.equal(runtimePool.listenerCount("error"), 1);
  assert.equal(runtimePool.listenerCount("connect"), 1);
  assert.ok(issuerPool);
  assert.equal(issuerPool.listenerCount("error"), 1);
  assert.equal(issuerPool.listenerCount("connect"), 1);

  const pgRestartError = Object.assign(new Error(`terminating connection due to administrator command (${secretRuntimePassword})`), {
    name: "error",
    code: "57P01",
    client: { connectionParameters: { user: "oauth_runtime", password: secretRuntimePassword } },
  });
  const fakeIdleClient = { connectionParameters: { user: "oauth_runtime", password: secretRuntimePassword } };
  runtimePool.emit("error", pgRestartError, fakeIdleClient);

  const issuerDisconnectError = Object.assign(new Error(`socket hang up (${secretIssuerPassword})`), {
    name: "Error",
    code: "ECONNRESET",
    client: { connectionParameters: { user: "oauth_admin_issuer", password: secretIssuerPassword } },
  });
  issuerPool.emit("error", issuerDisconnectError, { connectionParameters: { password: secretIssuerPassword } });

  assert.equal(lines.length, 2);
  assert.deepEqual(JSON.parse(lines[0]), {
    event: "db_pool_error",
    pool: "runtime",
    error_name: "error",
    error_code: "57P01",
  });
  assert.deepEqual(JSON.parse(lines[1]), {
    event: "db_pool_error",
    pool: "admin_issuer",
    error_name: "Error",
    error_code: "ECONNRESET",
  });

  const combinedLogs = lines.join("\n");
  assert.equal(combinedLogs.includes(secretRuntimePassword), false);
  assert.equal(combinedLogs.includes(secretIssuerPassword), false);
  assert.equal(combinedLogs.includes("connectionParameters"), false);
  assert.equal(combinedLogs.includes("administrator command"), false);

  assert.equal(createIssuerPool({ database: config.database }, { logger }), null);

  // Non-identifier error codes and pool names fall back safely without leaking raw text.
  const oddLines = [];
  const oddLogger = createLogger((line) => oddLines.push(line));
  const oddPool = createPool(config, { logger: oddLogger, poolName: "bad pool name!" });
  t.after(() => oddPool.end());
  oddPool.emit("error", { name: "bad name!", code: "secret=value" });
  assert.deepEqual(JSON.parse(oddLines[0]), {
    event: "db_pool_error",
    pool: "unknown",
    error_name: "Error",
    error_code: null,
  });
});

test("killing an idle pg.Pool client via pg-pool idleListener keeps the process alive, logs once, and reconnects on next query", async (t) => {
  for (const kind of ["runtime", "admin_issuer"]) {
    await t.test(kind, async (t) => {
      const lines = [];
      const logger = createLogger((line) => lines.push(line));
      const secretPassword = `synthetic-${kind}-pg-password-never-log`;
      const createdClients = [];
      const FakePgClient = createFakePgClientClass(createdClients);

      const config = {
        database: {
          host: "127.0.0.1",
          port: 5432,
          database: "postgres",
          user: "oauth_runtime",
          password: secretPassword,
          Client: FakePgClient,
          max: 2,
          idleTimeoutMillis: 60_000,
        },
        ...(kind === "admin_issuer"
          ? { adminIssuer: { user: "oauth_admin_issuer", password: secretPassword } }
          : {}),
      };

      const pool = kind === "admin_issuer"
        ? createIssuerPool(config, { logger, poolName: "admin_issuer" })
        : createPool(config, { logger, poolName: "runtime" });
      assert.ok(pool);
      t.after(() => pool.end());

      // 1. Run a query so pg-pool opens client #1 and returns it to the idle list with real idleListener.
      const first = await pool.query("SELECT 1");
      assert.equal(first.rows[0].client_id, 1);
      assert.equal(createdClients.length, 1);
      assert.equal(pool.idleCount, 1);

      // 2. Kill the idle client (exact Postgres FATAL 57P01 restart path through pg-pool idleListener).
      const killErr = Object.assign(
        new Error(`terminating connection due to administrator command (${secretPassword})`),
        { code: "57P01" },
      );
      createdClients[0].emit("error", killErr);

      assert.equal(createdClients[0].ended, true, "dead idle client must be purged from pool");
      assert.equal(pool.idleCount, 0);
      assert.equal(pool.totalCount, 0);
      assert.equal(lines.length, 1, "idle disconnect must log once via db_pool_error without duplicate db_client_error");
      assert.deepEqual(JSON.parse(lines[0]), {
        event: "db_pool_error",
        pool: kind,
        error_name: "Error",
        error_code: "57P01",
      });
      assert.equal(lines[0].includes(secretPassword), false);
      assert.equal(lines[0].includes("connectionParameters"), false);

      // 3. Pool transparently reconnects with a fresh client #2 on the next query.
      const second = await pool.query("SELECT 2");
      assert.equal(second.rows[0].client_id, 2);
      assert.equal(createdClients.length, 2);
    });
  }
});

test("disconnecting a checked-out client between statements survives, sanitizes logs, fails the transaction, discards the client, and reconnects", async (t) => {
  for (const kind of ["runtime", "admin_issuer"]) {
    for (const releaseArg of [undefined, false]) {
      await t.test(`${kind} (release=${String(releaseArg)})`, async (t) => {
        const lines = [];
        const logger = createLogger((line) => lines.push(line));
        const secretPassword = `synthetic-${kind}-checkedout-password-never-log`;
        const createdClients = [];
        const FakePgClient = createFakePgClientClass(createdClients);

        const config = {
          database: {
            host: "127.0.0.1",
            port: 5432,
            database: "postgres",
            user: "oauth_runtime",
            password: secretPassword,
            Client: FakePgClient,
            max: 2,
            idleTimeoutMillis: 60_000,
          },
          ...(kind === "admin_issuer"
            ? { adminIssuer: { user: "oauth_admin_issuer", password: secretPassword } }
            : {}),
        };

        const pool = kind === "admin_issuer"
          ? createIssuerPool(config, { logger, poolName: "admin_issuer" })
          : createPool(config, { logger, poolName: "runtime" });
        assert.ok(pool);
        t.after(() => pool.end());

        // Warm client #1 once and return it idle so we also verify reused checkouts (isNew=false).
        const warmup = await pool.query("SELECT 0");
        assert.equal(warmup.rows[0].client_id, 1);
        assert.equal(pool.idleCount, 1);

        // Emulate interaction-store.js / admin-dpop.js checkout lifecycle:
        // pool.connect() -> BEGIN -> disconnect between statements -> next statement -> ROLLBACK -> release().
        let rollbackRejected = false;
        await assert.rejects(async () => {
          const client = await pool.connect();
          try {
            assert.equal(client.id, 1, "expected reused pooled client #1");
            // pg-pool removes idleListener on checkout; our connect-time error listener must remain attached.
            assert.equal(client.listenerCount("error"), 1);
            await client.query("BEGIN");

            const disconnectErr = Object.assign(
              new Error(`terminating connection due to administrator command (${secretPassword})`),
              { code: "57P01" },
            );
            client.emit("error", disconnectErr);
            // Follow-on socket close error on the already-broken client must neither crash nor double-log.
            client.emit("error", Object.assign(new Error(`socket closed (${secretPassword})`), { code: "ECONNRESET" }));

            // Next statement in the transaction must reject with the disconnect error.
            await client.query("SELECT 1");
            await client.query("COMMIT");
          } catch (error) {
            await client.query("ROLLBACK").catch(() => { rollbackRejected = true; });
            throw error;
          } finally {
            if (releaseArg === undefined) client.release();
            else client.release(releaseArg);
          }
        }, (error) => error?.code === "57P01");

        assert.equal(rollbackRejected, true, "ROLLBACK on broken client must also reject cleanly");
        assert.equal(createdClients[0].ended, true, "broken checked-out client must be discarded, not returned idle");
        assert.equal(pool.idleCount, 0);
        assert.equal(pool.totalCount, 0);

        assert.equal(lines.length, 1);
        assert.deepEqual(JSON.parse(lines[0]), {
          event: "db_client_error",
          pool: kind,
          error_name: "Error",
          error_code: "57P01",
        });
        assert.equal(lines[0].includes(secretPassword), false);
        assert.equal(lines[0].includes("connectionParameters"), false);
        assert.equal(lines[0].includes("administrator command"), false);

        // Fresh connection works afterwards for both pool.query() and pool.connect().
        const freshQuery = await pool.query("SELECT 2");
        assert.equal(freshQuery.rows[0].client_id, 2);
        const freshClient = await pool.connect();
        try {
          assert.equal(freshClient.id, 2);
          const res = await freshClient.query("SELECT 3");
          assert.equal(res.rows[0].client_id, 2);
        } finally {
          freshClient.release();
        }
        assert.equal(createdClients.length, 2);
        assert.equal(pool.idleCount, 1);
      });
    }
  }
});

test("InteractionStore transaction survives checked-out disconnect between statements, fails cleanly, and recovers", async (t) => {
  const lines = [];
  const logger = createLogger((line) => lines.push(line));
  const secretPassword = "synthetic-interaction-store-secret-never-log";
  const createdClients = [];
  let disconnectTriggered = false;

  const FakePgClient = createFakePgClientClass(createdClients, {
    onQuery(client, sql) {
      if (sql === "BEGIN" && !disconnectTriggered) {
        disconnectTriggered = true;
        // Simulate server disconnect arriving between BEGIN and the first transaction statement.
        queueMicrotask(() => {
          client.emit(
            "error",
            Object.assign(new Error(`terminating connection due to administrator command (${secretPassword})`), {
              code: "57P01",
            }),
          );
        });
        return { rows: [], rowCount: 0 };
      }
      return { rows: [{ client_id: client.id, sql }], rowCount: 1 };
    },
  });

  const pool = createPool({
    database: {
      host: "127.0.0.1",
      port: 5432,
      database: "postgres",
      user: "oauth_runtime",
      password: secretPassword,
      Client: FakePgClient,
      max: 2,
      idleTimeoutMillis: 60_000,
    },
  }, { logger, poolName: "runtime" });
  t.after(() => pool.end());

  const store = new InteractionStore(pool);
  await assert.rejects(
    () => store.rotateSession("opaque-browser-session-token-1234567890"),
    (error) => error?.code === "57P01",
  );

  assert.equal(createdClients.length, 1);
  assert.equal(createdClients[0].ended, true);
  assert.equal(pool.idleCount, 0);
  assert.equal(pool.totalCount, 0);
  assert.equal(lines.length, 1);
  assert.deepEqual(JSON.parse(lines[0]), {
    event: "db_client_error",
    pool: "runtime",
    error_name: "Error",
    error_code: "57P01",
  });
  assert.equal(lines[0].includes(secretPassword), false);

  const recovered = await pool.query("SELECT 1");
  assert.equal(recovered.rows[0].client_id, 2);
});

test("real pg.Client over TCP survives checked-out FATAL 57P01 between statements for both pools and reconnects", async (t) => {
  for (const kind of ["runtime", "admin_issuer"]) {
    await t.test(kind, async (t) => {
      const lines = [];
      let onFirstLog;
      const firstLog = new Promise((resolve) => { onFirstLog = resolve; });
      const logger = createLogger((line) => {
        lines.push(line);
        if (lines.length === 1) onFirstLog();
      });
      const secretPassword = `synthetic-real-pg-${kind}-secret-never-log`;
      let connectionCount = 0;
      const sockets = new Set();
      let firstSocket = null;

      const server = createNetServer((socket) => {
        connectionCount += 1;
        const connNum = connectionCount;
        sockets.add(socket);
        socket.on("close", () => sockets.delete(socket));
        if (connNum === 1) firstSocket = socket;

        let started = false;
        let buffer = Buffer.alloc(0);
        socket.on("data", (chunk) => {
          buffer = Buffer.concat([buffer, chunk]);
          while (buffer.length > 0) {
            if (!started) {
              if (buffer.length < 4) return;
              const len = buffer.readInt32BE(0);
              if (buffer.length < len) return;
              buffer = buffer.subarray(len);
              started = true;
              socket.write(pgAuthOkAndReady());
              continue;
            }
            if (buffer.length < 5) return;
            const msgType = String.fromCharCode(buffer[0]);
            const msgLen = buffer.readInt32BE(1);
            if (buffer.length < 1 + msgLen) return;
            const body = buffer.subarray(5, 1 + msgLen);
            buffer = buffer.subarray(1 + msgLen);

            if (msgType === "X") {
              socket.end();
              return;
            }
            if (msgType === "Q") {
              const sql = body.toString("utf8").replace(/\0$/u, "");
              if (sql === "BEGIN") {
                socket.write(pgCommandComplete("BEGIN", "T"));
              } else {
                socket.write(pgSingleTextRow("conn", String(connNum)));
              }
            }
          }
        });
      });

      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();
      t.after(async () => {
        for (const socket of sockets) socket.destroy();
        await new Promise((resolve) => server.close(resolve));
      });

      const config = {
        database: {
          host: "127.0.0.1",
          port,
          database: "postgres",
          user: "oauth_runtime",
          password: secretPassword,
          max: 2,
          idleTimeoutMillis: 60_000,
        },
        ...(kind === "admin_issuer"
          ? { adminIssuer: { user: "oauth_admin_issuer", password: secretPassword } }
          : {}),
      };

      const pool = kind === "admin_issuer"
        ? createIssuerPool(config, { logger, poolName: "admin_issuer" })
        : createPool(config, { logger, poolName: "runtime" });
      assert.ok(pool);
      t.after(() => pool.end());

      await assert.rejects(async () => {
        const client = await pool.connect();
        try {
          await client.query("BEGIN");
          assert.ok(firstSocket, "expected real TCP connection #1");
          // Prove only attachPoolErrorHandler's listener is attached (pg-pool removed idleListener on checkout,
          // and the test attaches no error listener of its own).
          assert.equal(client.listenerCount("error"), 1);
          // Push a real Postgres wire FATAL 57P01 ErrorResponse between statements and drop the socket.
          firstSocket.write(pgFatal57P01(`terminating connection due to administrator command (${secretPassword})`));
          firstSocket.end();
          await firstLog;

          // Subsequent statement in the transaction must reject.
          await client.query("SELECT 1");
        } catch (error) {
          await client.query("ROLLBACK").catch(() => {});
          throw error;
        } finally {
          // Matches interaction-store.js:24 releasing with no error argument.
          client.release();
        }
      }, (error) => error?.code === "57P01");

      assert.equal(pool.idleCount, 0, "broken real pg.Client must not return to idle pool");
      assert.equal(pool.totalCount, 0, "broken real pg.Client must be removed from pool");
      assert.equal(lines.length, 1);
      assert.deepEqual(JSON.parse(lines[0]), {
        event: "db_client_error",
        pool: kind,
        error_name: "error",
        error_code: "57P01",
      });
      assert.equal(lines[0].includes(secretPassword), false);
      assert.equal(lines[0].includes("connectionParameters"), false);
      assert.equal(lines[0].includes("administrator command"), false);

      // Fresh real TCP connection #2 succeeds cleanly after the broken client was discarded.
      const recovered = await pool.query("SELECT 2");
      assert.equal(recovered.rows[0].conn, "2");
      assert.equal(connectionCount, 2);
    });
  }
});
