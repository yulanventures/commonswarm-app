import assert from "node:assert/strict";
import { homedir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import WebSocket from "ws";
import {
  createDummyAnonJwt,
  parseCliArgs,
  scrubSecrets,
  startLocalCloudServer,
} from "../apps/desktop/scripts/qa-desktop-loop.mjs";

test("parseCliArgs enforces valid modes and requires --profile-dir in live mode", () => {
  const defaults = parseCliArgs([]);
  assert.equal(defaults.mode, "local");
  assert.equal(defaults.skipBuild, false);
  assert.equal(defaults.typecheck, false);

  const localOpts = parseCliArgs(["--mode=local", "--skip-build", "--out", "/tmp/out", "--typecheck"]);
  assert.equal(localOpts.mode, "local");
  assert.equal(localOpts.skipBuild, true);
  assert.equal(localOpts.typecheck, true);
  assert.equal(localOpts.outDir, "/tmp/out");

  assert.throws(() => parseCliArgs(["--mode", "live"]), /--profile-dir/);
  assert.throws(() => parseCliArgs(["--mode", "bogus"]), /Invalid --mode/);
  assert.throws(() => parseCliArgs(["--unknown-flag"]), /Unknown argument/);

  const liveOpts = parseCliArgs(["--mode", "live", "--profile-dir", "/tmp/cs-live-qa", "--api-url", "https://api.example.test"]);
  assert.equal(liveOpts.mode, "live");
  assert.equal(liveOpts.profileDir, "/tmp/cs-live-qa");
  assert.equal(liveOpts.apiUrl, "https://api.example.test");
});

test("scrubSecrets redacts JWTs, Bearer tokens, and secret JSON fields without mangling plain logs", () => {
  const jwt = createDummyAnonJwt("test-ref");
  const sample = `Authorization: Bearer super_secret_token_12345 {"access_token":"tok123","privateKeyJwk":"secret"} jwt=${jwt}`;
  const scrubbed = scrubSecrets(sample);
  assert.doesNotMatch(scrubbed, /super_secret_token_12345/);
  assert.doesNotMatch(scrubbed, /tok123/);
  assert.doesNotMatch(scrubbed, /"secret"/);
  assert.doesNotMatch(scrubbed, /qa_dummy_signature/);
  assert.match(scrubbed, /\[REDACTED_JWT\]/);
  assert.match(scrubbed, /Bearer \[REDACTED_TOKEN\]/);
  assert.match(scrubbed, /"access_token":"\[REDACTED\]"/);
});

test("startLocalCloudServer implements loopback GoTrue PKCE, swarm_read views/RPCs, command, relay-auth JWKS, and Realtime WS", async () => {
  const cloud = await startLocalCloudServer();
  try {
    // 1. GoTrue authorize -> 302 redirect with PKCE code -> token exchange
    const authUrl = new URL("/auth/v1/authorize", cloud.apiUrl);
    authUrl.searchParams.set("provider", "github");
    authUrl.searchParams.set("redirect_to", "http://127.0.0.1:43210/callback?state=csrf123");
    authUrl.searchParams.set("code_challenge", "challenge");
    authUrl.searchParams.set("code_challenge_method", "s256");

    const authRes = await fetch(authUrl, { redirect: "manual" });
    assert.equal(authRes.status, 302);
    const loc = new URL(authRes.headers.get("location"));
    assert.equal(loc.searchParams.get("state"), "csrf123");
    const code = loc.searchParams.get("code");
    assert.ok(code && code.startsWith("qa-pkce-"));

    const tokenRes = await fetch(`${cloud.apiUrl}/auth/v1/token?grant_type=pkce`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ auth_code: code, code_verifier: "verifier" }),
    });
    assert.equal(tokenRes.status, 200);
    const session = await tokenRes.json();
    assert.equal(session.user.id, cloud.state.userId);
    assert.ok(typeof session.access_token === "string" && session.access_token.includes("."));

    // 2. PostgREST views & RPCs
    const wsRes = await fetch(`${cloud.apiUrl}/rest/v1/workspaces?select=*`);
    assert.equal(wsRes.status, 200);
    const workspaces = await wsRes.json();
    assert.equal(workspaces.length, 1);
    assert.equal(workspaces[0].workspace_id, cloud.state.workspaceId);

    const jwksRes = await fetch(`${cloud.apiUrl}/functions/v1/relay-auth/.well-known/jwks.json`);
    assert.equal(jwksRes.status, 200);
    const jwks = await jwksRes.json();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].alg, "ES256");

    // 3. Enroll device + bind thread -> Producer Ticket minting
    const deviceId = "11111111-1111-4111-8111-111111111111";
    const enrollRes = await fetch(`${cloud.apiUrl}/functions/v1/command`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        command_id: "cmd-1",
        command: { kind: "enroll_host_device", device_id: deviceId, device_generation: 1, label: "QA Mac" },
      }),
    });
    assert.equal(enrollRes.status, 200);

    const hostTicketRes = await fetch(`${cloud.apiUrl}/functions/v1/relay-auth/host`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(hostTicketRes.status, 200);
    const hostTicket = await hostTicketRes.json();
    assert.equal(hostTicket.ticket.split(".").length, 3);

    // 4. Phoenix Realtime WebSocket phx_join reply
    const wsReply = await new Promise((resolveReply, rejectReply) => {
      const ws = new WebSocket(`ws://127.0.0.1:${cloud.port}/realtime/v1/websocket?apikey=${cloud.anonKey}&vsn=1.0.0`);
      const timer = setTimeout(() => {
        ws.terminate();
        rejectReply(new Error("Realtime WS timed out"));
      }, 5000);
      ws.on("open", () => {
        ws.send(JSON.stringify({ topic: "realtime:test", event: "phx_join", payload: {}, ref: "1", join_ref: "1" }));
      });
      ws.on("message", (raw) => {
        clearTimeout(timer);
        ws.close();
        resolveReply(JSON.parse(String(raw)));
      });
      ws.on("error", (err) => {
        clearTimeout(timer);
        rejectReply(err);
      });
    });
    assert.equal(wsReply.event, "phx_reply");
    assert.equal(wsReply.payload.status, "ok");
  } finally {
    await cloud.close();
  }
});

test("dummy anon JWT carries role=anon and never service_role", () => {
  const jwt = createDummyAnonJwt();
  const payload = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString("utf8"));
  assert.equal(payload.role, "anon");
  assert.notEqual(payload.role, "service_role");
  // Sanity check that live system paths are distinct from default scratch paths
  const defaults = parseCliArgs([]);
  assert.notEqual(defaults.appCacheDir, join(homedir(), "Library/Application Support/CommonSwarm"));
});
