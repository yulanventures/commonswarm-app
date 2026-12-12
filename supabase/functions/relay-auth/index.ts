/**
 * Deno Edge Function entrypoint for `relay-auth`: mints short-lived (60s) ES256
 * Relay Tickets for Owner/Workspace viewers and Ed25519-authenticated Host
 * Producers, and serves public ES256 JWKS for stateless verification by host-relay
 * and Host Broker.
 *
 * Security invariants:
 * - Connects to Postgres solely under `SET LOCAL ROLE swarm_read` with narrow
 *   SECURITY DEFINER RPCs; zero direct table write privileges and zero service-role key.
 * - Verifies human sessions live against GoTrue (`GET ${SUPABASE_URL}/auth/v1/user`).
 * - Ticket minting fails closed without signing keys. Device-signed wake status
 *   does not mint tickets and only writes replay bookkeeping.
 */
import { createClient } from "npm:@supabase/supabase-js@2.110.8";
import postgres from "npm:postgres@3.4.9";
import { withDatabaseTls } from "../_shared/database-options.ts";
import { getEdgePqDsa65Backend } from "../_shared/pq-dsa-backend.ts";
import {
  createRelayAuthHandler,
  type DelegatedLeadTicketContextResult,
  type GoTrueUserVerificationResult,
  type HostAccountIdentityPublishResult,
  type HostControlKeyMaterialContext,
  type HostDelegatedGrantStatusResult,
  type HostProducerContext,
  type HostWakeAttestationContext,
  type OwnerTicketContextResult,
  type RelayAuthStore,
  type WorkspaceStatusContextResult,
} from "./core.ts";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const databaseUrl =
  Deno.env.get("SWARM_DATABASE_URL") ?? Deno.env.get("SUPABASE_DB_URL");
const supabaseUrl = Deno.env.get("SUPABASE_URL");
const supabaseAnonKey = Deno.env.get("SUPABASE_ANON_KEY");

if (!databaseUrl || !supabaseUrl || !supabaseAnonKey) {
  throw new Error(
    "relay-auth function requires SWARM_DATABASE_URL/SUPABASE_DB_URL, SUPABASE_URL, and SUPABASE_ANON_KEY",
  );
}

const authClient = createClient(supabaseUrl, supabaseAnonKey, {
  auth: {
    persistSession: false,
    autoRefreshToken: false,
  },
});

const db = postgres(
  databaseUrl,
  withDatabaseTls(
    {
      max: 2,
      prepare: false,
      idle_timeout: 3,
      connect_timeout: 10,
    },
    Deno.env.get("SWARM_DATABASE_TLS_CA_B64"),
  ),
);

type Sql = postgres.TransactionSql<Record<string, unknown>>;

async function setRelayReadTransaction(
  tx: Sql,
  claims?: { sub: string; role: "authenticated"; session_id: string },
): Promise<void> {
  if (claims !== undefined) {
    await tx`
      SELECT
        set_config('role', 'swarm_read', true),
        set_config('search_path', 'swarm_read, swarm, pg_catalog', true),
        set_config('lock_timeout', '5s', true),
        set_config('request.jwt.claims', ${JSON.stringify(claims)}, true)
    `;
    return;
  }
  await tx`
    SELECT
      set_config('role', 'swarm_read', true),
      set_config('search_path', 'swarm_read, swarm, pg_catalog', true),
      set_config('lock_timeout', '5s', true)
  `;
}

function isUpstreamAuthUnavailable(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const status = (err as { status?: unknown }).status;
  if (typeof status === "number") {
    return status >= 500 || status === 0;
  }
  const name = (err as { name?: unknown }).name;
  return name === "AuthRetryableFetchError" || name === "AbortError" || name === "TypeError";
}

async function verifyGoTrueUserLive(
  accessToken: string,
): Promise<GoTrueUserVerificationResult> {
  try {
    const [
      { data, error },
      { data: claimsData, error: claimsError },
    ] = await Promise.all([
      authClient.auth.getUser(accessToken),
      authClient.auth.getClaims(accessToken),
    ]);
    if (error || claimsError) {
      if (isUpstreamAuthUnavailable(error) || isUpstreamAuthUnavailable(claimsError)) {
        return { ok: false, reason: "unavailable" };
      }
      return { ok: false, reason: "unauthenticated" };
    }
    if (!data?.user || !claimsData?.claims) {
      return { ok: false, reason: "unauthenticated" };
    }
    const userId = typeof data.user.id === "string" && UUID_RE.test(data.user.id)
      ? data.user.id.toLowerCase()
      : null;
    const claimsSub = typeof claimsData.claims.sub === "string" && UUID_RE.test(claimsData.claims.sub)
      ? claimsData.claims.sub.toLowerCase()
      : null;
    const sessionId = typeof claimsData.claims.session_id === "string" &&
        UUID_RE.test(claimsData.claims.session_id)
      ? claimsData.claims.session_id.toLowerCase()
      : null;
    if (userId === null || claimsSub === null || claimsSub !== userId || sessionId === null) {
      return { ok: false, reason: "unauthenticated" };
    }
    return { ok: true, userId, sessionId };
  } catch {
    return { ok: false, reason: "unavailable" };
  }
}

const store: RelayAuthStore = {
  async getOwnerTicketContext(callerUserId, sessionId, target) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx, {
        sub: callerUserId,
        role: "authenticated",
        session_id: sessionId,
      });
      const rows = await tx<{ ctx: OwnerTicketContextResult | null }[]>`
        SELECT swarm_read.relay_owner_ticket_context(
          ${target.bindingId}::uuid,
          ${target.deviceId}::uuid
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async getWorkspaceStatusContext(workspaceId, auth) {
    return await db.begin("isolation level read committed", async (tx) => {
      if (auth.kind === "user") {
        await setRelayReadTransaction(tx, {
          sub: auth.userId,
          role: "authenticated",
          session_id: auth.sessionId,
        });
        const rows = await tx<{ ctx: WorkspaceStatusContextResult | null }[]>`
          SELECT swarm_read.relay_workspace_status_context(
            ${workspaceId}::uuid,
            NULL::bytea
          ) AS ctx
        `;
        return rows[0]?.ctx ?? null;
      }

      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: WorkspaceStatusContextResult | null }[]>`
        SELECT swarm_read.relay_workspace_status_context(
          ${workspaceId}::uuid,
          ${auth.tokenHash}::bytea
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async getHostProducerContext(deviceId, deviceGeneration) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: HostProducerContext | null }[]>`
        SELECT swarm_read.relay_host_producer_context(
          ${deviceId}::uuid,
          ${deviceGeneration}::bigint
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  // Commit the nonce independently, even if the subsequent decision denies or fails.
  async consumeWakeNonce(deviceId, deviceGeneration, digest, iat, exp) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const [row] = await tx<{ outcome: string }[]>`
        SELECT swarm_wake.consume(
          ${deviceId}::uuid, ${deviceGeneration}::bigint, ${digest}::bytea, ${iat}::bigint, ${exp}::bigint
        ) AS outcome
      `;
      return row?.outcome;
    });
  },

  async wakeAllowed(scope, grantId, generation, op, channelId, signalId, leaseId, publicKey) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const [row] = await tx<{ allowed: boolean }[]>`
        SELECT swarm_wake.allowed(
          ${tx.json(scope)}::jsonb, ${grantId}::uuid, ${generation}::bigint, ${op}::text,
          ${channelId}::uuid, ${signalId}::uuid, ${leaseId}::uuid, ${publicKey}::text, NULL::uuid
        ) AS allowed
      `;
      return row?.allowed;
    });
  },

  async recordHostHeartbeat(deviceId, deviceGeneration) {
    await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      await tx`
        SELECT swarm_read.relay_record_host_heartbeat(
          ${deviceId}::uuid,
          ${deviceGeneration}::bigint
        )
      `;
    });
  },

  async getDelegatedLeadTicketContext(grantId, deviceId, tokenHash) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: DelegatedLeadTicketContextResult | null }[]>`
        SELECT swarm_read.relay_delegated_lead_ticket_context(
          ${grantId}::uuid,
          ${deviceId}::uuid,
          ${tokenHash}::bytea
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async getHostDelegatedGrantStatus(deviceId, deviceGeneration, grantId) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: HostDelegatedGrantStatusResult | null }[]>`
        SELECT swarm_read.relay_host_delegated_grant_status(
          ${deviceId}::uuid,
          ${deviceGeneration}::bigint,
          ${grantId}::uuid
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async getHostControlKeyMaterial(deviceId, deviceGeneration, keyIds) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: HostControlKeyMaterialContext | null }[]>`
        SELECT swarm_read.relay_host_control_key_material(
          ${deviceId}::uuid,
          ${deviceGeneration}::bigint,
          ${[...keyIds]}::uuid[]
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async publishHostAccountIdentity(publication) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: HostAccountIdentityPublishResult | null }[]>`
        SELECT swarm_read.relay_publish_host_account_identity(
          ${publication.device_id}::uuid,
          ${publication.device_generation}::bigint,
          ${publication.identity_pubkey_ed25519},
          ${publication.identity_pubkey_ml_dsa_65},
          ${publication.hybrid_fingerprint_sha384},
          ${publication.identity_key_id},
          ${tx.json(publication.attestation as postgres.JSONValue)}::jsonb,
          ${publication.pairing_mode}
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },

  async getHostWakeAttestationContext(params) {
    return await db.begin("isolation level read committed", async (tx) => {
      await setRelayReadTransaction(tx);
      const rows = await tx<{ ctx: HostWakeAttestationContext | null }[]>`
        SELECT swarm_read.relay_host_wake_attestation_context(
          ${params.deviceId}::uuid,
          ${params.deviceGeneration}::bigint,
          ${params.bindingId}::uuid,
          ${params.bindingEpoch}::bigint,
          ${params.workspaceId}::uuid,
          ${params.principalId}::uuid,
          ${params.signalId}::uuid
        ) AS ctx
      `;
      return rows[0]?.ctx ?? null;
    });
  },
};

export const pqDsaBackend = getEdgePqDsa65Backend();

export const handleRequest = createRelayAuthHandler({
  getEnv: (name) => Deno.env.get(name),
  verifyGoTrueUser: verifyGoTrueUserLive,
  store,
  pqDsaBackend,
});

if (import.meta.main) {
  Deno.serve((request) =>
    handleRequest(request).catch(() =>
      new Response(JSON.stringify({ error: "internal_error" }), {
        status: 500,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
      })
    )
  );
}
