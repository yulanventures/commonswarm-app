-- Background wake decisions only. No writer populates grants or claims yet.
CREATE SCHEMA swarm_wake AUTHORIZATION swarm_admin;
SET LOCAL ROLE swarm_admin;

-- The global swarm_admin default in 20260928000003:326-327 actually removes
-- PUBLIC EXECUTE. A schema-local revoke cannot remove a built-in default.
ALTER DEFAULT PRIVILEGES FOR ROLE swarm_admin IN SCHEMA swarm_wake
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

CREATE TABLE swarm_wake.grants (
  grant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  generation bigint NOT NULL CHECK (generation BETWEEN 1 AND 9007199254740991),
  origin text NOT NULL CHECK (length(origin) <= 255 AND origin ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$'),
  owner_user_id uuid NOT NULL,
  owner_session_id uuid NOT NULL,
  device_id uuid NOT NULL,
  device_generation bigint NOT NULL CHECK (device_generation BETWEEN 1 AND 9007199254740991),
  workspace_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  binding_id uuid NOT NULL,
  binding_epoch bigint NOT NULL CHECK (binding_epoch BETWEEN 1 AND 9007199254740991),
  engine_env_id text NOT NULL CHECK (length(engine_env_id) BETWEEN 1 AND 128),
  engine_project_id text NOT NULL CHECK (length(engine_project_id) BETWEEN 1 AND 128),
  engine_thread_id text NOT NULL CHECK (length(engine_thread_id) BETWEEN 1 AND 128),
  provider text NOT NULL CHECK (provider = 'codex'),
  channel_ids uuid[] NOT NULL CHECK (array_ndims(channel_ids) = 1
    AND cardinality(channel_ids) BETWEEN 1 AND 128 AND array_position(channel_ids, NULL) IS NULL),
  lineage_id uuid NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  listener_id uuid NOT NULL UNIQUE,
  revoked_at timestamptz,
  reason text CHECK (reason IN ('owner','signout','reuse','ownership','demotion','ban','deleted',
    'archive','device','principal','binding','channel','credential')),
  CHECK ((revoked_at IS NULL) = (reason IS NULL)),
  UNIQUE (workspace_id, principal_id, generation)
);
CREATE UNIQUE INDEX active_seat ON swarm_wake.grants (workspace_id, principal_id) WHERE revoked_at IS NULL;
CREATE INDEX active_device ON swarm_wake.grants (device_id) WHERE revoked_at IS NULL;
CREATE INDEX active_binding ON swarm_wake.grants (binding_id) WHERE revoked_at IS NULL;
CREATE INDEX active_member ON swarm_wake.grants (workspace_id, owner_user_id) WHERE revoked_at IS NULL;
CREATE INDEX active_principal ON swarm_wake.grants (principal_id) WHERE revoked_at IS NULL;

CREATE TABLE swarm_wake.nonces (
  device_id uuid NOT NULL,
  device_generation bigint NOT NULL CHECK (device_generation > 0),
  digest bytea NOT NULL CHECK (octet_length(digest) = 32),
  purge_after timestamptz NOT NULL,
  PRIMARY KEY (device_id, device_generation, digest)
);
CREATE INDEX nonce_gc ON swarm_wake.nonces (purge_after);

CREATE TABLE swarm_wake.claims (
  grant_id uuid NOT NULL REFERENCES swarm_wake.grants,
  signal_id uuid NOT NULL,
  lease_id uuid NOT NULL,
  listener_id uuid NOT NULL,
  channel_id uuid NOT NULL,
  deadline timestamptz NOT NULL,
  PRIMARY KEY (grant_id, signal_id, lease_id)
);
CREATE INDEX claim_gc ON swarm_wake.claims (deadline);

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['grants','nonces','claims'] LOOP
    EXECUTE format('ALTER TABLE swarm_wake.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE swarm_wake.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY admin ON swarm_wake.%I TO swarm_admin USING (true) WITH CHECK (true)', t);
  END LOOP;
END
$$;

CREATE FUNCTION swarm_wake.live(g swarm_wake.grants) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT g.revoked_at IS NULL
    AND (swarm.input_agent_owner(g.workspace_id, g.principal_id) = g.owner_user_id) IS TRUE
    AND EXISTS (
      SELECT FROM swarm.devices d
      JOIN swarm.agent_thread_bindings b USING (device_id, device_generation)
      JOIN swarm.agent_principals p ON p.principal_id = b.principal_id
      JOIN swarm.workspaces w ON w.workspace_id = b.primary_workspace_id
      WHERE d.device_id = g.device_id AND d.device_generation = g.device_generation
        AND d.user_id = g.owner_user_id AND d.device_kind = 'host' AND d.revoked_at IS NULL
        AND p.transport = 'local' AND p.revoked_at IS NULL
        AND w.workspace_id = g.workspace_id AND w.archived_at IS NULL
        AND b.revoked_at IS NULL AND b.inbound_policy = 'workspace_untrusted' AND b.wake_thread_mode = 'inbox'
        AND (b.binding_id, b.binding_epoch, b.owner_user_id, b.principal_id,
             b.engine_env_id, b.engine_project_id, b.engine_thread_id)
          = (g.binding_id, g.binding_epoch, g.owner_user_id, g.principal_id,
             g.engine_env_id, g.engine_project_id, g.engine_thread_id)
    )
    AND NOT EXISTS (
      SELECT FROM swarm.revocation_tombstones t WHERE (t.kind, t.target_id) IN (
        ('device', g.device_id), ('agent_principal', g.principal_id), ('principal', g.principal_id),
        ('lineage', g.lineage_id), ('family', g.lineage_id))
    )
    AND NOT EXISTS (
      SELECT FROM pg_catalog.unnest(g.channel_ids) i WHERE NOT EXISTS (
        SELECT FROM swarm.channels c
        WHERE c.workspace_id = g.workspace_id AND c.channel_id = i AND c.archived_at IS NULL
          AND swarm.actor_can_access_channel(g.workspace_id, i, 'agent', g.principal_id)
          AND swarm.actor_can_access_channel(g.workspace_id, i, 'user', g.owner_user_id)
      )
    )
$$;

CREATE FUNCTION swarm_wake.delivery_eligible(g swarm_wake.grants, c uuid, s uuid) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (
    SELECT FROM swarm.signal_deliveries d
    JOIN swarm.signals m ON m.workspace_id = d.workspace_id AND m.id = d.signal_id
    WHERE d.workspace_id = g.workspace_id AND d.recipient_agent_principal_id = g.principal_id
      AND m.id = s AND m.channel_id = c AND c = ANY(g.channel_ids)
      AND m.from_kind = 'user' AND m.from_principal = g.owner_user_id
      AND m.until > clock_timestamp() AND m.to_user_id IS NULL AND m.to_agent_principal_id IS NULL
      AND m.in_reply_to IS NULL
      AND NOT EXISTS (
        SELECT FROM swarm.signal_recipients r WHERE r.workspace_id = g.workspace_id AND r.signal_id = s
      )
      AND EXISTS (
        SELECT FROM swarm.signal_mentions a WHERE a.workspace_id = g.workspace_id AND a.signal_id = s
          AND a.mentioned_agent_principal_id = g.principal_id AND a.source = 'author'
      )
      AND NOT d.owner_held
      AND swarm.agent_input_allowed(g.workspace_id, g.principal_id, s)
  )
$$;

CREATE FUNCTION swarm_wake.consume(d uuid, v bigint, h bytea, iat bigint, exp bigint) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  received timestamptz := clock_timestamp();
  seconds bigint := floor(extract(epoch FROM received));
BEGIN
  -- Numeric addition keeps even extreme bigint inputs in the denial path.
  IF (iat <= seconds + 5 AND iat < exp AND exp <= least(iat::numeric + 15, seconds + 15)
      AND seconds < exp) IS NOT TRUE THEN
    RETURN 'request_expired';
  END IF;
  -- Per-device bound shared by every edge worker: live nonces span the last two
  -- minutes. Soft under concurrency, which is enough for a rate bound.
  IF (SELECT count(*) FROM swarm_wake.nonces n WHERE n.device_id = d AND n.device_generation = v
      AND n.purge_after > received) >= 600 THEN
    RETURN 'rate_limited';
  END IF;
  INSERT INTO swarm_wake.nonces (device_id, device_generation, digest, purge_after)
    VALUES (d, v, h, received + interval '2 minutes') ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN RETURN 'nonce_replayed'; END IF;
  RETURN 'ok';
END
$$;

CREATE FUNCTION swarm_wake.allowed(
  x jsonb, id uuid, n bigint, op text, c uuid, s uuid, k uuid, pub text, l uuid
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  g swarm_wake.grants;
BEGIN
  SELECT * INTO g FROM swarm_wake.grants WHERE grant_id = id AND generation = n FOR SHARE;
  IF NOT FOUND OR g.revoked_at IS NOT NULL OR swarm_wake.live(g) IS NOT TRUE THEN
    RETURN false;
  END IF;
  IF (op IN ('seat','dispatch','issue','check','reply','observe')
      -- The device-signed status endpoint passes a null lineage for every op;
      -- managed-credential paths pass theirs, which must match.
      AND (l IS NULL OR l = g.lineage_id)
      AND EXISTS (
        SELECT FROM swarm.devices d WHERE d.device_id = g.device_id AND d.device_generation = g.device_generation
          AND d.device_kind = 'host' AND d.revoked_at IS NULL AND d.identity_pubkey_ed25519 = pub
      )) IS NOT TRUE THEN
    RETURN false;
  END IF;

  -- JSONB equality checks the complete key set, value types and array order.
  IF x IS DISTINCT FROM jsonb_build_object(
    'origin', g.origin, 'owner_user_id', g.owner_user_id, 'device_id', g.device_id,
    'device_generation', g.device_generation, 'workspace_id', g.workspace_id, 'principal_id', g.principal_id,
    'binding_id', g.binding_id, 'binding_epoch', g.binding_epoch, 'engine_env_id', g.engine_env_id,
    'engine_project_id', g.engine_project_id, 'engine_thread_id', g.engine_thread_id, 'provider', g.provider,
    'channel_ids', ARRAY(SELECT DISTINCT i FROM pg_catalog.unnest(g.channel_ids) i ORDER BY i)
  ) THEN
    RETURN false;
  END IF;

  IF op = 'seat' THEN RETURN c IS NULL AND s IS NULL AND k IS NULL; END IF;
  IF c IS NULL OR s IS NULL OR k IS NULL OR swarm_wake.delivery_eligible(g, c, s) IS NOT TRUE THEN
    RETURN false;
  END IF;
  RETURN EXISTS (
    SELECT FROM swarm_wake.claims r
    JOIN swarm.signal_deliveries d ON d.workspace_id = g.workspace_id AND d.signal_id = r.signal_id
      AND d.recipient_agent_principal_id = g.principal_id
    WHERE r.grant_id = g.grant_id AND r.signal_id = s AND r.lease_id = k
      AND r.channel_id = c AND r.listener_id = g.listener_id AND r.deadline > clock_timestamp()
      AND (
        (d.acked_at IS NULL AND d.lease_id = k AND d.leased_until > clock_timestamp()
          AND d.leased_by = g.listener_id)
        OR (op IN ('issue','check','reply','observe') AND d.acked_at IS NOT NULL
          AND d.last_lease_id = k AND d.last_leased_by = g.listener_id AND d.ack_outcome IN ('queued','observed'))
      )
  );
END
$$;

-- Reserve the owner-before-target order for later writers. Sort after hashing
-- so collisions and differing input orders cannot change the lock order.
CREATE FUNCTION swarm_wake.lock_keys(owners uuid[], targets uuid[]) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  WAKE_OWNER_CLASS CONSTANT integer := 17392011;
  WAKE_TARGET_CLASS CONSTANT integer := 17392012;
  key integer;
BEGIN
  FOR key IN SELECT DISTINCT hashtext(i::text) FROM unnest(owners) i WHERE i IS NOT NULL ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(WAKE_OWNER_CLASS, key);
  END LOOP;
  FOR key IN SELECT DISTINCT hashtext(i::text) FROM unnest(targets) i WHERE i IS NOT NULL ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(WAKE_TARGET_CLASS, key);
  END LOOP;
END
$$;

CREATE FUNCTION swarm_wake.prune() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  DELETE FROM swarm_wake.nonces WHERE ctid IN (
    SELECT ctid FROM swarm_wake.nonces WHERE purge_after <= statement_timestamp()
    ORDER BY purge_after LIMIT 1000 FOR UPDATE SKIP LOCKED
  );
  DELETE FROM swarm_wake.claims WHERE ctid IN (
    SELECT ctid FROM swarm_wake.claims WHERE deadline <= statement_timestamp()
    ORDER BY deadline LIMIT 1000 FOR UPDATE SKIP LOCKED
  );
$$;

REVOKE ALL ON SCHEMA swarm_wake
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime, service_role;
REVOKE ALL ON ALL TABLES IN SCHEMA swarm_wake
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime, service_role;
REVOKE ALL ON FUNCTION
  swarm_wake.live(swarm_wake.grants),
  swarm_wake.delivery_eligible(swarm_wake.grants, uuid, uuid),
  swarm_wake.consume(uuid, bigint, bytea, bigint, bigint),
  swarm_wake.allowed(jsonb, uuid, bigint, text, uuid, uuid, uuid, text, uuid),
  swarm_wake.lock_keys(uuid[], uuid[]),
  swarm_wake.prune()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime, service_role;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA swarm_wake
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime, service_role;
-- Only the device-signed status endpoint (swarm_read) may call these, and only it may
-- omit the lineage. A managed-credential entry point that requires a non-null lineage
-- arrives with issuance; swarm_command gets nothing here.
GRANT USAGE ON SCHEMA swarm_wake TO swarm_read;
GRANT EXECUTE ON FUNCTION swarm_wake.consume(uuid, bigint, bytea, bigint, bigint) TO swarm_read;
GRANT EXECUTE ON FUNCTION swarm_wake.allowed(jsonb, uuid, bigint, text, uuid, uuid, uuid, text, uuid)
  TO swarm_read;
RESET ROLE;

SELECT cron.schedule('swarm-wake-prune', '* * * * *', $$SELECT swarm_wake.prune()$$);
