-- Additive schema for Delegated Lead Host Orchestration (PR 2 of 3):
--   1. `swarm.lead_host_orchestration_grants`: explicit, owner-issued, revocable,
--      bounded host-orchestration grants for a workspace's active Workspace Lead.
--      Renewable grant TTL is strictly decoupled from the underlying agent seat
--      and its renewal grants.
--   2. `swarm.lead_host_orchestration_audit`: append-only lifecycle audit log
--      recording grant creation, narrowing, renewal, and revocation (zero
--      secrets or message bodies).
--   3. Narrow `swarm_read` SECURITY DEFINER RPCs for owner inspection, dark
--      `relay-auth` `delegated_lead` ticket minting, and live Host Broker
--      revocation/authority verification.
--
-- Security boundaries:
--   - All tables are owned by `swarm_admin` with RLS enabled and zero direct
--     grants to `PUBLIC`, `anon`, `authenticated`, or `swarm_read`.
--   - Grants can only be created by an active workspace `owner` for their own
--     local agent seat (currently the active `lead_agent_principal_id` of the
--     workspace) targeting their own active enrolled `host` device.
--   - Capabilities are restricted to a fixed non-privileged allowlist; owner-only
--     operations (runtime/secret approvals, remote schedule run_now, policy/key
--     changes, credential recovery, terminal PTY) are structurally unrepresentable.
--   - Mandatory owner-only providers (`openclaw*`, `hermes*`) and `full-access`
--     runtime mode are rejected at the database layer.
--   - Non-revocation updates are monotonically narrowing (never widening) and
--     strictly bump `grant_epoch`; revoking a grant atomically bumps
--     `swarm.devices.control_key_epoch`; revoking a host device atomically
--     revokes all active grants targeting that device.

-- 1. Delegated lead host orchestration grants.
CREATE TABLE swarm.lead_host_orchestration_grants (
  grant_id                         uuid PRIMARY KEY,
  workspace_id                     uuid NOT NULL REFERENCES swarm.workspaces (workspace_id),
  grantor_user_id                  uuid NOT NULL REFERENCES swarm.users (user_id),
  lead_principal_id                uuid NOT NULL REFERENCES swarm.agent_principals (principal_id),
  device_id                        uuid NOT NULL REFERENCES swarm.devices (device_id),
  device_generation                bigint NOT NULL CHECK (device_generation >= 1),
  grant_epoch                      bigint NOT NULL DEFAULT 1 CHECK (grant_epoch >= 1),
  delegated_key_id                 uuid NOT NULL,
  delegated_key_fingerprint_sha256 text NOT NULL CHECK (delegated_key_fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
  capabilities                     text[] NOT NULL CHECK (
                                     coalesce(array_length(capabilities, 1), 0) BETWEEN 1 AND 9
                                     AND capabilities <@ ARRAY[
                                       'host_status_read',
                                       'thread_launch',
                                       'thread_send',
                                       'thread_interrupt',
                                       'thread_list',
                                       'thread_read',
                                       'binding_create',
                                       'binding_move',
                                       'binding_unbind'
                                     ]::text[]
                                   ),
  allowed_providers                text[] NOT NULL CHECK (
                                     coalesce(array_length(allowed_providers, 1), 0) BETWEEN 1 AND 16
                                   ),
  max_runtime_mode                 text NOT NULL CHECK (
                                     max_runtime_mode IN ('approval-required', 'auto-accept-edits', 'auto')
                                   ),
  allowed_workspace_roots          text[] NOT NULL CHECK (
                                     coalesce(array_length(allowed_workspace_roots, 1), 0) BETWEEN 1 AND 16
                                   ),
  expires_at                       timestamptz NOT NULL,
  created_at                       timestamptz NOT NULL DEFAULT statement_timestamp(),
  updated_at                       timestamptz NOT NULL DEFAULT statement_timestamp(),
  revoked_at                       timestamptz,
  revoked_reason                   text CHECK (
                                     revoked_reason IS NULL
                                     OR char_length(revoked_reason) BETWEEN 1 AND 200
                                   ),
  CONSTRAINT lead_host_grants_principal_owner_fk
    FOREIGN KEY (lead_principal_id, grantor_user_id)
    REFERENCES swarm.agent_principals (principal_id, owner_user_id),
  CONSTRAINT lead_host_grants_seat_workspace_fk
    FOREIGN KEY (lead_principal_id, workspace_id, grantor_user_id)
    REFERENCES swarm.agent_workspace_memberships (principal_id, workspace_id, owner_user_id),
  CONSTRAINT lead_host_grants_device_owner_fk
    FOREIGN KEY (device_id, grantor_user_id)
    REFERENCES swarm.devices (device_id, user_id)
);

COMMENT ON TABLE swarm.lead_host_orchestration_grants IS
  'Explicit owner-issued, revocable, bounded host-orchestration grants for an active Workspace Lead. Strictly decoupled from agent seat credentials and renewal grants.';

CREATE UNIQUE INDEX lead_host_orchestration_grants_live_unique
  ON swarm.lead_host_orchestration_grants (workspace_id, lead_principal_id, device_id)
  WHERE revoked_at IS NULL;

CREATE INDEX lead_host_orchestration_grants_by_grantor
  ON swarm.lead_host_orchestration_grants (grantor_user_id, created_at DESC);

CREATE INDEX lead_host_orchestration_grants_active_by_device
  ON swarm.lead_host_orchestration_grants (device_id, device_generation)
  WHERE revoked_at IS NULL;

CREATE FUNCTION swarm.guard_lead_host_orchestration_grants()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_elem text;
  v_distinct_count integer;
  v_old_rank integer;
  v_new_rank integer;
  v_live_ok boolean;
BEGIN
  -- 1. Validate capabilities uniqueness and non-null entries.
  IF array_position(NEW.capabilities, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'capabilities must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT x) INTO v_distinct_count FROM unnest(NEW.capabilities) AS x;
  IF v_distinct_count <> array_length(NEW.capabilities, 1) THEN
    RAISE EXCEPTION 'capabilities must not contain duplicates' USING ERRCODE = '22023';
  END IF;

  -- 2. Validate allowed_providers syntax, uniqueness, and mandatory owner-only exclusion.
  IF array_position(NEW.allowed_providers, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'allowed_providers must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT lower(x)) INTO v_distinct_count FROM unnest(NEW.allowed_providers) AS x;
  IF v_distinct_count <> array_length(NEW.allowed_providers, 1) THEN
    RAISE EXCEPTION 'allowed_providers must not contain duplicates' USING ERRCODE = '22023';
  END IF;
  FOREACH v_elem IN ARRAY NEW.allowed_providers LOOP
    IF v_elem !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' THEN
      RAISE EXCEPTION 'invalid provider identifier in allowed_providers' USING ERRCODE = '22023';
    END IF;
    IF lower(v_elem) IN ('openclaw', 'openclaw-t3-acp', 'hermes', 'hermes-t3-acp')
       OR lower(v_elem) ~ '^(openclaw|hermes)[-_]' THEN
      RAISE EXCEPTION 'mandatory owner-only provider is forbidden in delegated lead grants'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

  -- 3. Validate allowed_workspace_roots canonical non-root absolute paths.
  IF array_position(NEW.allowed_workspace_roots, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'allowed_workspace_roots must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT x) INTO v_distinct_count FROM unnest(NEW.allowed_workspace_roots) AS x;
  IF v_distinct_count <> array_length(NEW.allowed_workspace_roots, 1) THEN
    RAISE EXCEPTION 'allowed_workspace_roots must not contain duplicates' USING ERRCODE = '22023';
  END IF;
  FOREACH v_elem IN ARRAY NEW.allowed_workspace_roots LOOP
    IF char_length(v_elem) < 2
       OR char_length(v_elem) > 512
       OR left(v_elem, 1) <> '/'
       OR right(v_elem, 1) = '/'
       OR v_elem ~ '[\x00-\x1f\x7f]'
       OR strpos(v_elem, '//') > 0
       OR v_elem ~ '(^|/)(\.|\.\.)(/|$)' THEN
      RAISE EXCEPTION 'allowed_workspace_roots must contain canonical non-root absolute paths'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

  IF TG_OP = 'INSERT' THEN
    IF NEW.revoked_at IS NOT NULL OR NEW.revoked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'new delegated lead grant must not start revoked' USING ERRCODE = '22023';
    END IF;
    IF NEW.grant_epoch <> 1 THEN
      RAISE EXCEPTION 'new delegated lead grant must start at grant_epoch 1' USING ERRCODE = '22023';
    END IF;
    IF NEW.expires_at <= statement_timestamp()
       OR NEW.expires_at > statement_timestamp() + interval '30 days' THEN
      RAISE EXCEPTION 'delegated lead grant expires_at must be between now and 30 days'
        USING ERRCODE = '22023';
    END IF;
  ELSE
    -- Identity columns are immutable.
    IF NEW.grant_id IS DISTINCT FROM OLD.grant_id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.grantor_user_id IS DISTINCT FROM OLD.grantor_user_id
       OR NEW.lead_principal_id IS DISTINCT FROM OLD.lead_principal_id
       OR NEW.device_id IS DISTINCT FROM OLD.device_id
       OR NEW.delegated_key_id IS DISTINCT FROM OLD.delegated_key_id
       OR NEW.delegated_key_fingerprint_sha256 IS DISTINCT FROM OLD.delegated_key_fingerprint_sha256
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'delegated lead grant identity fields are immutable' USING ERRCODE = '22023';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'revoked delegated lead grant is immutable' USING ERRCODE = '22023';
    END IF;
    IF NEW.grant_epoch <= OLD.grant_epoch THEN
      RAISE EXCEPTION 'grant_epoch must strictly increase on update' USING ERRCODE = '22023';
    END IF;

    -- Clean revocation path: allowed even after workspace archive, lead demotion, or device revocation.
    IF NEW.revoked_at IS NOT NULL THEN
      IF NEW.device_generation IS DISTINCT FROM OLD.device_generation
         OR NEW.capabilities IS DISTINCT FROM OLD.capabilities
         OR NEW.allowed_providers IS DISTINCT FROM OLD.allowed_providers
         OR NEW.max_runtime_mode IS DISTINCT FROM OLD.max_runtime_mode
         OR NEW.allowed_workspace_roots IS DISTINCT FROM OLD.allowed_workspace_roots
         OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'revocation must not modify grant scope fields' USING ERRCODE = '22023';
      END IF;
      RETURN NEW;
    END IF;

    -- Non-revocation update (narrow or renew): strictly monotonic narrowing only.
    IF NEW.revoked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'revoked_reason requires revoked_at' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.capabilities <@ OLD.capabilities) THEN
      RAISE EXCEPTION 'delegated lead grant capabilities can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.allowed_providers <@ OLD.allowed_providers) THEN
      RAISE EXCEPTION 'delegated lead grant allowed_providers can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.allowed_workspace_roots <@ OLD.allowed_workspace_roots) THEN
      RAISE EXCEPTION 'delegated lead grant allowed_workspace_roots can only be narrowed' USING ERRCODE = '22023';
    END IF;
    v_old_rank := CASE OLD.max_runtime_mode
      WHEN 'approval-required' THEN 1
      WHEN 'auto-accept-edits' THEN 2
      WHEN 'auto' THEN 3
    END;
    v_new_rank := CASE NEW.max_runtime_mode
      WHEN 'approval-required' THEN 1
      WHEN 'auto-accept-edits' THEN 2
      WHEN 'auto' THEN 3
    END;
    IF v_new_rank > v_old_rank THEN
      RAISE EXCEPTION 'delegated lead grant max_runtime_mode can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NEW.expires_at <= statement_timestamp()
       OR NEW.expires_at > statement_timestamp() + interval '30 days' THEN
      RAISE EXCEPTION 'delegated lead grant expires_at must be between now and 30 days'
        USING ERRCODE = '22023';
    END IF;
  END IF;

  -- 4. Live workspace, owner, active Workspace Lead, local seat, and enrolled host device liveness.
  SELECT EXISTS (
    SELECT 1
    FROM swarm.workspaces AS w
    JOIN swarm.memberships AS m
      ON m.workspace_id = w.workspace_id
     AND m.user_id = NEW.grantor_user_id
    JOIN swarm.agent_principals AS p
      ON p.principal_id = NEW.lead_principal_id
     AND p.owner_user_id = NEW.grantor_user_id
    JOIN swarm.agent_workspace_memberships AS awm
      ON awm.workspace_id = w.workspace_id
     AND awm.principal_id = NEW.lead_principal_id
     AND awm.owner_user_id = NEW.grantor_user_id
    JOIN swarm.devices AS d
      ON d.device_id = NEW.device_id
     AND d.user_id = NEW.grantor_user_id
    WHERE w.workspace_id = NEW.workspace_id
      AND w.archived_at IS NULL
      AND w.lead_agent_principal_id = NEW.lead_principal_id
      AND m.role = 'owner'
      AND m.revoked_at IS NULL
      AND p.transport = 'local'
      AND NOT p.turn_only
      AND p.revoked_at IS NULL
      AND awm.revoked_at IS NULL
      AND d.device_kind = 'host'
      AND d.revoked_at IS NULL
      AND d.device_generation = NEW.device_generation
      AND NOT EXISTS (
        SELECT 1
        FROM swarm.revocation_tombstones AS rt
        WHERE (rt.kind = 'agent_principal' AND rt.target_id = NEW.lead_principal_id)
           OR (rt.kind = 'device' AND rt.target_id = NEW.device_id)
      )
  ) INTO v_live_ok;

  IF NOT v_live_ok THEN
    RAISE EXCEPTION 'delegated lead grant requires active workspace owner, active local Workspace Lead, and matching active host device'
      USING ERRCODE = '22023';
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_lead_host_orchestration_grants() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_lead_host_orchestration_grants()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER lead_host_orchestration_grants_guard
  BEFORE INSERT OR UPDATE ON swarm.lead_host_orchestration_grants
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_lead_host_orchestration_grants();

CREATE FUNCTION swarm.lead_host_grants_bump_device_epoch()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
    UPDATE swarm.devices
    SET control_key_epoch = control_key_epoch + 1
    WHERE device_id = NEW.device_id
      AND revoked_at IS NULL;
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.lead_host_grants_bump_device_epoch() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.lead_host_grants_bump_device_epoch()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER lead_host_orchestration_grants_bump_device_epoch
  AFTER UPDATE OF revoked_at ON swarm.lead_host_orchestration_grants
  FOR EACH ROW
  EXECUTE FUNCTION swarm.lead_host_grants_bump_device_epoch();

CREATE FUNCTION swarm.cascade_revoke_lead_host_grants_on_device_revoke()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
    WITH revoked AS (
      UPDATE swarm.lead_host_orchestration_grants
      SET
        revoked_at = NEW.revoked_at,
        revoked_reason = 'device_revoked',
        grant_epoch = grant_epoch + 1,
        updated_at = statement_timestamp()
      WHERE device_id = NEW.device_id
        AND revoked_at IS NULL
      RETURNING grant_id, workspace_id, grantor_user_id, lead_principal_id, device_id, grant_epoch
    )
    INSERT INTO swarm.lead_host_orchestration_audit (
      grant_id,
      workspace_id,
      grantor_user_id,
      lead_principal_id,
      device_id,
      event_kind,
      grant_epoch,
      actor_kind,
      actor_id,
      reason,
      detail
    )
    SELECT
      r.grant_id,
      r.workspace_id,
      r.grantor_user_id,
      r.lead_principal_id,
      r.device_id,
      'grant_revoked',
      r.grant_epoch,
      'system',
      NEW.user_id,
      'device_revoked',
      jsonb_build_object('trigger', 'device_revoked')
    FROM revoked AS r;
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.cascade_revoke_lead_host_grants_on_device_revoke() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.cascade_revoke_lead_host_grants_on_device_revoke()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER devices_cascade_revoke_lead_host_grants
  AFTER UPDATE OF revoked_at ON swarm.devices
  FOR EACH ROW
  EXECUTE FUNCTION swarm.cascade_revoke_lead_host_grants_on_device_revoke();

ALTER TABLE swarm.lead_host_orchestration_grants OWNER TO swarm_admin;
ALTER TABLE swarm.lead_host_orchestration_grants ENABLE ROW LEVEL SECURITY;

CREATE POLICY lead_host_orchestration_grants_command_all
  ON swarm.lead_host_orchestration_grants
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.lead_host_orchestration_grants
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT SELECT, INSERT ON TABLE swarm.lead_host_orchestration_grants TO swarm_command;
GRANT UPDATE (
  device_generation,
  grant_epoch,
  capabilities,
  allowed_providers,
  max_runtime_mode,
  allowed_workspace_roots,
  expires_at,
  updated_at,
  revoked_at,
  revoked_reason
) ON TABLE swarm.lead_host_orchestration_grants TO swarm_command;

-- 2. Append-only audit table for delegated lead host orchestration grant lifecycle.
CREATE TABLE swarm.lead_host_orchestration_audit (
  audit_id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  grant_id          uuid NOT NULL REFERENCES swarm.lead_host_orchestration_grants (grant_id),
  workspace_id      uuid NOT NULL REFERENCES swarm.workspaces (workspace_id),
  grantor_user_id   uuid NOT NULL REFERENCES swarm.users (user_id),
  lead_principal_id uuid NOT NULL REFERENCES swarm.agent_principals (principal_id),
  device_id         uuid NOT NULL REFERENCES swarm.devices (device_id),
  event_kind        text NOT NULL CHECK (
                      event_kind IN ('grant_created', 'grant_narrowed', 'grant_renewed', 'grant_revoked')
                    ),
  grant_epoch       bigint NOT NULL CHECK (grant_epoch >= 1),
  actor_kind        text NOT NULL CHECK (actor_kind IN ('user', 'system')),
  actor_id          uuid NOT NULL,
  reason            text CHECK (reason IS NULL OR char_length(reason) BETWEEN 1 AND 200),
  detail            jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (
                      jsonb_typeof(detail) = 'object'
                      AND octet_length(detail::text) <= 4096
                    ),
  created_at        timestamptz NOT NULL DEFAULT statement_timestamp()
);

COMMENT ON TABLE swarm.lead_host_orchestration_audit IS
  'Append-only lifecycle audit log for delegated lead host orchestration grants. Never stores secrets or message bodies.';

CREATE INDEX lead_host_orchestration_audit_by_grant
  ON swarm.lead_host_orchestration_audit (grant_id, created_at DESC);

CREATE INDEX lead_host_orchestration_audit_by_grantor
  ON swarm.lead_host_orchestration_audit (grantor_user_id, created_at DESC);

CREATE FUNCTION swarm.forbid_lead_host_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  RAISE EXCEPTION 'lead_host_orchestration_audit is append-only' USING ERRCODE = '42501';
END;
$$;

ALTER FUNCTION swarm.forbid_lead_host_audit_mutation() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.forbid_lead_host_audit_mutation()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER lead_host_orchestration_audit_append_only
  BEFORE UPDATE OR DELETE ON swarm.lead_host_orchestration_audit
  FOR EACH ROW
  EXECUTE FUNCTION swarm.forbid_lead_host_audit_mutation();

ALTER TABLE swarm.lead_host_orchestration_audit OWNER TO swarm_admin;
ALTER TABLE swarm.lead_host_orchestration_audit ENABLE ROW LEVEL SECURITY;

CREATE POLICY lead_host_orchestration_audit_command_all
  ON swarm.lead_host_orchestration_audit
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.lead_host_orchestration_audit
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT SELECT, INSERT ON TABLE swarm.lead_host_orchestration_audit TO swarm_command;

-- 3. Narrow swarm_read SECURITY DEFINER RPCs.

-- 3a. Owner-only read of their own delegated lead host orchestration grants.
CREATE FUNCTION swarm_read.my_lead_host_orchestration_grants()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_claims jsonb := nullif(pg_catalog.current_setting('request.jwt.claims', true), '')::jsonb;
  v_viewer uuid;
BEGIN
  IF v_claims IS NULL
     OR v_claims ->> 'role' IS DISTINCT FROM 'authenticated'
     OR v_claims ? 'agent_principal_id'
     OR coalesce(v_claims ->> 'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN NULL;
  END IF;
  v_viewer := (v_claims ->> 'sub')::uuid;

  RETURN jsonb_build_object(
    'grants',
    coalesce(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'grant_id', g.grant_id,
            'workspace_id', g.workspace_id,
            'grantor_user_id', g.grantor_user_id,
            'lead_principal_id', g.lead_principal_id,
            'device_id', g.device_id,
            'device_generation', g.device_generation,
            'grant_epoch', g.grant_epoch,
            'delegated_key_id', g.delegated_key_id,
            'delegated_key_fingerprint_sha256', g.delegated_key_fingerprint_sha256,
            'capabilities', to_jsonb(g.capabilities),
            'allowed_providers', to_jsonb(g.allowed_providers),
            'max_runtime_mode', g.max_runtime_mode,
            'allowed_workspace_roots', to_jsonb(g.allowed_workspace_roots),
            'expires_at', g.expires_at,
            'created_at', g.created_at,
            'updated_at', g.updated_at,
            'revoked_at', g.revoked_at,
            'revoked_reason', g.revoked_reason
          )
          ORDER BY g.created_at DESC, g.grant_id
        )
        FROM swarm.lead_host_orchestration_grants AS g
        WHERE g.grantor_user_id = v_viewer
      ),
      '[]'::jsonb
    )
  );
END;
$$;

ALTER FUNCTION swarm_read.my_lead_host_orchestration_grants() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.my_lead_host_orchestration_grants()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.my_lead_host_orchestration_grants()
  TO authenticated, swarm_read;

-- 3b. Delegated Lead viewer ticket context for dark `relay-auth` `lane: "delegated_lead"`.
--     Verifies live local agent credential, live grant, live active Workspace Lead status,
--     live workspace owner membership, and live matching host device.
CREATE FUNCTION swarm_read.relay_delegated_lead_ticket_context(
  p_grant_id uuid,
  p_device_id uuid,
  p_token_hash bytea
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_tok record;
  v_grant record;
BEGIN
  IF p_grant_id IS NULL OR p_device_id IS NULL OR p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  SELECT
    t.token_id,
    t.principal_id,
    t.device_id,
    t.revoked_at AS token_revoked_at,
    t.expires_at AS token_expires_at,
    t.surrender_only,
    t.renewal_grant_id,
    r.ended_at AS run_ended_at,
    d.revoked_at AS device_revoked_at,
    p.owner_user_id,
    p.transport AS principal_transport,
    p.turn_only AS principal_turn_only,
    p.revoked_at AS principal_revoked_at,
    rg.revoked_at AS grant_revoked_at,
    rg.suspension_active AS grant_suspension_active,
    rg.horizon_expires_at AS grant_horizon_expires_at,
    rg.connection_expired_at AS grant_connection_expired_at,
    rg.connection_expires_at AS grant_connection_expires_at
  INTO v_tok
  FROM swarm.agent_tokens AS t
  JOIN swarm.agent_runs AS r
    ON r.run_id = t.run_id
  JOIN swarm.devices AS d
    ON d.device_id = t.device_id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = t.principal_id
  LEFT JOIN swarm.renewal_grants AS rg
    ON rg.renewal_grant_id = t.renewal_grant_id
  WHERE t.token_hash = p_token_hash;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  IF v_tok.token_revoked_at IS NOT NULL
     OR v_tok.token_expires_at <= statement_timestamp()
     OR v_tok.surrender_only
     OR v_tok.run_ended_at IS NOT NULL
     OR v_tok.device_revoked_at IS NOT NULL
     OR v_tok.principal_transport <> 'local'
     OR v_tok.principal_turn_only
     OR v_tok.principal_revoked_at IS NOT NULL
     OR (
       v_tok.renewal_grant_id IS NOT NULL
       AND (
         v_tok.grant_revoked_at IS NOT NULL
         OR v_tok.grant_suspension_active IS TRUE
         OR v_tok.grant_horizon_expires_at <= statement_timestamp()
         OR v_tok.grant_connection_expired_at IS NOT NULL
         OR (
           v_tok.grant_connection_expires_at IS NOT NULL
           AND v_tok.grant_connection_expires_at <= statement_timestamp()
         )
       )
     )
     OR EXISTS (
       SELECT 1
       FROM swarm.revocation_tombstones AS rt
       WHERE (rt.kind = 'agent_principal' AND rt.target_id = v_tok.principal_id)
          OR (rt.kind = 'device' AND rt.target_id = v_tok.device_id)
          OR (rt.kind = 'token' AND rt.target_id = v_tok.token_id)
     ) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  SELECT
    g.grant_id,
    g.grant_epoch,
    g.workspace_id,
    g.grantor_user_id,
    g.lead_principal_id,
    g.device_id,
    g.device_generation,
    g.delegated_key_id,
    g.delegated_key_fingerprint_sha256,
    g.capabilities,
    g.allowed_providers,
    g.max_runtime_mode,
    g.allowed_workspace_roots,
    g.expires_at,
    d.control_key_epoch
  INTO v_grant
  FROM swarm.lead_host_orchestration_grants AS g
  JOIN swarm.workspaces AS w
    ON w.workspace_id = g.workspace_id
  JOIN swarm.memberships AS m
    ON m.workspace_id = g.workspace_id
   AND m.user_id = g.grantor_user_id
  JOIN swarm.agent_workspace_memberships AS awm
    ON awm.workspace_id = g.workspace_id
   AND awm.principal_id = g.lead_principal_id
   AND awm.owner_user_id = g.grantor_user_id
  JOIN swarm.devices AS d
    ON d.device_id = g.device_id
   AND d.user_id = g.grantor_user_id
  WHERE g.grant_id = p_grant_id
    AND g.device_id = p_device_id
    AND g.lead_principal_id = v_tok.principal_id
    AND g.grantor_user_id = v_tok.owner_user_id
    AND g.revoked_at IS NULL
    AND g.expires_at > statement_timestamp()
    AND w.archived_at IS NULL
    AND w.lead_agent_principal_id = g.lead_principal_id
    AND m.role = 'owner'
    AND m.revoked_at IS NULL
    AND awm.revoked_at IS NULL
    AND d.device_kind = 'host'
    AND d.revoked_at IS NULL
    AND d.device_generation = g.device_generation
    AND NOT EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE (rt.kind = 'device' AND rt.target_id = d.device_id)
         OR (rt.kind = 'agent_principal' AND rt.target_id = g.lead_principal_id)
    );

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'grant_id', v_grant.grant_id,
    'grant_epoch', v_grant.grant_epoch,
    'workspace_id', v_grant.workspace_id,
    'grantor_user_id', v_grant.grantor_user_id,
    'lead_principal_id', v_grant.lead_principal_id,
    'device_id', v_grant.device_id,
    'device_generation', v_grant.device_generation,
    'control_key_epoch', v_grant.control_key_epoch,
    'delegated_key_id', v_grant.delegated_key_id,
    'delegated_key_fingerprint_sha256', v_grant.delegated_key_fingerprint_sha256,
    'capabilities', to_jsonb(v_grant.capabilities),
    'allowed_providers', to_jsonb(v_grant.allowed_providers),
    'max_runtime_mode', v_grant.max_runtime_mode,
    'allowed_workspace_roots', to_jsonb(v_grant.allowed_workspace_roots),
    'grant_expires_at', v_grant.expires_at
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_delegated_lead_ticket_context(uuid, uuid, bytea) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_delegated_lead_ticket_context(uuid, uuid, bytea)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_delegated_lead_ticket_context(uuid, uuid, bytea)
  TO swarm_read;

-- 3c. Live Host Broker revocation and authority check RPC for `relay-auth` `POST /host/grant-status`.
--     Caller MUST verify the host's Ed25519 request signature against `identity_pubkey_ed25519`
--     before inspecting or returning any field from this context.
CREATE FUNCTION swarm_read.relay_host_delegated_grant_status(
  p_device_id uuid,
  p_device_generation bigint,
  p_grant_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_grant record;
  v_reason text := NULL;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_grant_id IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT
    d.device_id,
    d.user_id,
    d.device_generation,
    d.identity_pubkey_ed25519,
    d.control_key_epoch
  INTO v_device
  FROM swarm.devices AS d
  WHERE d.device_id = p_device_id
    AND d.device_kind = 'host'
    AND d.revoked_at IS NULL
    AND d.device_generation = p_device_generation
    AND NOT EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE rt.kind = 'device'
        AND rt.target_id = d.device_id
    );

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  SELECT
    g.grant_id,
    g.grant_epoch,
    g.workspace_id,
    g.grantor_user_id,
    g.lead_principal_id,
    g.device_id,
    g.device_generation,
    g.delegated_key_id,
    g.delegated_key_fingerprint_sha256,
    g.capabilities,
    g.allowed_providers,
    g.max_runtime_mode,
    g.allowed_workspace_roots,
    g.expires_at,
    g.revoked_at,
    w.archived_at AS workspace_archived_at,
    w.lead_agent_principal_id AS workspace_lead_principal_id,
    m.role AS grantor_role,
    m.revoked_at AS grantor_membership_revoked_at,
    p.transport AS principal_transport,
    p.turn_only AS principal_turn_only,
    p.revoked_at AS principal_revoked_at,
    awm.principal_id AS seat_membership_principal_id,
    awm.revoked_at AS seat_membership_revoked_at,
    EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE rt.kind = 'agent_principal'
        AND rt.target_id = g.lead_principal_id
    ) AS principal_tombstoned
  INTO v_grant
  FROM swarm.lead_host_orchestration_grants AS g
  JOIN swarm.workspaces AS w
    ON w.workspace_id = g.workspace_id
  LEFT JOIN swarm.memberships AS m
    ON m.workspace_id = g.workspace_id
   AND m.user_id = g.grantor_user_id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = g.lead_principal_id
   AND p.owner_user_id = g.grantor_user_id
  LEFT JOIN swarm.agent_workspace_memberships AS awm
    ON awm.workspace_id = g.workspace_id
   AND awm.principal_id = g.lead_principal_id
   AND awm.owner_user_id = g.grantor_user_id
  WHERE g.grant_id = p_grant_id
    AND g.device_id = v_device.device_id
    AND g.grantor_user_id = v_device.user_id;

  IF NOT FOUND THEN
    v_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= statement_timestamp() THEN
    v_reason := 'grant_expired';
  ELSIF v_grant.device_generation <> v_device.device_generation THEN
    v_reason := 'device_generation_mismatch';
  ELSIF v_grant.workspace_archived_at IS NOT NULL THEN
    v_reason := 'workspace_archived';
  ELSIF v_grant.workspace_lead_principal_id IS DISTINCT FROM v_grant.lead_principal_id THEN
    v_reason := 'lead_demoted';
  ELSIF v_grant.grantor_role IS DISTINCT FROM 'owner' OR v_grant.grantor_membership_revoked_at IS NOT NULL THEN
    v_reason := 'grantor_not_owner';
  ELSIF v_grant.principal_transport <> 'local'
     OR v_grant.principal_turn_only
     OR v_grant.principal_revoked_at IS NOT NULL
     OR v_grant.principal_tombstoned THEN
    v_reason := 'principal_revoked';
  ELSIF v_grant.seat_membership_principal_id IS NULL OR v_grant.seat_membership_revoked_at IS NOT NULL THEN
    v_reason := 'seat_removed_from_workspace';
  END IF;

  IF v_reason IS NOT NULL THEN
    RETURN jsonb_build_object(
      'device_id', v_device.device_id,
      'device_generation', v_device.device_generation,
      'owner_user_id', v_device.user_id,
      'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
      'control_key_epoch', v_device.control_key_epoch,
      'active', false,
      'reason', v_reason
    );
  END IF;

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'control_key_epoch', v_device.control_key_epoch,
    'active', true,
    'grant', jsonb_build_object(
      'grant_id', v_grant.grant_id,
      'grant_epoch', v_grant.grant_epoch,
      'workspace_id', v_grant.workspace_id,
      'grantor_user_id', v_grant.grantor_user_id,
      'lead_principal_id', v_grant.lead_principal_id,
      'device_id', v_grant.device_id,
      'device_generation', v_grant.device_generation,
      'delegated_key_id', v_grant.delegated_key_id,
      'delegated_key_fingerprint_sha256', v_grant.delegated_key_fingerprint_sha256,
      'capabilities', to_jsonb(v_grant.capabilities),
      'allowed_providers', to_jsonb(v_grant.allowed_providers),
      'max_runtime_mode', v_grant.max_runtime_mode,
      'allowed_workspace_roots', to_jsonb(v_grant.allowed_workspace_roots),
      'grant_expires_at', v_grant.expires_at
    )
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_host_delegated_grant_status(uuid, bigint, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_delegated_grant_status(uuid, bigint, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_delegated_grant_status(uuid, bigint, uuid)
  TO swarm_read;
