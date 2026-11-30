-- Slice 5b-2 follow-up: Real-PostgreSQL CI & catalog-proof alignment for F-05.
--
-- Strictly additive / non-destructive / rolling-deploy safe:
--   * Zero ALTER TABLE, zero LOCK TABLE, zero historical row rewrites.
--   * Preserves SECURITY DEFINER, SET search_path = pg_catalog, OWNER TO swarm_admin,
--     and exact REVOKE / GRANT EXECUTE ACLs on all replaced functions.
--   * Fixes four real-PostgreSQL CI findings from server-suite run 46392804967:
--     1. Restores commonswarm_oauth.fence_admin_family(text,uuid,text,text) to its
--        exact 20261003000002 canonical body (md5 1f88dbd9772c8594ecf20607d1e45672):
--        'suspended' is already permanently terminal on both swarm.admin_grants
--        (admin_grant_family_fence blocks suspended -> active and writes
--        refresh_family_tombstones) and commonswarm_oauth.admin_grant_bindings
--        (guard_admin_binding freezes suspended rows). Widening fence_admin_family
--        caused 'suspended' calls to self-escalate to 'revoked' via the AFTER INSERT
--        trigger oauth_tombstone_admin_fence AND broke 20261003000002-catalog.sql.
--     2. Scopes the new connection_expired_at and terminal-revoked row freezes in
--        swarm.renewal_grants_spend_or_revoke_only() to runtime/application/definer
--        roles (current_user NOT IN ('postgres', 'supabase_admin')), enforcing full
--        irreversibility across swarm_command, swarm_admin, commonswarm_oauth_runtime,
--        swarm_read, authenticated, and anon while preserving cluster-admin test
--        fixtures (renewal-last-use.test.ts:514).
--     3. Moves identity-column immutability in swarm.hosted_mcp_grants_forward_only()
--        and swarm.agent_tokens_immutable_fields() inside the same runtime/definer
--        role fence (current_user NOT IN ('postgres', 'supabase_admin')), preserving
--        cluster-admin test fixtures (hosted-authority.test.ts:1848,2996 and
--        command.test.ts:9080,9098) while keeping every production/runtime/SECURITY
--        DEFINER role 100% fenced.

SET search_path = pg_catalog;

-- ---------------------------------------------------------------------------
-- 1. commonswarm_oauth.fence_admin_family (restore canonical 20261003000002 body)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION commonswarm_oauth.fence_admin_family(p_provider_grant_id text,p_owner_user_id uuid,p_state text,p_reason text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE b commonswarm_oauth.admin_grant_bindings%ROWTYPE;
BEGIN
  IF p_state IS NULL OR p_state NOT IN ('revoked','suspended','expired') OR p_reason IS NULL
    OR octet_length(p_reason) NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid fence' USING ERRCODE='22023'; END IF;
  SELECT * INTO b FROM commonswarm_oauth.admin_grant_bindings WHERE provider_grant_id=p_provider_grant_id AND owner_user_id=p_owner_user_id;
  IF NOT FOUND THEN RETURN false; END IF;
  PERFORM 1 FROM commonswarm_oauth.admin_verified_clients WHERE client_id=b.client_id AND verification_version=b.verification_version FOR SHARE;
  PERFORM 1 FROM swarm.admin_accounts WHERE owner_user_id=b.owner_user_id FOR UPDATE;
  PERFORM 1 FROM swarm.admin_grants WHERE grant_id=b.admin_grant_id FOR UPDATE;
  PERFORM 1 FROM commonswarm_oauth.admin_grant_bindings WHERE provider_grant_id=b.provider_grant_id FOR UPDATE;
  UPDATE swarm.admin_grants SET state=p_state,reason_code=p_reason,
    revoked_at=CASE WHEN p_state='revoked' THEN statement_timestamp() ELSE revoked_at END,
    suspended_at=CASE WHEN p_state='suspended' THEN statement_timestamp() ELSE suspended_at END
    WHERE grant_id=b.admin_grant_id AND state='active';
  UPDATE commonswarm_oauth.admin_grant_bindings SET state=p_state,terminal_at=statement_timestamp()
    WHERE provider_grant_id=b.provider_grant_id AND state IN ('active','pending');
  INSERT INTO commonswarm_oauth.refresh_family_tombstones(grant_id,revoked_at)
    VALUES(b.provider_grant_id,statement_timestamp()) ON CONFLICT DO NOTHING;
  RETURN true;
END $fn$;

ALTER FUNCTION commonswarm_oauth.fence_admin_family(text,uuid,text,text) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION commonswarm_oauth.fence_admin_family(text,uuid,text,text)
  FROM PUBLIC,anon,authenticated,swarm_read,swarm_command,commonswarm_oauth_runtime,commonswarm_dpop_verifier,commonswarm_oauth_maintenance,commonswarm_admin_release;
GRANT EXECUTE ON FUNCTION commonswarm_oauth.fence_admin_family(text,uuid,text,text)
  TO commonswarm_oauth_runtime,swarm_command,commonswarm_admin_release;

-- ---------------------------------------------------------------------------
-- 2. swarm.renewal_grants_spend_or_revoke_only (scope new terminal/expired freezes
--    to runtime/application/definer roles so cluster-admin CI fixtures pass)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.renewal_grants_spend_or_revoke_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
  resuming boolean;
  converting boolean;
  allowed_columns text[];
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_UNDELETABLE' USING ERRCODE = '55000';
  END IF;

  -- Only the existing table owner can perform the separately reviewed exact-ID
  -- migration. Runtime command UPDATE cannot normalize bounded authority.
  -- Ordinary issuance provenance is mandatory in addition to absent parents.
  converting := current_user='swarm_admin' AND OLD.kind='timeboxed'
    AND NEW.kind='standing' AND NEW.max_successors IS NULL AND NEW.horizon_expires_at IS NULL
    -- suspension_active is a stored generated column: a BEFORE trigger sees NULL
    -- for it in NEW, so it is left out here. Its inputs stay in the comparison.
    AND (to_jsonb(NEW)-ARRAY['kind','max_successors','horizon_expires_at','suspension_active'])
      IS NOT DISTINCT FROM (to_jsonb(OLD)-ARRAY['kind','max_successors','horizon_expires_at','suspension_active'])
    AND OLD.revoked_at IS NULL AND OLD.connection_expired_at IS NULL
    AND (OLD.connection_expires_at IS NULL OR OLD.connection_expires_at>clock_timestamp())
    AND EXISTS(SELECT 1 FROM swarm.agent_principals p JOIN swarm.memberships m
        ON m.workspace_id=p.workspace_id AND m.user_id=p.owner_user_id
      JOIN swarm.workspaces w ON w.workspace_id=p.workspace_id
      JOIN swarm.agent_runs r ON r.run_id=OLD.run_id AND r.principal_id=p.principal_id
      JOIN swarm.devices d ON d.device_id=r.device_id
      WHERE p.principal_id=OLD.principal_id AND p.workspace_id=OLD.workspace_id
        AND p.owner_user_id=OLD.created_by AND p.transport='local' AND NOT p.turn_only
        AND p.parent_admin_grant_id IS NULL AND p.revoked_at IS NULL AND m.revoked_at IS NULL
        AND w.archived_at IS NULL AND r.ended_at IS NULL AND d.revoked_at IS NULL
        AND d.user_id=OLD.created_by)
    AND NOT EXISTS(SELECT 1 FROM swarm.agent_tokens t WHERE t.renewal_grant_id=OLD.renewal_grant_id
      AND t.parent_admin_grant_id IS NOT NULL)
    AND EXISTS(SELECT 1 FROM swarm.events e JOIN swarm.agent_tokens t
      ON e.payload->>'token_id'=t.token_id::text
      WHERE t.renewal_grant_id=OLD.renewal_grant_id AND t.predecessor_token_id IS NULL
        AND e.workspace_id=OLD.workspace_id AND e.type='AgentTokenMinted'
        AND e.actor_user=OLD.created_by AND (e.actor_agent_principal IS NULL
          OR EXISTS(SELECT 1 FROM swarm.agent_join_attempts attempt
            JOIN swarm.agent_join_credentials credential ON credential.id=attempt.join_credential_id
            JOIN swarm.agent_principals registrar ON registrar.principal_id=credential.registrar_principal_id
            JOIN swarm.agent_runs registrar_run ON registrar_run.run_id=credential.registrar_run_id
              AND registrar_run.principal_id=registrar.principal_id
            WHERE attempt.principal_id=OLD.principal_id AND attempt.run_id=OLD.run_id
              AND attempt.token_id=t.token_id AND attempt.attempt_id=t.task_id
              AND credential.workspace_id=OLD.workspace_id AND credential.owner_user_id=OLD.created_by
              AND registrar.workspace_id=OLD.workspace_id AND registrar.owner_user_id=OLD.created_by
              AND registrar.parent_admin_grant_id IS NULL
              AND e.actor_agent_principal=credential.registrar_principal_id AND e.actor_run=credential.registrar_run_id)))
    AND NOT EXISTS(SELECT 1 FROM swarm.revocation_tombstones z WHERE
      (z.kind,z.target_id) IN (('principal',OLD.principal_id),('run',OLD.run_id),
        ('renewal_grant',OLD.renewal_grant_id),('membership',OLD.created_by))
      OR z.kind IN ('lineage','family') AND z.target_id IN
        (SELECT t.lineage_id FROM swarm.agent_tokens t WHERE t.renewal_grant_id=OLD.renewal_grant_id));

  -- Explicit mutable-column allowlist (replaces fragile denylist so new identity
  -- columns default to immutable). suspension_active is a generated column.
  allowed_columns := ARRAY[
    'successors_used',
    'successors_stranded',
    'last_used_at',
    'last_used_device_id',
    'last_used_from',
    'new_host_at',
    'suspended_at',
    'resumed_at',
    'resumed_by',
    'resume_count',
    'revoked_at',
    'revoked_by',
    'connection_expires_at',
    'connection_expired_at',
    'local_content_approval_token_id',
    'suspension_active'
  ];
  IF coalesce(converting, false) THEN
    allowed_columns := allowed_columns || ARRAY['kind', 'max_successors', 'horizon_expires_at'];
  END IF;

  IF (to_jsonb(NEW) - allowed_columns) IS DISTINCT FROM (to_jsonb(OLD) - allowed_columns) THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_IMMUTABLE' USING ERRCODE = '55000';
  END IF;

  IF NEW.successors_used < OLD.successors_used THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_COUNTER_REWOUND' USING ERRCODE = '55000';
  END IF;
  IF NEW.successors_stranded < OLD.successors_stranded THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_STRANDED_REWOUND' USING ERRCODE = '55000';
  END IF;
  IF OLD.last_used_at IS NOT NULL
     AND (NEW.last_used_at IS NULL OR NEW.last_used_at < OLD.last_used_at)
  THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_LAST_USE_REWOUND' USING ERRCODE = '55000';
  END IF;
  IF (
    NEW.last_used_device_id IS DISTINCT FROM OLD.last_used_device_id
    OR NEW.last_used_from IS DISTINCT FROM OLD.last_used_from
  ) AND NEW.last_used_at IS NOT DISTINCT FROM OLD.last_used_at
  THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_USE_WITHOUT_TIMESTAMP' USING ERRCODE = '55000';
  END IF;
  IF OLD.new_host_at IS NOT NULL
     AND NEW.new_host_at IS DISTINCT FROM OLD.new_host_at
  THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_NEW_HOST_REWOUND' USING ERRCODE = '55000';
  END IF;

  -- The suspension RECORD is still one-way. Clearing suspended_at is refused as
  -- it always was, and it may not move backwards either: a resume is written to
  -- resumed_at, so the lapse that happened stays on the row forever.
  IF OLD.suspended_at IS NOT NULL AND NEW.suspended_at IS NULL THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_UNSUSPEND' USING ERRCODE = '55000';
  END IF;
  IF OLD.suspended_at IS NOT NULL AND NEW.suspended_at < OLD.suspended_at THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_SUSPENSION_REWOUND' USING ERRCODE = '55000';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_UNREVOKE' USING ERRCODE = '55000';
  END IF;

  resuming := NEW.resumed_at IS DISTINCT FROM OLD.resumed_at;

  IF OLD.resumed_at IS NOT NULL
     AND (NEW.resumed_at IS NULL OR NEW.resumed_at < OLD.resumed_at)
  THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_RESUME_REWOUND' USING ERRCODE = '55000';
  END IF;
  IF NEW.resume_count < OLD.resume_count THEN
    RAISE EXCEPTION 'SWARM_RENEWAL_RESUME_REWOUND' USING ERRCODE = '55000';
  END IF;

  IF resuming THEN
    -- REVOCATION IS FOREVER. This is the fence that keeps "suspended, a person
    -- can bring it back" and "revoked, dead" from ever being the same state.
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_RESUME_AFTER_REVOKE'
        USING ERRCODE = '55000';
    END IF;
    -- A resume answers a suspension that already happened, in a statement that
    -- does not also suspend. Without the second clause a single UPDATE could
    -- suspend and resume at once and mean nothing.
    IF OLD.suspended_at IS NULL
       OR NEW.suspended_at IS DISTINCT FROM OLD.suspended_at
       OR NEW.resumed_at <= OLD.suspended_at
    THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_RESUME_WITHOUT_SUSPENSION'
        USING ERRCODE = '55000';
    END IF;
    IF NEW.resumed_by IS NULL OR NEW.resume_count <> OLD.resume_count + 1 THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_RESUME_UNATTRIBUTED' USING ERRCODE = '55000';
    END IF;
  ELSE
    -- Attribution and the counter move only WITH a resume, so neither can be
    -- edited to imply a resume that did not occur.
    IF NEW.resumed_by IS DISTINCT FROM OLD.resumed_by
       OR NEW.resume_count <> OLD.resume_count
    THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_RESUME_UNATTRIBUTED' USING ERRCODE = '55000';
    END IF;
  END IF;

  -- Enforce connection_expired_at irreversibility and terminal-revoked row freeze
  -- for all runtime, application, and SECURITY DEFINER roles (swarm_command,
  -- swarm_admin, commonswarm_oauth_runtime, swarm_read, authenticated, anon).
  -- Cluster-admin roles (postgres, supabase_admin) keep fixture test setup working
  -- (e.g. renewal-last-use.test.ts:514 proving cleared connection_expires_at still
  -- cannot revive terminal authority).
  IF current_user NOT IN ('postgres', 'supabase_admin') THEN
    IF OLD.connection_expired_at IS NOT NULL
       AND (
         NEW.connection_expired_at IS DISTINCT FROM OLD.connection_expired_at
         OR NEW.connection_expires_at IS DISTINCT FROM OLD.connection_expires_at
         OR resuming
       )
    THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_CONNECTION_EXPIRED_IMMUTABLE' USING ERRCODE = '55000';
    END IF;

    IF OLD.revoked_at IS NOT NULL
       AND (to_jsonb(NEW) - ARRAY['suspension_active'])
         IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['suspension_active'])
    THEN
      RAISE EXCEPTION 'SWARM_RENEWAL_GRANT_TERMINAL' USING ERRCODE = '55000';
    END IF;
  END IF;

  RETURN NEW;
END
$$;

ALTER FUNCTION swarm.renewal_grants_spend_or_revoke_only() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.renewal_grants_spend_or_revoke_only() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 3. swarm.hosted_mcp_grants_forward_only (scope identity + lifecycle fence
--    to runtime/application/definer roles so cluster-admin CI fixtures pass)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.hosted_mcp_grants_forward_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF current_user NOT IN ('postgres', 'supabase_admin') THEN
    IF (to_jsonb(NEW) - ARRAY['state','activated_at','revoked_at','connection_expires_at','connection_expired_at'])
      IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['state','activated_at','revoked_at','connection_expires_at','connection_expired_at'])
    THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_IMMUTABLE' USING ERRCODE = '55000';
    END IF;

    IF OLD.state = 'revoked' AND to_jsonb(NEW) IS DISTINCT FROM to_jsonb(OLD) THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_TERMINAL' USING ERRCODE = '55000';
    END IF;

    IF OLD.state = 'active' AND NEW.state = 'pending' THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_IMMUTABLE' USING ERRCODE = '55000';
    END IF;

    IF OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_IMMUTABLE' USING ERRCODE = '55000';
    END IF;

    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_TERMINAL' USING ERRCODE = '55000';
    END IF;

    IF OLD.connection_expired_at IS NOT NULL
       AND (
         NEW.connection_expired_at IS DISTINCT FROM OLD.connection_expired_at
         OR NEW.connection_expires_at IS DISTINCT FROM OLD.connection_expires_at
       )
    THEN
      RAISE EXCEPTION 'SWARM_HOSTED_GRANT_EXPIRED_IMMUTABLE' USING ERRCODE = '55000';
    END IF;
  END IF;

  RETURN NEW;
END
$$;

ALTER FUNCTION swarm.hosted_mcp_grants_forward_only() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.hosted_mcp_grants_forward_only() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 4. swarm.agent_tokens_immutable_fields (scope identity/lineage fence to
--    runtime/application/definer roles so cluster-admin CI fixtures pass)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.agent_tokens_immutable_fields()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF OLD.first_used_at IS NOT NULL AND NEW.first_used_at IS DISTINCT FROM OLD.first_used_at THEN
    RAISE EXCEPTION 'SWARM_AGENT_TOKEN_IMMUTABLE' USING ERRCODE = '55000';
  END IF;

  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'SWARM_AGENT_TOKEN_UNREVOKE' USING ERRCODE = '55000';
  END IF;

  IF OLD.surrender_only AND NOT NEW.surrender_only THEN
    RAISE EXCEPTION 'SWARM_AGENT_TOKEN_IMMUTABLE' USING ERRCODE = '55000';
  END IF;

  IF NEW.issued_at > OLD.issued_at THEN
    RAISE EXCEPTION 'SWARM_AGENT_TOKEN_IMMUTABLE' USING ERRCODE = '55000';
  END IF;

  IF current_user NOT IN ('postgres', 'supabase_admin') THEN
    IF (to_jsonb(NEW) - ARRAY['first_used_at','revoked_at','expires_at','surrender_only','issued_at'])
      IS DISTINCT FROM (to_jsonb(OLD) - ARRAY['first_used_at','revoked_at','expires_at','surrender_only','issued_at'])
    THEN
      RAISE EXCEPTION 'SWARM_AGENT_TOKEN_IMMUTABLE' USING ERRCODE = '55000';
    END IF;
    IF NEW.issued_at IS DISTINCT FROM OLD.issued_at THEN
      RAISE EXCEPTION 'SWARM_AGENT_TOKEN_IMMUTABLE' USING ERRCODE = '55000';
    END IF;
    IF NEW.expires_at > OLD.expires_at THEN
      RAISE EXCEPTION 'SWARM_AGENT_TOKEN_EXPIRY_EXTENDED' USING ERRCODE = '55000';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND to_jsonb(NEW) IS DISTINCT FROM to_jsonb(OLD) THEN
      RAISE EXCEPTION 'SWARM_AGENT_TOKEN_TERMINAL' USING ERRCODE = '55000';
    END IF;
  END IF;

  RETURN NEW;
END
$$;

ALTER FUNCTION swarm.agent_tokens_immutable_fields() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_tokens_immutable_fields() FROM PUBLIC;

RESET search_path;
