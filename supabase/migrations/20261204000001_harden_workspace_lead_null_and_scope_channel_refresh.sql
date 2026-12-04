-- Forward hardening migration for 20261203000001 (agent channel create human auto-join + refresh)
-- and 20261203000002 (Workspace Lead admin powers):
--
-- Part A (SEV-1 SQL 3-valued NULL fix + sibling nullable predicate hardening):
-- 1. `swarm.workspace_lead_admin_live(p_workspace, p_principal)` previously evaluated
--    `swarm.workspace_live_lead(p_workspace) = p_principal`. When a workspace has no lead
--    (`lead_agent_principal_id IS NULL`), `workspace_live_lead` returns NULL, making `=` return
--    NULL so `IF NOT swarm.workspace_lead_admin_live(...)` guards evaluated `IF NULL` and skipped
--    the refusal. Wrap in `coalesce(..., false)` with explicit `IS TRUE` so it always returns a
--    strict non-null boolean.
-- 2. Harden every caller in 20261203000002 against 3-valued NULL logic:
--    - `set_workspace_lead_as_lead`: explicit non-null checks and `IS NOT TRUE`.
--    - `local_agent_membership_allowed_as_lead` & `change_local_agent_membership_as_lead`:
--      refuse NULL `p_add` (and any NULL identity argument) before mutation; wrap result in
--      `coalesce(..., false)` and test `IS NOT TRUE`.
--    - `remove_local_agents_for_member_as_lead`: explicit non-null checks and `IS NOT TRUE`.
--    - `remove_hosted_agents_for_member(4-arg)`: test both authorization paths fail-closed
--      (`IS TRUE` / `IS NOT TRUE`, explicit required input checks).
--    - `audit_household_permission()`: coalesce both `is_seat_admin` and `is_workspace_lead` to
--      non-null booleans and guard with `IS NOT TRUE` / `IS DISTINCT FROM`.
--    - `conversation_remove(...)`: coalesce `v_lead_admin` and every disjunct of `v_manager`, and
--      guard visibility and manager checks with `IS NOT TRUE` so nullable creator fields or actor
--      inputs can never leave an OR expression NULL.
--
-- Part B (Scoped Realtime channel refresh frames):
-- 3. Drop the blanket `conversation_members_notify_member_refresh` and
--    `channel_members_notify_member_refresh` triggers and `swarm.notify_member_channel_membership()`
--    introduced in 20261203000001, which over-emitted `'signal'` frames on `#general` setup joins,
--    private channel creation, and open-to-private conversions.
-- 4. Emit `swarm.send_member_channel_refresh_frame(NEW.workspace_id, v_human.user_id)` strictly
--    inside `swarm.conversation_creator_joins()` when an agent creates an open (`public_channel`)
--    channel and auto-joins active workspace humans.
--
-- Strictly rolling-deploy safe: zero ALTER TABLE, zero LOCK TABLE, zero backfills; preserves
-- SECURITY DEFINER, SET search_path = pg_catalog, OWNER TO swarm_admin, and exact ACLs.

SET search_path = pg_catalog;

-- ============================================================================
-- Part A: Fail-closed Workspace Lead SQL guards (zero 3-valued NULL bypasses)
-- ============================================================================

-- 1. Strict non-null boolean check for an active, live, non-revoked, non-registrar Workspace Lead.
CREATE OR REPLACE FUNCTION swarm.workspace_lead_admin_live(p_workspace uuid, p_principal uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT coalesce(
    p_workspace IS NOT NULL
      AND p_principal IS NOT NULL
      AND (swarm.workspace_live_lead(p_workspace) = p_principal) IS TRUE
      AND NOT EXISTS (
        SELECT 1 FROM swarm.agent_join_credentials c
        WHERE c.registrar_principal_id = p_principal
      ),
    false
  )
$$;

ALTER FUNCTION swarm.workspace_lead_admin_live(uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.workspace_lead_admin_live(uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.workspace_lead_admin_live(uuid, uuid) TO swarm_command;

-- 2. Workspace Lead delegation of set_workspace_lead (transfer or clear lead).
CREATE OR REPLACE FUNCTION swarm.set_workspace_lead_as_lead(
  p_workspace uuid,
  p_target_principal uuid,
  p_lead_principal uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_workspace IS NULL
    OR p_lead_principal IS NULL
    OR swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) IS NOT TRUE THEN
    RETURN false;
  END IF;
  IF p_target_principal IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM swarm.agent_principals p
    JOIN swarm.agent_workspace_memberships am
      ON am.principal_id = p.principal_id
     AND am.workspace_id = p_workspace
     AND am.revoked_at IS NULL
    JOIN swarm.memberships owner
      ON owner.workspace_id = p_workspace
     AND owner.user_id = p.owner_user_id
     AND owner.revoked_at IS NULL
    WHERE p.principal_id = p_target_principal
      AND p.revoked_at IS NULL
      AND p.transport = 'local'
      AND NOT p.turn_only
      AND NOT EXISTS (
        SELECT 1 FROM swarm.agent_join_credentials c
        WHERE c.registrar_principal_id = p_target_principal
      )
  ) THEN
    RETURN false;
  END IF;
  UPDATE swarm.workspaces
  SET lead_agent_principal_id = p_target_principal
  WHERE workspace_id = p_workspace
    AND archived_at IS NULL;
  RETURN FOUND;
END $$;

ALTER FUNCTION swarm.set_workspace_lead_as_lead(uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.set_workspace_lead_as_lead(uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.set_workspace_lead_as_lead(uuid, uuid, uuid) TO swarm_command;

-- 3. Workspace Lead local agent workspace membership eligibility and mutation (refuses NULL p_add).
CREATE OR REPLACE FUNCTION swarm.local_agent_membership_allowed_as_lead(
  p_workspace uuid,
  p_principal uuid,
  p_lead_principal uuid,
  p_add boolean
) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT coalesce(
    p_workspace IS NOT NULL
      AND p_principal IS NOT NULL
      AND p_lead_principal IS NOT NULL
      AND p_add IS NOT NULL
      AND (swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) IS TRUE)
      AND EXISTS (
        SELECT 1 FROM swarm.agent_principals p
        JOIN swarm.memberships owner
          ON owner.workspace_id = p_workspace
         AND owner.user_id = p.owner_user_id
        JOIN swarm.workspaces target
          ON target.workspace_id = p_workspace
        WHERE p.principal_id = p_principal
          AND p.transport = 'local'
          AND NOT p.turn_only
          AND p.revoked_at IS NULL
          AND owner.revoked_at IS NULL
          AND target.archived_at IS NULL
          AND NOT EXISTS (
            SELECT 1 FROM swarm.agent_join_credentials c
            WHERE c.registrar_principal_id = p_principal
          )
          AND (
            (p_add IS FALSE)
            OR EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships am
              JOIN swarm.workspaces origin ON origin.workspace_id = am.workspace_id
              JOIN swarm.memberships om
                ON om.workspace_id = am.workspace_id
               AND om.user_id = p.owner_user_id
              WHERE am.principal_id = p_principal
                AND origin.org_id = target.org_id
                AND am.revoked_at IS NULL
                AND om.revoked_at IS NULL
                AND origin.archived_at IS NULL
            )
            OR EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships am
              JOIN swarm.workspaces origin ON origin.workspace_id = p.workspace_id
              WHERE am.principal_id = p_principal
                AND am.workspace_id = p_workspace
                AND origin.org_id = target.org_id
            )
          )
      ),
    false
  )
$$;

ALTER FUNCTION swarm.local_agent_membership_allowed_as_lead(uuid, uuid, uuid, boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.local_agent_membership_allowed_as_lead(uuid, uuid, uuid, boolean)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.local_agent_membership_allowed_as_lead(uuid, uuid, uuid, boolean) TO swarm_command;

CREATE OR REPLACE FUNCTION swarm.change_local_agent_membership_as_lead(
  p_workspace uuid,
  p_principal uuid,
  p_lead_principal uuid,
  p_add boolean
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_lead_owner uuid;
BEGIN
  IF p_workspace IS NULL
    OR p_principal IS NULL
    OR p_lead_principal IS NULL
    OR p_add IS NULL
    OR swarm.local_agent_membership_allowed_as_lead(p_workspace, p_principal, p_lead_principal, p_add) IS NOT TRUE THEN
    RETURN false;
  END IF;
  SELECT owner_user_id INTO v_lead_owner
  FROM swarm.agent_principals
  WHERE principal_id = p_lead_principal
    AND revoked_at IS NULL;
  IF v_lead_owner IS NULL THEN
    RETURN false;
  END IF;
  IF p_add IS TRUE THEN
    INSERT INTO swarm.agent_workspace_memberships (principal_id, workspace_id, owner_user_id, added_by)
    SELECT p_principal, p_workspace, p.owner_user_id, v_lead_owner
    FROM swarm.agent_principals p
    WHERE p.principal_id = p_principal
    ON CONFLICT (principal_id, workspace_id) DO UPDATE
      SET revoked_at = NULL,
          added_by = v_lead_owner,
          added_at = clock_timestamp()
      WHERE swarm.agent_workspace_memberships.revoked_at IS NOT NULL;
    PERFORM set_config('cswarm.membership_removal', 'true', true);
    INSERT INTO swarm.agent_execution_sessions (principal_id, workspace_id, session_id, lifecycle_state, expired_at)
    SELECT principal_id, p_workspace, gen_random_uuid(), 'enabled', clock_timestamp()
    FROM swarm.agent_principals
    WHERE principal_id = p_principal AND managed_at IS NOT NULL
    ON CONFLICT (principal_id, workspace_id) DO UPDATE
      SET lifecycle_state = 'enabled'
      WHERE swarm.agent_execution_sessions.lifecycle_state = 'disabled';
    PERFORM set_config('cswarm.membership_removal', 'false', true);
    PERFORM swarm.advance_seat_lifecycle_epoch(p_principal, p_workspace);
  ELSE
    UPDATE swarm.agent_workspace_memberships
    SET revoked_at = clock_timestamp()
    WHERE principal_id = p_principal
      AND workspace_id = p_workspace
      AND revoked_at IS NULL;
    PERFORM set_config('cswarm.membership_removal', 'true', true);
    UPDATE swarm.agent_execution_sessions
    SET key_hash = NULL,
        lifecycle_state = 'disabled',
        expired_at = clock_timestamp(),
        generation = generation + 1
    WHERE principal_id = p_principal
      AND workspace_id = p_workspace;
    PERFORM set_config('cswarm.membership_removal', 'false', true);
    DELETE FROM swarm.agent_wake_leases
    WHERE principal_id = p_principal AND workspace_id = p_workspace;
    DELETE FROM swarm.h0_poll_locks
    WHERE principal_id = p_principal AND workspace_id = p_workspace;
    UPDATE swarm.signal_deliveries
    SET
      session_id = NULL,
      session_generation = NULL,
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      last_lease_id = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE last_lease_id END,
      last_leased_by = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE last_leased_by END,
      acked_at = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE acked_at END,
      ack_via = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE ack_via END,
      ack_outcome = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE ack_outcome END,
      updated_at = clock_timestamp()
    WHERE recipient_agent_principal_id = p_principal
      AND workspace_id = p_workspace
      AND surfaced_at IS NULL
      AND (acked_at IS NULL OR ack_outcome = 'queued');
    UPDATE swarm.household_content_connections
    SET revoked_at = clock_timestamp()
    WHERE principal_id = p_principal
      AND workspace_id = p_workspace
      AND hosted_grant_id IS NULL
      AND revoked_at IS NULL;
  END IF;
  RETURN true;
END $$;

ALTER FUNCTION swarm.change_local_agent_membership_as_lead(uuid, uuid, uuid, boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.change_local_agent_membership_as_lead(uuid, uuid, uuid, boolean)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.change_local_agent_membership_as_lead(uuid, uuid, uuid, boolean) TO swarm_command;

-- 4. Collateral local agent removal when an active Workspace Lead removes a non-owner member.
CREATE OR REPLACE FUNCTION swarm.remove_local_agents_for_member_as_lead(
  p_workspace uuid,
  p_owner uuid,
  p_lead_principal uuid
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  p record;
BEGIN
  IF p_workspace IS NULL
    OR p_owner IS NULL
    OR p_lead_principal IS NULL
    OR swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) IS NOT TRUE THEN
    RAISE EXCEPTION 'WORKSPACE_LEAD_FORBIDDEN' USING ERRCODE = '42501';
  END IF;
  -- Hard invariant: Workspace Lead can NEVER remove a workspace owner or its own human owner.
  IF EXISTS (
    SELECT 1 FROM swarm.memberships m
    WHERE m.workspace_id = p_workspace
      AND m.user_id = p_owner
      AND m.role = 'owner'
      AND m.revoked_at IS NULL
  ) OR EXISTS (
    SELECT 1 FROM swarm.agent_principals ap
    WHERE ap.principal_id = p_lead_principal
      AND ap.owner_user_id = p_owner
  ) THEN
    RAISE EXCEPTION 'WORKSPACE_LEAD_CANNOT_REMOVE_OWNER' USING ERRCODE = '42501';
  END IF;
  FOR p IN
    SELECT am.principal_id
    FROM swarm.agent_workspace_memberships am
    JOIN swarm.agent_principals a USING (principal_id)
    WHERE am.workspace_id = p_workspace
      AND am.owner_user_id = p_owner
      AND am.revoked_at IS NULL
      AND a.transport = 'local'
    ORDER BY am.principal_id
  LOOP
    IF swarm.change_local_agent_membership_as_lead(p_workspace, p.principal_id, p_lead_principal, false) IS NOT TRUE THEN
      RAISE EXCEPTION 'LOCAL_MEMBERSHIP_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
  END LOOP;
END $$;

ALTER FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid) TO swarm_command;

-- 5. Fail-closed remove_hosted_agents_for_member(4-arg): explicit input checks and IS TRUE on both paths.
CREATE OR REPLACE FUNCTION swarm.remove_hosted_agents_for_member(
  p_workspace uuid,
  p_owner uuid,
  p_actor uuid,
  p_agent uuid
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_seat_admin_ok boolean := false;
  v_lead_admin_ok boolean := false;
BEGIN
  IF p_agent IS NOT NULL THEN
    IF p_workspace IS NULL OR p_owner IS NULL OR p_actor IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'delegated member removal refused';
    END IF;
    v_seat_admin_ok := coalesce(
      swarm.seat_admin_delegation_live(p_agent, p_actor, p_workspace) IS TRUE,
      false
    );
    v_lead_admin_ok := coalesce(
      (swarm.workspace_lead_admin_live(p_workspace, p_agent) IS TRUE)
        AND EXISTS (
          SELECT 1 FROM swarm.agent_principals ap
          WHERE ap.principal_id = p_agent
            AND ap.owner_user_id = p_actor
            AND ap.revoked_at IS NULL
        )
        AND p_owner IS DISTINCT FROM p_actor
        AND NOT EXISTS (
          SELECT 1 FROM swarm.memberships tm
          WHERE tm.workspace_id = p_workspace
            AND tm.user_id = p_owner
            AND tm.role = 'owner'
            AND tm.revoked_at IS NULL
        ),
      false
    );
    IF v_seat_admin_ok IS NOT TRUE AND v_lead_admin_ok IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'delegated member removal refused';
    END IF;
  END IF;
  UPDATE swarm.agent_workspace_memberships am
  SET revoked_at = coalesce(am.revoked_at, clock_timestamp())
  WHERE am.workspace_id = p_workspace
    AND am.owner_user_id = p_owner
    AND EXISTS (
      SELECT 1 FROM swarm.agent_principals p
      WHERE p.principal_id = am.principal_id
        AND p.transport = 'hosted_mcp'
    );
  UPDATE swarm.hosted_mcp_agent_workspace_adds
  SET revoked_at = coalesce(revoked_at, clock_timestamp())
  WHERE workspace_id = p_workspace AND owner_user_id = p_owner;
  UPDATE swarm.hosted_mcp_grant_workspaces
  SET revoked_at = coalesce(revoked_at, clock_timestamp())
  WHERE workspace_id = p_workspace AND owner_user_id = p_owner;
  UPDATE swarm.hosted_mcp_seats
  SET revoked_at = coalesce(revoked_at, clock_timestamp())
  WHERE workspace_id = p_workspace AND owner_user_id = p_owner;
  UPDATE swarm.hosted_mcp_seat_handles h
  SET revoked_at = coalesce(h.revoked_at, clock_timestamp())
  FROM swarm.hosted_mcp_seats s
  WHERE h.seat_id = s.seat_id
    AND s.workspace_id = p_workspace
    AND s.owner_user_id = p_owner;
  INSERT INTO swarm.revocation_tombstones (kind, target_id, created_by, created_by_agent_principal)
  SELECT 'hosted_seat', seat_id, p_actor, p_agent
  FROM swarm.hosted_mcp_seats
  WHERE workspace_id = p_workspace AND owner_user_id = p_owner
  ON CONFLICT DO NOTHING;
  UPDATE swarm.household_content_connections
  SET revoked_at = coalesce(revoked_at, clock_timestamp())
  WHERE workspace_id = p_workspace
    AND owner_user_id = p_owner
    AND hosted_grant_id IS NOT NULL;
END $$;

ALTER FUNCTION swarm.remove_hosted_agents_for_member(uuid, uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.remove_hosted_agents_for_member(uuid, uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.remove_hosted_agents_for_member(uuid, uuid, uuid, uuid) TO swarm_command;

-- 6. Coalesce both delegated booleans and guard nullable comparisons in audit_household_permission().
CREATE OR REPLACE FUNCTION swarm.audit_household_permission() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog AS $$
DECLARE
  actor uuid;
  request_id text;
  digest text;
  member_role text;
  command_kind text;
  target uuid;
  target_role text;
  agent uuid;
  is_seat_admin boolean := false;
  is_workspace_lead boolean := false;
BEGIN
  -- Privileged fixture/operator writes remain subject to the normal release policy.
  IF current_user <> 'swarm_command' THEN RETURN NEW; END IF;
  actor := nullif(current_setting('cswarm.household_actor', true), '')::uuid;
  request_id := nullif(current_setting('cswarm.household_request', true), '');
  digest := nullif(current_setting('cswarm.household_digest', true), '');
  IF actor IS NULL OR request_id IS NULL OR digest IS NULL OR digest !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household confirmation context required';
  END IF;
  command_kind := coalesce(nullif(current_setting('cswarm.household_command', true), ''), 'household_permissions');
  agent := nullif(current_setting('cswarm.household_agent_principal', true), '')::uuid;
  IF agent IS NOT NULL THEN
    is_seat_admin := coalesce(
      (command_kind = 'remove_member')
        AND (swarm.seat_admin_delegation_live(agent, actor, NEW.workspace_id) IS TRUE),
      false
    );
    is_workspace_lead := coalesce(
      (command_kind IN ('remove_member', 'household_approve_connection', 'household_withdraw_connection'))
        AND (swarm.workspace_lead_admin_live(NEW.workspace_id, agent) IS TRUE)
        AND EXISTS (
          SELECT 1 FROM swarm.agent_principals ap
          WHERE ap.principal_id = agent
            AND ap.owner_user_id = actor
            AND ap.revoked_at IS NULL
        ),
      false
    );
    IF is_seat_admin IS NOT TRUE AND is_workspace_lead IS NOT TRUE THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household delegated actor refused';
    END IF;
  END IF;
  IF command_kind NOT IN ('household_permissions', 'household_approve_connection', 'household_withdraw_connection', 'remove_member') THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household command kind refused';
  END IF;
  SELECT m.role INTO member_role
  FROM swarm.memberships m
  JOIN swarm.workspaces w USING (workspace_id)
  WHERE m.workspace_id = NEW.workspace_id
    AND m.user_id = actor
    AND m.revoked_at IS NULL
    AND w.archived_at IS NULL;
  IF member_role IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household membership required';
  END IF;
  IF agent IS NOT NULL THEN
    IF is_seat_admin IS TRUE THEN
      IF member_role IS DISTINCT FROM 'owner' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household delegated actor refused';
      END IF;
      member_role := 'admin';
    ELSIF is_workspace_lead IS TRUE AND command_kind = 'remove_member' THEN
      -- Workspace Lead always runs at Admin ceiling for member removal (never Owner).
      member_role := 'admin';
    END IF;
  END IF;
  IF command_kind = 'remove_member' THEN
    IF TG_OP <> 'UPDATE' OR TG_TABLE_NAME NOT IN ('household_member_content_roles', 'household_content_connections') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'member removal may only revoke content';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
      OR (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'member removal may only stamp revoked content';
    END IF;
    IF member_role NOT IN ('owner', 'admin') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'member removal requires owner or admin';
    END IF;
    IF TG_TABLE_NAME = 'household_member_content_roles' THEN
      target := NEW.user_id;
    ELSE
      target := NEW.owner_user_id;
    END IF;
    SELECT m.role INTO target_role
    FROM swarm.memberships m
    WHERE m.workspace_id = NEW.workspace_id AND m.user_id = target;
    IF target_role IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'member removal target is not in this workspace';
    END IF;
    IF member_role = 'admin' AND target_role = 'owner' THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'member removal cannot revoke an owner';
    END IF;
    IF is_workspace_lead IS TRUE AND target IS NOT DISTINCT FROM actor THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'workspace lead cannot revoke its own human owner';
    END IF;
  ELSIF command_kind = 'household_withdraw_connection' THEN
    IF TG_TABLE_NAME <> 'household_content_connections' OR TG_OP <> 'UPDATE' THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household withdrawal may only update connections';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.owner_user_id IS DISTINCT FROM actor
      OR (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household withdrawal may only revoke owned connections';
    END IF;
  ELSIF command_kind = 'household_approve_connection' AND (TG_TABLE_NAME <> 'household_content_connections' OR TG_OP NOT IN ('INSERT', 'UPDATE')) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household approval may only write connections';
  ELSIF TG_TABLE_NAME = 'household_workspace_boundaries' THEN
    IF agent IS NOT NULL OR TG_OP <> 'INSERT' OR member_role IS DISTINCT FROM 'owner' OR (NEW.purpose = 'personal' AND NEW.owner_user_id IS DISTINCT FROM actor) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household owner confirmation required';
    END IF;
  ELSIF TG_TABLE_NAME = 'household_member_content_roles' THEN
    IF agent IS NOT NULL OR NEW.user_id IS DISTINCT FROM actor OR NOT EXISTS (
      SELECT 1 FROM swarm.household_workspace_boundaries b
      WHERE b.workspace_id = NEW.workspace_id
        AND (b.purpose = 'shared' OR b.owner_user_id = actor)
    ) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household independent confirmation required';
    END IF;
  ELSE
    IF NEW.owner_user_id IS DISTINCT FROM actor OR NOT EXISTS (
      SELECT 1 FROM swarm.household_member_content_roles r
      JOIN swarm.household_workspace_boundaries b USING (workspace_id)
      WHERE r.workspace_id = NEW.workspace_id
        AND r.user_id = actor
        AND r.revoked_at IS NULL
        AND r.content_consent_id = NEW.consent_receipt_id
        AND b.purpose = NEW.purpose
        AND (b.purpose = 'shared' OR b.owner_user_id = actor)
        AND (r.content_role = 'editor' OR NEW.operations = ARRAY['read']::text[])
    ) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household connection consent required';
    END IF;
  END IF;
  INSERT INTO swarm.household_object_audit (
    audit_id, workspace_id, command_id, actor_user, actor_principal,
    occurred_at, command_kind, request_digest, outcome, reason_code
  ) VALUES (
    gen_random_uuid(), NEW.workspace_id, request_id, actor, agent,
    clock_timestamp(), command_kind, digest, 'committed', TG_TABLE_NAME
  );
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.audit_household_permission() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.audit_household_permission()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 7. Harden conversation_remove visibility and manager checks against nullable creator/actor inputs.
CREATE OR REPLACE FUNCTION swarm.conversation_remove(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid,
  p_member_kind text, p_member uuid
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  t record;
  v_lead_admin boolean := false;
  v_manager boolean := false;
BEGIN
  PERFORM 1 FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace FOR UPDATE;
  SELECT * INTO t FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation);
  v_lead_admin := coalesce(
    p_actor_kind = 'agent'
      AND (swarm.workspace_lead_admin_live(p_workspace, p_actor) IS TRUE),
    false
  );
  IF t.kind IS NULL OR (t.visible IS NOT TRUE AND NOT (v_lead_admin IS TRUE AND t.kind = 'public_channel')) THEN
    RETURN jsonb_build_object('status', 'not_found');
  ELSIF t.kind = 'private_channel' THEN
    RETURN jsonb_build_object('status', 'private_channel', 'channel_id', t.channel_id);
  ELSIF t.kind IN ('dm', 'group_dm') THEN
    RETURN jsonb_build_object('status', 'fixed_members', 'kind', t.kind);
  ELSIF t.kind = 'general' THEN
    RETURN jsonb_build_object('status', 'everyone_in_general');
  ELSIF t.kind = 'public_channel' AND p_member_kind = 'agent' THEN
    RETURN jsonb_build_object('status', 'channel_agent_membership_managed', 'channel_id', t.channel_id);
  END IF;
  -- Hard invariant: an agent (including the active Workspace Lead) can never remove a workspace owner.
  IF p_actor_kind = 'agent' AND p_member_kind = 'user' AND EXISTS (
    SELECT 1 FROM swarm.memberships AS m
    WHERE m.workspace_id = p_workspace AND m.user_id = p_member
      AND m.revoked_at IS NULL AND m.role = 'owner'
  ) THEN
    RETURN jsonb_build_object('status', 'forbidden', 'channel_id', t.channel_id);
  END IF;
  -- canManageChannel for a public channel: its creator, the owner of the agent that created it,
  -- a workspace owner or admin, or the active Workspace Lead.
  v_manager := coalesce(
    (t.created_by_kind = p_actor_kind AND t.created_by_principal = p_actor),
    false
  )
    OR coalesce(
      (p_actor_kind = 'user' AND t.created_by_kind = 'agent' AND EXISTS (
        SELECT 1 FROM swarm.agent_principals AS p
        WHERE p.principal_id = t.created_by_principal AND p.owner_user_id = p_actor)),
      false
    )
    OR coalesce(
      (p_actor_kind = 'user' AND EXISTS (
        SELECT 1 FROM swarm.memberships AS m
        WHERE m.workspace_id = p_workspace AND m.user_id = p_actor AND m.revoked_at IS NULL
          AND m.role IN ('owner', 'admin'))),
      false
    )
    OR (v_lead_admin IS TRUE);
  IF v_manager IS NOT TRUE THEN
    RETURN jsonb_build_object('status', 'forbidden', 'channel_id', t.channel_id);
  END IF;
  IF swarm.conversation_member_leave(p_conversation, p_member_kind, p_member) IS NOT TRUE THEN
    RETURN jsonb_build_object('status', 'not_a_member', 'channel_id', t.channel_id);
  END IF;
  RETURN jsonb_build_object('status', 'ok', 'kind', t.kind, 'channel_id', t.channel_id, 'changed', true);
END;
$$;

ALTER FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid) TO swarm_command;

-- ============================================================================
-- Part B: Scope member channel refresh Realtime frames to agent open channel auto-join
-- ============================================================================

DROP TRIGGER IF EXISTS conversation_members_notify_member_refresh ON swarm.conversation_members;
DROP TRIGGER IF EXISTS channel_members_notify_member_refresh ON swarm.channel_members;
DROP FUNCTION IF EXISTS swarm.notify_member_channel_membership();

CREATE OR REPLACE FUNCTION swarm.conversation_creator_joins() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_human record;
BEGIN
  IF EXISTS (
    SELECT 1
    FROM swarm.conversations AS c
    WHERE c.conversation_id = NEW.channel_id
      AND c.workspace_id = NEW.workspace_id
      AND c.kind = 'public_channel'
  ) THEN
    IF swarm.actor_can_access_channel(
      NEW.workspace_id,
      NULL,
      NEW.created_by_kind,
      NEW.created_by_principal
    ) IS TRUE THEN
      PERFORM swarm.conversation_member_join(
        NEW.channel_id,
        NEW.workspace_id,
        NEW.created_by_kind,
        NEW.created_by_principal
      );
    END IF;

    IF NEW.created_by_kind = 'agent' THEN
      -- Serialize with `swarm.conversation_person_upkeep` (member revocation) on the workspace
      -- conversation lock BEFORE reading `swarm.memberships` so a concurrent revocation cannot
      -- complete cleanup before uncommitted auto-joined `conversation_members` rows become visible.
      PERFORM swarm.conversation_lock_workspace(NEW.workspace_id);

      FOR v_human IN
        SELECT m.user_id
        FROM swarm.memberships AS m
        WHERE m.workspace_id = NEW.workspace_id
          AND m.revoked_at IS NULL
        ORDER BY m.user_id
      LOOP
        IF swarm.actor_can_access_channel(
          NEW.workspace_id,
          NEW.channel_id,
          'user',
          v_human.user_id
        ) IS TRUE THEN
          PERFORM swarm.conversation_member_join(
            NEW.channel_id,
            NEW.workspace_id,
            'user',
            v_human.user_id
          );
          PERFORM swarm.send_member_channel_refresh_frame(
            NEW.workspace_id,
            v_human.user_id
          );
        END IF;
      END LOOP;
    END IF;
  END IF;
  RETURN NULL;
END;
$$;

ALTER FUNCTION swarm.conversation_creator_joins() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_creator_joins()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- Positive-control migration assertions.
DO $$
DECLARE
  fn_src text := (
    SELECT prosrc
    FROM pg_proc
    WHERE oid = 'swarm.conversation_creator_joins()'::regprocedure
  );
  conv_notify_trig text := (
    SELECT t.tgname
    FROM pg_trigger AS t
    WHERE t.tgrelid = 'swarm.conversation_members'::regclass
      AND t.tgname = 'conversation_members_notify_member_refresh'
      AND NOT t.tgisinternal
  );
  ch_notify_trig text := (
    SELECT t.tgname
    FROM pg_trigger AS t
    WHERE t.tgrelid = 'swarm.channel_members'::regclass
      AND t.tgname = 'channel_members_notify_member_refresh'
      AND NOT t.tgisinternal
  );
BEGIN
  IF swarm.workspace_lead_admin_live(gen_random_uuid(), gen_random_uuid()) IS NOT FALSE THEN
    RAISE EXCEPTION 'workspace_lead_admin_live must return strict false (never NULL) when no workspace lead exists';
  END IF;
  IF swarm.workspace_lead_admin_live(NULL, gen_random_uuid()) IS NOT FALSE
    OR swarm.workspace_lead_admin_live(gen_random_uuid(), NULL) IS NOT FALSE THEN
    RAISE EXCEPTION 'workspace_lead_admin_live must return strict false for NULL inputs';
  END IF;
  IF swarm.local_agent_membership_allowed_as_lead(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), NULL) IS NOT FALSE
    OR swarm.local_agent_membership_allowed_as_lead(gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), true) IS NOT FALSE THEN
    RAISE EXCEPTION 'local_agent_membership_allowed_as_lead must return strict false for NULL p_add or absent lead';
  END IF;
  IF conv_notify_trig IS NOT NULL OR ch_notify_trig IS NOT NULL THEN
    RAISE EXCEPTION 'blanket member channel refresh triggers must be dropped';
  END IF;
  IF to_regprocedure('swarm.notify_member_channel_membership()') IS NOT NULL THEN
    RAISE EXCEPTION 'notify_member_channel_membership() must be dropped';
  END IF;
  IF fn_src IS NULL
    OR position('created_by_kind = ''agent''' IN fn_src) = 0
    OR position('conversation_lock_workspace(NEW.workspace_id)' IN fn_src) = 0
    OR position('revoked_at IS NULL' IN fn_src) = 0
    OR position('send_member_channel_refresh_frame' IN fn_src) = 0 THEN
    RAISE EXCEPTION 'conversation_creator_joins missing scoped agent open-channel refresh logic';
  END IF;
END;
$$;

RESET search_path;
