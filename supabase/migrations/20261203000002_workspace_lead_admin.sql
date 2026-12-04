-- Workspace Lead admin powers (To-Do df912f53):
-- An active, live, non-revoked Workspace Lead (`swarm.workspaces.lead_agent_principal_id`)
-- may exercise workspace admin operations at Admin level — NEVER Owner level, NEVER
-- closing/archiving/deleting a workspace, and NEVER removing, demoting, revoking, or
-- altering a workspace owner.
--
-- Strictly additive / rolling-deploy safe:
--   * Zero ALTER TABLE, zero LOCK TABLE, zero historical row backfills.
--   * Preserves SECURITY DEFINER, SET search_path = pg_catalog, OWNER TO swarm_admin,
--     and exact REVOKE / GRANT EXECUTE ACLs.

SET search_path = pg_catalog;

-- 1. Authoritative check for an active, live, non-revoked, non-registrar Workspace Lead.
CREATE OR REPLACE FUNCTION swarm.workspace_lead_admin_live(p_workspace uuid, p_principal uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT p_workspace IS NOT NULL
    AND p_principal IS NOT NULL
    AND swarm.workspace_live_lead(p_workspace) = p_principal
    AND NOT EXISTS (
      SELECT 1 FROM swarm.agent_join_credentials c
      WHERE c.registrar_principal_id = p_principal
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
  IF NOT swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) THEN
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

-- 3. Workspace Lead local agent workspace membership eligibility and mutation (with F-01 delivery cleanup).
CREATE OR REPLACE FUNCTION swarm.local_agent_membership_allowed_as_lead(
  p_workspace uuid,
  p_principal uuid,
  p_lead_principal uuid,
  p_add boolean
) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT swarm.workspace_lead_admin_live(p_workspace, p_lead_principal)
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
          NOT p_add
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
  IF NOT swarm.local_agent_membership_allowed_as_lead(p_workspace, p_principal, p_lead_principal, p_add) THEN
    RETURN false;
  END IF;
  SELECT owner_user_id INTO v_lead_owner
  FROM swarm.agent_principals
  WHERE principal_id = p_lead_principal
    AND revoked_at IS NULL;
  IF v_lead_owner IS NULL THEN
    RETURN false;
  END IF;
  IF p_add THEN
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
  IF NOT swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) THEN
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
    IF NOT swarm.change_local_agent_membership_as_lead(p_workspace, p.principal_id, p_lead_principal, false) THEN
      RAISE EXCEPTION 'LOCAL_MEMBERSHIP_FORBIDDEN' USING ERRCODE = '42501';
    END IF;
  END LOOP;
END $$;

ALTER FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.remove_local_agents_for_member_as_lead(uuid, uuid, uuid) TO swarm_command;

-- 5. Extend remove_hosted_agents_for_member(4-arg) to accept active Workspace Lead on non-owner targets.
CREATE OR REPLACE FUNCTION swarm.remove_hosted_agents_for_member(
  p_workspace uuid,
  p_owner uuid,
  p_actor uuid,
  p_agent uuid
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_agent IS NOT NULL
    AND NOT swarm.seat_admin_delegation_live(p_agent, p_actor, p_workspace)
    AND NOT (
      swarm.workspace_lead_admin_live(p_workspace, p_agent)
      AND EXISTS (
        SELECT 1 FROM swarm.agent_principals ap
        WHERE ap.principal_id = p_agent
          AND ap.owner_user_id = p_actor
          AND ap.revoked_at IS NULL
      )
      AND p_owner <> p_actor
      AND NOT EXISTS (
        SELECT 1 FROM swarm.memberships tm
        WHERE tm.workspace_id = p_workspace
          AND tm.user_id = p_owner
          AND tm.role = 'owner'
          AND tm.revoked_at IS NULL
      )
    ) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'delegated member removal refused';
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

-- 6. Extend household permission audit trigger to accept active Workspace Lead on:
--    - remove_member (Admin ceiling: never revokes an owner or actor)
--    - household_approve_connection / household_withdraw_connection (under owner's confirmed consent;
--      never modifies household_workspace_boundaries or household_member_content_roles).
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
    is_seat_admin := (command_kind = 'remove_member')
      AND swarm.seat_admin_delegation_live(agent, actor, NEW.workspace_id);
    is_workspace_lead := (command_kind IN ('remove_member', 'household_approve_connection', 'household_withdraw_connection'))
      AND swarm.workspace_lead_admin_live(NEW.workspace_id, agent)
      AND EXISTS (
        SELECT 1 FROM swarm.agent_principals ap
        WHERE ap.principal_id = agent
          AND ap.owner_user_id = actor
          AND ap.revoked_at IS NULL
      );
    IF NOT is_seat_admin AND NOT is_workspace_lead THEN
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
    IF is_seat_admin THEN
      IF member_role <> 'owner' THEN
        RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household delegated actor refused';
      END IF;
      member_role := 'admin';
    ELSIF is_workspace_lead AND command_kind = 'remove_member' THEN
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
    IF is_workspace_lead AND target = actor THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'workspace lead cannot revoke its own human owner';
    END IF;
  ELSIF command_kind = 'household_withdraw_connection' THEN
    IF TG_TABLE_NAME <> 'household_content_connections' OR TG_OP <> 'UPDATE' THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household withdrawal may only update connections';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.owner_user_id <> actor
      OR (to_jsonb(NEW) - 'revoked_at') IS DISTINCT FROM (to_jsonb(OLD) - 'revoked_at') THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household withdrawal may only revoke owned connections';
    END IF;
  ELSIF command_kind = 'household_approve_connection' AND (TG_TABLE_NAME <> 'household_content_connections' OR TG_OP NOT IN ('INSERT', 'UPDATE')) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household approval may only write connections';
  ELSIF TG_TABLE_NAME = 'household_workspace_boundaries' THEN
    IF agent IS NOT NULL OR TG_OP <> 'INSERT' OR member_role <> 'owner' OR (NEW.purpose = 'personal' AND NEW.owner_user_id <> actor) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household owner confirmation required';
    END IF;
  ELSIF TG_TABLE_NAME = 'household_member_content_roles' THEN
    IF agent IS NOT NULL OR NEW.user_id <> actor OR NOT EXISTS (
      SELECT 1 FROM swarm.household_workspace_boundaries b
      WHERE b.workspace_id = NEW.workspace_id
        AND (b.purpose = 'shared' OR b.owner_user_id = actor)
    ) THEN
      RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'household independent confirmation required';
    END IF;
  ELSE
    IF NEW.owner_user_id <> actor OR NOT EXISTS (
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

-- 7. Extend swarm.conversation_remove so the active Workspace Lead can remove non-owner
--    humans from public channels (parity with human admins), while hard-refusing removal
--    of any live workspace owner by any agent.
CREATE OR REPLACE FUNCTION swarm.conversation_remove(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid,
  p_member_kind text, p_member uuid
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  t record;
  v_lead_admin boolean;
  v_manager boolean;
BEGIN
  PERFORM 1 FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace FOR UPDATE;
  SELECT * INTO t FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation);
  v_lead_admin := p_actor_kind = 'agent'
    AND swarm.workspace_lead_admin_live(p_workspace, p_actor);
  IF t.kind IS NULL OR (NOT t.visible AND NOT (v_lead_admin AND t.kind = 'public_channel')) THEN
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
  v_manager := (t.created_by_kind = p_actor_kind AND t.created_by_principal = p_actor)
    OR (p_actor_kind = 'user' AND t.created_by_kind = 'agent' AND EXISTS (
      SELECT 1 FROM swarm.agent_principals AS p
      WHERE p.principal_id = t.created_by_principal AND p.owner_user_id = p_actor))
    OR (p_actor_kind = 'user' AND EXISTS (
      SELECT 1 FROM swarm.memberships AS m
      WHERE m.workspace_id = p_workspace AND m.user_id = p_actor AND m.revoked_at IS NULL
        AND m.role IN ('owner', 'admin')))
    OR v_lead_admin;
  IF NOT v_manager THEN
    RETURN jsonb_build_object('status', 'forbidden', 'channel_id', t.channel_id);
  END IF;
  IF NOT swarm.conversation_member_leave(p_conversation, p_member_kind, p_member) THEN
    RETURN jsonb_build_object('status', 'not_a_member', 'channel_id', t.channel_id);
  END IF;
  RETURN jsonb_build_object('status', 'ok', 'kind', t.kind, 'channel_id', t.channel_id, 'changed', true);
END;
$$;

ALTER FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.conversation_remove(uuid, text, uuid, uuid, text, uuid) TO swarm_command;

RESET search_path;
