-- Rejoining or unarchiving does not restore agents. The owner must explicitly
-- add them again. Account credentials can still serve other workspaces.
LOCK TABLE swarm.workspaces, swarm.memberships, swarm.agent_workspace_memberships
  IN SHARE ROW EXCLUSIVE MODE;

-- A null owner covers the whole workspace. The backfill passes two nulls.
-- Use the same predicate in all three cases, including a missing owner row.
CREATE FUNCTION swarm.revoke_exited_agent_memberships(p_workspace uuid, p_owner uuid)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  seat record;
  revoked bigint := 0;
BEGIN
  FOR seat IN
    UPDATE swarm.agent_workspace_memberships AS am SET revoked_at = now()
    FROM swarm.workspaces AS w, swarm.agent_principals AS p
    WHERE w.workspace_id = am.workspace_id AND p.principal_id = am.principal_id
      AND (p_workspace IS NULL OR am.workspace_id = p_workspace)
      AND (p_owner IS NULL OR am.owner_user_id = p_owner)
      AND am.revoked_at IS NULL
      AND (w.archived_at IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM swarm.memberships AS m
        WHERE m.workspace_id = am.workspace_id AND m.user_id = am.owner_user_id
          AND m.revoked_at IS NULL
      ))
    RETURNING am.workspace_id, am.principal_id, p.transport
  LOOP
    revoked := revoked + 1;
    -- The manual change_*_agent_membership functions require a live workspace
    -- and owner. Match their removal effects only for rows just revoked here.
    IF seat.transport = 'local' THEN
      UPDATE swarm.agent_execution_sessions
      SET key_hash = NULL, lifecycle_state = 'disabled', expired_at = clock_timestamp(),
          generation = generation + 1
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id;
      DELETE FROM swarm.agent_wake_leases
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id;
      -- h0_poll_locks_guard forbids DELETE. Release as H0 does, retaining the listener ID.
      UPDATE swarm.h0_poll_locks
      SET waiting = false, expires_at = greatest(acquired_at, clock_timestamp())
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id
        AND (waiting OR expires_at > clock_timestamp());
      UPDATE swarm.signal_deliveries
      SET session_id = NULL, session_generation = NULL,
          lease_id = NULL, leased_by = NULL, leased_until = NULL,
          last_lease_id = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE last_lease_id END,
          last_leased_by = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE last_leased_by END,
          acked_at = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE acked_at END,
          ack_via = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE ack_via END,
          ack_outcome = CASE WHEN ack_outcome = 'queued' THEN NULL ELSE ack_outcome END,
          updated_at = clock_timestamp()
      WHERE workspace_id = seat.workspace_id AND recipient_agent_principal_id = seat.principal_id
        AND surfaced_at IS NULL AND (acked_at IS NULL OR ack_outcome = 'queued');
    ELSIF seat.transport = 'hosted_mcp' THEN
      UPDATE swarm.hosted_mcp_agent_workspace_adds SET revoked_at = now()
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id AND revoked_at IS NULL;
      -- Withdraw original consent only after the last bound identity leaves. From these
      -- triggers NOT EXISTS always holds: bound agents share the grant's owner, so one UPDATE
      -- revoked them all. It matches change_hosted_agent_membership for one-seat callers.
      UPDATE swarm.hosted_mcp_grant_workspaces AS c SET revoked_at = now()
      WHERE c.workspace_id = seat.workspace_id AND c.revoked_at IS NULL
        AND EXISTS (SELECT 1 FROM swarm.hosted_mcp_grant_agents ga
          WHERE ga.grant_id = c.grant_id AND ga.principal_id = seat.principal_id)
        AND NOT EXISTS (
          SELECT 1 FROM swarm.hosted_mcp_grant_agents ga
          JOIN swarm.agent_workspace_memberships am USING (principal_id, owner_user_id)
          JOIN swarm.agent_principals p USING (principal_id, owner_user_id)
          WHERE ga.grant_id = c.grant_id AND ga.revoked_at IS NULL AND p.revoked_at IS NULL
            AND am.workspace_id = c.workspace_id AND am.revoked_at IS NULL
        );
      UPDATE swarm.hosted_mcp_seats SET revoked_at = now()
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id AND revoked_at IS NULL;
      UPDATE swarm.hosted_mcp_seat_handles SET revoked_at = now()
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id AND revoked_at IS NULL;
      -- Automatic cleanup has no human actor.
      INSERT INTO swarm.revocation_tombstones (kind, target_id)
      SELECT 'hosted_seat', seat_id FROM swarm.hosted_mcp_seats
      WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id
      ON CONFLICT DO NOTHING;
    END IF;
    UPDATE swarm.household_content_connections SET revoked_at = now()
    WHERE workspace_id = seat.workspace_id AND principal_id = seat.principal_id
      AND (seat.transport = 'hosted_mcp' OR hosted_grant_id IS NULL) AND revoked_at IS NULL;
  END LOOP;
  RETURN revoked;
END;
$$;

CREATE FUNCTION swarm.revoke_agents_on_owner_exit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' OR NEW.revoked_at IS NOT NULL THEN
    PERFORM swarm.revoke_exited_agent_memberships(OLD.workspace_id, OLD.user_id);
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER memberships_revoke_agents AFTER UPDATE OF revoked_at OR DELETE ON swarm.memberships
FOR EACH ROW WHEN (OLD.revoked_at IS NULL)
EXECUTE FUNCTION swarm.revoke_agents_on_owner_exit();

CREATE FUNCTION swarm.revoke_agents_on_workspace_archive() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM swarm.revoke_exited_agent_memberships(NEW.workspace_id, NULL);
  RETURN NEW;
END;
$$;
CREATE TRIGGER workspaces_revoke_agents AFTER UPDATE OF archived_at ON swarm.workspaces
FOR EACH ROW WHEN (OLD.archived_at IS NULL AND NEW.archived_at IS NOT NULL)
EXECUTE FUNCTION swarm.revoke_agents_on_workspace_archive();

ALTER FUNCTION swarm.revoke_exited_agent_memberships(uuid, uuid) OWNER TO swarm_admin;
ALTER FUNCTION swarm.revoke_agents_on_owner_exit() OWNER TO swarm_admin;
ALTER FUNCTION swarm.revoke_agents_on_workspace_archive() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.revoke_exited_agent_memberships(uuid, uuid),
  swarm.revoke_agents_on_owner_exit(), swarm.revoke_agents_on_workspace_archive()
FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;

-- Manual removal by the owner or a Workspace Lead used to DELETE the seat's H0
-- poll lock, which h0_poll_locks_guard refuses, so removing an agent that had
-- ever polled failed. Release the lock the same way instead. Bodies are
-- otherwise unchanged from 20261130000001 and 20261204000001.
CREATE OR REPLACE FUNCTION swarm.change_local_agent_membership(p_workspace uuid,p_principal uuid,p_actor uuid,p_add boolean)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE changed boolean;
BEGIN
 IF EXISTS(SELECT 1 FROM swarm.agent_principals WHERE principal_id=p_principal AND transport='hosted_mcp') THEN
 RETURN swarm.change_hosted_agent_membership(p_workspace,p_principal,p_actor,p_add); END IF;
 IF NOT swarm.local_agent_membership_allowed(p_workspace,p_principal,p_actor,p_add) THEN RETURN false; END IF;
 IF p_add THEN
   INSERT INTO swarm.agent_workspace_memberships(principal_id,workspace_id,owner_user_id,added_by)
   SELECT p_principal,p_workspace,p.owner_user_id,p_actor FROM swarm.agent_principals p WHERE p.principal_id=p_principal
   ON CONFLICT(principal_id,workspace_id) DO UPDATE SET revoked_at=NULL,added_by=p_actor,added_at=clock_timestamp()
   WHERE swarm.agent_workspace_memberships.revoked_at IS NOT NULL;
   PERFORM set_config('cswarm.membership_removal','true',true);
   INSERT INTO swarm.agent_execution_sessions(principal_id,workspace_id,session_id,lifecycle_state,expired_at)
   SELECT principal_id,p_workspace,gen_random_uuid(),'enabled',clock_timestamp() FROM swarm.agent_principals
   WHERE principal_id=p_principal AND managed_at IS NOT NULL
   ON CONFLICT(principal_id,workspace_id) DO UPDATE SET lifecycle_state='enabled' WHERE swarm.agent_execution_sessions.lifecycle_state='disabled';
   PERFORM set_config('cswarm.membership_removal','false',true);
   PERFORM swarm.advance_seat_lifecycle_epoch(p_principal, p_workspace);
 ELSE
   UPDATE swarm.agent_workspace_memberships SET revoked_at=clock_timestamp()
   WHERE principal_id=p_principal AND workspace_id=p_workspace AND revoked_at IS NULL;
   -- End only the removed target's proof, delivery, wake and content authority.
   PERFORM set_config('cswarm.membership_removal','true',true);
   UPDATE swarm.agent_execution_sessions SET key_hash=NULL,lifecycle_state='disabled',expired_at=clock_timestamp(),generation=generation+1
   WHERE principal_id=p_principal AND workspace_id=p_workspace;
   PERFORM set_config('cswarm.membership_removal','false',true);
   DELETE FROM swarm.agent_wake_leases WHERE principal_id=p_principal AND workspace_id=p_workspace;
   UPDATE swarm.h0_poll_locks SET waiting=false,expires_at=greatest(acquired_at,clock_timestamp())
   WHERE principal_id=p_principal AND workspace_id=p_workspace AND (waiting OR expires_at>clock_timestamp());
   -- Full unsurfaced lease/queue reset matching reclaimUnsurfacedLeases (F-01):
   -- unbind session/lease on every unsurfaced row, including queued ACKs, and clear
   -- last_lease_id/last_leased_by/acked_at/ack_via/ack_outcome together so every
   -- signal_deliveries CHECK constraint holds. attempt_count is untouched.
   UPDATE swarm.signal_deliveries
   SET
     session_id = NULL,
     session_generation = NULL,
     lease_id = NULL,
     leased_by = NULL,
     leased_until = NULL,
     last_lease_id = CASE
       WHEN ack_outcome = 'queued' THEN NULL
       ELSE last_lease_id
     END,
     last_leased_by = CASE
       WHEN ack_outcome = 'queued' THEN NULL
       ELSE last_leased_by
     END,
     acked_at = CASE
       WHEN ack_outcome = 'queued' THEN NULL
       ELSE acked_at
     END,
     ack_via = CASE
       WHEN ack_outcome = 'queued' THEN NULL
       ELSE ack_via
     END,
     ack_outcome = CASE
       WHEN ack_outcome = 'queued' THEN NULL
       ELSE ack_outcome
     END,
     updated_at = clock_timestamp()
   WHERE recipient_agent_principal_id = p_principal
     AND workspace_id = p_workspace
     AND surfaced_at IS NULL
     AND (acked_at IS NULL OR ack_outcome = 'queued');
   UPDATE swarm.household_content_connections SET revoked_at=clock_timestamp()
   WHERE principal_id=p_principal AND workspace_id=p_workspace AND hosted_grant_id IS NULL AND revoked_at IS NULL;
 END IF;
 RETURN true;
END $$;

ALTER FUNCTION swarm.change_local_agent_membership(uuid,uuid,uuid,boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.change_local_agent_membership(uuid,uuid,uuid,boolean)
  FROM PUBLIC,anon,authenticated,swarm_read,swarm_command,commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.change_local_agent_membership(uuid,uuid,uuid,boolean) TO swarm_command;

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
    UPDATE swarm.h0_poll_locks
    SET waiting = false, expires_at = greatest(acquired_at, clock_timestamp())
    WHERE principal_id = p_principal AND workspace_id = p_workspace
      AND (waiting OR expires_at > clock_timestamp());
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

DO $$
DECLARE
  revoked bigint := swarm.revoke_exited_agent_memberships(NULL, NULL);
BEGIN
  RAISE NOTICE 'Revoked % stale agent workspace memberships', revoked;
END;
$$;
