-- Slice 5b-1: Durable delivery cleanup parity for F-01 (local agent membership removal)
-- and F-14 (withdrawn ask delivery cancellation).
--
-- Strictly additive / non-destructive / rolling-deploy safe:
--   * Zero ALTER TABLE, zero LOCK TABLE, zero historical row backfills.
--   * Preserves SECURITY DEFINER, SET search_path = pg_catalog, OWNER TO swarm_admin,
--     and exact REVOKE / GRANT EXECUTE ACLs on both functions.
--   * Latest prior definitions: 20261125000002_retired_seat_asks_prep.sql.

SET search_path = pg_catalog;

-- 1. swarm.change_local_agent_membership (F-01):
--    Align p_add = false signal_deliveries reset with reclaimUnsurfacedLeases so managed
--    rows in ack_outcome = 'queued' (surfaced_at IS NULL) are cleanly reopened instead of
--    being permanently orphaned after session generation increment.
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
   DELETE FROM swarm.h0_poll_locks WHERE principal_id=p_principal AND workspace_id=p_workspace;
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

-- 2. swarm.withdraw_ask (F-14):
--    After a new withdrawal row commits past all post-INSERT READ COMMITTED checks,
--    terminalize open/unsurfaced signal_deliveries for the withdrawn ask as 'expired'
--    (last_error_code = NULL, ack_via = NULL) in deterministic recipient order so
--    agents do not wake for a withdrawn ask and signal_deliveries_clear_agent_unseen
--    retires any stale agent_unseen alert.
CREATE OR REPLACE FUNCTION swarm.withdraw_ask(
  p_workspace_id uuid,
  p_actor_kind text,
  p_actor_id uuid,
  p_signal_id uuid,
  p_replaced_by_signal_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_now timestamptz := statement_timestamp();
  v_actor_live boolean;
  v_ask record;
  v_existing record;
  v_withdrawn_at timestamptz;
  v_created boolean := false;
BEGIN
  IF p_workspace_id IS NULL OR p_actor_id IS NULL OR p_signal_id IS NULL
     OR p_actor_kind IS NULL OR p_actor_kind NOT IN ('user', 'agent') THEN
    RETURN jsonb_build_object('status', 'invalid_request');
  END IF;

  IF p_replaced_by_signal_id IS NOT NULL AND p_replaced_by_signal_id = p_signal_id THEN
    RETURN jsonb_build_object('status', 'invalid_request');
  END IF;

  -- Serialize with concurrent replies (plain or choice), re-raise, and concurrent withdraw/replace on the same ask.
  PERFORM pg_advisory_xact_lock(
    hashtextextended('answer_choice:' || p_workspace_id::text || ':' || p_signal_id::text, 0)
  );
  PERFORM pg_advisory_xact_lock(
    hashtextextended('withdraw_ask:' || p_workspace_id::text || ':' || p_signal_id::text, 0)
  );

  IF p_actor_kind = 'user' THEN
    v_actor_live := swarm.is_member(p_workspace_id, p_actor_id);
  ELSE
    SELECT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS ap
      JOIN swarm.agent_workspace_memberships AS am
        ON am.principal_id = ap.principal_id
        AND am.owner_user_id = ap.owner_user_id
        AND am.workspace_id = p_workspace_id
      JOIN swarm.memberships AS om
        ON om.workspace_id = p_workspace_id
        AND om.user_id = ap.owner_user_id
      WHERE ap.principal_id = p_actor_id
        AND ap.revoked_at IS NULL
        AND am.revoked_at IS NULL
        AND om.revoked_at IS NULL
    ) INTO v_actor_live;
  END IF;

  IF NOT coalesce(v_actor_live, false) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  -- Exact sender match plus current effective-conversation placement access (C1).
  SELECT s.id, coalesce(c.channel_id, s.channel_id) AS channel_id, s.until
  INTO v_ask
  FROM swarm.signals AS s
  LEFT JOIN swarm.conversation_signals AS cs
    ON cs.workspace_id = s.workspace_id
    AND cs.signal_id = s.id
  LEFT JOIN swarm.conversations AS c
    ON c.workspace_id = s.workspace_id
    AND c.conversation_id = cs.conversation_id
  WHERE s.workspace_id = p_workspace_id
    AND s.id = p_signal_id
    AND s.kind = 'ask'
    AND s.from_kind = p_actor_kind
    AND s.from_principal = p_actor_id
    AND swarm.ask_sender_can_access_placement(s.workspace_id, s.id, p_actor_kind, p_actor_id)
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  -- 1. Idempotent own-withdrawal check FIRST (preserves own withdrawal replay identically and
  --    matches ask_withdrawal_release_allowed without invoking completion predicates).
  SELECT aw.withdrawn_at
  INTO v_existing
  FROM swarm.ask_withdrawals AS aw
  WHERE aw.workspace_id = p_workspace_id
    AND aw.signal_id = p_signal_id
  FOR UPDATE;

  IF FOUND THEN
    -- Replacing an already-withdrawn ask is refused (not an open ask).
    IF p_replaced_by_signal_id IS NOT NULL THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    -- Plain withdraw called twice is idempotent: one row, original timestamp preserved.
    -- Standalone withdrawal never projects replaced_by_signal_id (security review C3).
    RETURN jsonb_build_object(
      'status', 'ok',
      'signal_id', p_signal_id,
      'withdrawn', true,
      'created', false,
      'withdrawn_at', v_existing.withdrawn_at,
      'channel_id', v_ask.channel_id
    );
  END IF;

  -- 2. Deadline and cutoff/autoclear check SECOND, strictly before global completion.
  --    waiting_ask_autoclear_status never reads replies, ui_actions, or completion predicates.
  IF v_ask.until <= v_now
     OR EXISTS (
       SELECT 1 FROM swarm.waiting_ask_autoclear_status(p_workspace_id, p_signal_id, v_now)
     ) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  -- 3. Global completion check THIRD, only for still-open, non-cutoff asks.
  IF swarm.ask_complete_for_withdrawal(p_workspace_id, p_signal_id) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  -- Replacement must point to an ask of the exact same sender with current placement access (C1).
  IF p_replaced_by_signal_id IS NOT NULL
     AND NOT swarm.ask_sender_can_access_placement(
       p_workspace_id, p_replaced_by_signal_id, p_actor_kind, p_actor_id
     ) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  BEGIN
    INSERT INTO swarm.ask_withdrawals (
      workspace_id, signal_id, withdrawn_by_kind, withdrawn_by, replaced_by_signal_id, withdrawn_at
    ) VALUES (
      p_workspace_id, p_signal_id, p_actor_kind, p_actor_id, p_replaced_by_signal_id, v_now
    )
    RETURNING withdrawn_at INTO v_withdrawn_at;
    v_created := true;

    -- Re-verify authority, deadline/cutoff, placement (C1), and completion (C2) in separate
    -- PL/pgSQL IF checks under a fresh READ COMMITTED snapshot after the row write.
    IF p_actor_kind = 'user' THEN
      v_actor_live := swarm.is_member(p_workspace_id, p_actor_id);
    ELSE
      SELECT EXISTS (
        SELECT 1
        FROM swarm.agent_principals AS ap
        JOIN swarm.agent_workspace_memberships AS am
          ON am.principal_id = ap.principal_id
          AND am.owner_user_id = ap.owner_user_id
          AND am.workspace_id = p_workspace_id
        JOIN swarm.memberships AS om
          ON om.workspace_id = p_workspace_id
          AND om.user_id = ap.owner_user_id
        WHERE ap.principal_id = p_actor_id
          AND ap.revoked_at IS NULL
          AND am.revoked_at IS NULL
          AND om.revoked_at IS NULL
      ) INTO v_actor_live;
    END IF;

    IF NOT coalesce(v_actor_live, false) THEN
      RAISE EXCEPTION 'ask_withdrawal_forbidden' USING ERRCODE = 'P0001';
    END IF;

    IF NOT EXISTS (
      SELECT 1
      FROM swarm.signals AS s
      WHERE s.workspace_id = p_workspace_id
        AND s.id = p_signal_id
        AND s.until > clock_timestamp()
        AND NOT (
          s.from_kind = 'agent'
          AND EXISTS (
            SELECT 1
            FROM swarm.agent_ask_clear_events AS ce
            WHERE ce.workspace_id = s.workspace_id
              AND ce.principal_id = s.from_principal
              AND ce.cutoff_epoch >= COALESCE(s.sender_lifecycle_epoch, 1)
          )
        )
    ) THEN
      RAISE EXCEPTION 'ask_not_found' USING ERRCODE = 'P0001';
    END IF;

    IF NOT swarm.ask_sender_can_access_placement(p_workspace_id, p_signal_id, p_actor_kind, p_actor_id)
       OR (
         p_replaced_by_signal_id IS NOT NULL
         AND NOT swarm.ask_sender_can_access_placement(
           p_workspace_id, p_replaced_by_signal_id, p_actor_kind, p_actor_id
         )
       ) THEN
      RAISE EXCEPTION 'ask_not_found' USING ERRCODE = 'P0001';
    END IF;

    IF swarm.ask_complete_for_withdrawal(p_workspace_id, p_signal_id) THEN
      RAISE EXCEPTION 'ask_not_found' USING ERRCODE = 'P0001';
    END IF;
  EXCEPTION
    WHEN SQLSTATE 'P0001' THEN
      IF SQLERRM = 'ask_withdrawal_forbidden' THEN
        RETURN jsonb_build_object('status', 'forbidden');
      END IF;
      RETURN jsonb_build_object('status', 'not_found');
  END;

  -- Cancel open/unsurfaced signal_deliveries for this newly withdrawn ask so recipients
  -- do not wake on a dead ask and stale agent_unseen alerts clear automatically.
  IF v_created THEN
    UPDATE swarm.signal_deliveries AS d
    SET
      acked_at = clock_timestamp(),
      ack_via = NULL,
      ack_outcome = 'expired',
      last_error_code = NULL,
      lease_id = NULL,
      leased_by = NULL,
      leased_until = NULL,
      session_id = NULL,
      session_generation = NULL,
      updated_at = clock_timestamp()
    FROM (
      SELECT signal_id, recipient_agent_principal_id
      FROM swarm.signal_deliveries
      WHERE workspace_id = p_workspace_id
        AND signal_id = p_signal_id
        AND surfaced_at IS NULL
        AND (acked_at IS NULL OR ack_outcome = 'queued')
      ORDER BY recipient_agent_principal_id
      FOR UPDATE
    ) AS target
    WHERE d.signal_id = target.signal_id
      AND d.recipient_agent_principal_id = target.recipient_agent_principal_id
      AND d.workspace_id = p_workspace_id;
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'signal_id', p_signal_id,
    'withdrawn', true,
    'created', v_created,
    'withdrawn_at', v_withdrawn_at,
    'channel_id', v_ask.channel_id
  );
END;
$$;

ALTER FUNCTION swarm.withdraw_ask(uuid, text, uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.withdraw_ask(uuid, text, uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.withdraw_ask(uuid, text, uuid, uuid, uuid) TO swarm_command;

RESET search_path;
