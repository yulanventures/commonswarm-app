SET LOCAL lock_timeout = '1s';
-- 000001 is in the ledger both with and without its function patches and
-- triggers. Replace complete bodies, preserving their owners, ACLs and OIDs.
-- The read worker cannot read deliveries. Expose only the current seat's
-- held keys for excluding known holds BEFORE taking a content page.
CREATE OR REPLACE VIEW swarm_read.held_input_keys WITH (security_barrier = true) AS
  SELECT d.workspace_id, d.signal_id
  FROM swarm.signal_deliveries d
  WHERE d.owner_held AND d.recipient_agent_principal_id =
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'agent_principal_id')::uuid;
ALTER VIEW swarm_read.held_input_keys OWNER TO swarm_admin;
REVOKE ALL ON swarm_read.held_input_keys FROM PUBLIC, anon, authenticated, swarm_command;
GRANT SELECT ON swarm_read.held_input_keys TO swarm_read;

-- Reinstall the original owner checks verbatim. Neither start depends on
-- a particular version of a helper or trigger function surviving 000001.
CREATE OR REPLACE FUNCTION swarm.verified_input_owner(p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1 FROM auth.users u
    WHERE u.id = p_user AND u.email_confirmed_at IS NOT NULL AND u.deleted_at IS NULL
      AND (u.banned_until IS NULL OR u.banned_until <= statement_timestamp())
  )
$$;
ALTER FUNCTION swarm.verified_input_owner(uuid) OWNER TO postgres;
REVOKE ALL ON FUNCTION swarm.verified_input_owner(uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.verified_input_owner(uuid) TO swarm_admin;

CREATE OR REPLACE FUNCTION swarm.input_agent_owner(p_workspace uuid, p_agent uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT p.owner_user_id
  FROM swarm.agent_principals p
  JOIN swarm.agent_workspace_memberships am USING (principal_id, owner_user_id)
  WHERE p.principal_id = p_agent AND am.workspace_id = p_workspace
    AND p.revoked_at IS NULL AND am.revoked_at IS NULL AND swarm.is_member(p_workspace, p.owner_user_id)
    AND NOT EXISTS (SELECT 1 FROM swarm.agent_join_credentials j WHERE j.registrar_principal_id = p.principal_id)
    AND swarm.verified_input_owner(p.owner_user_id)
$$;
ALTER FUNCTION swarm.input_agent_owner(uuid,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.input_agent_owner(uuid,uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.input_author_matches(p_workspace uuid, p_owner uuid, p_kind text, p_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT coalesce(CASE p_kind
    WHEN 'user' THEN p_id = p_owner
    WHEN 'agent' THEN swarm.input_agent_owner(p_workspace, p_id) = p_owner
  END, false)
$$;
ALTER FUNCTION swarm.input_author_matches(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.input_author_matches(uuid,uuid,text,uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.agent_input_allowed(p_workspace uuid, p_agent uuid, p_signal uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  -- Count distinct structured ancestors, excluding the signal itself.
  -- UNION de-duplicates diamonds and self-referential ask roots. Consume
  -- only the origin, the budget and one overflow witness before any joins.
  max_ancestors CONSTANT integer := 64;
  source_ids uuid[];
  owner_id uuid := swarm.input_agent_owner(p_workspace, p_agent);
  author_kind text;
  author_id uuid;
BEGIN
  IF owner_id IS NULL THEN RETURN false; END IF;
  SELECT s.from_kind, s.from_principal INTO author_kind, author_id
  FROM swarm.signals s WHERE s.workspace_id = p_workspace AND s.id = p_signal;
  IF NOT FOUND OR NOT swarm.input_author_matches(p_workspace, owner_id, author_kind, author_id)
    THEN RETURN false; END IF;
  IF EXISTS (SELECT 1 FROM swarm.signal_deliveries d
    WHERE d.workspace_id = p_workspace AND d.signal_id = p_signal
      AND d.recipient_agent_principal_id = p_agent AND d.owner_held)
    THEN RETURN false; END IF;
  -- The verified person's own request remains usable. Sibling authorship
  -- alone cannot authenticate copied input. These are all structured signal
  -- links today. Free-text copying and pasted quotes cannot be detected.
  IF author_kind = 'user' THEN RETURN true; END IF;
  WITH RECURSIVE sources(id) AS (
      SELECT p_signal
      UNION
      SELECT ref.id FROM sources src
      JOIN swarm.signals s ON s.workspace_id = p_workspace AND s.id = src.id
      CROSS JOIN LATERAL unnest(ARRAY[s.in_reply_to, s.thread_root_id, s.parent_signal_id, s.chain_root_id]) ref(id)
      WHERE ref.id IS NOT NULL
    )
    SELECT array_agg(id) INTO source_ids
    FROM (SELECT id FROM sources LIMIT max_ancestors + 2) bounded;
  IF cardinality(source_ids) > max_ancestors + 1 THEN RETURN false; END IF;
  RETURN NOT EXISTS (
    SELECT 1 FROM unnest(source_ids) src(id)
    LEFT JOIN swarm.signals s ON s.workspace_id = p_workspace AND s.id = src.id
    WHERE s.id IS NULL OR NOT swarm.input_author_matches(p_workspace, owner_id, s.from_kind, s.from_principal)
      OR EXISTS (SELECT 1 FROM swarm.signal_deliveries d
        WHERE d.workspace_id = p_workspace AND d.signal_id = src.id
          AND d.recipient_agent_principal_id = p_agent AND d.owner_held)
      OR EXISTS (
        SELECT 1 FROM swarm.signal_attachments a
        LEFT JOIN swarm.files f USING (workspace_id, file_id)
        LEFT JOIN swarm.file_versions v USING (workspace_id, file_id, version_n)
        WHERE a.workspace_id = p_workspace AND a.signal_id = src.id
          AND (NOT swarm.input_author_matches(p_workspace, owner_id, f.created_by_kind, f.created_by)
            OR NOT swarm.input_author_matches(p_workspace, owner_id, v.uploaded_by_kind, v.uploaded_by))
      )
  );
END;
$$;

ALTER FUNCTION swarm.agent_input_allowed(uuid,uuid,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_input_allowed(uuid,uuid,uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm.agent_input_allowed(uuid,uuid,uuid) TO swarm_read, swarm_command;

-- These write-time checks and actor checks are unchanged from 000001.
CREATE OR REPLACE FUNCTION swarm.guard_input_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.owner_held := NOT swarm.agent_input_allowed(
      NEW.workspace_id, NEW.recipient_agent_principal_id, NEW.signal_id);
  ELSIF OLD.owner_held THEN
    -- Enqueue timestamp maintenance is independent of the delivery state.
    IF (to_jsonb(NEW) - 'enqueued_at') = (to_jsonb(OLD) - 'enqueued_at') THEN RETURN NEW; END IF;
    RETURN NULL;
  END IF;
  IF NEW.owner_held THEN
    NEW.lease_id := NULL;
    NEW.leased_by := NULL;
    NEW.leased_until := NULL;
    NEW.last_lease_id := NULL;
    NEW.last_leased_by := NULL;
    NEW.session_id := NULL;
    NEW.session_generation := NULL;
    NEW.acked_at := NULL;
    NEW.ack_outcome := NULL;
    NEW.ack_via := NULL;
    NEW.last_error_code := NULL;
    NEW.delivered_at := NULL;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION swarm.guard_input_hold() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_input_hold() FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.finish_input_hold() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE swarm.signal_deliveries d SET owner_held = true
  WHERE d.workspace_id = NEW.workspace_id AND d.signal_id = NEW.signal_id
    AND d.recipient_agent_principal_id = NEW.recipient_agent_principal_id AND NOT d.owner_held
    AND NOT swarm.agent_input_allowed(d.workspace_id, d.recipient_agent_principal_id, d.signal_id);
  RETURN NULL;
END;
$$;
ALTER FUNCTION swarm.finish_input_hold() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.finish_input_hold() FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.hold_offer_notice(p_workspace uuid, p_actor uuid, p_command text, p_notice uuid)
RETURNS void LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
  UPDATE swarm.signal_deliveries d
  SET owner_held = true, held_offer_event_id = origin.event_id
  FROM swarm.household_todo_events answer
  LEFT JOIN swarm.household_todo_events origin
    ON origin.workspace_id = answer.workspace_id AND origin.event->>'type' = 'TodoOffered'
    AND origin.event #>> '{payload,todo,offer,offer_id}' = answer.event #>> '{payload,offer_id}'
  WHERE d.workspace_id = p_workspace AND d.signal_id = p_notice AND NOT d.owner_held
    AND (d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL))
    AND answer.workspace_id = p_workspace AND answer.event->>'command_id' = p_command
    AND answer.event->>'actor_user' = p_actor::text
    AND answer.event->>'type' = 'TodoOfferAnswered' AND answer.event #>> '{payload,answer}' = 'accept'
    AND NOT swarm.input_author_matches(p_workspace, swarm.input_agent_owner(p_workspace, d.recipient_agent_principal_id),
      CASE WHEN origin.event->>'actor_agent_principal' IS NULL THEN 'user' ELSE 'agent' END,
      coalesce(origin.event->>'actor_agent_principal', origin.event->>'actor_user')::uuid)
$$;
ALTER FUNCTION swarm.hold_offer_notice(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.hold_offer_notice(uuid,uuid,text,uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.hold_offer_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM swarm.hold_offer_notice(NEW.workspace_id, NEW.principal, NEW.command_id,
    (NEW.outcome #>> '{notices,0,signal_id}')::uuid);
  RETURN NULL;
END;
$$;
ALTER FUNCTION swarm.hold_offer_receipt() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.hold_offer_receipt() FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.agent_reaction_allowed(p_workspace uuid, p_agent uuid, p_kind text, p_actor uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT swarm.input_author_matches(p_workspace, swarm.input_agent_owner(p_workspace, p_agent), p_kind, p_actor)
$$;
ALTER FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) TO swarm_read;

-- Evaluate all requested readers and alert scopes together. Resolve live
-- same-owner seats relationally, once per workspace, not per delivery.
-- Only the existing claims-gated view can expose the matching alert rows.
CREATE OR REPLACE FUNCTION swarm.input_alert_targets(p_workspace uuid, p_readers uuid[], p_alert uuid)
RETURNS TABLE(reader_id uuid, alert_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  WITH seats AS MATERIALIZED (
    SELECT p.principal_id, p.owner_user_id
    FROM swarm.agent_principals p
    JOIN swarm.agent_workspace_memberships am USING (principal_id, owner_user_id)
    WHERE am.workspace_id = p_workspace AND p.revoked_at IS NULL AND am.revoked_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM swarm.agent_join_credentials j WHERE j.registrar_principal_id = p.principal_id)
  ), readers AS MATERIALIZED (
    SELECT * FROM seats r WHERE r.principal_id = ANY(p_readers)
      AND swarm.is_member(p_workspace, r.owner_user_id) AND swarm.verified_input_owner(r.owner_user_id)
  )
  SELECT r.principal_id, a.alert_id
  FROM readers r
  JOIN seats affected USING (owner_user_id)
  JOIN swarm.system_alerts a ON a.affected_principal_id = affected.principal_id
  WHERE a.workspace_id = p_workspace AND (p_alert IS NULL OR a.alert_id = p_alert)
    AND (a.sender_id IS NULL OR CASE a.sender_kind
      WHEN 'user' THEN a.sender_id = r.owner_user_id
      WHEN 'agent' THEN EXISTS (SELECT 1 FROM seats s WHERE s.principal_id = a.sender_id AND s.owner_user_id = r.owner_user_id)
    END)
    AND (a.resolution_note IS NULL OR CASE a.resolved_by_kind
      WHEN 'user' THEN a.resolved_by_id = r.owner_user_id
      WHEN 'agent' THEN EXISTS (SELECT 1 FROM seats s WHERE s.principal_id = a.resolved_by_id AND s.owner_user_id = r.owner_user_id)
    END)
    AND NOT EXISTS (
      SELECT 1 FROM swarm.signal_deliveries d
      WHERE d.owner_held AND d.signal_id = a.source_signal_id
        AND d.recipient_agent_principal_id IN (r.principal_id, a.affected_principal_id)
    )
    AND (a.waiting_count IS NULL OR NOT EXISTS (
      SELECT 1 FROM swarm.signal_deliveries d
      JOIN swarm.signals s ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
      LEFT JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
      LEFT JOIN swarm.conversations c ON c.workspace_id = cs.workspace_id AND c.conversation_id = cs.conversation_id
      WHERE d.owner_held AND d.workspace_id = p_workspace AND d.recipient_agent_principal_id = a.affected_principal_id
        AND d.enqueued_at BETWEEN a.oldest_waiting_at AND a.updated_at
        AND coalesce(c.channel_id, s.channel_id) IS NOT DISTINCT FROM a.channel_id
        AND (a.conversation_id IS NULL OR a.conversation_id = cs.conversation_id)
    ))
$$;
ALTER FUNCTION swarm.input_alert_targets(uuid,uuid[],uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.input_alert_targets(uuid,uuid[],uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.agent_alert_allowed(p_workspace uuid, p_agent uuid, p_alert uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT p_alert IS NOT NULL AND EXISTS (
    SELECT 1 FROM swarm.input_alert_targets(p_workspace, ARRAY[p_agent], p_alert)
  )
$$;

ALTER FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) TO swarm_read;

CREATE OR REPLACE FUNCTION swarm_read.agent_input_alerts(p_workspace uuid)
RETURNS SETOF swarm_read.system_alerts
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT a.* FROM swarm_read.system_alerts a
  JOIN swarm.input_alert_targets(p_workspace,
    ARRAY[(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'agent_principal_id')::uuid], NULL
  ) allowed USING (alert_id)
  WHERE a.workspace_id = p_workspace
$$;
ALTER FUNCTION swarm_read.agent_input_alerts(uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.agent_input_alerts(uuid) FROM PUBLIC, anon, authenticated, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.agent_input_alerts(uuid) TO swarm_read;

-- Read-only inbox release. Correct the stored pending count for newly
-- denied live rows on this page without rescanning the rest of the inbox.
CREATE OR REPLACE FUNCTION swarm_read.check_input_page(p_workspace uuid, p_ids uuid[])
RETURNS TABLE(id uuid, allowed boolean, pending boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  WITH reader AS (
    SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'agent_principal_id')::uuid AS agent
  ), page AS MATERIALIZED (
    SELECT DISTINCT key FROM unnest(p_ids[1:50]) AS ids(key)
  )
  SELECT page.key, swarm.agent_input_allowed(p_workspace, reader.agent, page.key),
    EXISTS (
      SELECT 1 FROM swarm.signal_deliveries d JOIN swarm.signals s ON s.id = d.signal_id
      WHERE d.workspace_id = p_workspace AND d.recipient_agent_principal_id = reader.agent
        AND d.signal_id = page.key AND NOT d.owner_held AND d.acked_at IS NULL AND s.until > statement_timestamp()
    )
  FROM page CROSS JOIN reader
$$;
ALTER FUNCTION swarm_read.check_input_page(uuid,uuid[]) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.check_input_page(uuid,uuid[]) FROM PUBLIC, anon, authenticated, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.check_input_page(uuid,uuid[]) TO swarm_read;

CREATE OR REPLACE FUNCTION swarm.wake_agent_delivery()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_wake_id text;
BEGIN
  BEGIN
    SELECT p.wake_id
    INTO v_wake_id
    FROM swarm.agent_principals AS p
    WHERE p.principal_id = NEW.recipient_agent_principal_id
      -- WHEN saw the queued tuple, before attachments and offer receipts.
      AND EXISTS (
        SELECT 1 FROM swarm.signal_deliveries d
        WHERE d.signal_id = NEW.signal_id AND d.workspace_id = NEW.workspace_id
          AND d.recipient_agent_principal_id = p.principal_id AND NOT d.owner_held
      );

    IF v_wake_id IS NULL THEN
      RETURN NULL;
    END IF;

    PERFORM realtime.send(
      pg_catalog.jsonb_build_object(
        'v', 1,
        'signal_id', NEW.signal_id,
        'enqueued_at', NEW.enqueued_at
      ),
      'wake',
      'cswarm-wake:' || v_wake_id,
      true
    );
  EXCEPTION
    WHEN OTHERS THEN
      RETURN NULL;
  END;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.wake_reacted_agent()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_wake_id text;
BEGIN
  IF NEW.actor_user_id IS NULL OR NEW.source <> 'manual' THEN
    RETURN NULL;
  END IF;
  BEGIN
    SELECT p.wake_id
      INTO v_wake_id
      FROM swarm.signals AS s
      JOIN swarm.agent_principals AS p
        ON p.principal_id = s.from_principal
      JOIN swarm.agent_workspace_memberships AS seat
        ON seat.principal_id = p.principal_id
       AND seat.workspace_id = s.workspace_id
     WHERE s.id = NEW.signal_id
       AND s.workspace_id = NEW.workspace_id
       AND s.from_kind = 'agent'
       -- Only a message the whole channel reads: the agent's read shows it the reaction there.
       -- swarm_read.signals does not show an agent its own private messages, so a reaction on one
       -- would wake it to nothing; that waits on a read-policy decision.
       AND s.to_user_id IS NULL
       AND s.to_agent_principal_id IS NULL
       AND s.in_reply_to IS NULL
       AND NOT EXISTS (SELECT 1 FROM swarm.signal_recipients AS sr
                       WHERE sr.signal_id = s.id AND sr.workspace_id = s.workspace_id)
       AND p.revoked_at IS NULL
       AND swarm.agent_reaction_allowed(s.workspace_id, p.principal_id, 'user', NEW.actor_user_id)
       AND NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = p.principal_id
          AND held.signal_id = s.id AND held.owner_held
      )
       AND seat.revoked_at IS NULL
       AND (s.channel_id IS NULL
            OR swarm.actor_can_access_channel(s.workspace_id, s.channel_id, 'agent', p.principal_id));
    IF v_wake_id IS NULL THEN
      RETURN NULL;
    END IF;
    PERFORM realtime.send(
      pg_catalog.jsonb_build_object('v', 1, 'signal_id', NEW.reaction_id, 'enqueued_at', NEW.created_at),
      'wake',
      'cswarm-wake:' || v_wake_id,
      true
    );
  EXCEPTION
    WHEN OTHERS THEN
      RETURN NULL;
  END;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.relay_host_wake_attestation_context(p_device_id uuid, p_device_generation bigint, p_binding_id uuid, p_binding_epoch bigint, p_workspace_id uuid, p_principal_id uuid, p_signal_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_device record;
  v_signal record;
  v_sender_owner_relation text;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_binding_id IS NULL
     OR p_binding_epoch IS NULL
     OR p_binding_epoch < 1
     OR p_workspace_id IS NULL
     OR p_principal_id IS NULL
     OR p_signal_id IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT
    d.device_id,
    d.user_id,
    d.device_generation,
    d.identity_pubkey_ed25519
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

  -- Verify live owner membership in an unarchived workspace, live local seat + workspace seat membership, and active inbox binding.
  IF NOT EXISTS (
    SELECT 1
    FROM swarm.memberships AS owner_member
    JOIN swarm.workspaces AS w
      ON w.workspace_id = owner_member.workspace_id
     AND w.archived_at IS NULL
    WHERE owner_member.workspace_id = p_workspace_id
      AND owner_member.user_id = v_device.user_id
      AND owner_member.revoked_at IS NULL
  ) THEN
    RETURN NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM swarm.agent_principals AS p
    JOIN swarm.agent_workspace_memberships AS seat
      ON seat.principal_id = p.principal_id
     AND seat.workspace_id = p_workspace_id
     AND seat.owner_user_id = v_device.user_id
     AND seat.revoked_at IS NULL
    JOIN swarm.agent_thread_bindings AS b
      ON b.binding_id = p_binding_id
     AND b.binding_epoch = p_binding_epoch
     AND b.principal_id = p.principal_id
     AND b.owner_user_id = v_device.user_id
     AND b.primary_workspace_id = p_workspace_id
     AND b.device_id = v_device.device_id
     AND b.device_generation = v_device.device_generation
     AND b.wake_thread_mode = 'inbox'
     AND b.engine_thread_id IS NOT NULL
     AND b.revoked_at IS NULL
    WHERE p.principal_id = p_principal_id
      AND p.owner_user_id = v_device.user_id
      AND p.transport = 'local'
      AND p.revoked_at IS NULL
  ) THEN
    RETURN NULL;
  END IF;

  -- Verify live, unacked, unexpired delivery row, live sender, and live channel access if channel-scoped.
  SELECT
    s.id AS signal_id,
    s.channel_id,
    s.from_principal AS sender_principal_id,
    s.from_kind AS sender_kind,
    s.kind AS signal_kind,
    CASE
      WHEN s.from_kind = 'user'
       AND author_member.user_id IS NOT NULL
       AND s.from_principal = v_device.user_id
        THEN 'same_owner'
      WHEN s.from_kind = 'user'
       AND author_member.user_id IS NOT NULL
        THEN 'cross_owner'
      WHEN s.from_kind = 'agent'
       AND author.principal_id IS NOT NULL
       AND author_member.user_id IS NOT NULL
       AND author.owner_user_id = v_device.user_id
        THEN 'same_owner'
      WHEN s.from_kind = 'agent'
       AND author.principal_id IS NOT NULL
       AND author_member.user_id IS NOT NULL
        THEN 'cross_owner'
      ELSE 'unknown'
    END::text AS sender_owner_relation
  INTO v_signal
  FROM swarm.signal_deliveries AS d
  JOIN swarm.signals AS s
    ON s.id = d.signal_id
   AND s.workspace_id = d.workspace_id
  LEFT JOIN swarm.agent_principals AS author
    ON s.from_kind = 'agent'
   AND author.principal_id = s.from_principal
   AND author.revoked_at IS NULL
   AND (
     EXISTS (
       SELECT 1
       FROM swarm.agent_workspace_memberships AS author_seat
       WHERE author_seat.principal_id = author.principal_id
         AND author_seat.workspace_id = s.workspace_id
         AND author_seat.owner_user_id = author.owner_user_id
         AND author_seat.revoked_at IS NULL
     )
     OR (
       author.workspace_id = s.workspace_id
       AND NOT EXISTS (
         SELECT 1
         FROM swarm.agent_workspace_memberships AS any_seat
         WHERE any_seat.principal_id = author.principal_id
           AND any_seat.workspace_id = s.workspace_id
       )
     )
   )
  LEFT JOIN swarm.memberships AS author_member
    ON author_member.workspace_id = s.workspace_id
   AND author_member.user_id = coalesce(
     author.owner_user_id,
     CASE WHEN s.from_kind = 'user' THEN s.from_principal END
   )
   AND author_member.revoked_at IS NULL
  WHERE d.workspace_id = p_workspace_id
    AND d.signal_id = p_signal_id
    AND d.recipient_agent_principal_id = p_principal_id
    AND d.acked_at IS NULL AND NOT d.owner_held
    AND d.lease_id IS NOT NULL
    AND d.leased_until > statement_timestamp()
    AND s.until > statement_timestamp()
    AND author_member.user_id IS NOT NULL
    AND (s.from_kind = 'user' OR author.principal_id IS NOT NULL)
    AND (
      s.channel_id IS NULL
      OR (
        swarm.actor_can_access_channel(s.workspace_id, s.channel_id, s.from_kind, s.from_principal)
        AND swarm.actor_can_access_channel(s.workspace_id, s.channel_id, 'agent', p_principal_id)
      )
    );

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_sender_owner_relation := v_signal.sender_owner_relation;

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'binding_id', p_binding_id,
    'binding_epoch', p_binding_epoch,
    'workspace_id', p_workspace_id,
    'principal_id', p_principal_id,
    'signal_id', v_signal.signal_id,
    'channel_id', v_signal.channel_id,
    'sender_principal_id', v_signal.sender_principal_id,
    'sender_kind', v_signal.sender_kind,
    'signal_kind', v_signal.signal_kind,
    'sender_owner_relation', v_sender_owner_relation
  );
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.agent_delivery_read_context(p_token_hash bytea, p_workspace_id uuid)
 RETURNS TABLE(token_id uuid, principal_id uuid, owner_user_id uuid, principal_workspace_id uuid, run_id uuid, device_id uuid, first_use boolean, membership_revoked_at timestamp with time zone, is_revoked boolean, pending_delivery_count integer, wake_id text, managed_at timestamp with time zone)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  local_phase integer;
  local_dependencies jsonb;
  local_current_dependencies jsonb;
  local_seed record;
  local_row record;
  local_before jsonb;
  local_after jsonb;
  local_ids uuid[];
  local_done uuid[] := ARRAY[]::uuid[];
  local_next uuid[];
  local_now timestamptz;
  local_denial text;

  v_token_id uuid;
  v_first_use boolean;
  v_principal_id uuid;
  v_owner_user_id uuid;
  v_principal_workspace_id uuid;
  v_run_id uuid;
  v_device_id uuid;
  v_lineage_id uuid;
  v_token_revoked_at timestamptz;
  v_principal_revoked_at timestamptz;
  v_run_ended_at timestamptz;
  v_device_revoked_at timestamptz;
  v_surrender_only boolean;
  v_unexpired boolean;
  v_membership_revoked_at timestamptz;
  v_revoked boolean := false;
  v_pending integer := 0;
  v_ids uuid[];
  v_wake_id text;
  v_managed_at timestamptz;
  v_parent_admin_grant_id uuid;
  v_worker_scopes jsonb;
  v_parent_workspace_id uuid;
BEGIN

  BEGIN
    SELECT b.* INTO local_seed FROM swarm.discover_local_credential_ids(p_token_hash) b;
  EXCEPTION WHEN insufficient_privilege THEN
    GET STACKED DIAGNOSTICS local_denial=PG_EXCEPTION_DETAIL;
    RAISE;
  END;
  IF NOT FOUND THEN RETURN; END IF;
  SELECT coalesce(jsonb_agg(to_jsonb(b) ORDER BY b.token_id,b.principal_id,b.renewal_grant_id),'[]'::jsonb)
    INTO local_before FROM swarm.discover_local_target_ids(coalesce(p_workspace_id,local_seed.workspace_id),NULL,
      ARRAY[]::uuid[],ARRAY[local_seed.token_id],false) b;
  -- Revalidate complete key sets after EACH potentially blocking phase.
  SELECT jsonb_build_object(
    'users',(SELECT coalesce(jsonb_agg(u.user_id ORDER BY u.user_id),'[]'::jsonb) FROM swarm.users u
      WHERE u.user_id=local_seed.owner_user_id OR u.user_id=NULL::uuid OR u.user_id IN
        (SELECT a.owner_user_id FROM swarm.admin_grants a WHERE a.grant_id IN
          (SELECT b.token_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(token_parent_admin_grant_id uuid)
           UNION SELECT b.principal_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(principal_parent_admin_grant_id uuid)))),
    'workspace',(SELECT coalesce(jsonb_agg(w.workspace_id ORDER BY w.workspace_id),'[]'::jsonb) FROM swarm.workspaces w WHERE (w.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=w.workspace_id))),
    'members',(SELECT coalesce(jsonb_agg(jsonb_build_array(m.workspace_id,m.user_id) ORDER BY m.workspace_id,m.user_id),'[]'::jsonb)
      FROM swarm.memberships m WHERE (m.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=m.workspace_id)) AND (m.user_id=local_seed.owner_user_id OR m.user_id=NULL::uuid)),
    'sessions',(SELECT coalesce(jsonb_agg(jsonb_build_array(e.principal_id,e.workspace_id) ORDER BY e.principal_id,e.workspace_id),'[]'::jsonb)
      FROM swarm.agent_execution_sessions e WHERE e.principal_id IN
        (SELECT b.principal_id FROM jsonb_to_recordset(local_before) b(principal_id uuid)))
  ) INTO local_dependencies;
  FOR local_phase IN 1..8 LOOP
    IF local_phase=1 THEN
  FOR local_row IN SELECT DISTINCT u.id FROM (
    SELECT b.owner_user_id AS id FROM jsonb_to_recordset(local_before) b(owner_user_id uuid)
    UNION SELECT a.owner_user_id FROM swarm.admin_grants a WHERE a.grant_id IN
      (SELECT b.token_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(token_parent_admin_grant_id uuid)
       UNION SELECT b.principal_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(principal_parent_admin_grant_id uuid))
    UNION SELECT NULL::uuid
  ) u WHERE u.id IS NOT NULL ORDER BY u.id LOOP
    PERFORM u.user_id FROM swarm.users u WHERE u.user_id=local_row.id FOR KEY SHARE;
  END LOOP;
    ELSIF local_phase=2 THEN
  FOR local_row IN SELECT id FROM (
    SELECT b.token_parent_admin_grant_id AS id FROM jsonb_to_recordset(local_before) b(token_parent_admin_grant_id uuid)
    UNION SELECT b.principal_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(principal_parent_admin_grant_id uuid)
  ) a WHERE id IS NOT NULL ORDER BY id LOOP
    PERFORM a.grant_id FROM swarm.admin_grants a WHERE a.grant_id=local_row.id FOR SHARE;
  END LOOP;
    ELSIF local_phase=3 THEN
  PERFORM w.workspace_id FROM swarm.workspaces w WHERE (w.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=w.workspace_id)) ORDER BY w.workspace_id FOR SHARE;
  PERFORM m.user_id FROM swarm.memberships m WHERE (m.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=m.workspace_id))
    AND (m.user_id=local_seed.owner_user_id OR m.user_id=NULL::uuid) ORDER BY m.workspace_id,m.user_id FOR SHARE;
  PERFORM am.principal_id FROM swarm.agent_workspace_memberships am WHERE (am.workspace_id=p_workspace_id OR p_workspace_id IS NULL) AND am.principal_id=local_seed.principal_id ORDER BY am.workspace_id FOR SHARE;
    ELSIF local_phase=4 THEN
  FOR local_row IN SELECT DISTINCT b.principal_id AS id FROM jsonb_to_recordset(local_before) b(principal_id uuid) ORDER BY id LOOP
    PERFORM p.principal_id FROM swarm.agent_principals p WHERE p.principal_id=local_row.id FOR SHARE;
  END LOOP;
    ELSIF local_phase=5 THEN
  PERFORM e.principal_id FROM swarm.agent_execution_sessions e WHERE e.principal_id IN
    (SELECT b.principal_id FROM jsonb_to_recordset(local_before) b(principal_id uuid)) ORDER BY e.principal_id,e.workspace_id FOR SHARE;
    ELSIF local_phase=6 THEN
  PERFORM r.run_id FROM swarm.agent_runs r WHERE r.run_id IN
    (SELECT b.run_id FROM jsonb_to_recordset(local_before) b(run_id uuid)) ORDER BY r.run_id FOR SHARE;
  PERFORM d.device_id FROM swarm.devices d WHERE d.device_id IN
    (SELECT b.device_id FROM jsonb_to_recordset(local_before) b(device_id uuid)) ORDER BY d.device_id FOR SHARE;
    ELSIF local_phase=7 THEN
  PERFORM g.renewal_grant_id FROM swarm.renewal_grants g WHERE g.renewal_grant_id IN
    (SELECT b.renewal_grant_id FROM jsonb_to_recordset(local_before) b(renewal_grant_id uuid)) ORDER BY g.renewal_grant_id FOR UPDATE;
    ELSIF local_phase=8 THEN
  SELECT coalesce(array_agg(DISTINCT b.token_id ORDER BY b.token_id),ARRAY[]::uuid[]) INTO local_ids
    FROM jsonb_to_recordset(local_before) b(token_id uuid) WHERE b.token_id IS NOT NULL;
  WHILE cardinality(local_done)<cardinality(local_ids) LOOP
    SELECT array_agg(b.token_id ORDER BY b.token_id) INTO local_next
      FROM jsonb_to_recordset(local_before) b(token_id uuid,predecessor_token_id uuid)
      WHERE b.token_id=ANY(local_ids) AND NOT b.token_id=ANY(local_done)
        AND (b.predecessor_token_id IS NULL OR NOT b.predecessor_token_id=ANY(local_ids)
          OR b.predecessor_token_id=ANY(local_done));
    IF coalesce(cardinality(local_next),0)=0 THEN RAISE EXCEPTION 'LOCAL_DISCOVERY_CYCLE' USING ERRCODE='22023'; END IF;
    PERFORM t.token_id FROM swarm.agent_tokens t WHERE t.token_id=ANY(local_next) ORDER BY t.token_id FOR UPDATE;
    local_done:=local_done||local_next;
  END LOOP;
    END IF;
  SELECT coalesce(jsonb_agg(to_jsonb(b) ORDER BY b.token_id,b.principal_id,b.renewal_grant_id),'[]'::jsonb)
    INTO local_after FROM swarm.discover_local_target_ids(coalesce(p_workspace_id,local_seed.workspace_id),NULL,
      ARRAY[]::uuid[],ARRAY[local_seed.token_id],false) b;
  IF local_after IS DISTINCT FROM local_before THEN
    RAISE EXCEPTION 'LOCAL_AUTH_DISCOVERY_CHANGED' USING ERRCODE='40001',DETAIL='LOCAL_AUTH_DISCOVERY_CHANGED';
  END IF;
  SELECT jsonb_build_object(
    'users',(SELECT coalesce(jsonb_agg(u.user_id ORDER BY u.user_id),'[]'::jsonb) FROM swarm.users u
      WHERE u.user_id=local_seed.owner_user_id OR u.user_id=NULL::uuid OR u.user_id IN
        (SELECT a.owner_user_id FROM swarm.admin_grants a WHERE a.grant_id IN
          (SELECT b.token_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(token_parent_admin_grant_id uuid)
           UNION SELECT b.principal_parent_admin_grant_id FROM jsonb_to_recordset(local_before) b(principal_parent_admin_grant_id uuid)))),
    'workspace',(SELECT coalesce(jsonb_agg(w.workspace_id ORDER BY w.workspace_id),'[]'::jsonb) FROM swarm.workspaces w WHERE (w.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=w.workspace_id))),
    'members',(SELECT coalesce(jsonb_agg(jsonb_build_array(m.workspace_id,m.user_id) ORDER BY m.workspace_id,m.user_id),'[]'::jsonb)
      FROM swarm.memberships m WHERE (m.workspace_id=coalesce(p_workspace_id,local_seed.workspace_id) OR p_workspace_id IS NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=local_seed.principal_id AND am.workspace_id=m.workspace_id)) AND (m.user_id=local_seed.owner_user_id OR m.user_id=NULL::uuid)),
    'sessions',(SELECT coalesce(jsonb_agg(jsonb_build_array(e.principal_id,e.workspace_id) ORDER BY e.principal_id,e.workspace_id),'[]'::jsonb)
      FROM swarm.agent_execution_sessions e WHERE e.principal_id IN
        (SELECT b.principal_id FROM jsonb_to_recordset(local_before) b(principal_id uuid)))
  ) INTO local_current_dependencies;
    IF local_current_dependencies IS DISTINCT FROM local_dependencies THEN
      RAISE EXCEPTION 'LOCAL_AUTH_DISCOVERY_CHANGED' USING ERRCODE='40001',DETAIL='LOCAL_AUTH_DISCOVERY_CHANGED';
    END IF;
    local_now:=clock_timestamp();
  END LOOP;

  -- This definer owns agent_tokens and bypasses its RLS policies. Check the
  -- parent directly before first-use stamping, supersession or private reads.
  -- admin_child_live locks the grant so a committed revoke/narrow wins.
  SELECT t.parent_admin_grant_id, t.scopes, p.workspace_id, p.principal_id
  INTO v_parent_admin_grant_id, v_worker_scopes, v_parent_workspace_id, v_principal_id
  FROM swarm.agent_tokens t JOIN swarm.agent_principals p USING (principal_id)
  WHERE t.token_hash = p_token_hash;
  IF NOT FOUND OR NOT swarm.local_parent_connection_live(v_parent_admin_grant_id)
    OR NOT swarm.admin_child_live(v_parent_admin_grant_id,CASE WHEN p_workspace_id IS NOT NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=v_principal_id AND am.workspace_id=p_workspace_id) THEN p_workspace_id ELSE v_parent_workspace_id END)
    OR NOT swarm.admin_child_scopes_live(v_parent_admin_grant_id, v_worker_scopes) THEN
    RETURN;
  END IF;

  SELECT t.token_id,t.first_used_at IS NULL INTO v_token_id,v_first_use
    FROM swarm.agent_tokens t WHERE t.token_hash=p_token_hash;
  IF v_token_id IS NULL THEN RETURN; END IF;

  SELECT
    t.token_id,
    t.principal_id,
    p.owner_user_id,
    p.workspace_id,
    t.run_id,
    r.device_id,
    t.lineage_id,
    t.revoked_at,
    p.revoked_at,
    r.ended_at,
    d.revoked_at,
    t.surrender_only,
    t.expires_at > local_now,
    p.wake_id,
    p.managed_at
  INTO
    v_token_id,
    v_principal_id,
    v_owner_user_id,
    v_principal_workspace_id,
    v_run_id,
    v_device_id,
    v_lineage_id,
    v_token_revoked_at,
    v_principal_revoked_at,
    v_run_ended_at,
    v_device_revoked_at,
    v_surrender_only,
    v_unexpired,
    v_wake_id,
    v_managed_at
  FROM swarm.agent_tokens AS t
  JOIN swarm.agent_principals AS p ON p.principal_id = t.principal_id
  JOIN swarm.agent_runs AS r
    ON r.run_id = t.run_id AND r.principal_id = t.principal_id
  JOIN swarm.devices AS d ON d.device_id = r.device_id
  WHERE t.token_id = v_token_id;

  IF NOT COALESCE(v_unexpired, false) THEN RETURN; END IF;
  IF NOT EXISTS(SELECT 1 FROM swarm.agent_principals p WHERE p.principal_id=v_principal_id
      AND p.transport='local' AND NOT p.turn_only
      AND swarm.local_parent_connection_live(p.parent_admin_grant_id)
      AND swarm.admin_child_live(p.parent_admin_grant_id,CASE WHEN p_workspace_id IS NOT NULL AND EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=p.principal_id AND am.workspace_id=p_workspace_id) THEN p_workspace_id ELSE p.workspace_id END)
      AND swarm.admin_child_scopes_live(p.parent_admin_grant_id,v_worker_scopes))
    OR EXISTS(SELECT 1 FROM swarm.agent_tokens t JOIN swarm.renewal_grants g USING(renewal_grant_id)
      WHERE t.token_id=v_token_id AND (g.revoked_at IS NOT NULL OR g.suspension_active OR g.connection_expired_at IS NOT NULL
        OR g.connection_expires_at<=local_now OR g.workspace_id<>v_principal_workspace_id
        OR g.principal_id<>v_principal_id OR g.run_id<>v_run_id OR g.created_by<>v_owner_user_id
        OR g.bound_device_id IS NOT NULL AND g.bound_device_id<>v_device_id
        OR EXISTS(SELECT 1 FROM swarm.revocation_tombstones z WHERE z.kind='renewal_grant' AND z.target_id=g.renewal_grant_id)))
  THEN RETURN; END IF;

  SELECT m.revoked_at
  INTO v_membership_revoked_at
  FROM swarm.memberships AS m
  WHERE m.workspace_id = p_workspace_id
    AND m.user_id = v_owner_user_id
  LIMIT 1;

  v_ids := ARRAY[
    v_token_id,
    v_principal_id,
    v_run_id,
    v_device_id,
    v_owner_user_id,
    v_lineage_id
  ];
  IF v_token_revoked_at IS NOT NULL
     OR v_principal_revoked_at IS NOT NULL
     OR v_run_ended_at IS NOT NULL
     OR v_device_revoked_at IS NOT NULL
     OR v_surrender_only
     OR EXISTS (
       SELECT 1
       FROM swarm.revocation_tombstones AS rt
       WHERE rt.target_id = ANY (v_ids)
         AND (
           (rt.kind = 'token' AND rt.target_id = v_token_id)
           OR (rt.kind = 'principal' AND rt.target_id = v_principal_id)
           OR (rt.kind = 'run' AND rt.target_id = v_run_id)
           OR (rt.kind = 'device' AND rt.target_id = v_device_id)
           OR (rt.kind = 'membership' AND rt.target_id = v_owner_user_id)
           OR (rt.kind = 'lineage' AND rt.target_id = v_lineage_id)
           OR (rt.kind = 'family' AND rt.target_id = v_lineage_id)
         )
     )
  THEN
    v_revoked := true;
    principal_workspace_id := p_workspace_id;
  ELSIF p_workspace_id IS NOT NULL
    AND NOT EXISTS(SELECT 1 FROM swarm.agent_workspace_memberships am WHERE am.principal_id=v_principal_id AND am.workspace_id=p_workspace_id)
    AND swarm.local_agent_workspace_live(v_principal_id,v_principal_workspace_id)
  THEN
    v_revoked := true;
    principal_workspace_id := v_principal_workspace_id;
  ELSIF p_workspace_id IS NOT NULL
    AND (NOT swarm.local_agent_workspace_live(v_principal_id,p_workspace_id) OR v_membership_revoked_at IS NOT NULL)
  THEN
    v_revoked := true;
    principal_workspace_id := p_workspace_id;
  ELSE
    principal_workspace_id := p_workspace_id;
  END IF;

  -- No-row/denied authentication never stamps or supersedes anything.
  IF v_revoked AND principal_workspace_id IS NOT DISTINCT FROM p_workspace_id THEN v_first_use:=false;
  ELSIF v_first_use THEN
    UPDATE swarm.agent_tokens t SET first_used_at=local_now WHERE t.token_id=v_token_id AND t.first_used_at IS NULL;
    UPDATE swarm.agent_tokens pred SET expires_at=local_now
      FROM swarm.agent_tokens child WHERE child.token_id=v_token_id AND pred.token_id=child.predecessor_token_id
        AND pred.revoked_at IS NULL AND pred.expires_at>local_now;
  END IF;

  IF NOT v_revoked
     AND p_workspace_id IS NOT NULL
     AND swarm.local_agent_workspace_live(v_principal_id,p_workspace_id)
  THEN
    SELECT count(*)::integer
    INTO v_pending
    FROM swarm.signal_deliveries AS d
    JOIN swarm.signals AS s
      ON s.id = d.signal_id
     AND s.workspace_id = d.workspace_id
    WHERE d.recipient_agent_principal_id = v_principal_id
      AND d.workspace_id = p_workspace_id
      AND d.acked_at IS NULL
      AND s.until > local_now AND NOT d.owner_held;
  END IF;

  token_id := v_token_id;
  principal_id := v_principal_id;
  owner_user_id := v_owner_user_id;
  run_id := v_run_id;
  device_id := v_device_id;
  first_use := v_first_use;
  membership_revoked_at := v_membership_revoked_at;
  is_revoked := v_revoked;
  pending_delivery_count := COALESCE(v_pending, 0);
  wake_id := v_wake_id;
  managed_at := v_managed_at;
  RETURN NEXT;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.agent_channel_unread(p_workspace_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
 reader uuid := swarm.channel_reading_agent(p_workspace_id);
 read_at timestamptz := statement_timestamp();
 baseline timestamptz;
 since timestamptz;
BEGIN
 IF reader IS NULL THEN RETURN NULL; END IF;
 SELECT min(r.first_read_at) INTO baseline FROM swarm.agent_channel_reads r
  WHERE r.workspace_id = p_workspace_id AND r.principal_id = reader;
 since := greatest(baseline, read_at - interval '14 days');
 RETURN coalesce((
  SELECT jsonb_agg(jsonb_build_object('channel_id', c.channel_id, 'slug', c.slug,
    'unread', CASE WHEN baseline IS NULL THEN NULL ELSE EXISTS (
     SELECT 1 FROM swarm.signals s
     WHERE s.workspace_id = p_workspace_id
      AND s.channel_id IS NOT DISTINCT FROM c.channel_id
      AND s.created_at > since AND s.until > read_at
      AND NOT (s.from_kind = 'agent' AND s.from_principal = reader)
      AND (pos.read_through_at IS NULL
       OR (s.created_at, s.id) > (pos.read_through_at, pos.read_through_id))
      AND swarm.channel_feed_message(s)
      AND NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = reader
          AND held.signal_id = s.id AND held.owner_held
      )) END)
   ORDER BY c.general DESC, c.slug, c.channel_id)
  FROM (
   SELECT NULL::uuid AS channel_id, 'general'::text AS slug, true AS general
   UNION ALL
   SELECT ch.channel_id, ch.slug, false FROM swarm.channels ch
   WHERE ch.workspace_id = p_workspace_id
     AND swarm.actor_can_access_channel(p_workspace_id, ch.channel_id, 'agent', reader)
  ) c
  LEFT JOIN swarm.agent_channel_reads pos
   ON pos.workspace_id = p_workspace_id AND pos.principal_id = reader
   AND pos.channel_id IS NOT DISTINCT FROM c.channel_id), '[]'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.conversation_summary_json(p_workspace_id uuid, p_conversation_id uuid, p_actor_kind text, p_actor_id uuid, p_oversight boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_conv record;
  v_mem record;
  v_pref record;
  v_read record;
  v_last record;
  v_joined boolean := false;
  v_notify text := 'everything';
  v_starred boolean := false;
  v_star_rank integer := NULL;
  v_unread integer := 0;
  v_mentions integer := 0;
  v_members jsonb;
BEGIN
  SELECT
    c.conversation_id,
    c.kind,
    c.channel_id,
    c.generation,
    COALESCE(ch.archived_at, c.archived_at) AS archived_at,
    CASE WHEN c.kind = 'general' THEN 'general' ELSE ch.slug END AS slug,
    ch.purpose AS description,
    ch.lead_mode,
    ch.lead_agent_principal_id
  INTO v_conv
  FROM swarm.conversations AS c
  LEFT JOIN swarm.channels AS ch
    ON ch.channel_id = c.channel_id
   AND ch.workspace_id = c.workspace_id
  WHERE c.conversation_id = p_conversation_id
    AND c.workspace_id = p_workspace_id;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_members := swarm.conversation_members_json(p_workspace_id, p_conversation_id, v_conv.kind);

  SELECT cs.created_at, cs.signal_id
  INTO v_last
  FROM swarm.conversation_signals AS cs
  JOIN swarm.signals AS s
    ON s.id = cs.signal_id
   AND s.workspace_id = cs.workspace_id
  WHERE cs.conversation_id = p_conversation_id
    AND cs.workspace_id = p_workspace_id
    AND swarm.conversation_signal_visible_to(
      cs.workspace_id, cs.signal_id, cs.audience,
      s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
      p_actor_kind, p_actor_id
    )
  ORDER BY cs.created_at DESC, cs.signal_id DESC
  LIMIT 1;

  IF p_oversight THEN
    RETURN jsonb_build_object(
      'conversation_id', v_conv.conversation_id,
      'kind', v_conv.kind,
      'channel_id', v_conv.channel_id,
      'slug', v_conv.slug,
      'description', v_conv.description,
      'archived_at', v_conv.archived_at,
      'generation', v_conv.generation,
      'members', v_members,
      'last_message_at', v_last.created_at,
      'last_message_id', v_last.signal_id,
      'read_only', true
    );
  END IF;

  IF v_conv.kind = 'private_channel' THEN
    v_joined := true;
    IF p_actor_kind = 'user' THEN
      SELECT cp.involvement, cp.starred, cp.star_rank
      INTO v_pref
      FROM swarm.channel_preferences AS cp
      WHERE cp.workspace_id = p_workspace_id
        AND cp.user_id = p_actor_id
        AND cp.target_key = v_conv.channel_id::text;
      IF FOUND THEN
        v_notify := COALESCE(v_pref.involvement, 'everything');
        v_starred := COALESCE(v_pref.starred, false);
        v_star_rank := v_pref.star_rank;
      END IF;
    END IF;
  ELSE
    SELECT m.left_at IS NULL AS is_live, m.notify_level, m.starred, m.star_rank
    INTO v_mem
    FROM swarm.conversation_members AS m
    WHERE m.conversation_id = p_conversation_id
      AND m.workspace_id = p_workspace_id
      AND (
        (p_actor_kind = 'user' AND m.member_user_id = p_actor_id)
        OR (p_actor_kind = 'agent' AND m.member_agent_principal_id = p_actor_id)
      );
    IF FOUND AND v_mem.is_live THEN
      v_joined := true;
      v_notify := v_mem.notify_level;
      v_starred := v_mem.starred;
      v_star_rank := v_mem.star_rank;
    ELSIF v_conv.kind = 'general' THEN
      v_joined := true;
    ELSE
      v_joined := false;
    END IF;
  END IF;

  SELECT cr.read_through_at, cr.read_through_id
  INTO v_read
  FROM swarm.conversation_reads AS cr
  WHERE cr.conversation_id = p_conversation_id
    AND cr.workspace_id = p_workspace_id
    AND (
      (p_actor_kind = 'user' AND cr.member_user_id = p_actor_id)
      OR (p_actor_kind = 'agent' AND cr.member_agent_principal_id = p_actor_id)
    );

  IF v_joined THEN
    SELECT
      count(*) FILTER (
        WHERE s.thread_root_id IS NULL OR s.broadcast_to_channel = true
      )::integer,
      count(*) FILTER (
        WHERE EXISTS (
          SELECT 1 FROM swarm.signal_mentions AS sm
          WHERE sm.workspace_id = cs.workspace_id
            AND sm.signal_id = cs.signal_id
            AND (
              (p_actor_kind = 'user' AND sm.mentioned_user_id = p_actor_id)
              OR (p_actor_kind = 'agent' AND sm.mentioned_agent_principal_id = p_actor_id)
            )
        )
      )::integer
    INTO v_unread, v_mentions
    FROM swarm.conversation_signals AS cs
    JOIN swarm.signals AS s
      ON s.id = cs.signal_id
     AND s.workspace_id = cs.workspace_id
    WHERE cs.conversation_id = p_conversation_id
      AND cs.workspace_id = p_workspace_id
      AND NOT (s.from_kind = p_actor_kind AND s.from_principal = p_actor_id)
      AND (p_actor_kind <> 'agent' OR NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = p_actor_id
          AND held.signal_id = s.id AND held.owner_held
      ))
      AND swarm.conversation_signal_visible_to(
        cs.workspace_id, cs.signal_id, cs.audience,
        s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
        p_actor_kind, p_actor_id
      )
      AND (
        v_read.read_through_at IS NULL
        OR cs.created_at > v_read.read_through_at
        OR (
          cs.created_at = v_read.read_through_at
          AND v_read.read_through_id IS NOT NULL
          AND cs.signal_id > v_read.read_through_id
        )
      );
  END IF;

  RETURN jsonb_build_object(
    'conversation_id', v_conv.conversation_id,
    'kind', v_conv.kind,
    'channel_id', v_conv.channel_id,
    'slug', v_conv.slug,
    'description', v_conv.description,
    'archived_at', v_conv.archived_at,
    'joined', v_joined,
    'generation', v_conv.generation,
    'lead_mode', v_conv.lead_mode,
    'lead_agent_principal_id', v_conv.lead_agent_principal_id,
    'members', v_members,
    'notify_level', v_notify,
    'starred', v_starred,
    'star_rank', v_star_rank,
    'read_through_at', v_read.read_through_at,
    'read_through_id', v_read.read_through_id,
    'unread_count', COALESCE(v_unread, 0),
    'mention_count', COALESCE(v_mentions, 0),
    'last_message_at', v_last.created_at,
    'last_message_id', v_last.signal_id
  );
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.workspace_roster(p_workspace_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
 claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
 caller uuid;
 caller_agent uuid;
 v_actor_kind text;
 v_actor_id uuid;
 read_at timestamptz := statement_timestamp();
 result jsonb;
BEGIN
 IF claims IS NULL OR claims->>'role' IS DISTINCT FROM 'authenticated'
  OR coalesce(claims->>'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
  RETURN NULL;
 END IF;
 caller := (claims->>'sub')::uuid;
 IF NOT swarm.is_member(p_workspace_id, caller) THEN RETURN NULL; END IF;
 IF claims ? 'agent_principal_id' THEN
  IF coalesce(claims->>'agent_principal_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
   RETURN NULL;
  END IF;
  caller_agent := (claims->>'agent_principal_id')::uuid;
  IF NOT EXISTS (SELECT 1 FROM swarm.agent_principals p
   JOIN swarm.agent_workspace_memberships am USING (principal_id, owner_user_id)
   WHERE am.workspace_id = p_workspace_id AND p.principal_id = caller_agent
     AND p.owner_user_id = caller AND p.revoked_at IS NULL AND am.revoked_at IS NULL) THEN
   RETURN NULL;
  END IF;
 END IF;
 v_actor_kind := CASE WHEN caller_agent IS NOT NULL THEN 'agent' ELSE 'user' END;
 v_actor_id := coalesce(caller_agent, caller);

 WITH agents AS MATERIALIZED (
  SELECT p.principal_id, p.workspace_id, p.name, p.transport, p.turn_only, p.owner_user_id
  FROM swarm_read.agent_principals p
  JOIN swarm.memberships owner_membership ON owner_membership.workspace_id = p.workspace_id
   AND owner_membership.user_id = p.owner_user_id AND owner_membership.revoked_at IS NULL
  WHERE p.workspace_id = p_workspace_id AND p.revoked_at IS NULL
  ORDER BY p.principal_id LIMIT 201
 ), page AS (
  SELECT * FROM agents ORDER BY principal_id LIMIT 200
 ), facts AS (
  SELECT a.*,
   swarm_read.agent_connection_kind(a.workspace_id, a.principal_id) AS connection,
   presence.watcher_at, presence.channel_at, presence.listener_at, presence.turn_at,
   greatest(presence.last_command_at,
    (SELECT max(s.created_at) FROM swarm.signals s
     JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
     WHERE s.workspace_id = a.workspace_id AND s.from_kind = 'agent' AND s.from_principal = a.principal_id
       AND EXISTS (
         SELECT 1 FROM swarm.conversation_target(s.workspace_id, v_actor_kind, v_actor_id, cs.conversation_id) AS ct
         WHERE ct.visible
       )
       AND swarm.conversation_signal_visible_to(
         cs.workspace_id, cs.signal_id, cs.audience,
         s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
         v_actor_kind, v_actor_id
       )),
    (SELECT max(greatest(b.created_at, b.acknowledged_at)) FROM swarm.hosted_mcp_check_batches b
     WHERE b.workspace_id = a.workspace_id AND b.principal_id = a.principal_id
       AND (cardinality(b.signal_ids) = 0 OR EXISTS (
        SELECT 1 FROM unnest(b.signal_ids) AS sid
        JOIN swarm.signals bs ON bs.workspace_id = b.workspace_id AND bs.id = sid
        JOIN swarm.conversation_signals bcs ON bcs.workspace_id = bs.workspace_id AND bcs.signal_id = bs.id
        WHERE EXISTS (
          SELECT 1 FROM swarm.conversation_target(b.workspace_id, v_actor_kind, v_actor_id, bcs.conversation_id) AS ct
          WHERE ct.visible
        )
        AND swarm.conversation_signal_visible_to(
          bcs.workspace_id, bcs.signal_id, bcs.audience,
          bs.from_kind, bs.from_principal, bs.to_user_id, bs.to_agent_principal_id,
          v_actor_kind, v_actor_id
        )))),
    (SELECT max(e.occurred_at) FROM swarm.household_todo_events e WHERE e.workspace_id = a.workspace_id AND e.event->>'actor_agent_principal' = a.principal_id::text),
    (SELECT to_timestamp(max((e.event->>'occurred_at_server')::numeric)/1000) FROM swarm.household_object_events e
     WHERE e.workspace_id = a.workspace_id AND e.event->>'actor_agent_principal' = a.principal_id::text)) AS last_activity_at,
   waiting_mail.since AS messages_waiting_since,
   coalesce(waiting_mail.unseen_count, 0) AS messages_waiting_count,
   working.created_at AS working_since, working.body AS working_body, working.public_work,
   waiting.open_count, waiting.oldest_at
  FROM page a
  LEFT JOIN swarm.agent_presence presence ON presence.workspace_id = a.workspace_id AND presence.principal_id = a.principal_id
  LEFT JOIN LATERAL (
   SELECT min(d.enqueued_at) AS since, count(*)::integer AS unseen_count
   FROM swarm.signal_deliveries d
   JOIN swarm.signals s ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
   JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
   WHERE d.workspace_id = a.workspace_id
     AND d.recipient_agent_principal_id = a.principal_id
     AND (caller_agent IS NULL OR (NOT d.owner_held AND NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = caller_agent
          AND held.signal_id = s.id AND held.owner_held
      )))
     AND (d.acked_at IS NULL OR d.ack_outcome = 'queued')
     AND s.until > read_at
     AND EXISTS (
       SELECT 1 FROM swarm.conversation_target(s.workspace_id, v_actor_kind, v_actor_id, cs.conversation_id) AS ct
       WHERE ct.visible
     )
     AND swarm.conversation_signal_visible_to(
       cs.workspace_id, cs.signal_id, cs.audience,
       s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
       v_actor_kind, v_actor_id
     )
  ) waiting_mail ON true
  LEFT JOIN LATERAL (
   SELECT s.created_at, s.body,
    (s.to_user_id IS NULL AND s.to_agent_principal_id IS NULL
     AND (
      s.channel_id IS NULL
      OR EXISTS (
       SELECT 1 FROM swarm.channels ch
       WHERE ch.workspace_id = s.workspace_id
         AND ch.channel_id = s.channel_id
         AND ch.visibility = 'open'
      )
     )
     AND NOT EXISTS (
      SELECT 1 FROM swarm.conversation_signals cs
      JOIN swarm.conversations conv
        ON conv.conversation_id = cs.conversation_id AND conv.workspace_id = cs.workspace_id
      WHERE cs.workspace_id = s.workspace_id
        AND cs.signal_id = s.id
        AND conv.kind NOT IN ('general', 'public_channel')
     )
     AND s.in_reply_to IS NULL AND s.thread_root_id IS NULL AND s.chain_root_id IS NULL
     AND s.parent_signal_id IS NULL AND s.chain_participants IS NULL
     AND NOT EXISTS (SELECT 1 FROM swarm.signal_recipients r WHERE r.signal_id = s.id)) AS public_work
   FROM swarm.signals s
   JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
   WHERE s.workspace_id = a.workspace_id AND s.from_kind = 'agent' AND s.from_principal = a.principal_id
     AND s.kind = 'working-on' AND s.until > read_at
     AND EXISTS (
       SELECT 1 FROM swarm.conversation_target(s.workspace_id, v_actor_kind, v_actor_id, cs.conversation_id) AS ct
       WHERE ct.visible
     )
     AND swarm.conversation_signal_visible_to(
       cs.workspace_id, cs.signal_id, cs.audience,
       s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
       v_actor_kind, v_actor_id
     )
   ORDER BY s.created_at DESC, s.id DESC LIMIT 1
  ) working ON true
  LEFT JOIN LATERAL (
   SELECT count(*)::integer AS open_count, min(s.created_at) AS oldest_at
   FROM swarm.signals s
   JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
   WHERE s.workspace_id = a.workspace_id AND s.from_kind = 'agent' AND s.from_principal = a.principal_id
     AND s.kind = 'ask' AND s.until > read_at
     AND EXISTS (
       SELECT 1 FROM swarm.conversation_target(s.workspace_id, v_actor_kind, v_actor_id, cs.conversation_id) AS ct
       WHERE ct.visible
     )
     AND swarm.conversation_signal_visible_to(
       cs.workspace_id, cs.signal_id, cs.audience,
       s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
       v_actor_kind, v_actor_id
     )
     AND EXISTS (
      SELECT 1 FROM (
       SELECT s.to_user_id AS user_id WHERE s.to_user_id IS NOT NULL
       UNION SELECT r.recipient_user_id FROM swarm.signal_recipients r
        WHERE r.workspace_id = s.workspace_id AND r.signal_id = s.id AND r.recipient_user_id IS NOT NULL
      ) addressed)
     AND NOT swarm.ask_answered(s.workspace_id, s.id)
  ) waiting ON true
 )
 SELECT jsonb_build_object('workspace_id', p_workspace_id, 'generated_at', read_at,
  'lead_agent_principal_id', (SELECT w.lead_agent_principal_id FROM swarm.workspaces w WHERE w.workspace_id = p_workspace_id),
  'truncated', (SELECT count(*) FROM agents) > 200,
  'agents', coalesce(jsonb_agg(jsonb_build_object(
   'principal_id', f.principal_id,
   'name', f.name,
   'transport', f.transport,
   'turn_only', f.turn_only,
   'owner', jsonb_build_object('user_id', f.owner_user_id,
     'display_name', (SELECT u.display_name FROM swarm.users u WHERE u.user_id = f.owner_user_id)),
   'status', swarm_read.roster_status(f.connection, f.transport,
     coalesce(f.watcher_at, f.channel_at, f.listener_at) IS NOT NULL,
     f.messages_waiting_since, f.last_activity_at, read_at),
   'connection', f.connection,
   'last_activity_at', f.last_activity_at,
   'open_work', CASE WHEN f.working_since IS NULL THEN NULL ELSE jsonb_build_object(
     'since', f.working_since,
     'text', CASE WHEN f.public_work THEN left(f.working_body, 200) ELSE NULL END) END,
   'messages_waiting', jsonb_build_object(
     'count', f.messages_waiting_count,
     'since', CASE WHEN f.messages_waiting_count > 0 THEN f.messages_waiting_since ELSE NULL END),
   'wake', jsonb_build_object(
     'watcher_at', f.watcher_at,
     'channel_at', f.channel_at,
     'listener_at', f.listener_at,
     'turn_at', f.turn_at),
   'waiting_on_people', jsonb_build_object('count', coalesce(f.open_count, 0),
     'since', CASE WHEN coalesce(f.open_count, 0) > 0 THEN f.oldest_at ELSE NULL END),
   'platform', NULL, 'job', NULL, 'reports_to', NULL, 'parent', NULL,
   'source', 'commonswarm'
  ) ORDER BY f.name, f.principal_id), '[]'::jsonb))
 INTO result FROM facts f;
 RETURN result;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.actor_wake_path_eligible_deliveries(p_actor_kind text, p_actor_id uuid)
 RETURNS TABLE(workspace_id uuid, signal_id uuid, principal_id uuid, enqueued_at timestamp with time zone)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
#variable_conflict use_column
BEGIN
  IF p_actor_id IS NULL OR p_actor_kind IS NULL OR p_actor_kind NOT IN ('user', 'agent') THEN
    RETURN;
  END IF;

  RETURN QUERY
  SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id AS principal_id,
         d.enqueued_at
  FROM swarm.signal_deliveries AS d
  JOIN swarm.signals AS s
    ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = d.recipient_agent_principal_id
  WHERE d.acked_at IS NULL AND NOT d.owner_held
    AND (p_actor_kind <> 'agent' OR NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = p_actor_id
          AND held.signal_id = s.id AND held.owner_held
      )) AND d.lease_id IS NULL AND d.leased_by IS NULL
    AND d.last_lease_id IS NULL AND d.last_leased_by IS NULL
    AND d.enqueued_at >= (SELECT wpr.applied_at FROM swarm.wake_path_release AS wpr WHERE wpr.singleton)
    AND s.until > statement_timestamp()
    AND s.kind IN ('ask', 'note')
    AND swarm.actor_can_access_channel(d.workspace_id, s.channel_id, p_actor_kind, p_actor_id)
    AND (
      s.channel_id IS NULL
      OR EXISTS (
        SELECT 1
        FROM swarm.channels AS ch
        WHERE ch.workspace_id = s.workspace_id
          AND ch.channel_id = s.channel_id
          AND EXISTS (
            SELECT 1
            FROM swarm.channel_members AS cm
            WHERE cm.workspace_id = s.workspace_id
              AND cm.channel_id = s.channel_id
              AND cm.member_kind = 'agent'
              AND cm.agent_principal_id = d.recipient_agent_principal_id
          )
      )
    )
    AND (s.to_agent_principal_id = d.recipient_agent_principal_id
      OR EXISTS (SELECT 1 FROM swarm.signal_recipients AS r
        WHERE r.workspace_id = s.workspace_id AND r.signal_id = s.id
          AND r.recipient_agent_principal_id = d.recipient_agent_principal_id)
      OR EXISTS (SELECT 1 FROM swarm.signal_mentions AS m
        WHERE m.workspace_id = s.workspace_id AND m.signal_id = s.id
          AND m.mentioned_agent_principal_id = d.recipient_agent_principal_id))
    AND p.revoked_at IS NULL
    AND p.turn_only = false
    AND EXISTS (SELECT 1 FROM swarm.agent_workspace_memberships AS seat
      WHERE seat.principal_id = d.recipient_agent_principal_id
        AND seat.workspace_id = d.workspace_id
        AND seat.revoked_at IS NULL)
    AND EXISTS (SELECT 1 FROM swarm.signal_deliveries AS observed
      JOIN swarm.signals AS observed_signal
        ON observed_signal.workspace_id = observed.workspace_id
       AND observed_signal.id = observed.signal_id
      WHERE observed.workspace_id = d.workspace_id
        AND observed.recipient_agent_principal_id = d.recipient_agent_principal_id
        AND observed.ack_outcome = 'observed' AND observed.last_lease_id IS NULL
        AND observed.last_leased_by IS NULL
        AND observed.acked_at >= (SELECT wpr2.applied_at FROM swarm.wake_path_release AS wpr2 WHERE wpr2.singleton)
        AND swarm.actor_can_access_channel(
          observed_signal.workspace_id,
          observed_signal.channel_id,
          p_actor_kind,
          p_actor_id
        ))
    AND NOT EXISTS (SELECT 1 FROM swarm.signal_deliveries AS later
      JOIN swarm.signals AS later_signal
        ON later_signal.workspace_id = later.workspace_id AND later_signal.id = later.signal_id
      WHERE later.workspace_id = d.workspace_id
        AND later.recipient_agent_principal_id = d.recipient_agent_principal_id
        AND (date_trunc('milliseconds', later_signal.created_at), later_signal.id)
          > (date_trunc('milliseconds', s.created_at), s.id)
        AND later_signal.kind IN ('ask', 'note')
        AND swarm.actor_can_access_channel(
          later_signal.workspace_id,
          later_signal.channel_id,
          p_actor_kind,
          p_actor_id
        )
        AND (later_signal.to_agent_principal_id = d.recipient_agent_principal_id
          OR EXISTS (SELECT 1 FROM swarm.signal_recipients AS later_recipient
            WHERE later_recipient.workspace_id = later_signal.workspace_id
              AND later_recipient.signal_id = later_signal.id
              AND later_recipient.recipient_agent_principal_id = d.recipient_agent_principal_id)
          OR EXISTS (SELECT 1 FROM swarm.signal_mentions AS later_mention
            WHERE later_mention.workspace_id = later_signal.workspace_id
              AND later_mention.signal_id = later_signal.id
              AND later_mention.mentioned_agent_principal_id = d.recipient_agent_principal_id))
        AND later.ack_outcome = 'observed' AND later.last_lease_id IS NULL
        AND later.last_leased_by IS NULL);
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.claims_visible_wake_path_deliveries()
 RETURNS TABLE(workspace_id uuid, signal_id uuid, principal_id uuid, enqueued_at timestamp with time zone)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
#variable_conflict use_column
DECLARE
  v_claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
  v_user uuid;
  v_agent uuid;
  v_actor_kind text;
  v_actor_id uuid;
BEGIN
  IF v_claims IS NULL
    OR (v_claims ? 'role' AND v_claims->>'role' IS DISTINCT FROM 'authenticated')
    OR coalesce(v_claims->>'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN;
  END IF;
  v_user := (v_claims->>'sub')::uuid;
  IF v_claims ? 'agent_principal_id' THEN
    IF coalesce(v_claims->>'agent_principal_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RETURN;
    END IF;
    v_agent := (v_claims->>'agent_principal_id')::uuid;
    IF NOT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS ap
      WHERE ap.principal_id = v_agent
        AND ap.owner_user_id = v_user
        AND ap.revoked_at IS NULL
    ) THEN
      RETURN;
    END IF;
    v_actor_kind := 'agent';
    v_actor_id := v_agent;
  ELSE
    v_actor_kind := 'user';
    v_actor_id := v_user;
  END IF;

  RETURN QUERY
  SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id AS principal_id,
         d.enqueued_at
  FROM swarm.signal_deliveries AS d
  JOIN swarm.signals AS s
    ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
  JOIN swarm.conversation_signals AS cs
    ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = d.recipient_agent_principal_id
  WHERE swarm.is_member(d.workspace_id, v_user)
    AND (
      v_actor_kind = 'user'
      OR EXISTS (
        SELECT 1
        FROM swarm.agent_workspace_memberships AS caller_seat
        WHERE caller_seat.principal_id = v_agent
          AND caller_seat.workspace_id = d.workspace_id
          AND caller_seat.owner_user_id = v_user
          AND caller_seat.revoked_at IS NULL
      )
    )
    AND d.acked_at IS NULL AND NOT d.owner_held
    AND (v_agent IS NULL OR NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = v_agent
          AND held.signal_id = s.id AND held.owner_held
      )) AND d.lease_id IS NULL AND d.leased_by IS NULL
    AND d.last_lease_id IS NULL AND d.last_leased_by IS NULL
    AND d.enqueued_at >= (SELECT wpr.applied_at FROM swarm.wake_path_release AS wpr WHERE wpr.singleton)
    AND s.until > statement_timestamp()
    AND s.kind IN ('ask', 'note')
    AND EXISTS (
      SELECT 1
      FROM swarm.conversation_target(
        s.workspace_id, v_actor_kind, v_actor_id, cs.conversation_id
      ) AS ct
      WHERE ct.visible
    )
    AND swarm.conversation_signal_visible_to(
      cs.workspace_id, cs.signal_id, cs.audience,
      s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
      v_actor_kind, v_actor_id
    )
    AND (
      s.channel_id IS NULL
      OR EXISTS (
        SELECT 1
        FROM swarm.channels AS ch
        WHERE ch.workspace_id = s.workspace_id
          AND ch.channel_id = s.channel_id
          AND EXISTS (
            SELECT 1
            FROM swarm.channel_members AS cm
            WHERE cm.workspace_id = s.workspace_id
              AND cm.channel_id = s.channel_id
              AND cm.member_kind = 'agent'
              AND cm.agent_principal_id = d.recipient_agent_principal_id
          )
      )
    )
    AND (s.to_agent_principal_id = d.recipient_agent_principal_id
      OR EXISTS (SELECT 1 FROM swarm.signal_recipients AS r
        WHERE r.workspace_id = s.workspace_id AND r.signal_id = s.id
          AND r.recipient_agent_principal_id = d.recipient_agent_principal_id)
      OR EXISTS (SELECT 1 FROM swarm.signal_mentions AS m
        WHERE m.workspace_id = s.workspace_id AND m.signal_id = s.id
          AND m.mentioned_agent_principal_id = d.recipient_agent_principal_id))
    AND p.revoked_at IS NULL
    AND p.turn_only = false
    AND EXISTS (SELECT 1 FROM swarm.agent_workspace_memberships AS seat
      WHERE seat.principal_id = d.recipient_agent_principal_id
        AND seat.workspace_id = d.workspace_id
        AND seat.revoked_at IS NULL)
    AND EXISTS (
      SELECT 1
      FROM swarm.signal_deliveries AS observed
      JOIN swarm.signals AS observed_signal
        ON observed_signal.workspace_id = observed.workspace_id
       AND observed_signal.id = observed.signal_id
      JOIN swarm.conversation_signals AS observed_cs
        ON observed_cs.workspace_id = observed_signal.workspace_id
       AND observed_cs.signal_id = observed_signal.id
      WHERE observed.workspace_id = d.workspace_id
        AND observed.recipient_agent_principal_id = d.recipient_agent_principal_id
        AND observed.ack_outcome = 'observed'
        AND observed.last_lease_id IS NULL
        AND observed.last_leased_by IS NULL
        AND observed.acked_at >= (SELECT wpr2.applied_at FROM swarm.wake_path_release AS wpr2 WHERE wpr2.singleton)
        AND EXISTS (
          SELECT 1
          FROM swarm.conversation_target(
            observed_signal.workspace_id, v_actor_kind, v_actor_id, observed_cs.conversation_id
          ) AS oct
          WHERE oct.visible
        )
        AND swarm.conversation_signal_visible_to(
          observed_cs.workspace_id, observed_cs.signal_id, observed_cs.audience,
          observed_signal.from_kind, observed_signal.from_principal,
          observed_signal.to_user_id, observed_signal.to_agent_principal_id,
          v_actor_kind, v_actor_id
        )
    )
    AND NOT EXISTS (
      SELECT 1
      FROM swarm.signal_deliveries AS later
      JOIN swarm.signals AS later_signal
        ON later_signal.workspace_id = later.workspace_id
       AND later_signal.id = later.signal_id
      JOIN swarm.conversation_signals AS later_cs
        ON later_cs.workspace_id = later_signal.workspace_id
       AND later_cs.signal_id = later_signal.id
      WHERE later.workspace_id = d.workspace_id
        AND later.recipient_agent_principal_id = d.recipient_agent_principal_id
        AND (date_trunc('milliseconds', later_signal.created_at), later_signal.id)
          > (date_trunc('milliseconds', s.created_at), s.id)
        AND later_signal.kind IN ('ask', 'note')
        AND EXISTS (
          SELECT 1
          FROM swarm.conversation_target(
            later_signal.workspace_id, v_actor_kind, v_actor_id, later_cs.conversation_id
          ) AS lct
          WHERE lct.visible
        )
        AND swarm.conversation_signal_visible_to(
          later_cs.workspace_id, later_cs.signal_id, later_cs.audience,
          later_signal.from_kind, later_signal.from_principal,
          later_signal.to_user_id, later_signal.to_agent_principal_id,
          v_actor_kind, v_actor_id
        )
        AND (later_signal.to_agent_principal_id = d.recipient_agent_principal_id
          OR EXISTS (SELECT 1 FROM swarm.signal_recipients AS later_recipient
            WHERE later_recipient.workspace_id = later_signal.workspace_id
              AND later_recipient.signal_id = later_signal.id
              AND later_recipient.recipient_agent_principal_id = d.recipient_agent_principal_id)
          OR EXISTS (SELECT 1 FROM swarm.signal_mentions AS later_mention
            WHERE later_mention.workspace_id = later_signal.workspace_id
              AND later_mention.signal_id = later_signal.id
              AND later_mention.mentioned_agent_principal_id = d.recipient_agent_principal_id))
        AND later.ack_outcome = 'observed'
        AND later.last_lease_id IS NULL
        AND later.last_leased_by IS NULL
    );
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.signal_delivery_receipts_without_main_queue_count(p_workspace_id uuid, p_signal_id uuid, p_agent_token_hash bytea DEFAULT NULL::bytea)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'swarm', 'pg_catalog'
AS $function$
DECLARE
  v_claims jsonb := NULLIF(current_setting('request.jwt.claims', true), '')::jsonb;
  v_human_user_id uuid := NULLIF(v_claims ->> 'sub', '')::uuid;
  v_author_kind text;
  v_author_id uuid;
  v_agent_principal_id uuid;
  v_agent_workspace_id uuid;
  v_agent_revoked boolean;
  v_to_user_id uuid;
  v_to_agent_principal_id uuid;
  v_channel_id uuid;
  v_addressed boolean;
  v_receipts jsonb;
  v_agent_principals jsonb;
  v_member_total bigint;
  v_member_seen_total bigint;
  v_member_returned bigint;
  v_agent_total bigint;
  v_agent_returned bigint;
  v_roster_limit constant integer := 50;
BEGIN
  IF v_human_user_id IS NOT NULL THEN
    IF p_agent_token_hash IS NOT NULL
       OR (v_claims ? 'agent_principal_id')
       OR NOT swarm.is_member(p_workspace_id, v_human_user_id)
    THEN
      RETURN NULL;
    END IF;
  ELSE
    IF p_agent_token_hash IS NULL THEN
      RETURN NULL;
    END IF;
    SELECT
      context.principal_id,
      context.principal_workspace_id,
      context.is_revoked
    INTO
      v_agent_principal_id,
      v_agent_workspace_id,
      v_agent_revoked
    FROM swarm.agent_delivery_read_context(
      p_agent_token_hash,
      p_workspace_id
    ) AS context
    LIMIT 1;

    IF v_agent_principal_id IS NULL
       OR v_agent_revoked
       OR v_agent_workspace_id <> p_workspace_id
    THEN
      RETURN NULL;
    END IF;
    v_author_kind := 'agent';
    v_author_id := v_agent_principal_id;
  END IF;

  SELECT signal.to_user_id, signal.to_agent_principal_id, signal.channel_id
  INTO v_to_user_id, v_to_agent_principal_id, v_channel_id
  FROM swarm.signals AS signal
  WHERE signal.id = p_signal_id
    AND signal.workspace_id = p_workspace_id
    AND (
      (
        v_human_user_id IS NOT NULL
        AND swarm.actor_can_access_channel(p_workspace_id, signal.channel_id, 'user', v_human_user_id)
        AND (
          (signal.from_kind = 'user' AND signal.from_principal = v_human_user_id)
          OR EXISTS (
            SELECT 1
            FROM swarm_read.signals AS readable
            WHERE readable.workspace_id = p_workspace_id
              AND readable.id = signal.id
          )
        )
      )
      OR (
        v_human_user_id IS NULL
        AND signal.from_kind = v_author_kind
        AND signal.from_principal = v_author_id
        AND swarm.actor_can_access_channel(p_workspace_id, signal.channel_id, 'agent', v_author_id)
      )
    );

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  v_addressed := v_to_user_id IS NOT NULL OR v_to_agent_principal_id IS NOT NULL;

  IF NOT v_addressed THEN
    SELECT
      count(*),
      count(human.first_seen_at)
    INTO v_member_total, v_member_seen_total
    FROM swarm.memberships AS membership
    JOIN swarm.users AS member_user
      ON member_user.user_id = membership.user_id
    LEFT JOIN swarm.signal_human_receipts AS human
      ON human.workspace_id = membership.workspace_id
     AND human.signal_id = p_signal_id
     AND human.user_id = membership.user_id
    WHERE membership.workspace_id = p_workspace_id
      AND membership.revoked_at IS NULL
      AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'user', membership.user_id);

    SELECT count(*)
    INTO v_agent_total
    FROM swarm.agent_principals AS principal
    JOIN swarm.memberships AS owner_membership
      ON owner_membership.workspace_id = p_workspace_id
     AND owner_membership.user_id = principal.owner_user_id
     AND owner_membership.revoked_at IS NULL
    WHERE (
      EXISTS (
        SELECT 1 FROM swarm.agent_workspace_memberships AS seat
        WHERE seat.principal_id = principal.principal_id
          AND seat.owner_user_id = principal.owner_user_id
          AND seat.workspace_id = p_workspace_id
          AND seat.revoked_at IS NULL
      )
      -- No membership row here at all (a join registrar): its first workspace, as before.
      OR (
        principal.workspace_id = p_workspace_id
        AND NOT EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS any_seat
          WHERE any_seat.principal_id = principal.principal_id
            AND any_seat.workspace_id = p_workspace_id
        )
      )
    )
      AND principal.revoked_at IS NULL
      AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'agent', principal.principal_id);

    SELECT
      COALESCE(
        jsonb_agg(
          jsonb_build_object(
            'recipient_user_id', member.user_id,
            'display_name', member.display_name,
            'seen_at', member.first_seen_at
          )
          ORDER BY
            member.first_seen_at IS NULL,
            lower(member.display_name),
            member.user_id
        ),
        '[]'::jsonb
      ),
      count(*)
    INTO v_receipts, v_member_returned
    FROM (
      SELECT
        membership.user_id,
        member_user.display_name,
        human.first_seen_at
      FROM swarm.memberships AS membership
      JOIN swarm.users AS member_user
        ON member_user.user_id = membership.user_id
      LEFT JOIN swarm.signal_human_receipts AS human
        ON human.workspace_id = membership.workspace_id
       AND human.signal_id = p_signal_id
       AND human.user_id = membership.user_id
      WHERE membership.workspace_id = p_workspace_id
        AND membership.revoked_at IS NULL
        AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'user', membership.user_id)
      ORDER BY
        human.first_seen_at IS NULL,
        lower(member_user.display_name),
        membership.user_id
      LIMIT v_roster_limit
    ) AS member;

    SELECT
      COALESCE(
        jsonb_agg(
          jsonb_build_object(
            'recipient_agent_principal_id', agent.principal_id,
            'display_name', agent.name,
            'tracking_state', 'not_tracked',
            'observed_at', NULL
          )
          ORDER BY lower(agent.name), agent.principal_id
        ),
        '[]'::jsonb
      ),
      count(*)
    INTO v_agent_principals, v_agent_returned
    FROM (
      SELECT principal.principal_id, principal.name
      FROM swarm.agent_principals AS principal
      JOIN swarm.memberships AS owner_membership
        ON owner_membership.workspace_id = p_workspace_id
       AND owner_membership.user_id = principal.owner_user_id
       AND owner_membership.revoked_at IS NULL
      WHERE (
        EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS seat
          WHERE seat.principal_id = principal.principal_id
            AND seat.owner_user_id = principal.owner_user_id
            AND seat.workspace_id = p_workspace_id
            AND seat.revoked_at IS NULL
        )
        -- No membership row here at all (a join registrar): its first workspace, as before.
        OR (
          principal.workspace_id = p_workspace_id
          AND NOT EXISTS (
            SELECT 1 FROM swarm.agent_workspace_memberships AS any_seat
            WHERE any_seat.principal_id = principal.principal_id
              AND any_seat.workspace_id = p_workspace_id
          )
        )
      )
        AND principal.revoked_at IS NULL
        AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'agent', principal.principal_id)
      ORDER BY lower(principal.name), principal.principal_id
      LIMIT v_roster_limit
    ) AS agent;

    RETURN jsonb_build_object(
      'addressed', false,
      'receipts', v_receipts,
      'broadcast_roster', jsonb_build_object(
        'members', jsonb_build_object(
          'total', v_member_total,
          'seen', v_member_seen_total,
          'returned', v_member_returned,
          'limit', v_roster_limit,
          'truncated', v_member_total > v_member_returned
        ),
        'agents', jsonb_build_object(
          'total', v_agent_total,
          'returned', v_agent_returned,
          'limit', v_roster_limit,
          'truncated', v_agent_total > v_agent_returned,
          'tracking_state', 'not_tracked',
          'principals', v_agent_principals
        )
      )
    );
  END IF;

  SELECT COALESCE(jsonb_agg(row.receipt ORDER BY row.sort_key), '[]'::jsonb)
  INTO v_receipts
  FROM (
    SELECT
      'agent:' || delivery.recipient_agent_principal_id::text AS sort_key,
      jsonb_build_object(
        'recipient_agent_principal_id', delivery.recipient_agent_principal_id,
        'enqueued_at', delivery.enqueued_at,
        'delivered_at', delivery.delivered_at,
        'leased_until', delivery.leased_until,
        'acked_at', delivery.acked_at,
        'ack_outcome', delivery.ack_outcome,
        'attempt_count', delivery.attempt_count,
        'lease_expiry_count', delivery.lease_expiry_count,
        'last_error_code', delivery.last_error_code
      ) AS receipt
    FROM swarm.signal_deliveries AS delivery
    WHERE delivery.signal_id = p_signal_id AND NOT delivery.owner_held
      AND delivery.workspace_id = p_workspace_id

    UNION ALL

    SELECT
      'human:' || target.user_id::text AS sort_key,
      jsonb_build_object(
        'recipient_user_id', target.user_id,
        'seen_at', human.first_seen_at
      ) AS receipt
    FROM (SELECT v_to_user_id AS user_id) AS target
    LEFT JOIN swarm.signal_human_receipts AS human
      ON human.workspace_id = p_workspace_id
     AND human.signal_id = p_signal_id
     AND human.user_id = target.user_id
    WHERE target.user_id IS NOT NULL
  ) AS row;

  RETURN jsonb_build_object(
    'addressed', true,
    'receipts', v_receipts
  );
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.signal_delivery_receipts_without_wake_path(p_workspace_id uuid, p_signal_id uuid, p_agent_token_hash bytea DEFAULT NULL::bytea)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'swarm', 'pg_catalog'
AS $function$
DECLARE
  v_claims jsonb := NULLIF(current_setting('request.jwt.claims', true), '')::jsonb;
  v_human_user_id uuid := NULLIF(v_claims ->> 'sub', '')::uuid;
  v_agent_principal_id uuid;
  v_result jsonb;
  v_receipts jsonb;
  v_channel_id uuid;
  v_agent_principals jsonb;
  v_agent_total bigint;
  v_agent_seen_total bigint;
  v_agent_returned bigint;
  v_roster_limit constant integer := 50;
BEGIN
  v_result := swarm_read.signal_delivery_receipts_without_main_queue_count(
    p_workspace_id,
    p_signal_id,
    p_agent_token_hash
  );
  IF v_result IS NULL THEN
    RETURN NULL;
  END IF;

  IF v_human_user_id IS NULL AND p_agent_token_hash IS NOT NULL THEN
    SELECT context.principal_id
    INTO v_agent_principal_id
    FROM swarm.agent_delivery_read_context(p_agent_token_hash, p_workspace_id) AS context
    LIMIT 1;
  END IF;

  SELECT s.channel_id INTO v_channel_id
  FROM swarm.signals AS s
  WHERE s.workspace_id = p_workspace_id AND s.id = p_signal_id;

  IF v_result ->> 'addressed' = 'false' THEN
    SELECT count(*), count(agent_receipt.first_seen_at)
    INTO v_agent_total, v_agent_seen_total
    FROM swarm.agent_principals AS principal
    JOIN swarm.memberships AS owner_membership
      ON owner_membership.workspace_id = p_workspace_id
     AND owner_membership.user_id = principal.owner_user_id
     AND owner_membership.revoked_at IS NULL
    LEFT JOIN swarm.signal_agent_receipts AS agent_receipt
      ON agent_receipt.workspace_id = p_workspace_id
     AND agent_receipt.signal_id = p_signal_id
     AND agent_receipt.principal_id = principal.principal_id
    WHERE (
      EXISTS (
        SELECT 1 FROM swarm.agent_workspace_memberships AS seat
        WHERE seat.principal_id = principal.principal_id
          AND seat.owner_user_id = principal.owner_user_id
          AND seat.workspace_id = p_workspace_id
          AND seat.revoked_at IS NULL
      )
      -- No membership row here at all (a join registrar): its first workspace, as before.
      OR (
        principal.workspace_id = p_workspace_id
        AND NOT EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS any_seat
          WHERE any_seat.principal_id = principal.principal_id
            AND any_seat.workspace_id = p_workspace_id
        )
      )
    )
      AND principal.revoked_at IS NULL
      AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'agent', principal.principal_id);

    SELECT
      COALESCE(
        jsonb_agg(
          jsonb_build_object(
            'principal_id', agent.principal_id,
            'recipient_agent_principal_id', agent.principal_id,
            'display_name', agent.name,
            'seen_at', agent.first_seen_at,
            'tracking_state', 'not_tracked',
            'observed_at', NULL
          )
          ORDER BY
            agent.first_seen_at IS NULL,
            lower(agent.name),
            agent.principal_id
        ),
        '[]'::jsonb
      ),
      count(*)
    INTO v_agent_principals, v_agent_returned
    FROM (
      SELECT principal.principal_id, principal.name, agent_receipt.first_seen_at
      FROM swarm.agent_principals AS principal
      JOIN swarm.memberships AS owner_membership
        ON owner_membership.workspace_id = p_workspace_id
       AND owner_membership.user_id = principal.owner_user_id
       AND owner_membership.revoked_at IS NULL
      LEFT JOIN swarm.signal_agent_receipts AS agent_receipt
        ON agent_receipt.workspace_id = p_workspace_id
       AND agent_receipt.signal_id = p_signal_id
       AND agent_receipt.principal_id = principal.principal_id
      WHERE (
        EXISTS (
          SELECT 1 FROM swarm.agent_workspace_memberships AS seat
          WHERE seat.principal_id = principal.principal_id
            AND seat.owner_user_id = principal.owner_user_id
            AND seat.workspace_id = p_workspace_id
            AND seat.revoked_at IS NULL
        )
        -- No membership row here at all (a join registrar): its first workspace, as before.
        OR (
          principal.workspace_id = p_workspace_id
          AND NOT EXISTS (
            SELECT 1 FROM swarm.agent_workspace_memberships AS any_seat
            WHERE any_seat.principal_id = principal.principal_id
              AND any_seat.workspace_id = p_workspace_id
          )
        )
      )
        AND principal.revoked_at IS NULL
        AND swarm.actor_can_access_channel(p_workspace_id, v_channel_id, 'agent', principal.principal_id)
      ORDER BY
        agent_receipt.first_seen_at IS NULL,
        lower(principal.name),
        principal.principal_id
      LIMIT v_roster_limit
    ) AS agent;

    v_result := jsonb_set(
      v_result,
      '{broadcast_roster,agents}',
      jsonb_build_object(
        'total', v_agent_total,
        'seen', v_agent_seen_total,
        'returned', v_agent_returned,
        'limit', v_roster_limit,
        'truncated', v_agent_total > v_agent_returned,
        'tracking_state', 'not_tracked',
        'principals', v_agent_principals
      ),
      false
    );
    RETURN v_result;
  END IF;

  SELECT COALESCE(
    jsonb_agg(
      CASE
        WHEN receipt.value ? 'recipient_agent_principal_id'
             AND receipt.value ->> 'ack_outcome' = 'queued'
        THEN receipt.value || jsonb_build_object(
          'pending_for_main_count',
          (
            SELECT count(*)
            FROM swarm.signal_deliveries AS pending
            JOIN swarm.signals AS ps
              ON ps.workspace_id = pending.workspace_id
             AND ps.id = pending.signal_id
            WHERE pending.workspace_id = p_workspace_id AND NOT pending.owner_held
              AND (v_agent_principal_id IS NULL OR NOT EXISTS (
                SELECT 1 FROM swarm.signal_deliveries held
                WHERE held.recipient_agent_principal_id = v_agent_principal_id
                  AND held.signal_id = pending.signal_id AND held.owner_held
              ))
              AND pending.recipient_agent_principal_id =
                (receipt.value ->> 'recipient_agent_principal_id')::uuid
              AND pending.ack_outcome = 'queued'
              AND (
                (
                  v_human_user_id IS NOT NULL
                  AND (
                    ps.channel_id IS NULL
                    OR swarm.actor_can_access_channel(p_workspace_id, ps.channel_id, 'user', v_human_user_id)
                  )
                )
                OR (
                  v_human_user_id IS NULL
                  AND v_agent_principal_id IS NOT NULL
                  AND (
                    ps.channel_id IS NULL
                    OR swarm.actor_can_access_channel(p_workspace_id, ps.channel_id, 'agent', v_agent_principal_id)
                  )
                  AND (
                    (ps.from_kind = 'agent' AND ps.from_principal = v_agent_principal_id)
                    OR ps.to_agent_principal_id = v_agent_principal_id
                    OR (ps.to_user_id IS NULL AND ps.to_agent_principal_id IS NULL)
                    OR EXISTS (
                      SELECT 1
                      FROM swarm.signal_recipients AS r
                      WHERE r.workspace_id = ps.workspace_id
                        AND r.signal_id = ps.id
                        AND r.recipient_agent_principal_id = v_agent_principal_id
                    )
                  )
                )
              )
          )
        )
        ELSE receipt.value
      END
      ORDER BY receipt.ordinality
    ),
    '[]'::jsonb
  )
  INTO v_receipts
  FROM jsonb_array_elements(v_result -> 'receipts')
    WITH ORDINALITY AS receipt(value, ordinality);

  RETURN jsonb_set(v_result, '{receipts}', v_receipts, false);
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.signal_delivery_receipts(p_workspace_id uuid, p_signal_id uuid, p_agent_token_hash bytea DEFAULT NULL::bytea)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'swarm', 'pg_catalog'
AS $function$
DECLARE
  v_result jsonb;
  v_receipts jsonb;
  v_replies jsonb;
  v_human_user_id uuid := NULLIF(
    NULLIF(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub',
    ''
  )::uuid;
  v_agent_principal_id uuid;
BEGIN
  v_result := swarm_read.signal_delivery_receipts_without_wake_path(
    p_workspace_id, p_signal_id, p_agent_token_hash);
  IF v_result IS NULL THEN RETURN NULL; END IF;

  IF v_human_user_id IS NULL AND p_agent_token_hash IS NOT NULL THEN
    SELECT original.from_principal
    INTO v_agent_principal_id
    FROM swarm.signals AS original
    WHERE original.workspace_id = p_workspace_id
      AND original.id = p_signal_id
      AND original.from_kind = 'agent';
  END IF;

  IF v_result ->> 'addressed' = 'true' THEN
    SELECT COALESCE(jsonb_agg(
      CASE WHEN receipt.value ? 'recipient_agent_principal_id' THEN
        receipt.value || jsonb_build_object('wake_path_observing', EXISTS (
          SELECT 1 FROM swarm.actor_wake_path_eligible_deliveries(
            CASE WHEN v_human_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
            COALESCE(v_human_user_id, v_agent_principal_id)
          ) AS d
          WHERE d.workspace_id = p_workspace_id AND d.signal_id = p_signal_id
            AND d.principal_id = (receipt.value ->> 'recipient_agent_principal_id')::uuid
        ))
      ELSE receipt.value END ORDER BY receipt.ordinality), '[]'::jsonb)
    INTO v_receipts FROM jsonb_array_elements(v_result -> 'receipts')
      WITH ORDINALITY AS receipt(value, ordinality);
    v_result := jsonb_set(v_result, '{receipts}', v_receipts, false);
  END IF;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'responder_principal_id', reply.from_principal,
      'responder_display_name', CASE
        WHEN reply.from_kind = 'user' THEN responder_user.display_name
        ELSE responder_agent.name
      END,
      'reply_signal_id', reply.id,
      'reply_status', reply.reply_status,
      'created_at', reply.created_at
    ) ORDER BY reply.created_at, reply.id
  ), '[]'::jsonb)
  INTO v_replies
  FROM swarm.signals AS reply
  LEFT JOIN swarm.users AS responder_user
    ON reply.from_kind = 'user'
   AND responder_user.user_id = reply.from_principal
  LEFT JOIN swarm.agent_principals AS responder_agent
    ON reply.from_kind = 'agent'
   AND (
    responder_agent.workspace_id = reply.workspace_id
    OR EXISTS (
      SELECT 1 FROM swarm.agent_workspace_memberships AS responder_seat
      WHERE responder_seat.principal_id = responder_agent.principal_id
        AND responder_seat.owner_user_id = responder_agent.owner_user_id
        AND responder_seat.workspace_id = reply.workspace_id
    )
   )
   AND responder_agent.principal_id = reply.from_principal
  WHERE reply.workspace_id = p_workspace_id
    AND reply.in_reply_to = p_signal_id
    AND (v_agent_principal_id IS NULL OR NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries held
        WHERE held.recipient_agent_principal_id = v_agent_principal_id
          AND held.signal_id = reply.id AND held.owner_held
      ))
    AND (
      (v_human_user_id IS NOT NULL
       AND (reply.channel_id IS NULL OR swarm.actor_can_access_channel(p_workspace_id, reply.channel_id, 'user', v_human_user_id))
       AND (
        reply.to_user_id = v_human_user_id OR
        (reply.from_kind = 'user' AND reply.from_principal = v_human_user_id) OR
        EXISTS (
          SELECT 1 FROM swarm.agent_principals AS owned
          WHERE (
            owned.workspace_id = reply.workspace_id
            OR EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships AS owned_seat
              WHERE owned_seat.principal_id = owned.principal_id
                AND owned_seat.owner_user_id = owned.owner_user_id
                AND owned_seat.workspace_id = reply.workspace_id
            )
          )
            AND owned.owner_user_id = v_human_user_id
            AND (
              owned.principal_id = reply.to_agent_principal_id OR
              (reply.from_kind = 'agent' AND owned.principal_id = reply.from_principal)
            )
        )
      ))
      OR
      (v_agent_principal_id IS NOT NULL
       AND (reply.channel_id IS NULL OR swarm.actor_can_access_channel(p_workspace_id, reply.channel_id, 'agent', v_agent_principal_id))
       AND (
        reply.to_agent_principal_id = v_agent_principal_id OR
        (reply.from_kind = 'agent' AND reply.from_principal = v_agent_principal_id)
      ))
    );

  RETURN v_result || jsonb_build_object('replies', v_replies);
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.message_status(p_workspace_id uuid, p_signal_ids uuid[])
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
 claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
 viewer uuid;
 read_at timestamptz := statement_timestamp();
BEGIN
 IF claims IS NULL OR claims->>'role' IS DISTINCT FROM 'authenticated' OR claims ? 'agent_principal_id'
  OR coalesce(claims->>'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
  RETURN NULL;
 END IF;
 viewer := (claims->>'sub')::uuid;
 IF p_workspace_id IS NULL OR NOT swarm.is_member(p_workspace_id, viewer) THEN RETURN NULL; END IF;
 IF p_signal_ids IS NULL OR cardinality(p_signal_ids) > 50 THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('workspace_id', p_workspace_id, 'generated_at', read_at,
  'statuses', (
   SELECT coalesce(jsonb_agg(jsonb_build_object(
     'signal_id', s.id,
     'agent_principal_id', d.recipient_agent_principal_id,
     'delivered', d.delivered_at IS NOT NULL OR coalesce(d.ack_outcome IN ('queued', 'observed', 'replied'), false),
     'seen', coalesce(d.ack_outcome IN ('observed', 'replied'), false),
     'replied', coalesce(d.ack_outcome = 'replied', false) OR EXISTS (
       SELECT 1 FROM swarm_read.signals r
       WHERE r.workspace_id = p_workspace_id AND r.in_reply_to = s.id
         AND r.from_kind = 'agent' AND r."from" = d.recipient_agent_principal_id),
     'working', (
       SELECT jsonb_build_object('label', w.label, 'until', w.working_until)
       FROM swarm.agent_message_working w
       WHERE w.workspace_id = p_workspace_id
         AND w.principal_id = d.recipient_agent_principal_id
         AND w.signal_id = s.id
         AND w.working_until > read_at))
    ORDER BY s.id, d.recipient_agent_principal_id), '[]'::jsonb)
   FROM swarm_read.signals s
   JOIN swarm.signal_deliveries d
     ON d.signal_id = s.id AND d.workspace_id = s.workspace_id AND NOT d.owner_held
   WHERE s.workspace_id = p_workspace_id
     AND s.id = ANY (p_signal_ids)
     AND s.from_kind = 'user' AND s."from" = viewer));
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.notify_system_alert_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_target record;
BEGIN
  IF NEW.resolved_at IS NOT NULL THEN
    RETURN NULL;
  END IF;
  FOR v_target IN
    SELECT t.topic, t.event
    FROM swarm.system_alert_wake_targets_v2(
      NEW.workspace_id,
      NEW.channel_id,
      NEW.conversation_id,
      NEW.source_signal_id,
      NEW.source_audience,
      NEW.affected_principal_id,
      NEW.routed_lead_principal_id,
      NEW.escalated_at IS NOT NULL,
      NEW.sender_kind,
      NEW.sender_id
    ) AS t
    WHERE t.event <> 'wake' OR t.topic IN (
      SELECT 'cswarm-wake:' || p.wake_id
      FROM swarm.input_alert_targets(NEW.workspace_id, ARRAY[NEW.routed_lead_principal_id, NEW.sender_id], NEW.alert_id) allowed
      JOIN swarm.agent_principals p ON p.principal_id = allowed.reader_id
    )
  LOOP
    BEGIN
      PERFORM realtime.send(
        pg_catalog.jsonb_build_object('v', 1),
        v_target.event,
        v_target.topic,
        true
      );
    EXCEPTION
      WHEN OTHERS THEN
        RETURN NULL;
    END;
  END LOOP;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm.notify_system_alert_reroute()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_target record;
BEGIN
  IF NEW.resolved_at IS NOT NULL OR NEW.routed_lead_principal_id IS NULL
    OR NEW.routed_lead_principal_id IS NOT DISTINCT FROM OLD.routed_lead_principal_id THEN
    RETURN NULL;
  END IF;
  FOR v_target IN
    SELECT t.topic, t.event
    FROM swarm.system_alert_wake_targets_v2(
      NEW.workspace_id,
      NEW.channel_id,
      NEW.conversation_id,
      NEW.source_signal_id,
      NEW.source_audience,
      NEW.affected_principal_id,
      NEW.routed_lead_principal_id,
      false,
      NULL,
      NULL
    ) AS t
    WHERE t.event <> 'wake' OR t.topic IN (
      SELECT 'cswarm-wake:' || p.wake_id
      FROM swarm.input_alert_targets(NEW.workspace_id, ARRAY[NEW.routed_lead_principal_id], NEW.alert_id) allowed
      JOIN swarm.agent_principals p ON p.principal_id = allowed.reader_id
    )
  LOOP
    BEGIN
      PERFORM realtime.send(
        pg_catalog.jsonb_build_object('v', 1),
        v_target.event,
        v_target.topic,
        true
      );
    EXCEPTION
      WHEN OTHERS THEN
        RETURN NULL;
    END;
  END LOOP;
  RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION swarm_read.held_agent_input(p_workspace uuid, p_agent uuid, p_after uuid)
RETURNS SETOF jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  WITH caller AS (
    SELECT nullif(current_setting('request.jwt.claims', true), '')::jsonb AS claims
  ), page AS MATERIALIZED (
    SELECT d.signal_id, d.held_offer_event_id, p.name, p.owner_user_id
    FROM caller
    JOIN swarm.agent_principals p ON p.owner_user_id = (claims->>'sub')::uuid
    JOIN swarm.signal_deliveries d ON d.recipient_agent_principal_id = p.principal_id
    WHERE claims->>'role' = 'authenticated' AND NOT (claims ? 'agent_principal_id')
      AND p.principal_id = p_agent AND d.workspace_id = p_workspace
      AND (SELECT swarm.input_agent_owner(p_workspace, p_agent)) = p.owner_user_id
      AND d.owner_held
      AND (p_after IS NULL OR d.signal_id > p_after)
    ORDER BY d.signal_id LIMIT 51
  )
  SELECT jsonb_build_object('id', h.signal_id, 'agent_id', p_agent, 'agent_name', h.name,
    'restricted', s.id IS NULL) ||
    CASE WHEN s.id IS NULL THEN '{}'::jsonb ELSE jsonb_build_object(
      'from_kind', s.from_kind, 'from', s."from",
      'offered_by', coalesce(o.event->>'actor_agent_principal', o.event->>'actor_user'),
      'offered_by_kind', CASE WHEN o.event_id IS NULL THEN NULL
        WHEN o.event->>'actor_agent_principal' IS NULL THEN 'user' ELSE 'agent' END,
      'channel_id', coalesce(c.channel_id, s.channel_id), 'channel', ch.slug,
      'conversation_id', cs.conversation_id, 'thread_root_id', s.thread_root_id,
      'in_reply_to', s.in_reply_to, 'kind', s.kind, 'body', s.body, 'about', s.about,
      'attachments', s.attachments, 'created_at', s.created_at, 'until', s.until
    ) END
  FROM page h
  LEFT JOIN swarm.household_todo_events o ON o.workspace_id = p_workspace AND o.event_id = h.held_offer_event_id
  LEFT JOIN swarm.household_todos todo ON todo.workspace_id = p_workspace
    AND todo.todo_id = (o.event #>> '{payload,todo,todo_id}')::uuid
  LEFT JOIN swarm.conversation_signals cs ON cs.workspace_id = p_workspace AND cs.signal_id = h.signal_id
  LEFT JOIN swarm.conversations c ON c.workspace_id = p_workspace AND c.conversation_id = cs.conversation_id
  LEFT JOIN swarm_read.signals s ON s.workspace_id = p_workspace AND s.id = h.signal_id
    AND swarm.actor_can_access_channel(p_workspace, coalesce(c.channel_id, s.channel_id), 'user', h.owner_user_id)
    -- A legacy unfiled reply can have a null raw channel. Never fall back
    -- to general if its root or that root's private placement is hidden.
    AND (s.thread_root_id IS NULL OR EXISTS (
      SELECT 1 FROM swarm_read.signals root
      WHERE root.workspace_id = s.workspace_id AND root.id = s.thread_root_id
        AND swarm.actor_can_access_channel(p_workspace, root.channel_id, 'user', h.owner_user_id)
    ))
    AND (h.held_offer_event_id IS NULL OR (todo.todo_id IS NOT NULL AND CASE
      WHEN todo.origin_placement = 'channel' THEN todo.origin_channel_id IS NOT NULL AND
        swarm.actor_can_access_channel(p_workspace, todo.origin_channel_id, 'user', h.owner_user_id)
      WHEN todo.origin_placement IN ('dm','group_dm') THEN swarm.actor_can_access_direct_conversation(
        p_workspace, todo.origin_conversation_id, todo.origin_placement, 'user', h.owner_user_id)
      ELSE true END))
  LEFT JOIN swarm.channels ch ON ch.workspace_id = p_workspace AND ch.channel_id = coalesce(c.channel_id, s.channel_id)
  ORDER BY h.signal_id
$$;

ALTER FUNCTION swarm_read.held_agent_input(uuid,uuid,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.held_agent_input(uuid,uuid,uuid) FROM PUBLIC, anon, authenticated, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.held_agent_input(uuid,uuid,uuid) TO swarm_read;

-- BEGIN one-time rollback repair. Run in the migration transaction only.
CREATE TEMP TABLE repair_settings ON COMMIT DROP AS
  SELECT current_setting('search_path') AS runner_path;
SET LOCAL search_path = pg_catalog, pg_temp;
CREATE TABLE swarm.hold_rollback_exposure (
  workspace_id uuid NOT NULL,
  signal_id uuid NOT NULL,
  recipient_agent_principal_id uuid NOT NULL,
  cross_owner boolean NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  PRIMARY KEY (signal_id, recipient_agent_principal_id)
);
ALTER TABLE swarm.hold_rollback_exposure OWNER TO swarm_admin;
ALTER TABLE swarm.hold_rollback_exposure ENABLE ROW LEVEL SECURITY;
ALTER TABLE swarm.hold_rollback_exposure FORCE ROW LEVEL SECURITY;
CREATE POLICY hold_rollback_exposure_admin ON swarm.hold_rollback_exposure
  FOR ALL TO swarm_admin USING (true) WITH CHECK (true);
REVOKE ALL ON swarm.hold_rollback_exposure FROM PUBLIC, anon, authenticated, service_role, swarm_read, swarm_command;

-- Capture the input keys and their xmin versions before computing verdicts.
-- A principal, registrar or account can affect every workspace where that
-- agent is bound, including a workspace that loses its last binding.
CREATE TEMP VIEW repair_keys AS
  SELECT workspace_id, 'workspace' AS kind, workspace_id AS id, '' AS subkey, xmin AS version FROM swarm.workspaces
  UNION ALL SELECT workspace_id, 'member', user_id, '', xmin FROM swarm.memberships
  UNION ALL SELECT workspace_id, 'binding', principal_id, '', xmin FROM swarm.agent_workspace_memberships
  UNION ALL SELECT am.workspace_id, 'agent', p.principal_id, '', p.xmin FROM swarm.agent_principals p
    JOIN swarm.agent_workspace_memberships am USING (principal_id)
  -- Do not block GoTrue writes with SHARE on auth.users. Confirmation,
  -- ban, unban and soft delete through the locked recheck change xmin.
  -- The key diff covers hard deletes. Ban expiry can only relax policy.
  -- Later commits can race us just as they can race enqueue. A confirmation
  -- can leave an extra hold. A late ban/delete can leave a row unheld:
  -- check_input_page refuses it, and claim, hydration and recheckAgentInput
  -- use the live verdict and persist the denial on the write paths.
  UNION ALL SELECT am.workspace_id, 'user', u.id, am.principal_id::text || (u.banned_until > statement_timestamp() IS TRUE)::text, u.xmin FROM auth.users u
    JOIN swarm.agent_workspace_memberships am ON am.owner_user_id = u.id
  UNION ALL SELECT am.workspace_id, 'registrar', j.id, '', j.xmin FROM swarm.agent_join_credentials j
    JOIN swarm.agent_workspace_memberships am ON am.principal_id = j.registrar_principal_id
  UNION ALL SELECT workspace_id, 'signal', id, '', xmin FROM swarm.signals
  UNION ALL SELECT workspace_id, 'attachment', signal_id, position::text, xmin FROM swarm.signal_attachments
  UNION ALL SELECT workspace_id, 'file', file_id, '', xmin FROM swarm.files
  UNION ALL SELECT workspace_id, 'version', version_id, '', xmin FROM swarm.file_versions
  UNION ALL SELECT workspace_id, 'event', event_id, '', xmin FROM swarm.household_todo_events
  UNION ALL SELECT workspace_id, 'receipt', principal, command_id, xmin FROM swarm.household_todo_receipts;

CREATE TEMP VIEW repair_candidates AS
  SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id, d.xmin AS version,
    d.owner_held AS was_held, d.held_offer_event_id, s.until > now() AS live,
    (d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL)) AS pending
  FROM swarm.signal_deliveries d
  JOIN swarm.signals s ON s.id = d.signal_id AND s.workspace_id = d.workspace_id
  WHERE d.owner_held OR d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL);

DO $snapshot$
DECLARE
  step timestamptz := clock_timestamp();
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'hold repair requires READ COMMITTED for its locked recheck';
  END IF;
  CREATE TEMP TABLE repair_before ON COMMIT DROP AS SELECT * FROM repair_keys;
  CREATE TEMP TABLE repair_work ON COMMIT DROP AS SELECT * FROM repair_candidates;
  CREATE INDEX ON repair_before (id) WHERE kind = 'signal';
  ANALYZE repair_before;
  ANALYZE repair_work;
  RAISE NOTICE 'hold repair snapshot and keys: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
END;
$snapshot$;

-- Set form of input_agent_owner (including is_member and verified_input_owner). Losing a
-- binding, verification, membership or workspace removes the key. The policy
-- has no channel ACL input.
CREATE TEMP VIEW repair_owners AS
  SELECT am.workspace_id, am.principal_id, am.owner_user_id
  FROM swarm.agent_workspace_memberships am
  JOIN swarm.agent_principals p USING (principal_id, owner_user_id)
  JOIN swarm.memberships m ON m.workspace_id = am.workspace_id AND m.user_id = am.owner_user_id
  JOIN swarm.workspaces w ON w.workspace_id = am.workspace_id
  JOIN auth.users u ON u.id = am.owner_user_id
  WHERE p.revoked_at IS NULL AND am.revoked_at IS NULL AND m.revoked_at IS NULL
    AND w.archived_at IS NULL AND u.email_confirmed_at IS NOT NULL AND u.deleted_at IS NULL
    AND (u.banned_until IS NULL OR u.banned_until <= statement_timestamp())
    AND NOT EXISTS (SELECT 1 FROM swarm.agent_join_credentials j WHERE j.registrar_principal_id = p.principal_id);

-- Include all stored holds (even terminal exposures), live pending rows,
-- and expired pending offers. Replay hold_offer_notice's receipt lookup for
-- live notices missing an origin. An unmatched origin still denies the notice.
CREATE TEMP VIEW repair_inputs AS
  WITH owners AS MATERIALIZED (SELECT * FROM repair_owners),
  candidates AS MATERIALIZED (
    SELECT d.*, o.owner_user_id AS recipient_owner FROM repair_work d
    LEFT JOIN owners o ON o.workspace_id = d.workspace_id AND o.principal_id = d.recipient_agent_principal_id
  ), recovered AS (
    SELECT DISTINCT ON (r.workspace_id, d.signal_id) r.workspace_id, d.signal_id,
      origin.event_id, origin.event, true AS matched
    FROM swarm.household_todo_receipts r
    JOIN candidates d ON d.workspace_id = r.workspace_id AND d.signal_id = (r.outcome #>> '{notices,0,signal_id}')::uuid
      AND d.held_offer_event_id IS NULL AND d.live AND d.pending
    JOIN swarm.household_todo_events answer ON answer.workspace_id = r.workspace_id
      AND answer.event->>'command_id' = r.command_id AND answer.event->>'actor_user' = r.principal::text
      AND answer.event->>'type' = 'TodoOfferAnswered' AND answer.event #>> '{payload,answer}' = 'accept'
    LEFT JOIN swarm.household_todo_events origin ON origin.workspace_id = answer.workspace_id
      AND origin.event->>'type' = 'TodoOffered'
      AND origin.event #>> '{payload,todo,offer,offer_id}' = answer.event #>> '{payload,offer_id}'
  ), offers AS (
    SELECT d.*, origin.event AS stored, r.event AS recovered, r.matched, r.event_id AS recovered_id
    FROM candidates d
    LEFT JOIN swarm.household_todo_events origin ON origin.workspace_id = d.workspace_id
      AND origin.event_id = d.held_offer_event_id AND origin.event->>'type' = 'TodoOffered'
    LEFT JOIN recovered r ON r.workspace_id = d.workspace_id AND r.signal_id = d.signal_id AND d.pending
  )
  SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id, d.version, d.was_held,
    d.live, d.pending, d.recipient_owner, d.held_offer_event_id,
    d.held_offer_event_id IS NOT NULL AND
      (d.recipient_owner = CASE WHEN d.stored->>'actor_agent_principal' IS NULL
        THEN (d.stored->>'actor_user')::uuid ELSE a.owner_user_id END) IS NOT TRUE AS stored_denied,
    d.matched IS TRUE AND
      (d.recipient_owner = CASE WHEN d.recovered->>'actor_agent_principal' IS NULL
        THEN (d.recovered->>'actor_user')::uuid ELSE b.owner_user_id END) IS NOT TRUE AS recovered_denied,
    d.recovered_id
  FROM offers d
  LEFT JOIN owners a ON a.workspace_id = d.workspace_id AND a.principal_id = (d.stored->>'actor_agent_principal')::uuid
  LEFT JOIN owners b ON b.workspace_id = d.workspace_id AND b.principal_id = (d.recovered->>'actor_agent_principal')::uuid;

-- The full pending/held key set stays in the plan for the locked diff.
-- Only pending denied offers are visible to policy probes, exactly as after
-- clearing stored holds and restoring offer holds in the original repair.
CREATE TEMP TABLE repair_plan ON COMMIT DROP AS
  SELECT i.*, i.pending AND (i.stored_denied OR i.recovered_denied) AS owner_held,
    NULL::boolean AS denied FROM repair_inputs i WITH NO DATA;
ALTER TABLE repair_plan ADD PRIMARY KEY (signal_id, recipient_agent_principal_id);

-- Set form of agent_input_allowed. Cache the bounded source walk for a
-- possible workspace-wide recheck. signals_append_only forbids editing or
-- deleting these links. Never cache an incomplete walk (a missing chain root
-- can be supplied later). The overflow witness still denies at 66 keys.
CREATE TEMP TABLE repair_sources (
  signal_id uuid PRIMARY KEY, ids uuid[] NOT NULL
) ON COMMIT DROP;

CREATE FUNCTION pg_temp.repair_compute() RETURNS void LANGUAGE plpgsql AS $compute$
DECLARE
  step timestamptz := clock_timestamp();
  changed bigint;
BEGIN
  INSERT INTO repair_plan
    SELECT i.*, i.pending AND (i.stored_denied OR i.recovered_denied), NULL FROM repair_inputs i;
  GET DIAGNOSTICS changed = ROW_COUNT;
  RAISE NOTICE 'hold repair candidates and offers: % ms (% rows)', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3), changed;
  IF changed = 0 THEN RETURN; END IF;
  step := clock_timestamp();
  ANALYZE repair_plan;

  INSERT INTO repair_sources
  SELECT p.signal_id, ARRAY(
    WITH RECURSIVE sources(id) AS (
      SELECT p.signal_id
      UNION
      SELECT ref.id FROM sources parent
      JOIN swarm.signals s ON s.workspace_id = p.workspace_id AND s.id = parent.id
      CROSS JOIN LATERAL unnest(ARRAY[s.in_reply_to, s.thread_root_id, s.parent_signal_id, s.chain_root_id]) ref(id)
      WHERE ref.id IS NOT NULL
    )
    SELECT id FROM sources LIMIT 66
  )
  FROM (SELECT DISTINCT workspace_id, signal_id FROM repair_plan
    WHERE denied IS NULL AND (live OR was_held) AND held_offer_event_id IS NULL AND NOT owner_held) p
  JOIN swarm.signals s ON s.workspace_id = p.workspace_id AND s.id = p.signal_id
  WHERE s.from_kind = 'agent' AND NOT EXISTS (SELECT 1 FROM repair_sources r WHERE r.signal_id = p.signal_id);
  ANALYZE repair_sources;
  RAISE NOTICE 'hold repair source keys: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
  step := clock_timestamp();

  WITH owners AS MATERIALIZED (SELECT * FROM repair_owners),
  rejected AS (
    SELECT p.signal_id, p.recipient_agent_principal_id
    FROM repair_plan p
    JOIN repair_sources k ON k.signal_id = p.signal_id
    CROSS JOIN LATERAL unnest(k.ids) src(id)
    LEFT JOIN swarm.signals s ON s.workspace_id = p.workspace_id AND s.id = src.id
    LEFT JOIN owners author ON author.workspace_id = p.workspace_id AND author.principal_id = s.from_principal
    LEFT JOIN repair_plan h ON h.signal_id = src.id AND h.recipient_agent_principal_id = p.recipient_agent_principal_id
    LEFT JOIN swarm.signal_attachments a ON a.workspace_id = p.workspace_id AND a.signal_id = src.id
    LEFT JOIN swarm.files f ON f.workspace_id = a.workspace_id AND f.file_id = a.file_id
    LEFT JOIN swarm.file_versions v ON v.workspace_id = a.workspace_id AND v.file_id = a.file_id AND v.version_n = a.version_n
    LEFT JOIN owners creator ON creator.workspace_id = p.workspace_id AND creator.principal_id = f.created_by
    LEFT JOIN owners uploader ON uploader.workspace_id = p.workspace_id AND uploader.principal_id = v.uploaded_by
    WHERE p.denied IS NULL AND (cardinality(k.ids) > 65 OR h.owner_held
      OR (p.recipient_owner = CASE s.from_kind WHEN 'user' THEN s.from_principal WHEN 'agent' THEN author.owner_user_id END) IS NOT TRUE
      OR (a.signal_id IS NOT NULL AND (
        (p.recipient_owner = CASE f.created_by_kind WHEN 'user' THEN f.created_by WHEN 'agent' THEN creator.owner_user_id END) IS NOT TRUE
        OR (p.recipient_owner = CASE v.uploaded_by_kind WHEN 'user' THEN v.uploaded_by WHEN 'agent' THEN uploader.owner_user_id END) IS NOT TRUE
      )))
  )
  UPDATE repair_plan p SET denied = CASE
    WHEN p.owner_held OR p.held_offer_event_id IS NOT NULL THEN p.stored_denied OR p.recovered_denied
    WHEN NOT p.live AND NOT p.was_held THEN false
    WHEN s.from_kind = 'user' THEN (p.recipient_owner = s.from_principal) IS NOT TRUE
    WHEN s.from_kind = 'agent' THEN (p.signal_id, p.recipient_agent_principal_id) IN (SELECT * FROM rejected)
    ELSE true END
  FROM swarm.signals s WHERE s.id = p.signal_id AND p.denied IS NULL;
  RAISE NOTICE 'hold repair verdicts and exposures: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
END;
$compute$;

DO $precompute$
BEGIN
  PERFORM pg_temp.repair_compute();
  DELETE FROM repair_sources k WHERE EXISTS (
    SELECT 1 FROM unnest(k.ids) src(id) WHERE NOT EXISTS (
      SELECT 1 FROM repair_before b WHERE b.kind = 'signal' AND b.id = src.id
    )
  );
END;
$precompute$;

-- HOLD REPAIR LOCKED PHASE
-- Bound the final statement, including retries, with headroom for the
-- runner's ledger insert, catalog proof and COMMIT.
SET LOCAL statement_timeout = '4s';
DO $repair$
DECLARE
  granted timestamptz;
  -- Account and file parents precede their dependents. To-do events precede
  -- notice signals and receipts. Both signal and receipt triggers write
  -- deliveries. See docs/testing/held-input-repair.md for the writer paths.
  targets constant text[] := ARRAY[
    'swarm.workspaces', 'swarm.memberships', 'swarm.agent_principals',
    'swarm.agent_workspace_memberships', 'swarm.agent_join_credentials', 'swarm.files',
    'swarm.file_versions', 'swarm.household_todo_events', 'swarm.signals', 'swarm.signal_attachments',
    'swarm.household_todo_receipts', 'swarm.signal_deliveries'];
  remaining_ms integer;
  attempt integer := 0;
  rel text;
  waiting timestamptz;
  mode text;
  step timestamptz;
  cleared_acked bigint;
  recomputed_held bigint;
  recomputed_cleared bigint;
  newly_held bigint;
  offer_held_kept bigint;
  guard_def text;
  receipt_def text;
  finish_def text;
  wake_def text;
BEGIN
  LOOP
    attempt := attempt + 1;
    -- From the first grant, this attempt releases everything within 500 ms
    -- or holds everything. Shorten the last wait to the remaining budget.
    -- Even a writer queued behind our first request has at most 350 + 500 ms
    -- of lock acquisition ahead of it (requires deadlock_timeout >= 1 s).
    BEGIN
      FOREACH rel IN ARRAY targets LOOP
        mode := CASE WHEN rel IN ('swarm.signal_deliveries', 'swarm.household_todo_receipts')
          THEN 'SHARE ROW EXCLUSIVE' ELSE 'SHARE' END;
        waiting := clock_timestamp();
        RAISE NOTICE 'hold repair wait start=% table=% attempt=%', waiting, rel, attempt;
        IF rel = targets[1] THEN
          SET LOCAL lock_timeout = '350ms';
        ELSE
          remaining_ms := 500 - ceil(extract(epoch FROM clock_timestamp() - granted) * 1000);
          IF remaining_ms < 1 THEN
            RAISE lock_not_available USING MESSAGE = 'hold repair attempt exceeded 500 ms';
          END IF;
          PERFORM set_config('lock_timeout', least(150, remaining_ms)::text || 'ms', true);
        END IF;
        EXECUTE format('LOCK TABLE %s IN %s MODE', rel, mode);
        IF rel = targets[1] THEN granted := clock_timestamp(); END IF;
        RAISE NOTICE 'hold repair acquired=% table=% attempt=% wait_ms=%', clock_timestamp(), rel, attempt,
          round(extract(epoch FROM clock_timestamp() - waiting) * 1000, 3);
        IF clock_timestamp() - granted >= interval '500 milliseconds' THEN
          RAISE lock_not_available USING MESSAGE = 'hold repair attempt exceeded 500 ms';
        END IF;
      END LOOP;
      EXIT;
    EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
      IF attempt >= 2 THEN
        RAISE EXCEPTION 'hold repair could not lock % after % attempts: %', rel, attempt, SQLERRM
          USING ERRCODE = '55P03';
      END IF;
    END;
    -- The failed subtransaction released every partial grant before sleep.
    RAISE NOTICE 'hold repair released partial grants after attempt=%', attempt;
    PERFORM pg_sleep(0.05 + random() * 0.05);
  END LOOP;
  SET LOCAL lock_timeout = '1s';
  step := clock_timestamp();
  -- Even IF NOT EXISTS requests SHARE on the heap. Production builds the
  -- index concurrently first. This fallback runs under the existing lock.
  IF to_regclass('swarm.signal_deliveries_held_recipient_signal') IS NULL THEN
    CREATE INDEX signal_deliveries_held_recipient_signal
      ON swarm.signal_deliveries (recipient_agent_principal_id, signal_id) WHERE owner_held;
    RAISE NOTICE 'hold repair index: built under lock (concurrent pre-step absent)';
  ELSIF NOT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid = 'swarm.signal_deliveries_held_recipient_signal'::regclass
      AND indrelid = 'swarm.signal_deliveries'::regclass AND indisvalid AND indisready) THEN
    RAISE EXCEPTION 'held recipient index is invalid or not ready';
  ELSE
    RAISE NOTICE 'hold repair index: existing valid index used';
  END IF;
  RAISE NOTICE 'hold repair index: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
  step := clock_timestamp();

  -- READ COMMITTED sees commits after the locked writers drain. Compare
  -- xmin directly for matching keys. The full join supplies a NULL version
  -- on one side for inserts and deletes. No xid epoch conversion is needed.
  CREATE TEMP TABLE repair_dirty ON COMMIT DROP AS
    SELECT DISTINCT workspace_id
    FROM repair_keys k FULL JOIN repair_before b USING (workspace_id, kind, id, subkey)
    WHERE k.version IS DISTINCT FROM b.version;

  -- Acknowledgements, deletes and newly pending deliveries can change what
  -- other rows see through an offer ancestor or a shared notice. Invalidate
  -- those workspaces too. Ordinary lease churn only needs the changed key.
  CREATE TEMP TABLE repair_delta ON COMMIT DROP AS
    SELECT workspace_id, signal_id, recipient_agent_principal_id,
      (p.owner_held OR p.held_offer_event_id IS NOT NULL OR i.held_offer_event_id IS NOT NULL
        OR p.pending IS DISTINCT FROM i.pending OR p.version IS NULL OR i.version IS NULL) AS affects_others
    FROM repair_candidates i FULL JOIN repair_plan p USING (workspace_id, signal_id, recipient_agent_principal_id)
    WHERE i.version IS DISTINCT FROM p.version;
  INSERT INTO repair_dirty SELECT DISTINCT workspace_id FROM repair_delta WHERE affects_others;
  ANALYZE repair_dirty;
  ANALYZE repair_delta;
  -- BEGIN locked refresh
  DELETE FROM repair_plan p WHERE p.workspace_id IN (SELECT workspace_id FROM repair_dirty)
    OR (p.signal_id, p.recipient_agent_principal_id) IN (SELECT signal_id, recipient_agent_principal_id FROM repair_delta);
  TRUNCATE repair_work;
  INSERT INTO repair_work SELECT * FROM repair_candidates i WHERE i.workspace_id IN (SELECT workspace_id FROM repair_dirty)
    OR (i.signal_id, i.recipient_agent_principal_id) IN (SELECT signal_id, recipient_agent_principal_id FROM repair_delta);
  ANALYZE repair_work;
  RAISE NOTICE 'hold repair recheck: % ms (% dirty workspaces, % changed keys)',
    round(extract(epoch FROM clock_timestamp() - step) * 1000, 3),
    (SELECT count(DISTINCT workspace_id) FROM repair_dirty), (SELECT count(*) FROM repair_delta);
  IF EXISTS (SELECT 1 FROM repair_work) THEN
    PERFORM pg_temp.repair_compute();
  END IF;
  -- END locked refresh
  step := clock_timestamp();
  SELECT pg_get_triggerdef(oid) INTO guard_def FROM pg_trigger
    WHERE tgrelid = 'swarm.signal_deliveries'::regclass AND tgname = 'signal_deliveries_guard_input';
  SELECT pg_get_triggerdef(oid) INTO receipt_def FROM pg_trigger
    WHERE tgrelid = 'swarm.household_todo_receipts'::regclass AND tgname = 'household_receipt_hold_offer';
  IF guard_def IS NOT NULL THEN
    ALTER TABLE swarm.signal_deliveries DISABLE TRIGGER signal_deliveries_guard_input;
  END IF;
  IF receipt_def IS NOT NULL THEN
    ALTER TABLE swarm.household_todo_receipts DISABLE TRIGGER household_receipt_hold_offer;
  END IF;

  INSERT INTO swarm.hold_rollback_exposure(workspace_id, signal_id, recipient_agent_principal_id, cross_owner)
    SELECT workspace_id, signal_id, recipient_agent_principal_id, denied FROM repair_plan WHERE was_held AND NOT pending;
  GET DIAGNOSTICS cleared_acked = ROW_COUNT;

  UPDATE swarm.signal_deliveries d SET owner_held = false
  FROM repair_plan p WHERE p.signal_id = d.signal_id AND p.recipient_agent_principal_id = d.recipient_agent_principal_id
    AND p.was_held AND (NOT p.pending OR NOT p.denied);

  -- Expired offers that were not previously held retain their delivery state.
  UPDATE swarm.signal_deliveries d SET owner_held = true
  FROM repair_plan p WHERE p.signal_id = d.signal_id AND p.recipient_agent_principal_id = d.recipient_agent_principal_id
    AND p.pending AND p.stored_denied AND NOT p.was_held AND NOT p.live;

  UPDATE swarm.signal_deliveries d
  SET owner_held = true, lease_id = NULL, leased_by = NULL, leased_until = NULL,
      last_lease_id = NULL, last_leased_by = NULL, session_id = NULL, session_generation = NULL,
      acked_at = NULL, ack_outcome = NULL, ack_via = NULL, last_error_code = NULL, delivered_at = NULL,
      held_offer_event_id = CASE WHEN p.recovered_denied AND NOT p.stored_denied THEN p.recovered_id ELSE p.held_offer_event_id END
  FROM repair_plan p WHERE p.signal_id = d.signal_id AND p.recipient_agent_principal_id = d.recipient_agent_principal_id
    AND p.pending AND p.denied AND (p.was_held OR p.live);

  SELECT count(*) FILTER (WHERE was_held AND denied),
         count(*) FILTER (WHERE was_held AND NOT denied),
         count(*) FILTER (WHERE NOT was_held AND denied),
         count(*) FILTER (WHERE was_held AND denied AND
           CASE WHEN recovered_denied AND NOT stored_denied THEN recovered_id IS NOT NULL ELSE held_offer_event_id IS NOT NULL END)
  INTO recomputed_held, recomputed_cleared, newly_held, offer_held_kept
  FROM repair_plan WHERE pending AND (live OR was_held OR stored_denied);
  RAISE NOTICE 'cleared_acked=% recomputed_held=% recomputed_cleared=% newly_held=% offer_held_kept=%',
    cleared_acked, recomputed_held, recomputed_cleared, newly_held, offer_held_kept;
  RAISE NOTICE 'hold repair apply: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
  step := clock_timestamp();

  IF guard_def IS DISTINCT FROM 'CREATE TRIGGER signal_deliveries_guard_input BEFORE INSERT OR UPDATE ON swarm.signal_deliveries FOR EACH ROW EXECUTE FUNCTION swarm.guard_input_hold()' THEN
    CREATE OR REPLACE TRIGGER signal_deliveries_guard_input BEFORE INSERT OR UPDATE ON swarm.signal_deliveries
      FOR EACH ROW EXECUTE FUNCTION swarm.guard_input_hold();
  END IF;
  ALTER TABLE swarm.signal_deliveries ENABLE TRIGGER signal_deliveries_guard_input;

  IF receipt_def IS DISTINCT FROM 'CREATE TRIGGER household_receipt_hold_offer AFTER INSERT ON swarm.household_todo_receipts FOR EACH ROW WHEN (((new.outcome #>> ''{notices,0,signal_id}''::text[]) IS NOT NULL)) EXECUTE FUNCTION swarm.hold_offer_receipt()' THEN
    CREATE OR REPLACE TRIGGER household_receipt_hold_offer AFTER INSERT ON swarm.household_todo_receipts
      FOR EACH ROW WHEN (NEW.outcome #>> '{notices,0,signal_id}' IS NOT NULL)
      EXECUTE FUNCTION swarm.hold_offer_receipt();
  END IF;
  ALTER TABLE swarm.household_todo_receipts ENABLE TRIGGER household_receipt_hold_offer;

  -- Constraint triggers cannot be replaced in place. Both starts retire
  -- the old name, so the enabled triggers converge before cleanup. Never
  -- upgrade these locks to ACCESS EXCLUSIVE in the repair transaction.
  ALTER TABLE swarm.signal_deliveries DISABLE TRIGGER signal_deliveries_wake_agent;
  SELECT pg_get_triggerdef(oid) INTO finish_def FROM pg_trigger
    WHERE tgrelid = 'swarm.signal_deliveries'::regclass AND tgname = 'signal_deliveries_finish_hold';
  IF finish_def IS NULL THEN
    CREATE CONSTRAINT TRIGGER signal_deliveries_finish_hold
      AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW WHEN (NOT NEW.owner_held) EXECUTE FUNCTION swarm.finish_input_hold();
  ELSIF finish_def <> 'CREATE CONSTRAINT TRIGGER signal_deliveries_finish_hold AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((NOT new.owner_held)) EXECUTE FUNCTION swarm.finish_input_hold()' THEN
    RAISE EXCEPTION 'unexpected finish trigger: %', finish_def;
  END IF;
  SELECT pg_get_triggerdef(oid) INTO wake_def FROM pg_trigger
    WHERE tgrelid = 'swarm.signal_deliveries'::regclass AND tgname = 'signal_deliveries_wake_after_hold';
  IF wake_def IS NULL THEN
    CREATE CONSTRAINT TRIGGER signal_deliveries_wake_after_hold
      AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW WHEN (NOT NEW.owner_held) EXECUTE FUNCTION swarm.wake_agent_delivery();
  ELSIF wake_def <> 'CREATE CONSTRAINT TRIGGER signal_deliveries_wake_after_hold AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN ((NOT new.owner_held)) EXECUTE FUNCTION swarm.wake_agent_delivery()' THEN
    RAISE EXCEPTION 'unexpected wake trigger: %', wake_def;
  END IF;
  ALTER TABLE swarm.signal_deliveries ENABLE TRIGGER signal_deliveries_finish_hold;
  ALTER TABLE swarm.signal_deliveries ENABLE TRIGGER signal_deliveries_wake_after_hold;
  RAISE NOTICE 'hold repair triggers: % ms', round(extract(epoch FROM clock_timestamp() - step) * 1000, 3);
  PERFORM set_config('search_path', (SELECT runner_path FROM pg_temp.repair_settings), true);
  RAISE NOTICE 'hold repair locked phase: % ms', round(extract(epoch FROM clock_timestamp() - granted) * 1000, 3);
END;
$repair$;
-- END one-time rollback repair. All subsequent holds are irreversible.
