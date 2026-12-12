-- Install before the edge update. Scalar, fanout, mention, lead and thread
-- routes all converge on one row per recipient. A hold is irreversible here.
-- Signals are append-only. Their display horizon remains intact for people,
-- while owner review deliberately has no "until" predicate.
ALTER TABLE swarm.signal_deliveries ADD COLUMN owner_held boolean NOT NULL DEFAULT false,
  ADD COLUMN held_offer_event_id uuid;

-- Keep auth.users private. Only this boolean crosses the auth schema boundary.
CREATE FUNCTION swarm.verified_input_owner(p_user uuid) RETURNS boolean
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

-- The live workspace seat, including a second workspace, is evidence of
-- ownership. A home workspace or a display name alone is insufficient.
CREATE FUNCTION swarm.input_agent_owner(p_workspace uuid, p_agent uuid) RETURNS uuid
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

CREATE FUNCTION swarm.input_author_matches(p_workspace uuid, p_owner uuid, p_kind text, p_id uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT coalesce(CASE p_kind
    WHEN 'user' THEN p_id = p_owner
    WHEN 'agent' THEN swarm.input_agent_owner(p_workspace, p_id) = p_owner
  END, false)
$$;
ALTER FUNCTION swarm.input_author_matches(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.input_author_matches(uuid,uuid,text,uuid) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE FUNCTION swarm.agent_input_allowed(p_workspace uuid, p_agent uuid, p_signal uuid)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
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
  RETURN NOT EXISTS (
    WITH RECURSIVE sources(id) AS (
      SELECT p_signal
      UNION
      SELECT ref.id FROM sources src
      JOIN swarm.signals s ON s.workspace_id = p_workspace AND s.id = src.id
      CROSS JOIN LATERAL unnest(ARRAY[s.in_reply_to, s.thread_root_id, s.parent_signal_id, s.chain_root_id]) ref(id)
      WHERE ref.id IS NOT NULL
    )
    SELECT 1 FROM sources src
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

-- A hold cannot be cleared by cleanup, a stale client ack, session recovery,
-- or a future policy change. Keep historical attempts, invalidate outstanding
-- leases and reopen a queue-only receipt without recording a new outcome.
CREATE FUNCTION swarm.guard_input_hold() RETURNS trigger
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
CREATE TRIGGER signal_deliveries_guard_input
  BEFORE INSERT OR UPDATE ON swarm.signal_deliveries
  FOR EACH ROW EXECUTE FUNCTION swarm.guard_input_hold();

-- Attachments are inserted after the recipient and mention triggers. Finish
-- classification at commit, before sending even a content-free wake.
CREATE FUNCTION swarm.finish_input_hold() RETURNS trigger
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
CREATE CONSTRAINT TRIGGER signal_deliveries_finish_hold
  AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (NOT NEW.owner_held) EXECUTE FUNCTION swarm.finish_input_hold();
DROP TRIGGER signal_deliveries_wake_agent ON swarm.signal_deliveries;
CREATE CONSTRAINT TRIGGER signal_deliveries_wake_agent
  AFTER INSERT ON swarm.signal_deliveries DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (NOT NEW.owner_held) EXECUTE FUNCTION swarm.wake_agent_delivery();

-- Accepting a to-do offer records a human decision. The resulting queue or
-- start notice is authored by the decider, but the offer is still its origin.
-- Match immutable receipts and events for both existing and future notices.
CREATE FUNCTION swarm.hold_offer_notice(p_workspace uuid, p_actor uuid, p_command text, p_notice uuid)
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

CREATE FUNCTION swarm.hold_offer_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM swarm.hold_offer_notice(NEW.workspace_id, NEW.principal, NEW.command_id,
    (NEW.outcome #>> '{notices,0,signal_id}')::uuid);
  RETURN NULL;
END;
$$;
ALTER FUNCTION swarm.hold_offer_receipt() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.hold_offer_receipt() FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
CREATE TRIGGER household_receipt_hold_offer AFTER INSERT ON swarm.household_todo_receipts
  FOR EACH ROW WHEN (NEW.outcome #>> '{notices,0,signal_id}' IS NOT NULL)
  EXECUTE FUNCTION swarm.hold_offer_receipt();

SELECT swarm.hold_offer_notice(r.workspace_id, r.principal, r.command_id, d.signal_id)
FROM swarm.household_todo_receipts r JOIN swarm.signal_deliveries d
  ON d.workspace_id = r.workspace_id AND d.signal_id = (r.outcome #>> '{notices,0,signal_id}')::uuid
WHERE d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL);

-- Include live leases and queue-only receipts from before the cutover.
UPDATE swarm.signal_deliveries d SET owner_held = true
WHERE (d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL))
  AND NOT swarm.agent_input_allowed(d.workspace_id, d.recipient_agent_principal_id, d.signal_id);

-- Both the reaction actor and the message excerpt in a reaction note are
-- inputs. Use the same rule in the realtime trigger and the inbox projection.
CREATE FUNCTION swarm.agent_reaction_allowed(p_workspace uuid, p_agent uuid, p_kind text, p_actor uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT swarm.input_author_matches(p_workspace, swarm.input_agent_owner(p_workspace, p_agent), p_kind, p_actor)
$$;
ALTER FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm.agent_reaction_allowed(uuid,uuid,text,uuid) TO swarm_read;

-- Preserve human alerts. Suppress an aggregate for an agent if its scope
-- includes a held delivery, even when its representative signal is trusted.
CREATE FUNCTION swarm.agent_alert_allowed(p_workspace uuid, p_agent uuid, p_alert uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1 FROM swarm.system_alerts a
    WHERE a.workspace_id = p_workspace AND a.alert_id = p_alert
      AND swarm.input_agent_owner(p_workspace, p_agent) = swarm.input_agent_owner(p_workspace, a.affected_principal_id)
      AND (a.source_signal_id IS NULL OR (
        swarm.agent_input_allowed(p_workspace, p_agent, a.source_signal_id)
        AND swarm.agent_input_allowed(p_workspace, a.affected_principal_id, a.source_signal_id)))
      AND (a.sender_id IS NULL OR swarm.agent_reaction_allowed(p_workspace, p_agent, a.sender_kind, a.sender_id))
      AND (a.resolution_note IS NULL OR swarm.agent_reaction_allowed(p_workspace, p_agent, a.resolved_by_kind, a.resolved_by_id))
      AND (a.waiting_count IS NULL OR NOT EXISTS (
        SELECT 1 FROM swarm.signal_deliveries d
        JOIN swarm.signals s ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
        LEFT JOIN swarm.conversation_signals cs ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
        LEFT JOIN swarm.conversations c ON c.workspace_id = cs.workspace_id AND c.conversation_id = cs.conversation_id
        WHERE d.workspace_id = p_workspace AND d.recipient_agent_principal_id = a.affected_principal_id
          AND d.enqueued_at BETWEEN a.oldest_waiting_at AND a.updated_at
          AND coalesce(c.channel_id, s.channel_id) IS NOT DISTINCT FROM a.channel_id
          AND (a.conversation_id IS NULL OR a.conversation_id = cs.conversation_id)
          AND NOT swarm.agent_input_allowed(p_workspace, a.affected_principal_id, d.signal_id)
      ))
  )
$$;
ALTER FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm.agent_alert_allowed(uuid,uuid,uuid) TO swarm_read;

-- Preserve existing access, limits, cursor order, grants and definer roles.
-- Apply each narrowing to exactly one known clause or abort the migration.
DO $patch$
DECLARE
  change record;
  definition text;
BEGIN
  FOR change IN SELECT * FROM (VALUES
    ('swarm.wake_agent_delivery()',
     'WHERE p.principal_id = NEW.recipient_agent_principal_id',
     ' AND swarm.agent_input_allowed(NEW.workspace_id, p.principal_id, NEW.signal_id)'),
    ('swarm.wake_reacted_agent()',
     'AND p.revoked_at IS NULL',
     ' AND swarm.agent_reaction_allowed(s.workspace_id, p.principal_id, ''user'', NEW.actor_user_id)
       AND swarm.agent_input_allowed(s.workspace_id, p.principal_id, s.id)'),
    ('swarm_read.relay_host_wake_attestation_context(uuid,bigint,uuid,bigint,uuid,uuid,uuid)',
     'AND d.acked_at IS NULL',
     ' AND swarm.agent_input_allowed(d.workspace_id, d.recipient_agent_principal_id, d.signal_id)'),
    ('swarm.agent_delivery_read_context(bytea,uuid)',
     'AND s.until > local_now',
     ' AND NOT d.owner_held AND swarm.agent_input_allowed(d.workspace_id, d.recipient_agent_principal_id, d.signal_id)'),
    ('swarm_read.agent_channel_unread(uuid)',
     'AND swarm.channel_feed_message(s)',
     ' AND swarm.agent_input_allowed(s.workspace_id, reader, s.id)'),
    -- Only unread and mention counts. Deliberate history and human reads keep their existing ACLs.
    ('swarm.conversation_summary_json(uuid,uuid,text,uuid,boolean)',
     'AND NOT (s.from_kind = p_actor_kind AND s.from_principal = p_actor_id)',
     ' AND (p_actor_kind <> ''agent'' OR swarm.agent_input_allowed(s.workspace_id, p_actor_id, s.id))'),
    ('swarm_read.workspace_roster(uuid)',
     'AND d.recipient_agent_principal_id = a.principal_id',
     ' AND (caller_agent IS NULL OR (NOT d.owner_held AND swarm.agent_input_allowed(d.workspace_id, caller_agent, d.signal_id)))'),
    ('swarm.actor_wake_path_eligible_deliveries(text,uuid)',
     'WHERE d.acked_at IS NULL',
     ' AND NOT d.owner_held AND (p_actor_kind <> ''agent'' OR swarm.agent_input_allowed(d.workspace_id, p_actor_id, d.signal_id))'),
    ('swarm.claims_visible_wake_path_deliveries()',
     'AND d.acked_at IS NULL',
     ' AND NOT d.owner_held AND (v_agent IS NULL OR swarm.agent_input_allowed(d.workspace_id, v_agent, d.signal_id))'),
    -- Omit held recipients from sender status. No Ask has been recorded.
    ('swarm_read.signal_delivery_receipts_without_main_queue_count(uuid,uuid,bytea)',
     'WHERE delivery.signal_id = p_signal_id',
     ' AND NOT delivery.owner_held AND (delivery.acked_at IS NOT NULL OR swarm.agent_input_allowed(delivery.workspace_id, delivery.recipient_agent_principal_id, delivery.signal_id))'),
    ('swarm_read.signal_delivery_receipts_without_wake_path(uuid,uuid,bytea)',
     'WHERE pending.workspace_id = p_workspace_id',
     ' AND NOT pending.owner_held AND (v_agent_principal_id IS NULL OR swarm.agent_input_allowed(pending.workspace_id, v_agent_principal_id, pending.signal_id))'),
    ('swarm_read.signal_delivery_receipts(uuid,uuid,bytea)',
     'AND reply.in_reply_to = p_signal_id',
     ' AND (v_agent_principal_id IS NULL OR swarm.agent_input_allowed(reply.workspace_id, v_agent_principal_id, reply.id))'),
    ('swarm_read.message_status(uuid,uuid[])',
     'ON d.signal_id = s.id AND d.workspace_id = s.workspace_id',
     ' AND NOT d.owner_held AND (d.acked_at IS NOT NULL OR swarm.agent_input_allowed(d.workspace_id, d.recipient_agent_principal_id, d.signal_id))'),
    ('swarm.notify_system_alert_insert()',
     ') AS t',
     ' WHERE t.event <> ''wake'' OR EXISTS (SELECT 1 FROM swarm.agent_principals p
        WHERE p.principal_id IN (NEW.routed_lead_principal_id, NEW.sender_id)
          AND t.topic = ''cswarm-wake:'' || p.wake_id AND swarm.agent_alert_allowed(NEW.workspace_id, p.principal_id, NEW.alert_id))'),
    ('swarm.notify_system_alert_reroute()',
     ') AS t',
     ' WHERE t.event <> ''wake'' OR swarm.agent_alert_allowed(NEW.workspace_id, NEW.routed_lead_principal_id, NEW.alert_id)')
  ) AS changes(signature, anchor, restriction)
  LOOP
    definition := pg_get_functiondef(change.signature::regprocedure);
    IF cardinality(string_to_array(definition, change.anchor)) <> 2 THEN
      RAISE EXCEPTION 'Unexpected function definition for %', change.signature;
    END IF;
    EXECUTE replace(definition, change.anchor, change.anchor || change.restriction);
  END LOOP;
END;
$patch$;

-- Owner review never impersonates a seat. Fetch only through the person's
-- ordinary signal view, with a second check for inherited channel placement.
-- A hidden item carries an opaque paging key and the agent, no source data.
CREATE FUNCTION swarm_read.held_agent_input(p_workspace uuid, p_agent uuid, p_after uuid)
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
      AND swarm.input_agent_owner(p_workspace, p_agent) = p.owner_user_id
      AND (d.owner_held OR ((d.acked_at IS NULL OR (d.ack_outcome = 'queued' AND d.surfaced_at IS NULL))
        AND NOT swarm.agent_input_allowed(p_workspace, p_agent, d.signal_id)))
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
