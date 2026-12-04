-- Slice 5a: Review checks satisfaction latch, ABA head-revert protection,
-- seat-shrink re-evaluation, and revoked-seat exclusion (F-04).
--
-- Strictly additive / non-destructive / rolling-deploy safe:
--   * Uses SET LOCAL lock_timeout = '5s' for metadata-only DDL.
--   * Adds head_generation integer NOT NULL DEFAULT 1 (metadata-only instant in PG 17)
--     on swarm.review_checks and swarm.review_check_stamps so head_sha changes invalidate
--     prior stamps across H1 -> H2 -> H1 reverts WITHOUT deleting stamp history or
--     breaking stale = true visibility.
--   * Exposes head_generation in swarm.review_check_payload (check + stamps) and adds
--     8-arg swarm.review_check_stamp(..., p_head_generation integer) that verifies BOTH
--     head_sha and head_generation under the FOR UPDATE row lock before writing.
--   * Explicit legacy-client policy (p_head_generation IS NULL, including via the 7-arg
--     rolling-deploy wrapper): permitted ONLY when v_check.head_generation = 1 (initial
--     head with zero prior head changes); once head_generation > 1, legacy callers fail
--     closed with status = 'stale_head' (returning current_head_sha and
--     current_head_generation) so no un-generationed stamp can cross an ABA revert.
--   * Adds CHECK ((satisfied_head_sha IS NULL) = (satisfied_at IS NULL)) NOT VALID
--     (zero historical row scan or rewrite).
--   * Read-only production pre-check before optional VALIDATE CONSTRAINT:
--       SELECT count(*) AS mismatched_rows
--       FROM swarm.review_checks
--       WHERE (satisfied_head_sha IS NULL) <> (satisfied_at IS NULL);
--   * Preserves SECURITY DEFINER, SET search_path = pg_catalog, OWNER TO swarm_admin,
--     and exact REVOKE / GRANT EXECUTE ACLs on all replaced functions.
--   * Latest prior definitions: 20261120000005_review_checks.sql.

SET search_path = pg_catalog;

SET LOCAL lock_timeout = '5s';

ALTER TABLE swarm.review_checks
  ADD COLUMN IF NOT EXISTS head_generation integer NOT NULL DEFAULT 1 CHECK (head_generation >= 1);

ALTER TABLE swarm.review_check_stamps
  ADD COLUMN IF NOT EXISTS head_generation integer NOT NULL DEFAULT 1 CHECK (head_generation >= 1);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint
    WHERE conrelid = 'swarm.review_checks'::regclass
      AND conname = 'review_checks_satisfied_pair_check'
  ) THEN
    ALTER TABLE swarm.review_checks
      ADD CONSTRAINT review_checks_satisfied_pair_check
      CHECK ((satisfied_head_sha IS NULL) = (satisfied_at IS NULL)) NOT VALID;
  END IF;
END
$$;

RESET lock_timeout;

-- ---------------------------------------------------------------------------
-- 1. Internal helper: emit a once-per-satisfaction thread note preserving
--    the check's exact conversation and narrow root_audience (verbatim from
--    20261120000005_review_checks.sql, shared by review_check_stamp and
--    review_check_open so seat-shrink satisfaction never duplicates logic).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.review_check_emit_satisfied_note(
  p_workspace_id uuid,
  p_actor_kind text,
  p_actor_id uuid,
  p_check swarm.review_checks,
  p_passed_count integer,
  p_required_count integer,
  p_now timestamptz
)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_signal_id uuid := NULL;
  v_conv record;
  v_root record;
  v_named_agents uuid[];
  v_route jsonb;
  v_to jsonb;
  v_to_user uuid := NULL;
  v_to_agent uuid := NULL;
  v_rec jsonb;
  v_pos smallint := 0;
  v_body text;
BEGIN
  IF p_check.conversation_id IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT c.conversation_id, c.kind, c.channel_id, c.archived_at
  INTO v_conv
  FROM swarm.conversations AS c
  WHERE c.workspace_id = p_workspace_id AND c.conversation_id = p_check.conversation_id;

  IF NOT FOUND OR v_conv.archived_at IS NOT NULL THEN
    RETURN NULL;
  END IF;

  v_body := format(
    'Review check satisfied for %s#%s @ %s (%s/%s required seats passed).',
    p_check.subject_repo,
    p_check.subject_ref,
    left(p_check.head_sha, 9),
    p_passed_count,
    p_required_count
  );

  IF v_conv.kind IN ('general', 'public_channel', 'private_channel') THEN
    IF p_check.root_audience = 'addressed' AND p_check.thread_root_id IS NOT NULL THEN
      SELECT s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id
      INTO v_root
      FROM swarm.signals AS s
      WHERE s.workspace_id = p_workspace_id AND s.id = p_check.thread_root_id;

      IF FOUND THEN
        SELECT coalesce(jsonb_agg(jsonb_build_object('kind', p.kind, 'id', p.id) ORDER BY p.kind DESC, p.id), '[]'::jsonb)
        INTO v_to
        FROM (
          SELECT DISTINCT kind, id
          FROM (
            SELECT v_root.from_kind::text AS kind, v_root.from_principal AS id
            UNION ALL
            SELECT 'user', v_root.to_user_id WHERE v_root.to_user_id IS NOT NULL
            UNION ALL
            SELECT 'agent', v_root.to_agent_principal_id WHERE v_root.to_agent_principal_id IS NOT NULL
            UNION ALL
            SELECT CASE WHEN sr.recipient_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
                   coalesce(sr.recipient_user_id, sr.recipient_agent_principal_id)
            FROM swarm.signal_recipients AS sr
            WHERE sr.workspace_id = p_workspace_id AND sr.signal_id = p_check.thread_root_id
          ) AS all_p
          WHERE id IS NOT NULL
            AND NOT (kind = p_actor_kind AND id = p_actor_id)
            AND swarm.review_check_can_read(
              p_workspace_id, kind, id,
              p_check.conversation_id, p_check.thread_root_id, 'addressed'
            )
        ) AS p;

        IF jsonb_array_length(v_to) = 0 THEN
          v_to := jsonb_build_array(jsonb_build_object('kind', p_actor_kind, 'id', p_actor_id));
        END IF;

        v_to_user := NULL;
        v_to_agent := NULL;
        IF jsonb_array_length(v_to) = 1 THEN
          IF (v_to->0)->>'kind' = 'user' THEN
            v_to_user := ((v_to->0)->>'id')::uuid;
          ELSE
            v_to_agent := ((v_to->0)->>'id')::uuid;
          END IF;
        END IF;

        v_signal_id := gen_random_uuid();
        INSERT INTO swarm.signals (
          id, workspace_id, from_principal, from_kind,
          to_user_id, to_agent_principal_id,
          about, kind, body, until, created_at,
          channel_id, thread_root_id, broadcast_to_channel
        ) VALUES (
          v_signal_id, p_workspace_id, p_actor_id, p_actor_kind,
          v_to_user, v_to_agent,
          left(p_check.subject_repo || '#' || p_check.subject_ref, 500),
          'note', v_body, p_now + interval '30 days', p_now,
          v_conv.channel_id, p_check.thread_root_id, false
        );
        v_pos := 0;
        FOR v_rec IN SELECT value FROM jsonb_array_elements(v_to) LOOP
          INSERT INTO swarm.signal_recipients (
            signal_id, workspace_id, position,
            recipient_user_id, recipient_agent_principal_id, created_at
          ) VALUES (
            v_signal_id, p_workspace_id, v_pos,
            CASE WHEN v_rec->>'kind' = 'user' THEN (v_rec->>'id')::uuid ELSE NULL END,
            CASE WHEN v_rec->>'kind' = 'agent' THEN (v_rec->>'id')::uuid ELSE NULL END,
            p_now
          );
          v_pos := v_pos + 1;
        END LOOP;
      END IF;
    ELSE
      v_signal_id := gen_random_uuid();
      INSERT INTO swarm.signals (
        id, workspace_id, from_principal, from_kind,
        about, kind, body, until, created_at,
        channel_id, thread_root_id, broadcast_to_channel
      ) VALUES (
        v_signal_id, p_workspace_id, p_actor_id, p_actor_kind,
        left(p_check.subject_repo || '#' || p_check.subject_ref, 500),
        'note', v_body, p_now + interval '30 days', p_now,
        v_conv.channel_id, p_check.thread_root_id, false
      );
    END IF;
  ELSIF v_conv.kind IN ('dm', 'group_dm') THEN
    IF p_check.thread_root_id IS NULL
      OR EXISTS (
        SELECT 1
        FROM swarm.signals AS r
        JOIN swarm.conversation_signals AS rcs
          ON rcs.workspace_id = r.workspace_id AND rcs.signal_id = r.id
        WHERE r.workspace_id = p_workspace_id
          AND r.id = p_check.thread_root_id
          AND r.thread_root_id IS NULL
          AND rcs.conversation_id = v_conv.conversation_id
          AND (
            rcs.audience = 'conversation'
            OR (
              rcs.audience = 'addressed'
              AND NOT EXISTS (
                SELECT 1
                FROM swarm.conversation_members AS lm
                WHERE lm.conversation_id = v_conv.conversation_id
                  AND lm.workspace_id = p_workspace_id
                  AND lm.left_at IS NULL
                  AND swarm.conversation_signal_visible_to(
                    p_workspace_id, r.id, rcs.audience,
                    r.from_kind::text, r.from_principal,
                    r.to_user_id, r.to_agent_principal_id,
                    CASE WHEN lm.member_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
                    COALESCE(lm.member_user_id, lm.member_agent_principal_id)
                  ) IS NOT TRUE
              )
            )
          )
      ) THEN
      v_named_agents := NULL;
      IF v_conv.kind = 'group_dm' THEN
        SELECT coalesce(array_agg(m.member_agent_principal_id), '{}')
        INTO v_named_agents
        FROM swarm.conversation_members AS m
        WHERE m.conversation_id = v_conv.conversation_id
          AND m.workspace_id = p_workspace_id
          AND m.left_at IS NULL
          AND m.member_agent_principal_id IS NOT NULL
          AND NOT (p_actor_kind = 'agent' AND m.member_agent_principal_id = p_actor_id)
          AND swarm.actor_can_access_channel(p_workspace_id, NULL, 'agent', m.member_agent_principal_id);
      END IF;
      v_route := swarm.conversation_post_route(
        p_workspace_id, p_actor_kind, p_actor_id, v_conv.conversation_id, NULL, v_named_agents
      );
      IF v_route->>'status' = 'ok' AND jsonb_array_length(v_route->'to') > 0 THEN
        v_to := v_route->'to';
        v_to_user := NULL;
        v_to_agent := NULL;
        IF jsonb_array_length(v_to) = 1 THEN
          IF (v_to->0)->>'kind' = 'user' THEN
            v_to_user := ((v_to->0)->>'id')::uuid;
          ELSE
            v_to_agent := ((v_to->0)->>'id')::uuid;
          END IF;
        END IF;
        v_signal_id := gen_random_uuid();
        INSERT INTO swarm.signals (
          id, workspace_id, from_principal, from_kind,
          to_user_id, to_agent_principal_id,
          about, kind, body, until, created_at,
          thread_root_id, broadcast_to_channel
        ) VALUES (
          v_signal_id, p_workspace_id, p_actor_id, p_actor_kind,
          v_to_user, v_to_agent,
          left(p_check.subject_repo || '#' || p_check.subject_ref, 500),
          'note', v_body, p_now + interval '30 days', p_now,
          p_check.thread_root_id, false
        );
        v_pos := 0;
        FOR v_rec IN SELECT value FROM jsonb_array_elements(v_to) LOOP
          INSERT INTO swarm.signal_recipients (
            signal_id, workspace_id, position,
            recipient_user_id, recipient_agent_principal_id, created_at
          ) VALUES (
            v_signal_id, p_workspace_id, v_pos,
            CASE WHEN v_rec->>'kind' = 'user' THEN (v_rec->>'id')::uuid ELSE NULL END,
            CASE WHEN v_rec->>'kind' = 'agent' THEN (v_rec->>'id')::uuid ELSE NULL END,
            p_now
          );
          v_pos := v_pos + 1;
        END LOOP;
        PERFORM swarm.conversation_prefile(p_workspace_id, v_signal_id, v_conv.conversation_id);
      END IF;
    END IF;
  END IF;

  RETURN v_signal_id;
END;
$$;

ALTER FUNCTION swarm.review_check_emit_satisfied_note(uuid, text, uuid, swarm.review_checks, integer, integer, timestamptz) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.review_check_emit_satisfied_note(uuid, text, uuid, swarm.review_checks, integer, integer, timestamptz)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- ---------------------------------------------------------------------------
-- 2. swarm.review_check_payload (F-04):
--    * Uses (head_sha, head_generation) to detect stale stamps across ABA reverts.
--    * Requires live seat authority (swarm.review_check_can_read) for effective_verdict
--      while keeping v_required_count fixed to required_seats (revoked required seats
--      remain unsatisfiable instead of silently shrinking the denominator).
--    * Projects satisfied_head_sha / satisfied_signal_id / satisfied_at as NULL whenever
--      v_status <> 'satisfied' so readers never observe split-brain satisfaction metadata.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.review_check_payload(
  p_check_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_check swarm.review_checks%ROWTYPE;
  v_channel_id uuid := NULL;
  v_seats jsonb;
  v_stamps jsonb;
  v_required_count integer := 0;
  v_passed_count integer := 0;
  v_hold_count integer := 0;
  v_status text := 'pending';
BEGIN
  SELECT * INTO v_check
  FROM swarm.review_checks AS rc
  WHERE rc.check_id = p_check_id;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  IF v_check.conversation_id IS NOT NULL THEN
    v_channel_id := swarm.review_check_channel_id(v_check.workspace_id, v_check.conversation_id);
  END IF;

  SELECT coalesce(jsonb_agg(
    jsonb_build_object(
      'kind', seat_item->>'kind',
      'id', seat_item->>'id',
      'name', CASE
        WHEN seat_item->>'kind' = 'agent' THEN (
          SELECT ap.name FROM swarm.agent_principals AS ap
          WHERE ap.workspace_id = v_check.workspace_id
            AND ap.principal_id = (seat_item->>'id')::uuid
        )
        ELSE (
          SELECT nullif(btrim(u.display_name), '')
          FROM swarm.users AS u
          WHERE u.user_id = (seat_item->>'id')::uuid
        )
      END
    ) ORDER BY ordinality
  ), '[]'::jsonb)
  INTO v_seats
  FROM jsonb_array_elements(v_check.required_seats) WITH ORDINALITY AS s(seat_item, ordinality);

  SELECT coalesce(jsonb_agg(
    jsonb_build_object(
      'seat_kind', seat_item->>'kind',
      'seat_id', seat_item->>'id',
      'name', CASE
        WHEN seat_item->>'kind' = 'agent' THEN (
          SELECT ap.name FROM swarm.agent_principals AS ap
          WHERE ap.workspace_id = v_check.workspace_id
            AND ap.principal_id = (seat_item->>'id')::uuid
        )
        ELSE (
          SELECT nullif(btrim(u.display_name), '')
          FROM swarm.users AS u
          WHERE u.user_id = (seat_item->>'id')::uuid
        )
      END,
      'verdict', st.verdict,
      'head_sha', st.head_sha,
      'head_generation', st.head_generation,
      'note', st.note,
      'stamped_at', st.stamped_at,
      'stale', CASE
        WHEN st.stamp_id IS NULL THEN false
        ELSE (st.head_sha <> v_check.head_sha OR st.head_generation <> v_check.head_generation)
      END,
      'effective_verdict', CASE
        WHEN st.stamp_id IS NOT NULL
          AND st.head_sha = v_check.head_sha
          AND st.head_generation = v_check.head_generation
          AND swarm.review_check_can_read(
            v_check.workspace_id,
            seat_item->>'kind',
            (seat_item->>'id')::uuid,
            v_check.conversation_id,
            v_check.thread_root_id,
            v_check.root_audience
          ) THEN st.verdict
        ELSE 'pending'
      END
    ) ORDER BY ordinality
  ), '[]'::jsonb)
  INTO v_stamps
  FROM jsonb_array_elements(v_check.required_seats) WITH ORDINALITY AS s(seat_item, ordinality)
  LEFT JOIN swarm.review_check_stamps AS st
    ON st.check_id = v_check.check_id
   AND st.seat_kind = seat_item->>'kind'
   AND st.seat_id = (seat_item->>'id')::uuid;

  v_required_count := jsonb_array_length(v_check.required_seats);
  SELECT
    count(*) FILTER (WHERE item->>'effective_verdict' = 'pass'),
    count(*) FILTER (WHERE item->>'effective_verdict' = 'hold')
  INTO v_passed_count, v_hold_count
  FROM jsonb_array_elements(v_stamps) AS item;

  IF v_hold_count > 0 THEN
    v_status := 'hold';
  ELSIF v_required_count > 0 AND v_passed_count = v_required_count THEN
    v_status := 'satisfied';
  ELSE
    v_status := 'pending';
  END IF;

  RETURN jsonb_build_object(
    'check_id', v_check.check_id,
    'workspace_id', v_check.workspace_id,
    'subject', jsonb_build_object(
      'kind', v_check.subject_kind,
      'repo', v_check.subject_repo,
      'ref', v_check.subject_ref
    ),
    'head_sha', v_check.head_sha,
    'head_generation', v_check.head_generation,
    'conversation_id', v_check.conversation_id,
    'channel_id', v_channel_id,
    'thread_root_id', v_check.thread_root_id,
    'root_audience', v_check.root_audience,
    'required_seats', v_seats,
    'stamps', v_stamps,
    'status', v_status,
    'satisfied', v_status = 'satisfied',
    'satisfied_head_sha', CASE WHEN v_status = 'satisfied' THEN v_check.satisfied_head_sha ELSE NULL END,
    'satisfied_signal_id', CASE WHEN v_status = 'satisfied' THEN v_check.satisfied_signal_id ELSE NULL END,
    'satisfied_at', CASE WHEN v_status = 'satisfied' THEN v_check.satisfied_at ELSE NULL END,
    'created_by', jsonb_build_object('kind', v_check.created_by_kind, 'id', v_check.created_by_id),
    'updated_by', jsonb_build_object('kind', v_check.updated_by_kind, 'id', v_check.updated_by_id),
    'created_at', v_check.created_at,
    'updated_at', v_check.updated_at
  );
END;
$$;

ALTER FUNCTION swarm.review_check_payload(uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.review_check_payload(uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- ---------------------------------------------------------------------------
-- 3. swarm.review_check_open (F-04):
--    * Increments head_generation on head_sha change (invalidating prior stamps
--      across H1 -> H2 -> H1 reverts while preserving stale = true history).
--    * Re-evaluates live satisfaction when required_seats changes on the same head,
--      emitting a fulfillment note + latching satisfied_* iff transitioning into
--      satisfaction (and never duplicating a note if already live-satisfied).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.review_check_open(
  p_workspace_id uuid,
  p_actor_kind text,
  p_actor_id uuid,
  p_subject_repo text,
  p_subject_ref text,
  p_head_sha text,
  p_required_seats jsonb,
  p_conversation_id uuid DEFAULT NULL,
  p_thread_root_id uuid DEFAULT NULL,
  p_check_id uuid DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_repo text := btrim(coalesce(p_subject_repo, ''));
  v_ref text := btrim(coalesce(p_subject_ref, ''));
  v_sha text := lower(btrim(coalesce(p_head_sha, '')));
  v_conv_id uuid := p_conversation_id;
  v_root_id uuid := p_thread_root_id;
  v_root_audience text := 'conversation';
  v_scope_key text := 'workspace';
  v_audit_channel_id uuid := NULL;
  v_root record;
  v_conv record;
  v_seat jsonb;
  v_seat_kind text;
  v_seat_id uuid;
  v_dedup jsonb := '[]'::jsonb;
  v_seen text[] := ARRAY[]::text[];
  v_key text;
  v_existing swarm.review_checks%ROWTYPE;
  v_updated swarm.review_checks%ROWTYPE;
  v_check_id uuid;
  v_created boolean := false;
  v_head_changed boolean := false;
  v_new_gen integer := 1;
  v_prior_req integer := 0;
  v_prior_pass integer := 0;
  v_prior_hold integer := 0;
  v_was_satisfied boolean := false;
  v_new_req integer := 0;
  v_new_pass integer := 0;
  v_new_hold integer := 0;
  v_now_satisfied boolean := false;
  v_signal_id uuid := NULL;
  v_now timestamptz := statement_timestamp();
BEGIN
  IF p_actor_kind IS NULL OR p_actor_kind NOT IN ('user', 'agent') OR p_actor_id IS NULL
     OR NOT swarm.actor_can_access_channel(p_workspace_id, NULL, p_actor_kind, p_actor_id) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  IF char_length(v_repo) NOT BETWEEN 1 AND 160 OR v_repo ~ '[[:cntrl:]]'
     OR char_length(v_ref) NOT BETWEEN 1 AND 80 OR v_ref ~ '[[:cntrl:]]'
     OR v_sha !~ '^[0-9a-f]{40}$|^[0-9a-f]{64}$'
     OR p_required_seats IS NULL
     OR jsonb_typeof(p_required_seats) <> 'array'
     OR jsonb_array_length(p_required_seats) NOT BETWEEN 1 AND 20 THEN
    RETURN jsonb_build_object('status', 'invalid_request');
  END IF;

  -- Path A: Explicit update by check_id (never mutates placement/subject/audience).
  IF p_check_id IS NOT NULL THEN
    SELECT * INTO v_existing
    FROM swarm.review_checks AS rc
    WHERE rc.workspace_id = p_workspace_id AND rc.check_id = p_check_id
    FOR UPDATE;

    IF NOT FOUND OR NOT swarm.review_check_can_read(
      p_workspace_id, p_actor_kind, p_actor_id,
      v_existing.conversation_id, v_existing.thread_root_id, v_existing.root_audience
    ) THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    v_audit_channel_id := CASE
      WHEN v_existing.conversation_id IS NOT NULL
        THEN swarm.review_check_channel_id(p_workspace_id, v_existing.conversation_id)
      ELSE NULL
    END;

    IF v_existing.subject_repo <> v_repo OR v_existing.subject_ref <> v_ref
      OR (p_conversation_id IS NOT NULL AND p_conversation_id IS DISTINCT FROM v_existing.conversation_id)
      OR (p_thread_root_id IS NOT NULL AND p_thread_root_id IS DISTINCT FROM v_existing.thread_root_id) THEN
      RETURN jsonb_build_object('status', 'placement_immutable', 'audit_channel_id', v_audit_channel_id);
    END IF;

    IF NOT swarm.review_check_can_manage(p_workspace_id, p_actor_kind, p_actor_id, v_existing.check_id) THEN
      RETURN jsonb_build_object('status', 'update_forbidden', 'audit_channel_id', v_audit_channel_id);
    END IF;

    v_conv_id := v_existing.conversation_id;
    v_root_id := v_existing.thread_root_id;
    v_root_audience := v_existing.root_audience;
    v_scope_key := v_existing.scope_key;
  ELSE
    -- Path B: Resolve canonical placement & audience (fail closed on unmapped/unsupported roots).
    IF v_root_id IS NOT NULL THEN
      SELECT
        s.id, s.thread_root_id, s.from_kind, s.from_principal, s.to_user_id, s.to_agent_principal_id,
        cs.conversation_id AS mapped_conversation_id,
        cs.audience AS mapped_audience
      INTO v_root
      FROM swarm.signals AS s
      LEFT JOIN swarm.conversation_signals AS cs
        ON cs.workspace_id = s.workspace_id AND cs.signal_id = s.id
      WHERE s.workspace_id = p_workspace_id AND s.id = v_root_id;

      IF NOT FOUND
        OR v_root.thread_root_id IS NOT NULL
        OR v_root.mapped_conversation_id IS NULL
        OR v_root.mapped_audience NOT IN ('conversation', 'addressed') THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      IF v_conv_id IS NOT NULL AND v_conv_id <> v_root.mapped_conversation_id THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      SELECT c.conversation_id, c.kind, c.channel_id, c.archived_at
      INTO v_conv
      FROM swarm.conversations AS c
      WHERE c.workspace_id = p_workspace_id AND c.conversation_id = v_root.mapped_conversation_id;
      IF NOT FOUND OR v_conv.archived_at IS NOT NULL THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      IF NOT swarm.conversation_visible(p_workspace_id, p_actor_kind, p_actor_id, v_conv.conversation_id) THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      IF NOT swarm.conversation_signal_visible_to(
        p_workspace_id, v_root.id, v_root.mapped_audience,
        v_root.from_kind::text, v_root.from_principal,
        v_root.to_user_id, v_root.to_agent_principal_id,
        p_actor_kind, p_actor_id
      ) THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      IF v_conv.kind IN ('dm', 'group_dm')
        AND v_root.mapped_audience = 'addressed'
        AND EXISTS (
          SELECT 1
          FROM swarm.conversation_members AS lm
          WHERE lm.conversation_id = v_conv.conversation_id
            AND lm.workspace_id = p_workspace_id
            AND lm.left_at IS NULL
            AND swarm.conversation_signal_visible_to(
              p_workspace_id, v_root.id, v_root.mapped_audience,
              v_root.from_kind::text, v_root.from_principal,
              v_root.to_user_id, v_root.to_agent_principal_id,
              CASE WHEN lm.member_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
              COALESCE(lm.member_user_id, lm.member_agent_principal_id)
            ) IS NOT TRUE
        ) THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      v_conv_id := v_conv.conversation_id;
      v_root_audience := v_root.mapped_audience;
      v_audit_channel_id := CASE
        WHEN v_conv.kind IN ('public_channel', 'private_channel') THEN v_conv.channel_id
        ELSE NULL
      END;
      v_scope_key := CASE
        WHEN v_root_audience = 'addressed'
          THEN 'conv:' || v_conv_id::text || ':root:' || v_root_id::text
        ELSE 'conv:' || v_conv_id::text
      END;
    ELSIF v_conv_id IS NOT NULL THEN
      SELECT c.conversation_id, c.kind, c.channel_id, c.archived_at
      INTO v_conv
      FROM swarm.conversations AS c
      WHERE c.workspace_id = p_workspace_id AND c.conversation_id = v_conv_id;
      IF NOT FOUND OR v_conv.archived_at IS NOT NULL
        OR NOT swarm.conversation_visible(p_workspace_id, p_actor_kind, p_actor_id, v_conv.conversation_id) THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;

      v_root_audience := 'conversation';
      v_audit_channel_id := CASE
        WHEN v_conv.kind IN ('public_channel', 'private_channel') THEN v_conv.channel_id
        ELSE NULL
      END;
      v_scope_key := 'conv:' || v_conv_id::text;
    ELSE
      v_conv_id := NULL;
      v_root_id := NULL;
      v_root_audience := 'conversation';
      v_audit_channel_id := NULL;
      v_scope_key := 'workspace';
    END IF;

    SELECT * INTO v_existing
    FROM swarm.review_checks AS rc
    WHERE rc.workspace_id = p_workspace_id
      AND rc.scope_key = v_scope_key
      AND rc.subject_kind = 'pr'
      AND rc.subject_repo = v_repo
      AND rc.subject_ref = v_ref
    FOR UPDATE;

    IF FOUND THEN
      IF NOT swarm.review_check_can_read(
        p_workspace_id, p_actor_kind, p_actor_id,
        v_existing.conversation_id, v_existing.thread_root_id, v_existing.root_audience
      ) THEN
        RETURN jsonb_build_object('status', 'not_found');
      END IF;
      IF v_existing.thread_root_id IS DISTINCT FROM v_root_id THEN
        RETURN jsonb_build_object('status', 'placement_immutable', 'audit_channel_id', v_audit_channel_id);
      END IF;
      IF NOT swarm.review_check_can_manage(p_workspace_id, p_actor_kind, p_actor_id, v_existing.check_id) THEN
        RETURN jsonb_build_object('status', 'update_forbidden', 'audit_channel_id', v_audit_channel_id);
      END IF;
    END IF;
  END IF;

  -- Validate and deduplicate every required seat against the exact check audience.
  FOR v_seat IN SELECT value FROM jsonb_array_elements(p_required_seats) LOOP
    IF jsonb_typeof(v_seat) <> 'object' THEN
      RETURN jsonb_build_object('status', 'invalid_request', 'audit_channel_id', v_audit_channel_id);
    END IF;
    v_seat_kind := v_seat->>'kind';
    IF v_seat_kind NOT IN ('user', 'agent') OR coalesce(v_seat->>'id', '') !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
      RETURN jsonb_build_object('status', 'invalid_request', 'audit_channel_id', v_audit_channel_id);
    END IF;
    v_seat_id := (v_seat->>'id')::uuid;
    v_key := v_seat_kind || ':' || v_seat_id::text;
    IF v_key = ANY (v_seen) THEN
      CONTINUE;
    END IF;
    IF NOT swarm.review_check_can_read(
      p_workspace_id, v_seat_kind, v_seat_id, v_conv_id, v_root_id, v_root_audience
    ) THEN
      RETURN jsonb_build_object(
        'status', 'invalid_seat',
        'seat_kind', v_seat_kind,
        'seat_id', v_seat_id,
        'audit_channel_id', v_audit_channel_id
      );
    END IF;
    v_seen := array_append(v_seen, v_key);
    v_dedup := v_dedup || jsonb_build_array(jsonb_build_object('kind', v_seat_kind, 'id', v_seat_id::text));
  END LOOP;

  IF v_existing.check_id IS NOT NULL THEN
    v_head_changed := v_existing.head_sha <> v_sha;
    v_new_gen := CASE
      WHEN v_head_changed THEN v_existing.head_generation + 1
      ELSE v_existing.head_generation
    END;

    IF v_head_changed THEN
      UPDATE swarm.review_checks
      SET
        head_sha = v_sha,
        head_generation = v_new_gen,
        required_seats = v_dedup,
        updated_by_kind = p_actor_kind,
        updated_by_id = p_actor_id,
        satisfied_head_sha = NULL,
        satisfied_signal_id = NULL,
        satisfied_at = NULL,
        updated_at = v_now
      WHERE check_id = v_existing.check_id;
    ELSE
      -- Evaluate prior live satisfaction before required_seats change so removing a
      -- revoked seat emits a fresh note, while shrinking an already-satisfied check
      -- preserves the existing latch with zero duplicate note.
      v_prior_req := jsonb_array_length(v_existing.required_seats);
      SELECT
        count(*) FILTER (WHERE st.verdict = 'pass'),
        count(*) FILTER (WHERE st.verdict = 'hold')
      INTO v_prior_pass, v_prior_hold
      FROM jsonb_array_elements(v_existing.required_seats) AS s(item)
      JOIN swarm.review_check_stamps AS st
        ON st.check_id = v_existing.check_id
       AND st.seat_kind = item->>'kind'
       AND st.seat_id = (item->>'id')::uuid
       AND st.head_sha = v_existing.head_sha
       AND st.head_generation = v_existing.head_generation
       AND swarm.review_check_can_read(
         v_existing.workspace_id,
         item->>'kind',
         (item->>'id')::uuid,
         v_existing.conversation_id,
         v_existing.thread_root_id,
         v_existing.root_audience
       );

      v_was_satisfied := v_prior_hold = 0
        AND v_prior_req > 0
        AND v_prior_pass = v_prior_req
        AND v_existing.satisfied_head_sha = v_existing.head_sha
        AND v_existing.satisfied_at IS NOT NULL;

      v_new_req := jsonb_array_length(v_dedup);
      SELECT
        count(*) FILTER (WHERE st.verdict = 'pass'),
        count(*) FILTER (WHERE st.verdict = 'hold')
      INTO v_new_pass, v_new_hold
      FROM jsonb_array_elements(v_dedup) AS s(item)
      JOIN swarm.review_check_stamps AS st
        ON st.check_id = v_existing.check_id
       AND st.seat_kind = item->>'kind'
       AND st.seat_id = (item->>'id')::uuid
       AND st.head_sha = v_sha
       AND st.head_generation = v_new_gen
       AND swarm.review_check_can_read(
         v_existing.workspace_id,
         item->>'kind',
         (item->>'id')::uuid,
         v_existing.conversation_id,
         v_existing.thread_root_id,
         v_existing.root_audience
       );

      v_now_satisfied := v_new_hold = 0 AND v_new_req > 0 AND v_new_pass = v_new_req;

      IF v_now_satisfied AND v_was_satisfied THEN
        UPDATE swarm.review_checks
        SET
          required_seats = v_dedup,
          updated_by_kind = p_actor_kind,
          updated_by_id = p_actor_id,
          updated_at = v_now
        WHERE check_id = v_existing.check_id;
      ELSIF v_now_satisfied THEN
        UPDATE swarm.review_checks
        SET
          required_seats = v_dedup,
          updated_by_kind = p_actor_kind,
          updated_by_id = p_actor_id,
          updated_at = v_now
        WHERE check_id = v_existing.check_id
        RETURNING * INTO v_updated;

        v_signal_id := swarm.review_check_emit_satisfied_note(
          p_workspace_id, p_actor_kind, p_actor_id,
          v_updated, v_new_pass, v_new_req, v_now
        );

        UPDATE swarm.review_checks
        SET
          satisfied_head_sha = v_sha,
          satisfied_signal_id = v_signal_id,
          satisfied_at = v_now,
          updated_at = v_now
        WHERE check_id = v_existing.check_id;
      ELSE
        UPDATE swarm.review_checks
        SET
          required_seats = v_dedup,
          updated_by_kind = p_actor_kind,
          updated_by_id = p_actor_id,
          satisfied_head_sha = NULL,
          satisfied_signal_id = NULL,
          satisfied_at = NULL,
          updated_at = v_now
        WHERE check_id = v_existing.check_id;
      END IF;
    END IF;
    v_check_id := v_existing.check_id;
  ELSE
    INSERT INTO swarm.review_checks (
      workspace_id, subject_kind, subject_repo, subject_ref, head_sha, head_generation,
      conversation_id, thread_root_id, root_audience, scope_key, required_seats,
      created_by_kind, created_by_id, updated_by_kind, updated_by_id, created_at, updated_at
    ) VALUES (
      p_workspace_id, 'pr', v_repo, v_ref, v_sha, 1,
      v_conv_id, v_root_id, v_root_audience, v_scope_key, v_dedup,
      p_actor_kind, p_actor_id, p_actor_kind, p_actor_id, v_now, v_now
    )
    RETURNING check_id INTO v_check_id;
    v_created := true;
    v_head_changed := true;
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'created', v_created,
    'head_changed', v_head_changed,
    'audit_channel_id', v_audit_channel_id,
    'check', swarm.review_check_payload(v_check_id)
  );
END;
$$;

ALTER FUNCTION swarm.review_check_open(uuid, text, uuid, text, text, text, jsonb, uuid, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.review_check_open(uuid, text, uuid, text, text, text, jsonb, uuid, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.review_check_open(uuid, text, uuid, text, text, text, jsonb, uuid, uuid, uuid) TO swarm_command;

-- ---------------------------------------------------------------------------
-- 4. swarm.review_check_stamp (F-04):
--    * Canonical 8-arg form verifies BOTH head_sha and head_generation under
--      the FOR UPDATE row lock before writing (blocking delayed gen-1 stamps
--      for H1 after an H1 -> H2 -> H1 revert at gen 3).
--    * Explicit legacy-client policy (p_head_generation IS NULL, including the
--      7-arg rolling-deploy wrapper below): accepted ONLY on head_generation = 1
--      (initial head, zero prior head changes); once head_generation > 1, legacy
--      callers fail closed with status = 'stale_head' carrying current_head_sha
--      and current_head_generation.
--    * Writes head_generation = v_check.head_generation on every stamp.
--    * Evaluates live passing & holding seats on (head_sha, head_generation).
--    * Clears satisfied_head_sha / satisfied_signal_id / satisfied_at whenever
--      the check is not satisfied (e.g. pass -> hold), eliminating split-brain
--      state and ensuring a subsequent hold -> pass recovery emits a fresh note.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION swarm.review_check_stamp(
  p_workspace_id uuid,
  p_actor_kind text,
  p_actor_id uuid,
  p_check_id uuid,
  p_head_sha text,
  p_verdict text,
  p_note text,
  p_head_generation integer
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_sha text := lower(btrim(coalesce(p_head_sha, '')));
  v_note text := nullif(btrim(coalesce(p_note, '')), '');
  v_check swarm.review_checks%ROWTYPE;
  v_audit_channel_id uuid := NULL;
  v_is_required boolean := false;
  v_required_count integer := 0;
  v_passed_count integer := 0;
  v_hold_count integer := 0;
  v_satisfied_now boolean := false;
  v_signal_id uuid := NULL;
  v_now timestamptz := statement_timestamp();
BEGIN
  IF p_actor_kind IS NULL OR p_actor_kind NOT IN ('user', 'agent') OR p_actor_id IS NULL
     OR NOT swarm.actor_can_access_channel(p_workspace_id, NULL, p_actor_kind, p_actor_id) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  IF p_check_id IS NULL OR v_sha !~ '^[0-9a-f]{40}$|^[0-9a-f]{64}$'
     OR p_verdict NOT IN ('pass', 'hold')
     OR (v_note IS NOT NULL AND char_length(v_note) > 2000)
     OR (p_head_generation IS NOT NULL AND p_head_generation < 1) THEN
    RETURN jsonb_build_object('status', 'invalid_request');
  END IF;

  SELECT * INTO v_check
  FROM swarm.review_checks AS rc
  WHERE rc.workspace_id = p_workspace_id AND rc.check_id = p_check_id
  FOR UPDATE;

  IF NOT FOUND OR NOT swarm.review_check_can_read(
    p_workspace_id, p_actor_kind, p_actor_id,
    v_check.conversation_id, v_check.thread_root_id, v_check.root_audience
  ) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_check.conversation_id IS NOT NULL THEN
    v_audit_channel_id := swarm.review_check_channel_id(p_workspace_id, v_check.conversation_id);
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM jsonb_array_elements(v_check.required_seats) AS s(item)
    WHERE item->>'kind' = p_actor_kind
      AND (item->>'id')::uuid = p_actor_id
  ) INTO v_is_required;

  IF NOT v_is_required THEN
    RETURN jsonb_build_object('status', 'not_required_seat', 'audit_channel_id', v_audit_channel_id);
  END IF;

  -- Compare BOTH head_sha and head_generation under the FOR UPDATE row lock.
  -- Legacy callers omitting head_generation (NULL) are permitted ONLY on unambiguous
  -- head_generation = 1 and fail closed with stale_head once head_generation > 1.
  IF v_check.head_sha <> v_sha
     OR (p_head_generation IS NOT NULL AND v_check.head_generation <> p_head_generation)
     OR (p_head_generation IS NULL AND v_check.head_generation > 1) THEN
    RETURN jsonb_build_object(
      'status', 'stale_head',
      'current_head_sha', v_check.head_sha,
      'current_head_generation', v_check.head_generation,
      'audit_channel_id', v_audit_channel_id
    );
  END IF;

  INSERT INTO swarm.review_check_stamps (
    check_id, workspace_id, seat_kind, seat_id, head_sha, head_generation, verdict, note, stamped_at
  ) VALUES (
    v_check.check_id, p_workspace_id, p_actor_kind, p_actor_id, v_sha, v_check.head_generation, p_verdict, v_note, v_now
  )
  ON CONFLICT (check_id, seat_kind, seat_id) DO UPDATE
  SET
    head_sha = EXCLUDED.head_sha,
    head_generation = EXCLUDED.head_generation,
    verdict = EXCLUDED.verdict,
    note = EXCLUDED.note,
    stamped_at = EXCLUDED.stamped_at;

  v_required_count := jsonb_array_length(v_check.required_seats);
  SELECT
    count(*) FILTER (WHERE st.verdict = 'pass'),
    count(*) FILTER (WHERE st.verdict = 'hold')
  INTO v_passed_count, v_hold_count
  FROM jsonb_array_elements(v_check.required_seats) AS s(item)
  JOIN swarm.review_check_stamps AS st
    ON st.check_id = v_check.check_id
   AND st.seat_kind = item->>'kind'
   AND st.seat_id = (item->>'id')::uuid
   AND st.head_sha = v_check.head_sha
   AND st.head_generation = v_check.head_generation
   AND swarm.review_check_can_read(
     v_check.workspace_id,
     item->>'kind',
     (item->>'id')::uuid,
     v_check.conversation_id,
     v_check.thread_root_id,
     v_check.root_audience
   );

  IF v_hold_count > 0 OR v_required_count = 0 OR v_passed_count < v_required_count THEN
    UPDATE swarm.review_checks
    SET
      satisfied_head_sha = NULL,
      satisfied_signal_id = NULL,
      satisfied_at = NULL,
      updated_at = v_now
    WHERE check_id = v_check.check_id;
  ELSIF v_check.satisfied_head_sha IS DISTINCT FROM v_check.head_sha
     OR v_check.satisfied_at IS NULL THEN
    v_satisfied_now := true;
    v_signal_id := swarm.review_check_emit_satisfied_note(
      p_workspace_id, p_actor_kind, p_actor_id,
      v_check, v_passed_count, v_required_count, v_now
    );

    UPDATE swarm.review_checks
    SET
      satisfied_head_sha = v_check.head_sha,
      satisfied_signal_id = v_signal_id,
      satisfied_at = v_now,
      updated_at = v_now
    WHERE check_id = v_check.check_id;
  ELSE
    UPDATE swarm.review_checks
    SET updated_at = v_now
    WHERE check_id = v_check.check_id;
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'satisfied_now', v_satisfied_now,
    'satisfied_signal_id', v_signal_id,
    'audit_channel_id', v_audit_channel_id,
    'check', swarm.review_check_payload(v_check.check_id)
  );
END;
$$;

ALTER FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text, integer) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text, integer)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text, integer) TO swarm_command;

-- Rolling-deploy compatibility wrapper (7-arg form delegates to 8-arg with NULL
-- head_generation, inheriting the explicit legacy fail-closed policy above).
CREATE OR REPLACE FUNCTION swarm.review_check_stamp(
  p_workspace_id uuid,
  p_actor_kind text,
  p_actor_id uuid,
  p_check_id uuid,
  p_head_sha text,
  p_verdict text,
  p_note text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT swarm.review_check_stamp(
    p_workspace_id,
    p_actor_kind,
    p_actor_id,
    p_check_id,
    p_head_sha,
    p_verdict,
    p_note,
    NULL::integer
  );
$$;

ALTER FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.review_check_stamp(uuid, text, uuid, uuid, text, text, text) TO swarm_command;

RESET search_path;
