-- Strict Explicit Agent Channel Permissions (PR 1, Design PASS af2192649).
--
-- Product & security invariant:
--   Joining a workspace grants an agent access ONLY to Workspace base Files/Brain and #general.
--   Every named channel (both `open` and `private`) requires an explicit `swarm.channel_members`
--   row before an agent can read, post, reply, react, be mentioned, lead, or receive wake
--   deliveries in that channel. Humans retain normal access to open channels plus private
--   channels they are admitted to; agents never inherit their human owner's channel access.
--
-- Cutover safety (quiesced edge stop + PostgreSQL EXCLUSIVE table write fence):
--   1. Acquire EXCLUSIVE locks in one canonical order across membership, principal, channel,
--      and conversation tables BEFORE the backfill snapshot and BEFORE replacing authz functions.
--      EXCLUSIVE conflicts with BOTH ROW SHARE (SELECT FOR UPDATE/FOR SHARE) and ROW EXCLUSIVE
--      (INSERT/UPDATE/DELETE) while keeping plain SELECT (ACCESS SHARE) compatible.
--   2. Backfill `swarm.channel_members` (and matching `swarm.conversation_members` without
--      overwriting any existing `left_at IS NOT NULL`) for exactly prior live open-channel
--      agent readers so existing production seats suffer zero disruption.
--   3. Replace every `visibility = 'open'` / `public_channel` short-circuit and install the
--      shared `conversations -> channel-access -> channels` lock helpers.
--
-- Rollback: deploy/release-proofs/explicit-agent-channel-permissions/20261202000001-rollback.sql

-- 1. Cutover write fence (blocks concurrent writers AND row-lock-first transactions).
SET LOCAL lock_timeout = '15s';
LOCK TABLE
  swarm.memberships,
  swarm.agent_principals,
  swarm.agent_workspace_memberships,
  swarm.channels,
  swarm.conversations,
  swarm.channel_members,
  swarm.conversation_members
IN EXCLUSIVE MODE;

-- 2. Deterministic, idempotent backfill for exactly prior live open-channel agent readers.
INSERT INTO swarm.channel_members (
  workspace_id, channel_id, member_kind, agent_principal_id,
  is_manager, added_by_kind, added_by_principal, created_at
)
SELECT
  c.workspace_id,
  c.channel_id,
  'agent',
  p.principal_id,
  false,
  'user',
  p.owner_user_id,
  statement_timestamp()
FROM swarm.channels AS c
JOIN swarm.agent_principals AS p
  ON p.revoked_at IS NULL
JOIN swarm.memberships AS owner_m
  ON owner_m.workspace_id = c.workspace_id
 AND owner_m.user_id = p.owner_user_id
 AND owner_m.revoked_at IS NULL
WHERE c.visibility = 'open'
  AND (
    EXISTS (
      SELECT 1
      FROM swarm.agent_workspace_memberships AS am
      WHERE am.principal_id = p.principal_id
        AND am.workspace_id = c.workspace_id
        AND am.owner_user_id = p.owner_user_id
        AND am.revoked_at IS NULL
    )
    OR (
      p.workspace_id = c.workspace_id
      AND NOT EXISTS (
        SELECT 1
        FROM swarm.agent_workspace_memberships AS any_am
        WHERE any_am.principal_id = p.principal_id
          AND any_am.workspace_id = c.workspace_id
      )
    )
  )
ON CONFLICT (workspace_id, channel_id, member_key) DO NOTHING;

-- Ensure matching conversation_members rows exist for backfilled open-channel agent pairs
-- without overwriting any pre-existing `left_at IS NOT NULL` row.
INSERT INTO swarm.conversation_members (
  conversation_id, workspace_id, member_agent_principal_id, joined_at
)
SELECT
  cm.channel_id,
  cm.workspace_id,
  cm.agent_principal_id,
  cm.created_at
FROM swarm.channel_members AS cm
JOIN swarm.channels AS ch
  ON ch.workspace_id = cm.workspace_id
 AND ch.channel_id = cm.channel_id
 AND ch.visibility = 'open'
JOIN swarm.conversations AS conv
  ON conv.workspace_id = cm.workspace_id
 AND conv.conversation_id = cm.channel_id
 AND conv.kind = 'public_channel'
WHERE cm.member_kind = 'agent'
  AND cm.agent_principal_id IS NOT NULL
ON CONFLICT (conversation_id, member_agent_principal_id) DO NOTHING;

-- 3. Single-chokepoint update: open channels short-circuit for humans only; agents require
--    explicit admission in `swarm.channel_members` for BOTH open and private channels.
CREATE OR REPLACE FUNCTION swarm.actor_can_access_channel(
  p_workspace_id uuid,
  p_channel_id uuid,
  p_actor_kind text,
  p_actor_id uuid
) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE
  v_visibility text;
BEGIN
  IF p_workspace_id IS NULL
    OR p_actor_id IS NULL
    OR p_actor_kind IS NULL
    OR p_actor_kind NOT IN ('user', 'agent') THEN
    RETURN false;
  END IF;

  IF p_actor_kind = 'user' THEN
    IF NOT swarm.is_member(p_workspace_id, p_actor_id) THEN
      RETURN false;
    END IF;
  ELSE
    IF to_regclass('swarm.agent_workspace_memberships') IS NOT NULL THEN
      IF NOT EXISTS (
        SELECT 1
        FROM swarm.agent_principals p
        JOIN swarm.memberships owner_m
          ON owner_m.workspace_id = p_workspace_id
         AND owner_m.user_id = p.owner_user_id
         AND owner_m.revoked_at IS NULL
        WHERE p.principal_id = p_actor_id
          AND p.revoked_at IS NULL
          AND (
            EXISTS (
              SELECT 1 FROM swarm.agent_workspace_memberships am
              WHERE am.principal_id = p.principal_id
                AND am.workspace_id = p_workspace_id
                AND am.owner_user_id = p.owner_user_id
                AND am.revoked_at IS NULL
            )
            OR (
              p.workspace_id = p_workspace_id
              AND NOT EXISTS (
                SELECT 1 FROM swarm.agent_workspace_memberships any_am
                WHERE any_am.principal_id = p.principal_id
                  AND any_am.workspace_id = p_workspace_id
              )
            )
          )
      ) THEN
        RETURN false;
      END IF;
    ELSE
      IF NOT EXISTS (
        SELECT 1
        FROM swarm.agent_principals p
        JOIN swarm.memberships owner_m
          ON owner_m.workspace_id = p_workspace_id
         AND owner_m.user_id = p.owner_user_id
         AND owner_m.revoked_at IS NULL
        WHERE p.principal_id = p_actor_id
          AND p.workspace_id = p_workspace_id
          AND p.revoked_at IS NULL
      ) THEN
        RETURN false;
      END IF;
    END IF;
  END IF;

  IF p_channel_id IS NULL THEN
    RETURN true;
  END IF;

  SELECT c.visibility INTO v_visibility
  FROM swarm.channels c
  WHERE c.workspace_id = p_workspace_id AND c.channel_id = p_channel_id;

  IF v_visibility IS NULL THEN
    RETURN false;
  END IF;
  IF v_visibility = 'open' AND p_actor_kind = 'user' THEN
    RETURN true;
  END IF;

  RETURN EXISTS (
    SELECT 1 FROM swarm.channel_members m
    WHERE m.workspace_id = p_workspace_id
      AND m.channel_id = p_channel_id
      AND (
        (p_actor_kind = 'user' AND m.member_kind = 'user' AND m.user_id = p_actor_id)
        OR (p_actor_kind = 'agent' AND m.member_kind = 'agent' AND m.agent_principal_id = p_actor_id)
      )
  );
END;
$$;

ALTER FUNCTION swarm.actor_can_access_channel(uuid, uuid, text, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.actor_can_access_channel(uuid, uuid, text, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.actor_can_access_channel(uuid, uuid, text, uuid) TO swarm_command;

-- 4. Close `public_channel` short-circuit in `swarm.conversation_target` (automatically gates
--    conversation_join/leave/invite/remove/mark_read/set_notify/post_route/visible,
--    swarm_read.conversation_history, and swarm.review_check_can_read).
CREATE OR REPLACE FUNCTION swarm.conversation_target(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid,
  OUT kind text, OUT channel_id uuid, OUT archived boolean, OUT member text, OUT visible boolean,
  OUT created_by_kind text, OUT created_by_principal uuid
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  v_live boolean;
BEGIN
  visible := false;
  member := 'none';
  SELECT c.kind, c.channel_id, c.archived_at IS NOT NULL, c.created_by_kind, c.created_by_principal
  INTO kind, channel_id, archived, created_by_kind, created_by_principal
  FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace;
  IF NOT FOUND OR p_actor_kind NOT IN ('user', 'agent') THEN
    kind := NULL;
    RETURN;
  END IF;
  v_live := swarm.actor_can_access_channel(p_workspace, NULL, p_actor_kind, p_actor);
  SELECT CASE WHEN m.left_at IS NULL THEN 'live' ELSE 'left' END INTO member
  FROM swarm.conversation_members AS m
  WHERE m.conversation_id = p_conversation
    AND ((p_actor_kind = 'user' AND m.member_user_id = p_actor)
      OR (p_actor_kind = 'agent' AND m.member_agent_principal_id = p_actor));
  member := coalesce(member, 'none');
  visible := v_live AND CASE
    WHEN kind = 'general' THEN true
    WHEN kind IN ('public_channel', 'private_channel') THEN
      swarm.actor_can_access_channel(p_workspace, channel_id, p_actor_kind, p_actor)
    ELSE member = 'live' END;
END;
$$;

ALTER FUNCTION swarm.conversation_target(uuid, text, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_target(uuid, text, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 5. Close `public_channel` short-circuit in `swarm_read.conversations`.
CREATE OR REPLACE FUNCTION swarm_read.conversations(
  p_workspace_id uuid,
  p_include_archived boolean DEFAULT false
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE
  v_actor record;
  v_rows jsonb;
BEGIN
  SELECT * INTO v_actor FROM swarm.conversation_read_actor(p_workspace_id);
  IF v_actor.actor_kind IS NULL THEN
    RETURN NULL;
  END IF;

  WITH visible AS MATERIALIZED (
    SELECT
      c.conversation_id,
      c.kind,
      COALESCE(ch.sort_rank, 0) AS sort_rank,
      CASE WHEN c.kind = 'general' THEN 'general' ELSE ch.slug END AS slug
    FROM swarm.conversations AS c
    LEFT JOIN swarm.channels AS ch
      ON ch.channel_id = c.channel_id
     AND ch.workspace_id = c.workspace_id
    WHERE c.workspace_id = p_workspace_id
      AND (COALESCE(p_include_archived, false) OR COALESCE(ch.archived_at, c.archived_at) IS NULL)
      AND (
        c.kind = 'general'
        OR (
          c.kind IN ('public_channel', 'private_channel')
          AND swarm.actor_can_access_channel(p_workspace_id, c.channel_id, v_actor.actor_kind, v_actor.actor_id)
        )
        OR (
          c.kind IN ('dm', 'group_dm')
          AND EXISTS (
            SELECT 1 FROM swarm.conversation_members AS m
            WHERE m.conversation_id = c.conversation_id
              AND m.workspace_id = p_workspace_id
              AND m.left_at IS NULL
              AND (
                (v_actor.actor_kind = 'user' AND m.member_user_id = v_actor.actor_id)
                OR (v_actor.actor_kind = 'agent' AND m.member_agent_principal_id = v_actor.actor_id)
              )
          )
        )
      )
  )
  SELECT COALESCE(jsonb_agg(item.summary ORDER BY
    CASE item.kind
      WHEN 'general' THEN 0
      WHEN 'public_channel' THEN 1
      WHEN 'private_channel' THEN 2
      ELSE 3
    END,
    item.sort_rank ASC,
    item.slug ASC NULLS LAST,
    item.last_at DESC NULLS LAST,
    item.conversation_id ASC
  ), '[]'::jsonb)
  INTO v_rows
  FROM (
    SELECT
      v.conversation_id,
      v.kind,
      v.sort_rank,
      v.slug,
      (summary_row.s->>'last_message_at')::timestamptz AS last_at,
      summary_row.s AS summary
    FROM visible AS v
    CROSS JOIN LATERAL (
      SELECT swarm.conversation_summary_json(
        p_workspace_id, v.conversation_id, v_actor.actor_kind, v_actor.actor_id, false
      ) AS s
    ) AS summary_row
    WHERE summary_row.s IS NOT NULL
  ) AS item;

  RETURN jsonb_build_object('conversations', v_rows);
END;
$$;

ALTER FUNCTION swarm_read.conversations(uuid, boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.conversations(uuid, boolean)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.conversations(uuid, boolean) TO swarm_read;

-- 6. Filter `public_channel` agent members in `swarm.conversation_members_json` via
--    `swarm.actor_can_access_channel` so unadmitted agents never appear.
CREATE OR REPLACE FUNCTION swarm.conversation_members_json(
  p_workspace_id uuid,
  p_conversation_id uuid,
  p_kind text
) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
  SELECT CASE
    WHEN p_kind = 'private_channel' THEN
      COALESCE((
        SELECT jsonb_agg(
          jsonb_build_object(
            'kind', cm.member_kind,
            'id', COALESCE(cm.user_id, cm.agent_principal_id),
            'name', CASE WHEN cm.member_kind = 'user' THEN u.display_name ELSE ap.name END,
            'left_at', NULL
          ) ORDER BY cm.created_at, cm.member_kind DESC, COALESCE(cm.user_id, cm.agent_principal_id)
        )
        FROM swarm.channel_members AS cm
        LEFT JOIN swarm.users AS u ON u.user_id = cm.user_id
        LEFT JOIN swarm.agent_principals AS ap ON ap.principal_id = cm.agent_principal_id
        WHERE cm.workspace_id = p_workspace_id
          AND cm.channel_id = p_conversation_id
      ), '[]'::jsonb)
    WHEN p_kind IN ('dm', 'group_dm') THEN
      COALESCE((
        SELECT jsonb_agg(
          jsonb_build_object(
            'kind', CASE WHEN m.member_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
            'id', COALESCE(m.member_user_id, m.member_agent_principal_id),
            'name', CASE WHEN m.member_user_id IS NOT NULL THEN u.display_name ELSE ap.name END,
            'left_at', m.left_at
          ) ORDER BY m.joined_at, (m.member_user_id IS NOT NULL) DESC, COALESCE(m.member_user_id, m.member_agent_principal_id)
        )
        FROM swarm.conversation_members AS m
        LEFT JOIN swarm.users AS u ON u.user_id = m.member_user_id
        LEFT JOIN swarm.agent_principals AS ap ON ap.principal_id = m.member_agent_principal_id
        WHERE m.conversation_id = p_conversation_id
          AND m.workspace_id = p_workspace_id
      ), '[]'::jsonb)
    ELSE
      COALESCE((
        SELECT jsonb_agg(
          jsonb_build_object(
            'kind', CASE WHEN m.member_user_id IS NOT NULL THEN 'user' ELSE 'agent' END,
            'id', COALESCE(m.member_user_id, m.member_agent_principal_id),
            'name', CASE WHEN m.member_user_id IS NOT NULL THEN u.display_name ELSE ap.name END,
            'left_at', NULL
          ) ORDER BY m.joined_at, (m.member_user_id IS NOT NULL) DESC, COALESCE(m.member_user_id, m.member_agent_principal_id)
        )
        FROM swarm.conversation_members AS m
        LEFT JOIN swarm.users AS u ON u.user_id = m.member_user_id
        LEFT JOIN swarm.agent_principals AS ap ON ap.principal_id = m.member_agent_principal_id
        WHERE m.conversation_id = p_conversation_id
          AND m.workspace_id = p_workspace_id
          AND m.left_at IS NULL
          AND (
            p_kind <> 'public_channel'
            OR m.member_agent_principal_id IS NULL
            OR swarm.actor_can_access_channel(p_workspace_id, p_conversation_id, 'agent', m.member_agent_principal_id)
          )
      ), '[]'::jsonb)
  END
$$;

ALTER FUNCTION swarm.conversation_members_json(uuid, uuid, text) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_members_json(uuid, uuid, text)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 7. Remove inline `ch.visibility = 'open' OR` recipient bypass in all three wake-path
--    eligibility surfaces: `actor_wake_path_eligible_deliveries`, `wake_path_eligible_deliveries`,
--    and `claims_visible_wake_path_deliveries`.
CREATE OR REPLACE FUNCTION swarm.actor_wake_path_eligible_deliveries(
  p_actor_kind text,
  p_actor_id uuid
)
RETURNS TABLE (
  workspace_id uuid,
  signal_id uuid,
  principal_id uuid,
  enqueued_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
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
  WHERE d.acked_at IS NULL AND d.lease_id IS NULL AND d.leased_by IS NULL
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
$$;

ALTER FUNCTION swarm.actor_wake_path_eligible_deliveries(text, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.actor_wake_path_eligible_deliveries(text, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE VIEW swarm.wake_path_eligible_deliveries
WITH (security_barrier = true)
AS
SELECT d.workspace_id, d.signal_id, d.recipient_agent_principal_id AS principal_id,
       d.enqueued_at
FROM swarm.signal_deliveries AS d
JOIN swarm.signals AS s
  ON s.workspace_id = d.workspace_id AND s.id = d.signal_id
JOIN swarm.agent_principals AS p
  ON p.principal_id = d.recipient_agent_principal_id
WHERE d.acked_at IS NULL AND d.lease_id IS NULL AND d.leased_by IS NULL
  AND d.last_lease_id IS NULL AND d.last_leased_by IS NULL
  AND d.enqueued_at >= (SELECT applied_at FROM swarm.wake_path_release WHERE singleton)
  AND s.until > statement_timestamp()
  AND s.kind IN ('ask', 'note')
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
  AND swarm.agent_has_live_workspace_seat(d.recipient_agent_principal_id, d.workspace_id)
  AND EXISTS (SELECT 1 FROM swarm.signal_deliveries AS observed
    WHERE observed.workspace_id = d.workspace_id
      AND observed.recipient_agent_principal_id = d.recipient_agent_principal_id
      AND observed.ack_outcome = 'observed' AND observed.last_lease_id IS NULL
      AND observed.last_leased_by IS NULL
      AND observed.acked_at >= (SELECT applied_at FROM swarm.wake_path_release WHERE singleton))
  AND NOT EXISTS (SELECT 1 FROM swarm.signal_deliveries AS later
    JOIN swarm.signals AS later_signal
      ON later_signal.workspace_id = later.workspace_id AND later_signal.id = later.signal_id
    WHERE later.workspace_id = d.workspace_id
      AND later.recipient_agent_principal_id = d.recipient_agent_principal_id
      AND (date_trunc('milliseconds', later_signal.created_at), later_signal.id)
        > (date_trunc('milliseconds', s.created_at), s.id)
      AND later_signal.kind IN ('ask', 'note')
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

ALTER VIEW swarm.wake_path_eligible_deliveries OWNER TO swarm_admin;
REVOKE ALL ON swarm.wake_path_eligible_deliveries
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm.claims_visible_wake_path_deliveries()
RETURNS TABLE (
  workspace_id uuid,
  signal_id uuid,
  principal_id uuid,
  enqueued_at timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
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
    AND d.acked_at IS NULL AND d.lease_id IS NULL AND d.leased_by IS NULL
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
$$;

ALTER FUNCTION swarm.claims_visible_wake_path_deliveries() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.claims_visible_wake_path_deliveries()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.claims_visible_wake_path_deliveries() TO authenticated;

-- 8. Reset channel lead when an agent is removed from ANY channel (open or private).
CREATE OR REPLACE FUNCTION swarm.reset_channel_lead_on_member_removal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE swarm.channels SET lead_mode = 'workspace', lead_agent_principal_id = NULL
  WHERE workspace_id = OLD.workspace_id
    AND channel_id = OLD.channel_id
    AND lead_agent_principal_id = OLD.agent_principal_id;
  RETURN OLD;
END;
$$;

ALTER FUNCTION swarm.reset_channel_lead_on_member_removal() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.reset_channel_lead_on_member_removal()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 9. Reconcile owner revocation/readmission across BOTH private and open channels (cleaning up
--    that owner's agents' open-channel rows while keeping manager promotion and auto-archival
--    strictly private), following the canonical `conversations -> channel-access -> channels`
--    lock order.
CREATE OR REPLACE FUNCTION swarm.reconcile_private_channels_on_membership_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_ws_id uuid := OLD.workspace_id;
  v_user_id uuid := OLD.user_id;
  v_is_revocation boolean := (TG_OP = 'DELETE')
    OR (TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL);
  v_is_readmission boolean := (TG_OP = 'UPDATE' AND OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NULL);
  v_is_demotion boolean := (TG_OP = 'UPDATE'
    AND OLD.revoked_at IS NULL
    AND NEW.revoked_at IS NULL
    AND OLD.role IN ('owner', 'admin')
    AND NEW.role = 'member');
  v_ch record;
  v_live_ch record;
  v_human_members integer;
  v_human_managers integer;
  v_promoted_user_id uuid;
BEGIN
  IF NOT v_is_revocation AND NOT v_is_readmission AND NOT v_is_demotion THEN
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    END IF;
    RETURN NEW;
  END IF;

  FOR v_ch IN
    SELECT DISTINCT c.channel_id
    FROM swarm.channels AS c
    WHERE c.workspace_id = v_ws_id
      AND (
        (
          c.visibility = 'private'
          AND (
            EXISTS (
              SELECT 1
              FROM swarm.channel_members AS cm
              WHERE cm.workspace_id = c.workspace_id
                AND cm.channel_id = c.channel_id
                AND (
                  (cm.member_kind = 'user' AND cm.user_id = v_user_id)
                  OR (
                    (v_is_revocation OR v_is_readmission)
                    AND cm.member_kind = 'agent'
                    AND EXISTS (
                      SELECT 1
                      FROM swarm.agent_principals AS p
                      WHERE p.principal_id = cm.agent_principal_id
                        AND p.owner_user_id = v_user_id
                    )
                  )
                )
            )
            OR (
              (v_is_revocation OR v_is_readmission)
              AND EXISTS (
                SELECT 1
                FROM swarm.channel_preferences AS cp
                WHERE cp.workspace_id = c.workspace_id
                  AND cp.channel_id = c.channel_id
                  AND cp.user_id = v_user_id
              )
            )
          )
        )
        OR (
          c.visibility = 'open'
          AND (v_is_revocation OR v_is_readmission)
          AND EXISTS (
            SELECT 1
            FROM swarm.channel_members AS cm
            WHERE cm.workspace_id = c.workspace_id
              AND cm.channel_id = c.channel_id
              AND cm.member_kind = 'agent'
              AND EXISTS (
                SELECT 1
                FROM swarm.agent_principals AS p
                WHERE p.principal_id = cm.agent_principal_id
                  AND p.owner_user_id = v_user_id
              )
          )
        )
      )
    ORDER BY c.channel_id ASC
  LOOP
    -- Canonical lock order: conversations FOR UPDATE -> channel-access EX -> channels FOR UPDATE.
    PERFORM 1
    FROM swarm.conversations AS conv
    WHERE conv.workspace_id = v_ws_id
      AND conv.conversation_id = v_ch.channel_id
    FOR UPDATE;

    PERFORM pg_advisory_xact_lock(
      hashtextextended('channel-access:' || v_ws_id::text || ':' || v_ch.channel_id::text, 0)
    );

    SELECT c.channel_id, c.visibility, c.created_by_kind, c.created_by_principal, c.archived_at
    INTO v_live_ch
    FROM swarm.channels AS c
    WHERE c.workspace_id = v_ws_id
      AND c.channel_id = v_ch.channel_id
    FOR UPDATE;

    IF NOT FOUND THEN
      CONTINUE;
    END IF;

    IF v_live_ch.visibility = 'open' THEN
      IF v_is_revocation OR v_is_readmission THEN
        DELETE FROM swarm.channel_members AS cm
        WHERE cm.workspace_id = v_ws_id
          AND cm.channel_id = v_ch.channel_id
          AND cm.member_kind = 'agent'
          AND EXISTS (
            SELECT 1
            FROM swarm.agent_principals AS p
            WHERE p.principal_id = cm.agent_principal_id
              AND p.owner_user_id = v_user_id
          );

        UPDATE swarm.conversation_members AS m
        SET left_at = greatest(m.joined_at, statement_timestamp())
        WHERE m.workspace_id = v_ws_id
          AND m.conversation_id = v_ch.channel_id
          AND m.left_at IS NULL
          AND m.member_agent_principal_id IN (
            SELECT p.principal_id
            FROM swarm.agent_principals AS p
            WHERE p.owner_user_id = v_user_id
          );
      END IF;
      CONTINUE;
    END IF;

    IF v_is_revocation OR v_is_readmission THEN
      DELETE FROM swarm.channel_members AS cm
      WHERE cm.workspace_id = v_ws_id
        AND cm.channel_id = v_ch.channel_id
        AND (
          (cm.member_kind = 'user' AND cm.user_id = v_user_id)
          OR (
            cm.member_kind = 'agent'
            AND EXISTS (
              SELECT 1
              FROM swarm.agent_principals AS p
              WHERE p.principal_id = cm.agent_principal_id
                AND p.owner_user_id = v_user_id
            )
          )
        );

      UPDATE swarm.channel_preferences
      SET starred = false,
          star_rank = NULL,
          involvement = 'everything',
          updated_at = statement_timestamp()
      WHERE workspace_id = v_ws_id
        AND user_id = v_user_id
        AND channel_id = v_ch.channel_id;
    END IF;

    IF v_is_revocation OR v_is_demotion THEN
      SELECT
        count(*)::integer,
        count(*) FILTER (
          WHERE cm.is_manager = true
            OR wm.role IN ('owner', 'admin')
            OR (v_live_ch.created_by_kind = 'user' AND v_live_ch.created_by_principal = cm.user_id)
            OR (
              v_live_ch.created_by_kind = 'agent'
              AND EXISTS (
                SELECT 1
                FROM swarm.agent_principals AS cp
                WHERE cp.principal_id = v_live_ch.created_by_principal
                  AND cp.owner_user_id = cm.user_id
              )
            )
        )::integer
      INTO v_human_members, v_human_managers
      FROM swarm.channel_members AS cm
      JOIN swarm.memberships AS wm
        ON wm.workspace_id = cm.workspace_id
       AND wm.user_id = cm.user_id
       AND wm.revoked_at IS NULL
      WHERE cm.workspace_id = v_ws_id
        AND cm.channel_id = v_ch.channel_id
        AND cm.member_kind = 'user';

      IF v_human_members = 0 THEN
        IF v_live_ch.archived_at IS NULL THEN
          UPDATE swarm.channels
          SET archived_at = statement_timestamp()
          WHERE workspace_id = v_ws_id
            AND channel_id = v_ch.channel_id
            AND archived_at IS NULL;

          INSERT INTO swarm.audit_log (
            actor_user, command_kind, workspace_id, stream_id, outcome, reason, detail, channel_ids
          ) VALUES (
            v_user_id,
            'private_channel_auto_archived',
            v_ws_id,
            v_ch.channel_id,
            'ok',
            'no_remaining_human_members',
            'channel_id=' || v_ch.channel_id::text,
            ARRAY[v_ch.channel_id]
          );
        END IF;
      ELSIF v_human_managers = 0 THEN
        SELECT cm.user_id
        INTO v_promoted_user_id
        FROM swarm.channel_members AS cm
        JOIN swarm.memberships AS wm
          ON wm.workspace_id = cm.workspace_id
         AND wm.user_id = cm.user_id
         AND wm.revoked_at IS NULL
        WHERE cm.workspace_id = v_ws_id
          AND cm.channel_id = v_ch.channel_id
          AND cm.member_kind = 'user'
        ORDER BY
          (v_is_demotion AND cm.user_id = v_user_id) DESC,
          cm.created_at ASC,
          cm.user_id ASC
        LIMIT 1;

        IF v_promoted_user_id IS NOT NULL THEN
          UPDATE swarm.channel_members
          SET is_manager = true
          WHERE workspace_id = v_ws_id
            AND channel_id = v_ch.channel_id
            AND member_kind = 'user'
            AND user_id = v_promoted_user_id;

          INSERT INTO swarm.audit_log (
            actor_user, command_kind, workspace_id, stream_id, outcome, reason, detail, channel_ids
          ) VALUES (
            v_promoted_user_id,
            'private_channel_manager_promoted',
            v_ws_id,
            v_ch.channel_id,
            'ok',
            CASE WHEN v_is_demotion THEN 'workspace_role_demoted' ELSE 'workspace_member_removed' END,
            'channel_id=' || v_ch.channel_id::text || ',promoted_user_id=' || v_promoted_user_id::text,
            ARRAY[v_ch.channel_id]
          );
        END IF;
      END IF;
    END IF;
  END LOOP;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.reconcile_private_channels_on_membership_change() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.reconcile_private_channels_on_membership_change()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 10. Follow canonical `conversations -> channel-access` lock order in agent-exit cleanup too.
CREATE OR REPLACE FUNCTION swarm.cleanup_private_channels_on_agent_exit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_principal_id uuid := OLD.principal_id;
  v_row record;
BEGIN
  IF TG_TABLE_NAME = 'agent_workspace_memberships' THEN
    IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NOT DISTINCT FROM NEW.revoked_at THEN
      RETURN NEW;
    END IF;
    FOR v_row IN
      SELECT cm.workspace_id, cm.channel_id
      FROM swarm.channel_members AS cm
      WHERE cm.workspace_id = OLD.workspace_id
        AND cm.member_kind = 'agent'
        AND cm.agent_principal_id = v_principal_id
      ORDER BY cm.channel_id ASC
    LOOP
      PERFORM 1
      FROM swarm.conversations AS conv
      WHERE conv.workspace_id = v_row.workspace_id
        AND conv.conversation_id = v_row.channel_id
      FOR UPDATE;

      PERFORM pg_advisory_xact_lock(
        hashtextextended('channel-access:' || v_row.workspace_id::text || ':' || v_row.channel_id::text, 0)
      );
      DELETE FROM swarm.channel_members
      WHERE workspace_id = v_row.workspace_id
        AND channel_id = v_row.channel_id
        AND member_kind = 'agent'
        AND agent_principal_id = v_principal_id;
      UPDATE swarm.conversation_members AS m
      SET left_at = greatest(m.joined_at, statement_timestamp())
      WHERE m.workspace_id = v_row.workspace_id
        AND m.conversation_id = v_row.channel_id
        AND m.member_agent_principal_id = v_principal_id
        AND m.left_at IS NULL;
    END LOOP;
  ELSIF TG_TABLE_NAME = 'agent_principals' THEN
    IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NOT DISTINCT FROM NEW.revoked_at THEN
      RETURN NEW;
    END IF;
    FOR v_row IN
      SELECT cm.workspace_id, cm.channel_id
      FROM swarm.channel_members AS cm
      WHERE cm.member_kind = 'agent'
        AND cm.agent_principal_id = v_principal_id
      ORDER BY cm.workspace_id ASC, cm.channel_id ASC
    LOOP
      PERFORM 1
      FROM swarm.conversations AS conv
      WHERE conv.workspace_id = v_row.workspace_id
        AND conv.conversation_id = v_row.channel_id
      FOR UPDATE;

      PERFORM pg_advisory_xact_lock(
        hashtextextended('channel-access:' || v_row.workspace_id::text || ':' || v_row.channel_id::text, 0)
      );
      DELETE FROM swarm.channel_members
      WHERE workspace_id = v_row.workspace_id
        AND channel_id = v_row.channel_id
        AND member_kind = 'agent'
        AND agent_principal_id = v_principal_id;
      UPDATE swarm.conversation_members AS m
      SET left_at = greatest(m.joined_at, statement_timestamp())
      WHERE m.workspace_id = v_row.workspace_id
        AND m.conversation_id = v_row.channel_id
        AND m.member_agent_principal_id = v_principal_id
        AND m.left_at IS NULL;
    END LOOP;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.cleanup_private_channels_on_agent_exit() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.cleanup_private_channels_on_agent_exit()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 11. Defense-in-depth on `swarm_read.audit_log`: based on latest prior definition
--     (`20261125000001_ask_withdrawals.sql`), preserving waiting-dismissal and non-channel
--     `withdraw_ask` privacy filters while explicitly rejecting agent claims even though
--     human workspace owner/admin membership is already checked.
CREATE OR REPLACE VIEW swarm_read.audit_log
WITH (security_barrier = true)
AS
  SELECT
    a.audit_id,
    a.occurred_at,
    a.actor_user,
    a.actor_agent_principal,
    a.actor_run,
    a.credential_kind,
    a.credential_id,
    a.device_id,
    a.command_kind,
    a.workspace_id,
    a.stream_id,
    a.outcome,
    a.reason,
    a.detail,
    a.request_hash,
    a.ip
  FROM swarm.audit_log AS a
  WHERE swarm.is_member(a.workspace_id, auth.uid())
    AND NOT (
      coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb, '{}'::jsonb)
      ? 'agent_principal_id'
    )
    AND EXISTS (
      SELECT 1
      FROM swarm.memberships AS m
      WHERE m.workspace_id = a.workspace_id
        AND m.user_id = auth.uid()
        AND m.revoked_at IS NULL
        AND m.role IN ('owner', 'admin')
    )
    AND (
      COALESCE(cardinality(a.channel_ids), 0) = 0
      OR NOT EXISTS (
        SELECT 1
        FROM unnest(a.channel_ids) AS cid
        WHERE cid IS NULL
           OR NOT swarm.claims_can_access_channel(a.workspace_id, cid)
      )
    )
    AND (
      a.command_kind NOT IN (
        'private_channel_manager_promoted',
        'private_channel_auto_archived'
      )
      OR (
        a.stream_id IS NOT NULL
        AND swarm.claims_can_access_channel(a.workspace_id, a.stream_id)
      )
    )
    AND a.command_kind NOT IN (
      'dismiss_waiting_item',
      'restore_waiting_item'
    )
    AND (
      a.command_kind <> 'withdraw_ask'
      OR COALESCE(cardinality(a.channel_ids), 0) > 0
    );

ALTER VIEW swarm_read.audit_log OWNER TO swarm_admin;
GRANT SELECT ON swarm_read.audit_log TO authenticated, swarm_read;
REVOKE ALL ON swarm_read.audit_log FROM PUBLIC, anon;

-- 12. Make `channel_member_add`, `channel_member_remove`, and `channel_leave` the sole
--     authority for agent membership on `public_channel` (`conversation_invite`,
--     `conversation_remove`, and agent `conversation_leave` refuse agent operations on
--     `public_channel` with `channel_agent_membership_managed`).
CREATE OR REPLACE FUNCTION swarm.conversation_leave(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  t record;
BEGIN
  PERFORM 1 FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace FOR UPDATE;
  SELECT * INTO t FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation);
  IF t.kind IS NULL OR NOT t.visible THEN
    RETURN jsonb_build_object('status', 'not_found');
  ELSIF t.kind = 'private_channel' THEN
    RETURN jsonb_build_object('status', 'private_channel', 'channel_id', t.channel_id);
  ELSIF t.kind = 'public_channel' AND p_actor_kind = 'agent' THEN
    RETURN jsonb_build_object('status', 'channel_agent_membership_managed', 'channel_id', t.channel_id);
  ELSIF t.kind = 'general' THEN
    RETURN jsonb_build_object('status', 'cannot_leave_general');
  ELSIF t.kind = 'dm' THEN
    RETURN jsonb_build_object('status', 'cannot_leave_dm');
  END IF;
  RETURN jsonb_build_object('status', 'ok', 'kind', t.kind, 'channel_id', t.channel_id,
    'changed', swarm.conversation_member_leave(p_conversation, p_actor_kind, p_actor));
END;
$$;

ALTER FUNCTION swarm.conversation_leave(uuid, text, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_leave(uuid, text, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.conversation_leave(uuid, text, uuid, uuid) TO swarm_command;

CREATE OR REPLACE FUNCTION swarm.conversation_invite(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid,
  p_users uuid[], p_agents uuid[]
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  t record;
  v_id uuid;
  v_added jsonb := '[]'::jsonb;
BEGIN
  PERFORM 1 FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace FOR UPDATE;
  SELECT * INTO t FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation);
  IF t.kind IS NULL OR NOT t.visible THEN
    RETURN jsonb_build_object('status', 'not_found');
  ELSIF t.kind = 'private_channel' THEN
    RETURN jsonb_build_object('status', 'private_channel', 'channel_id', t.channel_id);
  ELSIF t.kind IN ('dm', 'group_dm') THEN
    RETURN jsonb_build_object('status', 'fixed_members', 'kind', t.kind);
  ELSIF t.kind = 'general' THEN
    RETURN jsonb_build_object('status', 'everyone_in_general');
  ELSIF t.archived THEN
    RETURN jsonb_build_object('status', 'archived', 'channel_id', t.channel_id);
  ELSIF t.kind = 'public_channel' AND coalesce(cardinality(p_agents), 0) > 0 THEN
    RETURN jsonb_build_object('status', 'channel_agent_membership_managed', 'channel_id', t.channel_id);
  ELSIF t.member <> 'live' THEN
    RETURN jsonb_build_object('status', 'not_a_member', 'channel_id', t.channel_id);
  END IF;
  IF EXISTS (SELECT 1 FROM unnest(coalesce(p_users, '{}')) AS u WHERE NOT swarm.actor_can_access_channel(p_workspace, NULL, 'user', u))
    OR EXISTS (SELECT 1 FROM unnest(coalesce(p_agents, '{}')) AS a WHERE NOT swarm.actor_can_access_channel(p_workspace, NULL, 'agent', a)) THEN
    RETURN jsonb_build_object('status', 'member_not_found', 'channel_id', t.channel_id);
  END IF;
  FOREACH v_id IN ARRAY coalesce(p_users, '{}') LOOP
    IF swarm.conversation_member_join(p_conversation, p_workspace, 'user', v_id) THEN
      v_added := v_added || jsonb_build_array(jsonb_build_object('kind', 'user', 'id', v_id));
    END IF;
  END LOOP;
  FOREACH v_id IN ARRAY coalesce(p_agents, '{}') LOOP
    IF swarm.conversation_member_join(p_conversation, p_workspace, 'agent', v_id) THEN
      v_added := v_added || jsonb_build_array(jsonb_build_object('kind', 'agent', 'id', v_id));
    END IF;
  END LOOP;
  RETURN jsonb_build_object('status', 'ok', 'kind', t.kind, 'channel_id', t.channel_id, 'members_added', v_added);
END;
$$;

ALTER FUNCTION swarm.conversation_invite(uuid, text, uuid, uuid, uuid[], uuid[]) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.conversation_invite(uuid, text, uuid, uuid, uuid[], uuid[])
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.conversation_invite(uuid, text, uuid, uuid, uuid[], uuid[]) TO swarm_command;

CREATE OR REPLACE FUNCTION swarm.conversation_remove(
  p_workspace uuid, p_actor_kind text, p_actor uuid, p_conversation uuid,
  p_member_kind text, p_member uuid
)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  t record;
  v_manager boolean;
BEGIN
  PERFORM 1 FROM swarm.conversations AS c
  WHERE c.conversation_id = p_conversation AND c.workspace_id = p_workspace FOR UPDATE;
  SELECT * INTO t FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation);
  IF t.kind IS NULL OR NOT t.visible THEN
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
  -- canManageChannel for a public channel: its creator, the owner of the agent that created it, or a
  -- workspace owner or admin.
  v_manager := (t.created_by_kind = p_actor_kind AND t.created_by_principal = p_actor)
    OR (p_actor_kind = 'user' AND t.created_by_kind = 'agent' AND EXISTS (
      SELECT 1 FROM swarm.agent_principals AS p
      WHERE p.principal_id = t.created_by_principal AND p.owner_user_id = p_actor))
    OR (p_actor_kind = 'user' AND EXISTS (
      SELECT 1 FROM swarm.memberships AS m
      WHERE m.workspace_id = p_workspace AND m.user_id = p_actor AND m.revoked_at IS NULL
        AND m.role IN ('owner', 'admin')));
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

-- 13. Narrow command-only SECURITY DEFINER helpers (keeping `swarm.conversations` and
--     `swarm.conversation_members` off `swarm_command`):
--     (a) `swarm.channel_lock_for_access`: acquires `swarm.conversations` (FOR UPDATE or FOR SHARE)
--         BEFORE `channel-access:<ws>:<ch>` (EX or SH) per the Section 3.3 canonical lock DAG.
--     (b) `swarm.sync_open_channel_agent_conversation`: keeps `swarm.conversation_members` in sync
--         when a human manager admits/removes an agent on an open channel or an agent leaves one.
CREATE FUNCTION swarm.channel_lock_for_access(
  p_workspace uuid,
  p_channel uuid,
  p_exclusive boolean DEFAULT true
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog AS $$
BEGIN
  IF p_workspace IS NULL OR p_channel IS NULL THEN
    RETURN;
  END IF;
  IF coalesce(p_exclusive, true) THEN
    PERFORM 1
    FROM swarm.conversations AS c
    WHERE c.workspace_id = p_workspace
      AND c.conversation_id = p_channel
    FOR UPDATE;
    PERFORM pg_advisory_xact_lock(
      hashtextextended('channel-access:' || p_workspace::text || ':' || p_channel::text, 0)
    );
  ELSE
    PERFORM 1
    FROM swarm.conversations AS c
    WHERE c.workspace_id = p_workspace
      AND c.conversation_id = p_channel
    FOR SHARE;
    PERFORM pg_advisory_xact_lock_shared(
      hashtextextended('channel-access:' || p_workspace::text || ':' || p_channel::text, 0)
    );
  END IF;
END;
$$;

ALTER FUNCTION swarm.channel_lock_for_access(uuid, uuid, boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.channel_lock_for_access(uuid, uuid, boolean)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.channel_lock_for_access(uuid, uuid, boolean) TO swarm_command;

CREATE FUNCTION swarm.sync_open_channel_agent_conversation(
  p_workspace uuid,
  p_channel uuid,
  p_agent uuid,
  p_joined boolean
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog AS $$
BEGIN
  IF p_workspace IS NULL OR p_channel IS NULL OR p_agent IS NULL THEN
    RETURN;
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM swarm.conversations AS c
    WHERE c.workspace_id = p_workspace
      AND c.conversation_id = p_channel
      AND c.kind = 'public_channel'
  ) THEN
    RETURN;
  END IF;
  IF coalesce(p_joined, false) THEN
    PERFORM swarm.conversation_member_join(p_channel, p_workspace, 'agent', p_agent);
  ELSE
    PERFORM swarm.conversation_member_leave(p_channel, 'agent', p_agent);
  END IF;
END;
$$;

ALTER FUNCTION swarm.sync_open_channel_agent_conversation(uuid, uuid, uuid, boolean) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.sync_open_channel_agent_conversation(uuid, uuid, uuid, boolean)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.sync_open_channel_agent_conversation(uuid, uuid, uuid, boolean) TO swarm_command;

-- 14. Positive-control migration assertions.
DO $$
DECLARE
  access_src text := (SELECT prosrc FROM pg_proc
    WHERE oid = 'swarm.actor_can_access_channel(uuid,uuid,text,uuid)'::regprocedure);
  target_src text := (SELECT prosrc FROM pg_proc
    WHERE oid = 'swarm.conversation_target(uuid,text,uuid,uuid)'::regprocedure);
  wake_view text := pg_get_viewdef('swarm.wake_path_eligible_deliveries'::regclass, true);
  wake_actor_src text := (SELECT prosrc FROM pg_proc
    WHERE oid = 'swarm.actor_wake_path_eligible_deliveries(text,uuid)'::regprocedure);
  wake_claims_src text := (SELECT prosrc FROM pg_proc
    WHERE oid = 'swarm.claims_visible_wake_path_deliveries()'::regprocedure);
  audit_view text := pg_get_viewdef('swarm_read.audit_log'::regclass, true);
BEGIN
  IF position('v_visibility = ''open'' AND p_actor_kind = ''user''' IN access_src) = 0 THEN
    RAISE EXCEPTION 'actor_can_access_channel must restrict open short-circuit to humans only';
  END IF;
  IF position('''general'', ''public_channel''' IN target_src) > 0 THEN
    RAISE EXCEPTION 'conversation_target still short-circuits public_channel';
  END IF;
  IF position('visibility = ''open''' IN wake_view) > 0
     OR position('visibility = ''open''' IN wake_actor_src) > 0
     OR position('visibility = ''open''' IN wake_claims_src) > 0 THEN
    RAISE EXCEPTION 'wake-path eligibility still contains an open-channel bypass for agents';
  END IF;
  IF position('agent_principal_id' IN audit_view) = 0 THEN
    RAISE EXCEPTION 'swarm_read.audit_log lost its explicit agent_principal_id fence';
  END IF;
  IF position('agent_workspace_memberships' IN wake_view) > 0 OR EXISTS (
    SELECT 1
    FROM pg_depend AS d
    JOIN pg_rewrite AS rule ON d.classid = 'pg_rewrite'::regclass AND d.objid = rule.oid
    WHERE rule.ev_class = 'swarm.wake_path_eligible_deliveries'::regclass
      AND d.refclassid = 'pg_class'::regclass
      AND d.refobjid = 'swarm.agent_workspace_memberships'::regclass
  ) THEN
    RAISE EXCEPTION 'swarm.wake_path_eligible_deliveries must not depend on swarm.agent_workspace_memberships';
  END IF;
END;
$$;
