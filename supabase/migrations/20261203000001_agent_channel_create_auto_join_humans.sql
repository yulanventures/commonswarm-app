-- 1. Auto-join active workspace human members (including the creating agent's human owner) when an
--    agent creates an open (`public_channel`) channel so the channel immediately appears in their
--    sidebar without requiring a manual `cswarm channel invite`.
-- 2. Push a bare `{"v": 1}` Realtime wake frame on each newly added human member's own private
--    `cswarm-member:<workspace_id>:<user_id>` topic whenever they join or are invited to a channel
--    so `/app` refreshes its left sidebar live with zero manual reload.
--
-- Security & concurrency invariants:
-- 1. Trigger `channels_sync_creator_member` fires ONLY on `AFTER INSERT ON swarm.channels FOR EACH
--    ROW WHEN (NEW.visibility = 'open')`. Private channels NEVER run this trigger — private-channel
--    confidentiality is preserved (only the creating agent, its active human owner, and explicit
--    `members` are admitted by `command/index.ts`).
-- 2. Only `NEW.created_by_kind = 'agent'` auto-joins workspace humans. Human-created open channels
--    keep their existing behavior (creator joins; teammates preview or join explicitly).
-- 3. Serialization with concurrent member revocation (`swarm.conversation_person_upkeep`):
--    Before reading `swarm.memberships`, `swarm.conversation_creator_joins()` acquires the exact
--    workspace conversation lock `swarm.conversation_lock_workspace(NEW.workspace_id)` (canonical
--    ascending `conversation_id` order, always including `#general`) and reads `swarm.memberships`
--    without row locks:
--    - If revocation acquired the lock first, `channel_create` blocks until revocation commits, then
--      sees `revoked_at IS NOT NULL` under a fresh READ COMMITTED snapshot and skips the revoked user.
--    - If `channel_create` acquired the lock first, revocation blocks until `channel_create` commits,
--      then sees the newly committed `conversation_members` row and marks it `left_at IS NOT NULL`.
--    - Zero deadlock cycle: revocation locks `memberships` -> `conversation_lock_workspace` ->
--      `conversation_members`; `channel_create` locks `channel-names` -> `channel-order` ->
--      `channels` -> `conversations` -> `conversation_lock_workspace` -> MVCC SELECT `memberships`
--      -> `conversation_members`.
-- 4. Zero other agents are auto-joined — explicit agent channel permissions
--    (`20261202000001_explicit_agent_channel_permissions.sql`) remain strictly enforced.
-- 5. Realtime refresh frames carry ONLY bare `{"v": 1}` on the added user's own private topic,
--    never emit for revoked members, and never fail a write if Realtime is unavailable.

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
    ) THEN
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
        ) THEN
          PERFORM swarm.conversation_member_join(
            NEW.channel_id,
            NEW.workspace_id,
            'user',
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

-- Emit a bare `{"v": 1}` wake frame on one live member's private topic (`cswarm-member:<ws>:<user>`).
-- Owned by `postgres` so it may write `realtime.messages` (same rule as `swarm.send_signal_frames`).
CREATE OR REPLACE FUNCTION swarm.send_member_channel_refresh_frame(
  p_workspace uuid,
  p_user uuid
) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $fn$
BEGIN
  IF p_workspace IS NULL OR p_user IS NULL THEN
    RETURN;
  END IF;
  IF NOT EXISTS (
    SELECT 1
    FROM swarm.memberships AS m
    WHERE m.workspace_id = p_workspace
      AND m.user_id = p_user
      AND m.revoked_at IS NULL
  ) THEN
    RETURN;
  END IF;
  BEGIN
    PERFORM realtime.send(
      pg_catalog.jsonb_build_object('v', 1),
      'signal',
      'cswarm-member:' || p_workspace::text || ':' || p_user::text,
      true
    );
  EXCEPTION
    WHEN OTHERS THEN
      RETURN;
  END;
END;
$fn$;

ALTER FUNCTION swarm.send_member_channel_refresh_frame(uuid, uuid) OWNER TO postgres;
REVOKE ALL ON FUNCTION swarm.send_member_channel_refresh_frame(uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.send_member_channel_refresh_frame(uuid, uuid) TO swarm_admin;

CREATE OR REPLACE FUNCTION swarm.notify_member_channel_membership() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_TABLE_NAME = 'conversation_members' THEN
    IF NEW.member_user_id IS NOT NULL
      AND NEW.left_at IS NULL
      AND (TG_OP = 'INSERT' OR OLD.left_at IS NOT NULL) THEN
      PERFORM swarm.send_member_channel_refresh_frame(NEW.workspace_id, NEW.member_user_id);
    END IF;
  ELSIF TG_TABLE_NAME = 'channel_members' THEN
    IF NEW.member_kind = 'user' AND NEW.user_id IS NOT NULL THEN
      PERFORM swarm.send_member_channel_refresh_frame(NEW.workspace_id, NEW.user_id);
    END IF;
  END IF;
  RETURN NULL;
END;
$$;

ALTER FUNCTION swarm.notify_member_channel_membership() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.notify_member_channel_membership()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

DROP TRIGGER IF EXISTS conversation_members_notify_member_refresh ON swarm.conversation_members;
CREATE TRIGGER conversation_members_notify_member_refresh
  AFTER INSERT OR UPDATE OF left_at ON swarm.conversation_members
  FOR EACH ROW WHEN (NEW.member_user_id IS NOT NULL AND NEW.left_at IS NULL)
  EXECUTE FUNCTION swarm.notify_member_channel_membership();

DROP TRIGGER IF EXISTS channel_members_notify_member_refresh ON swarm.channel_members;
CREATE TRIGGER channel_members_notify_member_refresh
  AFTER INSERT ON swarm.channel_members
  FOR EACH ROW WHEN (NEW.member_kind = 'user' AND NEW.user_id IS NOT NULL)
  EXECUTE FUNCTION swarm.notify_member_channel_membership();

-- Positive-control migration assertions.
DO $$
DECLARE
  fn_src text := (
    SELECT prosrc
    FROM pg_proc
    WHERE oid = 'swarm.conversation_creator_joins()'::regprocedure
  );
  trig_def text := (
    SELECT pg_get_triggerdef(t.oid)
    FROM pg_trigger AS t
    WHERE t.tgrelid = 'swarm.channels'::regclass
      AND t.tgname = 'channels_sync_creator_member'
      AND NOT t.tgisinternal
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
  IF fn_src IS NULL OR position('created_by_kind = ''agent''' IN fn_src) = 0 THEN
    RAISE EXCEPTION 'conversation_creator_joins missing agent creator human auto-join branch';
  END IF;
  IF position('conversation_lock_workspace(NEW.workspace_id)' IN fn_src) = 0 THEN
    RAISE EXCEPTION 'conversation_creator_joins missing workspace conversation lock serialization';
  END IF;
  IF position('revoked_at IS NULL' IN fn_src) = 0 THEN
    RAISE EXCEPTION 'conversation_creator_joins missing active membership revoked_at IS NULL filter';
  END IF;
  IF trig_def IS NULL OR position('visibility = ''open''' IN lower(trig_def)) = 0 THEN
    RAISE EXCEPTION 'channels_sync_creator_member trigger missing open-only WHEN guard';
  END IF;
  IF conv_notify_trig IS NULL OR ch_notify_trig IS NULL THEN
    RAISE EXCEPTION 'member channel refresh realtime triggers missing';
  END IF;
END;
$$;
