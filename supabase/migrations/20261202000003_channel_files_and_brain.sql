-- Supplemental Channel Files & Brain under Strict Explicit Agent Channel Permissions
-- (PR 2, Design PASS af2192649).
--
-- Schema & access invariants:
--   1. `swarm.files` and `swarm.memories` gain nullable `channel_id` (NULL = Workspace base,
--      non-NULL = supplemental channel scope), pinned to the same workspace via composite FK
--      `(channel_id, workspace_id) REFERENCES swarm.channels (channel_id, workspace_id) ON DELETE RESTRICT`.
--   2. Lists & Docs (`household_managed = true`) remain strictly workspace-scoped via CHECK.
--   3. `files_fixed_scope` and updated `memories_fixed_identity` forbid mutating `channel_id`
--      or `workspace_id` after creation (`ERRCODE = '23514'`).
--   4. Filename and active-memory subject uniqueness are scope-aware (separate partial unique
--      indexes for `channel_id IS NULL` and `channel_id IS NOT NULL`).
--   5. `signal_attachments_scope_match` enforces at the DB layer that workspace-base files
--      attach anywhere while channel-scoped files attach ONLY to signals in that exact channel.
--   6. `swarm.staged_attachment_target` admits `private_channel` (gated by
--      `actor_can_access_channel` and live `swarm.channels.archived_at`), while keeping DM /
--      group-DM staging refused at the handler layer.
--   7. `swarm_read.files`, `swarm_read.memory_search`, and `swarm_read.memory_get` emit live
--      scope provenance (`scope`, `channel_id`, `channel_slug`) and gate every non-null
--      `channel_id` through `swarm.claims_can_access_channel`.
--
-- Rollback: deploy/release-proofs/channel-files-and-brain/20261202000003-rollback.sql

-- 1. `swarm.files`: nullable `channel_id`, composite workspace FK, household CHECK,
--    immutable scope trigger, scope-aware uniqueness, and lookup index.
ALTER TABLE swarm.files
  ADD COLUMN channel_id uuid NULL;

ALTER TABLE swarm.files
  ADD CONSTRAINT files_channel_workspace_fkey
  FOREIGN KEY (channel_id, workspace_id)
  REFERENCES swarm.channels (channel_id, workspace_id)
  ON DELETE RESTRICT;

ALTER TABLE swarm.files
  ADD CONSTRAINT files_household_workspace_only
  CHECK (NOT household_managed OR channel_id IS NULL);

CREATE FUNCTION swarm.files_fixed_scope()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.channel_id IS DISTINCT FROM OLD.channel_id
     OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
    RAISE EXCEPTION 'file scope is fixed' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.files_fixed_scope() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.files_fixed_scope()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER files_fixed_scope
  BEFORE UPDATE ON swarm.files
  FOR EACH ROW EXECUTE FUNCTION swarm.files_fixed_scope();

DROP INDEX swarm.files_workspace_name_ci;

CREATE UNIQUE INDEX files_workspace_name_ci
  ON swarm.files (workspace_id, lower(name))
  WHERE purged_at IS NULL AND channel_id IS NULL;

CREATE UNIQUE INDEX files_channel_name_ci
  ON swarm.files (workspace_id, channel_id, lower(name))
  WHERE purged_at IS NULL AND channel_id IS NOT NULL;

CREATE INDEX files_workspace_channel_active
  ON swarm.files (workspace_id, channel_id)
  WHERE purged_at IS NULL AND NOT household_managed;

-- 2. `swarm.signal_attachments`: DB-enforced scope match (workspace base attaches anywhere;
--    channel-scoped file attaches ONLY to signals in that exact same channel).
CREATE FUNCTION swarm.signal_attachments_scope_match()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_file_channel_id uuid;
  v_signal_channel_id uuid;
BEGIN
  SELECT f.channel_id INTO v_file_channel_id
  FROM swarm.files AS f
  WHERE f.file_id = NEW.file_id
    AND f.workspace_id = NEW.workspace_id;

  IF v_file_channel_id IS NOT NULL THEN
    SELECT s.channel_id INTO v_signal_channel_id
    FROM swarm.signals AS s
    WHERE s.id = NEW.signal_id
      AND s.workspace_id = NEW.workspace_id;

    IF v_signal_channel_id IS DISTINCT FROM v_file_channel_id THEN
      RAISE EXCEPTION 'channel-scoped file can only attach to signals in the same channel'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.signal_attachments_scope_match() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.signal_attachments_scope_match()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER signal_attachments_scope_match
  BEFORE INSERT ON swarm.signal_attachments
  FOR EACH ROW EXECUTE FUNCTION swarm.signal_attachments_scope_match();

-- 3. `swarm.staged_attachment_target`: explicitly gate `public_channel` and `private_channel`
--    through `swarm.actor_can_access_channel` and live `swarm.channels.archived_at`, while
--    preserving `dm` / `group_dm` visibility so `attachment_stage_create` returns uniform
--    `409 conversation_attachments_unsupported` for live DM members (and `404` for outsiders).
CREATE OR REPLACE FUNCTION swarm.staged_attachment_target(
  p_workspace uuid,
  p_actor_kind text,
  p_actor uuid,
  p_conversation uuid
)
RETURNS TABLE (
  conversation_id uuid,
  kind text,
  channel_id uuid,
  archived boolean
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT
    p_conversation AS conversation_id,
    t.kind,
    t.channel_id,
    CASE
      WHEN t.kind IN ('public_channel', 'private_channel') THEN
        COALESCE(ch.archived_at IS NOT NULL, t.archived)
      ELSE t.archived
    END AS archived
  FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation) AS t
  LEFT JOIN swarm.channels AS ch
    ON ch.workspace_id = p_workspace
   AND ch.channel_id = t.channel_id
  WHERE t.kind IS NOT NULL
    AND t.visible
    AND (
      t.kind = 'general'
      OR (
        t.kind IN ('public_channel', 'private_channel')
        AND ch.channel_id IS NOT NULL
        AND swarm.actor_can_access_channel(p_workspace, ch.channel_id, p_actor_kind, p_actor)
      )
      OR t.kind IN ('dm', 'group_dm')
    );
$$;

ALTER FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid)
  TO swarm_command;

-- 4. `swarm.memories`: nullable `channel_id`, composite workspace FK, immutable identity
--    (including `channel_id`), scope-aware subject uniqueness, and lookup index.
ALTER TABLE swarm.memories
  ADD COLUMN channel_id uuid NULL;

ALTER TABLE swarm.memories
  ADD CONSTRAINT memories_channel_workspace_fkey
  FOREIGN KEY (channel_id, workspace_id)
  REFERENCES swarm.channels (channel_id, workspace_id)
  ON DELETE RESTRICT;

CREATE OR REPLACE FUNCTION swarm.memories_fixed_identity() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.memory_id IS DISTINCT FROM OLD.memory_id OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
     OR NEW.channel_id IS DISTINCT FROM OLD.channel_id
     OR NEW.subject_key IS DISTINCT FROM OLD.subject_key OR NEW.author_kind IS DISTINCT FROM OLD.author_kind
     OR NEW.author_id IS DISTINCT FROM OLD.author_id OR NEW.sponsor_user_id IS DISTINCT FROM OLD.sponsor_user_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'memory identity is fixed' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.revision <= OLD.revision THEN
    RAISE EXCEPTION 'memory revision must increase' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.memories_fixed_identity() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.memories_fixed_identity()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

DROP INDEX swarm.memories_active_subject;

CREATE UNIQUE INDEX memories_active_workspace_subject
  ON swarm.memories (workspace_id, subject_key)
  WHERE status = 'active' AND channel_id IS NULL;

CREATE UNIQUE INDEX memories_active_channel_subject
  ON swarm.memories (workspace_id, channel_id, subject_key)
  WHERE status = 'active' AND channel_id IS NOT NULL;

CREATE INDEX memories_workspace_channel_recent
  ON swarm.memories (workspace_id, channel_id, updated_at DESC)
  WHERE status = 'active';

-- 5. `swarm_read.files`: append live provenance (`channel_id`, `channel_slug`, `scope`)
--    and filter non-null `channel_id` rows through `swarm.claims_can_access_channel`.
CREATE OR REPLACE VIEW swarm_read.files
WITH (security_barrier = true)
AS
  SELECT
    f.file_id,
    f.workspace_id,
    f.name,
    f.current_version,
    f.created_by_kind,
    f.created_by,
    f.created_at,
    f.tombstoned_at,
    v.size_bytes,
    v.content_type,
    v.sha256,
    v.uploaded_by_kind,
    v.uploaded_by,
    v.committed_at,
    counts.live_version_count,
    counts.retired_version_count,
    f.channel_id,
    c.slug AS channel_slug,
    CASE WHEN f.channel_id IS NULL THEN 'workspace' ELSE 'channel' END AS scope
  FROM swarm.files AS f
  LEFT JOIN swarm.channels AS c
    ON c.channel_id = f.channel_id
   AND c.workspace_id = f.workspace_id
  LEFT JOIN swarm.file_versions AS v
    ON v.file_id = f.file_id
   AND v.workspace_id = f.workspace_id
   AND v.version_n = f.current_version
   AND v.state = 'live'
  LEFT JOIN LATERAL (
    SELECT
      count(*) FILTER (WHERE counted.state = 'live')::integer
        AS live_version_count,
      count(*) FILTER (WHERE counted.state = 'retired')::integer
        AS retired_version_count
    FROM swarm.file_versions AS counted
    WHERE counted.file_id = f.file_id
      AND counted.workspace_id = f.workspace_id
  ) AS counts ON true
  WHERE swarm.is_member(f.workspace_id, auth.uid())
    AND f.purged_at IS NULL
    AND NOT f.household_managed
    AND (
      f.channel_id IS NULL
      OR swarm.claims_can_access_channel(f.workspace_id, f.channel_id)
    );

ALTER VIEW swarm_read.files OWNER TO swarm_admin;
GRANT SELECT ON swarm_read.files TO authenticated, swarm_read;
REVOKE ALL ON swarm_read.files FROM PUBLIC, anon;

-- 6. `swarm_read.memory_search` & `swarm_read.memory_get`: merged by default with optional
--    scope/channel filtering, live `channel_slug` provenance, and uniform `channel_not_found`
--    when a caller filters on an unknown or inaccessible channel.
--    Drop the 3-arg signature before creating the defaulted 5-arg signature so 3-arg callers
--    (including existing SQL/PostgREST clients) resolve unambiguously without overload collision.
DROP FUNCTION swarm_read.memory_search(uuid, text, integer);

CREATE FUNCTION swarm_read.memory_search(
  p_workspace_id uuid,
  p_query text,
  p_limit integer,
  p_channel_id uuid DEFAULT NULL,
  p_scope text DEFAULT 'merged'
)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE
  page_limit integer := least(greatest(coalesce(p_limit, 20), 1), 50);
  needle text := nullif(lower(btrim(coalesce(p_query, ''))), '');
  v_scope text := coalesce(nullif(lower(btrim(coalesce(p_scope, ''))), ''), 'merged');
BEGIN
  IF swarm_read.memory_reader(p_workspace_id) IS NULL THEN RETURN NULL; END IF;
  IF needle IS NOT NULL AND length(needle) > 200 THEN RETURN NULL; END IF;
  IF v_scope NOT IN ('merged', 'workspace', 'channel') THEN RETURN NULL; END IF;
  IF p_channel_id IS NOT NULL THEN
    IF v_scope = 'workspace' THEN RETURN NULL; END IF;
    IF NOT swarm.claims_can_access_channel(p_workspace_id, p_channel_id) THEN
      RETURN jsonb_build_object('error', 'channel_not_found');
    END IF;
  END IF;
  RETURN jsonb_build_object('workspace_id', p_workspace_id, 'untrusted_content', true, 'memories', (
    SELECT coalesce(jsonb_agg(jsonb_build_object(
      'memory_id', m.memory_id, 'subject', m.subject_key, 'kind', m.kind,
      'statement', m.statement, 'evidence', m.evidence, 'revision', m.revision,
      'scope', CASE WHEN m.channel_id IS NULL THEN 'workspace' ELSE 'channel' END,
      'channel_id', m.channel_id,
      'channel_slug', m.channel_slug,
      'author', jsonb_build_object('kind', m.author_kind, 'id', m.author_id),
      'sponsor_user_id', m.sponsor_user_id,
      'last_editor', jsonb_build_object('kind', m.last_editor_kind, 'id', m.last_editor_id),
      'created_at', m.created_at, 'updated_at', m.updated_at, 'review_at', m.review_at)
      ORDER BY m.updated_at DESC, m.memory_id), '[]'::jsonb)
    FROM (
      SELECT mem.*, ch.slug AS channel_slug
      FROM swarm.memories AS mem
      LEFT JOIN swarm.channels AS ch
        ON ch.channel_id = mem.channel_id
       AND ch.workspace_id = mem.workspace_id
      WHERE mem.workspace_id = p_workspace_id
        AND mem.status = 'active'
        AND (
          CASE
            WHEN p_channel_id IS NOT NULL THEN mem.channel_id = p_channel_id
            WHEN v_scope = 'workspace' THEN mem.channel_id IS NULL
            WHEN v_scope = 'channel' THEN
              mem.channel_id IS NOT NULL
              AND swarm.claims_can_access_channel(mem.workspace_id, mem.channel_id)
            ELSE
              mem.channel_id IS NULL
              OR swarm.claims_can_access_channel(mem.workspace_id, mem.channel_id)
          END
        )
        AND (needle IS NULL
          OR strpos(mem.subject_key, needle) > 0
          OR strpos(lower(mem.statement), needle) > 0)
      ORDER BY mem.updated_at DESC, mem.memory_id
      LIMIT page_limit
    ) m));
END;
$$;

ALTER FUNCTION swarm_read.memory_search(uuid, text, integer, uuid, text) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.memory_search(uuid, text, integer, uuid, text)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.memory_search(uuid, text, integer, uuid, text)
  TO swarm_read, authenticated;

CREATE OR REPLACE FUNCTION swarm_read.memory_get(p_workspace_id uuid, p_memory_id uuid)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE
  mem swarm.memories%ROWTYPE;
  v_channel_slug text;
BEGIN
  IF swarm_read.memory_reader(p_workspace_id) IS NULL OR p_memory_id IS NULL THEN RETURN NULL; END IF;
  SELECT m.* INTO mem FROM swarm.memories AS m
  WHERE m.workspace_id = p_workspace_id
    AND m.memory_id = p_memory_id
    AND m.status = 'active'
    AND (
      m.channel_id IS NULL
      OR swarm.claims_can_access_channel(m.workspace_id, m.channel_id)
    );
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF mem.channel_id IS NOT NULL THEN
    SELECT c.slug INTO v_channel_slug
    FROM swarm.channels AS c
    WHERE c.workspace_id = p_workspace_id
      AND c.channel_id = mem.channel_id;
  END IF;
  RETURN jsonb_build_object('workspace_id', p_workspace_id, 'untrusted_content', true,
    'memory', jsonb_build_object(
      'memory_id', mem.memory_id, 'subject', mem.subject_key, 'kind', mem.kind,
      'statement', mem.statement, 'evidence', mem.evidence, 'status', mem.status,
      'revision', mem.revision,
      'scope', CASE WHEN mem.channel_id IS NULL THEN 'workspace' ELSE 'channel' END,
      'channel_id', mem.channel_id,
      'channel_slug', v_channel_slug,
      'author', jsonb_build_object('kind', mem.author_kind, 'id', mem.author_id),
      'sponsor_user_id', mem.sponsor_user_id,
      'last_editor', jsonb_build_object('kind', mem.last_editor_kind, 'id', mem.last_editor_id),
      'created_at', mem.created_at, 'updated_at', mem.updated_at, 'review_at', mem.review_at),
    'versions', (
      SELECT coalesce(jsonb_agg(jsonb_build_object(
        'revision', v.revision, 'action', v.action, 'kind', v.kind, 'statement', v.statement,
        'evidence', v.evidence, 'editor', jsonb_build_object('kind', v.editor_kind, 'id', v.editor_id),
        'created_at', v.created_at) ORDER BY v.revision DESC), '[]'::jsonb)
      FROM (SELECT * FROM swarm.memory_versions v
        WHERE v.memory_id = mem.memory_id AND v.workspace_id = p_workspace_id
        ORDER BY v.revision DESC LIMIT 50) v));
END;
$$;

ALTER FUNCTION swarm_read.memory_get(uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.memory_get(uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.memory_get(uuid, uuid) TO swarm_read, authenticated;

-- 7. Positive-control migration assertions.
DO $$
DECLARE
  files_view text := pg_get_viewdef('swarm_read.files'::regclass, true);
  mem_id_src text := (SELECT prosrc FROM pg_proc
    WHERE oid = 'swarm.memories_fixed_identity()'::regprocedure);
BEGIN
  IF position('claims_can_access_channel' IN files_view) = 0
     OR position('channel_slug' IN files_view) = 0 THEN
    RAISE EXCEPTION 'swarm_read.files must expose provenance and gate channel_id through claims_can_access_channel';
  END IF;
  IF position('NEW.channel_id IS DISTINCT FROM OLD.channel_id' IN mem_id_src) = 0 THEN
    RAISE EXCEPTION 'swarm.memories_fixed_identity must forbid mutating channel_id';
  END IF;
  IF to_regprocedure('swarm_read.memory_search(uuid,text,integer)') IS NOT NULL THEN
    RAISE EXCEPTION 'legacy 3-arg swarm_read.memory_search overload must be removed';
  END IF;
  IF to_regprocedure('swarm_read.memory_search(uuid,text,integer,uuid,text)') IS NULL THEN
    RAISE EXCEPTION '5-arg swarm_read.memory_search(uuid,text,integer,uuid,text) must exist';
  END IF;
  IF has_function_privilege('public', 'swarm.files_fixed_scope()', 'EXECUTE')
     OR has_function_privilege('public', 'swarm.signal_attachments_scope_match()', 'EXECUTE')
     OR has_function_privilege('public', 'swarm.memories_fixed_identity()', 'EXECUTE')
     OR has_function_privilege('public', 'swarm_read.memory_search(uuid,text,integer,uuid,text)', 'EXECUTE')
     OR has_function_privilege('public', 'swarm_read.memory_get(uuid,uuid)', 'EXECUTE')
     OR has_function_privilege('public', 'swarm.staged_attachment_target(uuid,text,uuid,uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'PUBLIC must not hold EXECUTE on PR 2 functions';
  END IF;
END;
$$;
