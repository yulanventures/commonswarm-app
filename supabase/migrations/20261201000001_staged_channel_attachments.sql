-- Server-authorized staged channel attachments (zero-TOCTOU atomic publication).
--
-- Security boundary:
--   1. Staged uploads write ONLY to `swarm.staged_attachments` (never `swarm.files` or
--      `swarm.file_versions`) and to `staged/<workspace_id>/<upload_id>` inside the private
--      service-role-only `swarm-files` bucket. Ordinary workspace readers have zero table
--      grants on `swarm.staged_attachments`, `swarm_read.files` never lists staged rows,
--      `swarm.file_versions` forbids `staged/%` paths via CHECK constraint, and download
--      signing hard-refuses any `staged/%` path.
--   2. Atomic publication inside `post_signal` acquires the same `swarm.channels` row lock
--      (`FOR SHARE`) that visibility/archival updates acquire (`UPDATE swarm.channels`),
--      verifies the target channel is open and unarchived (or is `#general`), locks the
--      staged rows `FOR UPDATE` (mutually exclusive with `swarm.purge_file_artifacts()`),
--      verifies the immutable stored bytes and server-computed SHA-256 digest, copies the
--      verified bytes into a unique per-attempt `<workspace_id>/<file_id>/promoted-<version_id>`
--      key (strictly disjoint from retries and `<workspace_id>/<file_id>/<version_n>` slots),
--      and commits the live `swarm.files`/`swarm.file_versions`/`swarm.signals`/
--      `swarm.signal_attachments` rows in one transaction.
--   3. Policy note: files successfully published to an open channel while it was open
--      become workspace-readable files and remain workspace files if that channel is later
--      changed to private.
--   4. Outliving upload grants (2-hour signed upload URLs): on refusal, `state` flips to
--      `refused` and any already-uploaded bytes are queued for immediate removal while
--      `staged_object_purged_at` stays NULL. After the 3-hour window (2h URL TTL + 1h
--      margin), `swarm.purge_file_artifacts()` sweeps all rows with
--      `staged_object_purged_at IS NULL` (`pending`, `refused`, and `published`) and
--      re-queues their `staged/%` paths (resetting `deleted_at = NULL`), ensuring any
--      late PUT that arrived after refusal is also removed once the upload grant expires.

CREATE TABLE swarm.staged_attachments (
  upload_id              uuid PRIMARY KEY,
  workspace_id           uuid NOT NULL REFERENCES swarm.workspaces (workspace_id),
  conversation_id        uuid NOT NULL,
  name                   text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 255),
  declared_size_bytes    bigint NOT NULL CHECK (declared_size_bytes BETWEEN 1 AND 26214400),
  content_type           text NOT NULL CHECK (char_length(content_type) BETWEEN 1 AND 255),
  storage_path           text NOT NULL UNIQUE CHECK (storage_path LIKE 'staged/%'),
  uploaded_by_kind       text NOT NULL CHECK (uploaded_by_kind IN ('user', 'agent')),
  uploaded_by            uuid NOT NULL,
  state                  text NOT NULL CHECK (state IN ('pending', 'published', 'refused', 'purged')),
  published_file_id      uuid,
  published_version_n    integer CHECK (published_version_n IS NULL OR published_version_n >= 1),
  created_at             timestamptz NOT NULL DEFAULT statement_timestamp(),
  published_at           timestamptz,
  staged_object_purged_at timestamptz,
  FOREIGN KEY (conversation_id, workspace_id)
    REFERENCES swarm.conversations (conversation_id, workspace_id)
);

CREATE INDEX staged_attachments_workspace_state
  ON swarm.staged_attachments (workspace_id, state);

CREATE INDEX staged_attachments_sweep_pending
  ON swarm.staged_attachments (created_at)
  WHERE staged_object_purged_at IS NULL;

ALTER TABLE swarm.staged_attachments OWNER TO swarm_admin;
ALTER TABLE swarm.staged_attachments ENABLE ROW LEVEL SECURITY;

CREATE POLICY swarm_command_all ON swarm.staged_attachments
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.staged_attachments FROM PUBLIC, anon, authenticated, swarm_read;
GRANT SELECT, INSERT, UPDATE ON TABLE swarm.staged_attachments TO swarm_command;

-- Narrow SECURITY DEFINER target lookup for `attachment_stage_create`:
-- `swarm_command` intentionally has zero direct grants on `swarm.conversations`.
-- Delegates to `swarm.conversation_target` and returns a row ONLY when the
-- conversation exists in `p_workspace` and is visible to the actor (preventing
-- any private-channel or DM existence oracle for non-members).
CREATE FUNCTION swarm.staged_attachment_target(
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
  SELECT p_conversation AS conversation_id, t.kind, t.channel_id, t.archived
  FROM swarm.conversation_target(p_workspace, p_actor_kind, p_actor, p_conversation) AS t
  WHERE t.kind IS NOT NULL
    AND t.visible;
$$;

ALTER FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read;
GRANT EXECUTE ON FUNCTION swarm.staged_attachment_target(uuid, text, uuid, uuid)
  TO swarm_command;

-- Narrow SECURITY DEFINER `#general` conversation lookup for `post_signal`
-- staged-attachment promotion when posting to `#general` without a named channel.
CREATE FUNCTION swarm.workspace_general_conversation_id(p_workspace uuid)
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT c.conversation_id
  FROM swarm.conversations AS c
  WHERE c.workspace_id = p_workspace
    AND c.kind = 'general'
  LIMIT 1;
$$;

ALTER FUNCTION swarm.workspace_general_conversation_id(uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.workspace_general_conversation_id(uuid)
  FROM PUBLIC, anon, authenticated, swarm_read;
GRANT EXECUTE ON FUNCTION swarm.workspace_general_conversation_id(uuid)
  TO swarm_command;

-- Defense-in-depth at the schema layer: a live/pending/retired workspace file version
-- may never point to an unpromoted staged object path.
ALTER TABLE swarm.file_versions
  ADD CONSTRAINT file_versions_no_staged_storage_path
  CHECK (storage_path NOT LIKE 'staged/%');

-- Extend swarm.purge_file_artifacts() to sweep expired staged_attachments mutually
-- exclusively with post_signal atomic publication (both lock staged_attachments FOR UPDATE),
-- and exclude active unexpired staged paths from the orphan sweep while catching any late
-- PUT that arrived after a refusal once the 2h upload URL has expired (3h total window).
CREATE OR REPLACE FUNCTION swarm.purge_file_artifacts()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  -- Lock order: FILE rows first, the same rows file_restore locks FOR UPDATE,
  -- so a concurrent restore either commits before this claim sees the file or
  -- blocks until the claim commits — never interleaves.
  WITH expired_files AS (
    SELECT f.file_id, f.workspace_id
    FROM swarm.files AS f
    WHERE NOT f.household_managed AND f.tombstoned_at IS NOT NULL
      AND f.tombstoned_at < statement_timestamp() - interval '30 days'
    FOR UPDATE
  ),
  tombstone_claim AS (
    UPDATE swarm.file_versions AS v
    SET state = 'purged'
    FROM expired_files AS f
    WHERE f.file_id = v.file_id
      AND f.workspace_id = v.workspace_id
      AND v.state != 'purged'
    RETURNING v.storage_path
  ),
  -- ★R15 with the signing-delay margin: the row's clock starts before the
  -- upload URL is signed, so a 2h claim could kill a row whose 2h URL still
  -- works. Claim only after 3h: URL validity plus an hour of margin.
  pending_claim AS (
    UPDATE swarm.file_versions AS v
    SET state = 'purged'
    WHERE v.state = 'pending'
      AND NOT EXISTS (
        SELECT 1 FROM swarm.files AS f
        WHERE f.file_id = v.file_id
          AND f.workspace_id = v.workspace_id
          AND f.household_managed
      )
      AND v.created_at < statement_timestamp() - interval '3 hours'
    RETURNING v.storage_path
  ),
  -- Staged channel attachments: lock rows FOR UPDATE SKIP LOCKED so this sweep
  -- and atomic post_signal publication (which locks FOR UPDATE) are strictly
  -- mutually exclusive. Claims rows only after 3h (after the 2h upload grant
  -- has expired) and re-queues even previously drained refused paths to remove
  -- any late PUT that arrived after refusal.
  staged_lock AS (
    SELECT s.upload_id
    FROM swarm.staged_attachments AS s
    WHERE s.staged_object_purged_at IS NULL
      AND s.created_at < statement_timestamp() - interval '3 hours'
    ORDER BY s.upload_id
    FOR UPDATE SKIP LOCKED
  ),
  staged_claim AS (
    UPDATE swarm.staged_attachments AS s
    SET state = CASE WHEN s.state IN ('pending', 'refused') THEN 'purged' ELSE s.state END,
        staged_object_purged_at = statement_timestamp()
    FROM staged_lock AS sl
    WHERE s.upload_id = sl.upload_id
    RETURNING s.storage_path
  ),
  -- Orphan objects: paths in the bucket with no version row and no active
  -- unexpired staged row (a PUT that outlived a lost create response, or debris).
  orphans AS (
    SELECT o.name AS storage_path
    FROM storage.objects AS o
    WHERE o.bucket_id = 'swarm-files'
      AND o.created_at < statement_timestamp() - interval '3 hours'
      AND NOT EXISTS (
        SELECT 1 FROM swarm.file_versions AS v WHERE v.storage_path = o.name
      )
      AND NOT EXISTS (
        SELECT 1 FROM swarm.staged_attachments AS s
        WHERE s.storage_path = o.name
          AND s.created_at >= statement_timestamp() - interval '3 hours'
      )
  )
  INSERT INTO swarm.file_purge_queue (storage_path)
  SELECT storage_path FROM tombstone_claim
  UNION
  SELECT storage_path FROM pending_claim
  UNION
  SELECT storage_path FROM staged_claim
  UNION
  SELECT storage_path FROM orphans
  ON CONFLICT (storage_path) DO UPDATE
    SET deleted_at = NULL,
        claimed_at = statement_timestamp()
    WHERE swarm.file_purge_queue.deleted_at IS NOT NULL
      AND swarm.file_purge_queue.storage_path LIKE 'staged/%';

  -- Once the window ended and every version is purged, the FILE releases its name.
  UPDATE swarm.files AS f
  SET purged_at = statement_timestamp()
  WHERE NOT f.household_managed AND f.tombstoned_at IS NOT NULL
    AND f.tombstoned_at < statement_timestamp() - interval '30 days'
    AND f.purged_at IS NULL
    AND NOT EXISTS (
      SELECT 1 FROM swarm.file_versions AS v
      WHERE v.file_id = f.file_id
        AND v.workspace_id = f.workspace_id
        AND v.state != 'purged'
    );
END;
$$;

ALTER FUNCTION swarm.purge_file_artifacts() OWNER TO swarm_admin;
GRANT USAGE ON SCHEMA storage TO swarm_admin;
GRANT SELECT ON TABLE storage.objects TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.purge_file_artifacts() FROM PUBLIC;
