-- PQC Slice D (Dark Cloud Content Encryption at Rest - commonswarm-cloud-record-v2):
-- Additive dark schema for per-workspace 256-bit wrapped DEKs, monotonic cutover state,
-- transactional ciphertext-only floor triggers, and nullable/defaulted v2 ciphertext
-- envelope columns across message bodies, Brain documents, To-Dos, comments, and files.
--
-- Security invariants:
-- 1. Zero breaking changes to v1 rows or pre-v2 readers/writers (`content_encryption_version
--    DEFAULT 1`, `content_data_revision DEFAULT 0`, all ciphertext/manifest columns NULL).
-- 2. Database roles receive NEITHER the 256-bit master KEK NOR any plaintext workspace DEK.
--    `swarm.workspace_encryption_keys` holds ONLY KEK-wrapped DEK ciphertexts, with strict
--    RLS and zero direct grants to PUBLIC, anon, authenticated, or swarm_read.
-- 3. `swarm_read.workspace_wrapped_dek` and `swarm_read.workspace_encryption_v2_envelopes`
--    are narrow SECURITY DEFINER RPCs granted ONLY to `swarm_read` that enforce live
--    workspace membership and agent binding checks strictly BEFORE returning wrapped DEK
--    ciphertext or v2 envelopes to the Edge read service.
-- 4. Per-key `write_count` is bounded strictly below 2^30 (well below 2^32) by CHECK and
--    trigger constraints. `swarm.workspace_encryption_state` refuses `v2_ciphertext_only`
--    cutover until all supported content families (`signals`, `memories`, `todos`,
--    `comments`, `files`) are enabled and an active wrapped DEK exists, and enforces a
--    monotonic cutover floor so `v2_ciphertext_only` workspaces can never restore plaintext.
-- 5. Transactional `BEFORE INSERT OR UPDATE` triggers (`enforce_workspace_ciphertext_only_floor`)
--    on every covered content table reject plaintext inserts/updates whenever a workspace is
--    in `v2_ciphertext_only` mode, even if Edge feature flags roll back.
-- 6. Append-only guards on `swarm.signals` and `swarm.household_comments` still forbid all
--    DELETEs and ordinary UPDATEs, permitting ONLY strictly monotonic CAS v1 -> v2 encryption,
--    post-verification plaintext purge to `[encrypted:v2]`, and key-rotation re-encryption.

-- 1. Wrapped per-workspace 256-bit DEKs (ONLY wrapped ciphertexts, never KEK or plaintext DEK).
CREATE TABLE swarm.workspace_encryption_keys (
  workspace_id uuid NOT NULL REFERENCES swarm.workspaces (workspace_id),
  key_version bigint NOT NULL CHECK (key_version >= 1),
  kek_id text NOT NULL CHECK (char_length(kek_id) BETWEEN 1 AND 128),
  wrap_alg text NOT NULL DEFAULT 'hkdf-sha384-aes-256-gcm'
    CHECK (wrap_alg = 'hkdf-sha384-aes-256-gcm'),
  -- 12-byte AES-GCM nonce encoded as canonical unpadded base64url (16 chars).
  wrap_nonce text NOT NULL
    CHECK (char_length(wrap_nonce) = 16 AND wrap_nonce ~ '^[A-Za-z0-9_-]+$'),
  -- 32-byte DEK + 16-byte GCM tag = 48 bytes encoded as canonical unpadded base64url (64 chars).
  wrapped_dek text NOT NULL
    CHECK (char_length(wrapped_dek) = 64 AND wrapped_dek ~ '^[A-Za-z0-9_-]+$'),
  status text NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'decrypt_only', 'retired')),
  -- Strictly bounded below 2^30 (1073741824), well below the 2^32 AES-GCM random-nonce ceiling.
  write_count bigint NOT NULL DEFAULT 0
    CHECK (write_count >= 0 AND write_count < 1073741824),
  created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  rotated_at timestamptz,
  PRIMARY KEY (workspace_id, key_version),
  CHECK ((status = 'active') = (rotated_at IS NULL))
);

CREATE UNIQUE INDEX workspace_encryption_keys_one_active
  ON swarm.workspace_encryption_keys (workspace_id)
  WHERE status = 'active';

CREATE FUNCTION swarm.guard_workspace_encryption_keys_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
     OR NEW.key_version IS DISTINCT FROM OLD.key_version
     OR NEW.kek_id IS DISTINCT FROM OLD.kek_id
     OR NEW.wrap_alg IS DISTINCT FROM OLD.wrap_alg
     OR NEW.wrap_nonce IS DISTINCT FROM OLD.wrap_nonce
     OR NEW.wrapped_dek IS DISTINCT FROM OLD.wrapped_dek
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'wrapped workspace DEK material is immutable' USING ERRCODE = '22023';
  END IF;
  IF NEW.write_count < OLD.write_count THEN
    RAISE EXCEPTION 'workspace DEK write_count must not decrease' USING ERRCODE = '22023';
  END IF;
  IF OLD.status <> 'active' AND NEW.write_count IS DISTINCT FROM OLD.write_count THEN
    RAISE EXCEPTION 'cannot increment write_count on non-active workspace DEK' USING ERRCODE = '22023';
  END IF;
  IF OLD.status = 'retired' AND NEW.status IS DISTINCT FROM 'retired' THEN
    RAISE EXCEPTION 'retired workspace DEK status is irreversible' USING ERRCODE = '22023';
  END IF;
  IF OLD.status = 'decrypt_only' AND NEW.status = 'active' THEN
    RAISE EXCEPTION 'cannot reactivate rotated workspace DEK' USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_workspace_encryption_keys_update() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_workspace_encryption_keys_update()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER workspace_encryption_keys_update_guard
  BEFORE UPDATE ON swarm.workspace_encryption_keys
  FOR EACH ROW EXECUTE FUNCTION swarm.guard_workspace_encryption_keys_update();

CREATE TRIGGER workspace_encryption_keys_no_delete
  BEFORE DELETE ON swarm.workspace_encryption_keys
  FOR EACH ROW EXECUTE FUNCTION swarm.prevent_append_only_mutation();

ALTER TABLE swarm.workspace_encryption_keys OWNER TO swarm_admin;
ALTER TABLE swarm.workspace_encryption_keys ENABLE ROW LEVEL SECURITY;

CREATE POLICY workspace_encryption_keys_command_all ON swarm.workspace_encryption_keys
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.workspace_encryption_keys
  FROM PUBLIC, anon, authenticated, swarm_read;
GRANT SELECT, INSERT, UPDATE ON TABLE swarm.workspace_encryption_keys TO swarm_command;

-- 2. Per-workspace dark rollout state, supported families gate, and monotonic cutover floor.
CREATE TABLE swarm.workspace_encryption_state (
  workspace_id uuid PRIMARY KEY REFERENCES swarm.workspaces (workspace_id),
  mode text NOT NULL DEFAULT 'v1_plaintext'
    CHECK (mode IN ('v1_plaintext', 'v2_dark_read', 'v2_backfilling', 'v2_ciphertext_only')),
  enabled_families text[] NOT NULL DEFAULT ARRAY[]::text[]
    CHECK (enabled_families <@ ARRAY['signals', 'memories', 'todos', 'comments', 'files']::text[]),
  active_key_version bigint
    CHECK (active_key_version IS NULL OR active_key_version >= 1),
  backfill_cursor jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(backfill_cursor) = 'object' AND octet_length(backfill_cursor::text) <= 8192),
  cutover_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  CHECK ((mode = 'v2_ciphertext_only') = (cutover_at IS NOT NULL)),
  FOREIGN KEY (workspace_id, active_key_version)
    REFERENCES swarm.workspace_encryption_keys (workspace_id, key_version)
);

CREATE FUNCTION swarm.guard_workspace_encryption_state_write()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  required_families CONSTANT text[] := ARRAY['signals', 'memories', 'todos', 'comments', 'files']::text[];
  v_entering_cutover boolean := false;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.workspace_id IS DISTINCT FROM OLD.workspace_id THEN
      RAISE EXCEPTION 'workspace_id is immutable' USING ERRCODE = '22023';
    END IF;
    IF OLD.mode = 'v2_ciphertext_only' AND NEW.mode IS DISTINCT FROM 'v2_ciphertext_only' THEN
      RAISE EXCEPTION 'cannot restore plaintext writes after v2 ciphertext cutover'
        USING ERRCODE = '22023';
    END IF;
    IF OLD.mode = 'v2_ciphertext_only' AND NOT (NEW.enabled_families @> required_families) THEN
      RAISE EXCEPTION 'cannot disable required content families after v2 ciphertext cutover'
        USING ERRCODE = '22023';
    END IF;
    IF OLD.active_key_version IS NOT NULL
       AND NEW.active_key_version IS NOT NULL
       AND NEW.active_key_version < OLD.active_key_version THEN
      RAISE EXCEPTION 'active_key_version must not decrease' USING ERRCODE = '22023';
    END IF;
    v_entering_cutover := (OLD.mode IS DISTINCT FROM 'v2_ciphertext_only' AND NEW.mode = 'v2_ciphertext_only');
  ELSE
    v_entering_cutover := (NEW.mode = 'v2_ciphertext_only');
  END IF;

  -- Refuse v2_ciphertext_only cutover until an active DEK exists, ALL supported
  -- content families are enabled, all concurrent workspace writers have drained under
  -- the common workspace lock, and ZERO legacy v1 rows, unencrypted objects, or
  -- pending uploads remain.
  IF NEW.mode = 'v2_ciphertext_only' THEN
    IF NEW.active_key_version IS NULL THEN
      RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only without active_key_version'
        USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
      SELECT 1
      FROM swarm.workspace_encryption_keys AS k
      WHERE k.workspace_id = NEW.workspace_id
        AND k.key_version = NEW.active_key_version
        AND k.status = 'active'
    ) THEN
      RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only without an active wrapped workspace DEK'
        USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.enabled_families @> required_families) THEN
      RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only until all supported content families are enabled'
        USING ERRCODE = '22023';
    END IF;

    IF v_entering_cutover THEN
      IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'workspace encryption cutover requires READ COMMITTED isolation'
          USING ERRCODE = '22023';
      END IF;

      -- Exclusive workspace-scoped lock shared with enforce_workspace_ciphertext_only_floor():
      -- waits for any in-flight writers admitted under the old mode to commit/rollback,
      -- and blocks any new writers until this cutover transaction commits/rolls back.
      PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('commonswarm-cloud-enc-v2:' || NEW.workspace_id::text, 0)
      );

      IF EXISTS (
        SELECT 1
        FROM swarm.signals AS s
        WHERE s.workspace_id = NEW.workspace_id
          AND (
            s.content_encryption_version <> 2
            OR s.body IS DISTINCT FROM '[encrypted:v2]'
            OR s.about IS NOT NULL
            OR s.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.signals'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.memories AS m
        WHERE m.workspace_id = NEW.workspace_id
          AND (
            m.content_encryption_version <> 2
            OR m.statement IS DISTINCT FROM '[encrypted:v2]'
            OR m.evidence IS DISTINCT FROM '[]'::jsonb
            OR m.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.memories'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.memory_versions AS mv
        WHERE mv.workspace_id = NEW.workspace_id
          AND (
            mv.content_encryption_version <> 2
            OR mv.statement IS DISTINCT FROM '[encrypted:v2]'
            OR mv.evidence IS DISTINCT FROM '[]'::jsonb
            OR mv.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.memory_versions'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.household_todos AS t
        WHERE t.workspace_id = NEW.workspace_id
          AND (
            t.content_encryption_version <> 2
            OR t.title IS DISTINCT FROM '[encrypted:v2]'
            OR t.notes IS DISTINCT FROM ''
            OR t.gate_note IS NOT NULL
            OR t.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.household_todos'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.household_comments AS c
        WHERE c.workspace_id = NEW.workspace_id
          AND (
            c.content_encryption_version <> 2
            OR c.body IS DISTINCT FROM '[encrypted:v2]'
            OR c.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.household_comments'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.files AS f
        WHERE f.workspace_id = NEW.workspace_id
          AND f.purged_at IS NULL
          AND (
            f.content_encryption_version <> 2
            OR f.name IS DISTINCT FROM ('enc-v2-' || f.file_id::text)
            OR f.content_ciphertext_v2 IS NULL
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unredacted rows remain in swarm.files'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.file_versions AS fv
        WHERE fv.workspace_id = NEW.workspace_id
          AND fv.state = 'pending'
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: pending file uploads remain in swarm.file_versions'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.file_versions AS fv
        WHERE fv.workspace_id = NEW.workspace_id
          AND fv.state IN ('live', 'retired')
          AND (
            fv.content_encryption_version <> 2
            OR fv.content_manifest_v2 IS NULL
            OR fv.content_manifest_v2->>'v' IS DISTINCT FROM '2'
            OR NOT (fv.content_manifest_v2 ? 'wrapped_file_dek')
            OR NOT (fv.content_manifest_v2 ? 'manifest_mac_sha384')
            OR NOT (fv.content_manifest_v2 ? 'chunk_count')
            OR (fv.content_manifest_v2->>'state') = 'pending_upload'
          )
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: legacy v1 or unauthenticated file objects remain in swarm.file_versions'
          USING ERRCODE = '22023';
      END IF;

      IF EXISTS (
        SELECT 1
        FROM swarm.staged_attachments AS sa
        WHERE sa.workspace_id = NEW.workspace_id
          AND sa.state = 'pending'
      ) THEN
        RAISE EXCEPTION 'cannot cut over to v2_ciphertext_only: pending staged uploads remain in swarm.staged_attachments'
          USING ERRCODE = '22023';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_workspace_encryption_state_write() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_workspace_encryption_state_write()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER workspace_encryption_state_write_guard
  BEFORE INSERT OR UPDATE ON swarm.workspace_encryption_state
  FOR EACH ROW EXECUTE FUNCTION swarm.guard_workspace_encryption_state_write();

ALTER TABLE swarm.workspace_encryption_state OWNER TO swarm_admin;
ALTER TABLE swarm.workspace_encryption_state ENABLE ROW LEVEL SECURITY;

CREATE POLICY workspace_encryption_state_command_all ON swarm.workspace_encryption_state
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.workspace_encryption_state
  FROM PUBLIC, anon, authenticated, swarm_read;
GRANT SELECT, INSERT, UPDATE ON TABLE swarm.workspace_encryption_state TO swarm_command;

-- 3. Transactional workspace ciphertext-only floor trigger enforced on every covered table
--    even when Edge feature flags roll back, synchronized with cutover transitions via the
--    common workspace-scoped advisory lock (`pg_advisory_xact_lock_shared` vs exclusive
--    `pg_advisory_xact_lock` in `guard_workspace_encryption_state_write`).
CREATE FUNCTION swarm.enforce_workspace_ciphertext_only_floor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_mode text;
  v_row jsonb;
  v_manifest jsonb;
BEGIN
  -- Serialize against concurrent cutover transitions for this workspace:
  -- concurrent normal writers share this lock with zero mutual contention, while a
  -- cutover transaction acquires the exclusive lock so no writer admitted under the
  -- old mode can commit plaintext after cutover, and no cutover can commit while an
  -- unmigrated writer is still in flight.
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(
    pg_catalog.hashtextextended('commonswarm-cloud-enc-v2:' || NEW.workspace_id::text, 0)
  );

  IF pg_catalog.current_setting('transaction_isolation') = 'read committed' THEN
    SELECT s.mode INTO v_mode
    FROM swarm.workspace_encryption_state AS s
    WHERE s.workspace_id = NEW.workspace_id;
  ELSE
    -- Under REPEATABLE READ or SERIALIZABLE, FOR SHARE NOWAIT detects concurrent
    -- cutover updates (SQLSTATE 40001 / 55P03) without risking a row-lock deadlock.
    SELECT s.mode INTO v_mode
    FROM swarm.workspace_encryption_state AS s
    WHERE s.workspace_id = NEW.workspace_id
    FOR SHARE NOWAIT;
  END IF;

  IF v_mode IS DISTINCT FROM 'v2_ciphertext_only' THEN
    RETURN NEW;
  END IF;

  IF TG_TABLE_NAME = 'staged_attachments' THEN
    RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; plaintext staged attachment uploads are forbidden'
      USING ERRCODE = '22023';
  END IF;

  v_row := pg_catalog.to_jsonb(NEW);
  IF (v_row->>'content_encryption_version')::int IS DISTINCT FROM 2 THEN
    RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; plaintext writes are forbidden on %',
      TG_TABLE_NAME USING ERRCODE = '22023';
  END IF;

  IF TG_TABLE_NAME = 'signals' THEN
    IF v_row->>'body' IS DISTINCT FROM '[encrypted:v2]'
       OR v_row->>'about' IS NOT NULL
       OR v_row->'content_ciphertext_v2' IS NULL
       OR pg_catalog.jsonb_typeof(v_row->'content_ciphertext_v2') <> 'object' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; unredacted signal write refused'
        USING ERRCODE = '22023';
    END IF;
  ELSIF TG_TABLE_NAME IN ('memories', 'memory_versions') THEN
    IF v_row->>'statement' IS DISTINCT FROM '[encrypted:v2]'
       OR v_row->'evidence' IS DISTINCT FROM '[]'::jsonb
       OR v_row->'content_ciphertext_v2' IS NULL
       OR pg_catalog.jsonb_typeof(v_row->'content_ciphertext_v2') <> 'object' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; unredacted memory write refused'
        USING ERRCODE = '22023';
    END IF;
  ELSIF TG_TABLE_NAME = 'household_todos' THEN
    IF v_row->>'title' IS DISTINCT FROM '[encrypted:v2]'
       OR v_row->>'notes' IS DISTINCT FROM ''
       OR v_row->>'gate_note' IS NOT NULL
       OR v_row->'content_ciphertext_v2' IS NULL
       OR pg_catalog.jsonb_typeof(v_row->'content_ciphertext_v2') <> 'object' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; unredacted todo write refused'
        USING ERRCODE = '22023';
    END IF;
  ELSIF TG_TABLE_NAME = 'household_comments' THEN
    IF v_row->>'body' IS DISTINCT FROM '[encrypted:v2]'
       OR v_row->'content_ciphertext_v2' IS NULL
       OR pg_catalog.jsonb_typeof(v_row->'content_ciphertext_v2') <> 'object' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; unredacted comment write refused'
        USING ERRCODE = '22023';
    END IF;
  ELSIF TG_TABLE_NAME = 'files' THEN
    IF v_row->>'name' IS DISTINCT FROM ('enc-v2-' || (v_row->>'file_id'))
       OR v_row->'content_ciphertext_v2' IS NULL
       OR pg_catalog.jsonb_typeof(v_row->'content_ciphertext_v2') <> 'object' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; unredacted filename write refused'
        USING ERRCODE = '22023';
    END IF;
  ELSIF TG_TABLE_NAME = 'file_versions' THEN
    v_manifest := v_row->'content_manifest_v2';
    IF v_manifest IS NULL
       OR pg_catalog.jsonb_typeof(v_manifest) <> 'object'
       OR v_manifest->>'v' IS DISTINCT FROM '2' THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; file_versions requires v2 content_manifest_v2'
        USING ERRCODE = '22023';
    END IF;
    IF v_row->>'state' IN ('live', 'retired') THEN
      IF NOT (v_manifest ? 'wrapped_file_dek')
         OR NOT (v_manifest ? 'manifest_mac_sha384')
         OR NOT (v_manifest ? 'chunk_count')
         OR (v_manifest->>'state') = 'pending_upload' THEN
        RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; live file_versions requires authenticated v2 manifest'
          USING ERRCODE = '22023';
      END IF;
    ELSIF NOT (
      (v_manifest->>'state') = 'pending_upload'
      OR (
        (v_manifest ? 'wrapped_file_dek')
        AND (v_manifest ? 'manifest_mac_sha384')
        AND (v_manifest ? 'chunk_count')
      )
    ) THEN
      RAISE EXCEPTION 'workspace is in v2_ciphertext_only mode; pending file_versions requires v2 pending_upload or authenticated manifest'
        USING ERRCODE = '22023';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.enforce_workspace_ciphertext_only_floor() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.enforce_workspace_ciphertext_only_floor()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 4. Narrow membership-gated SECURITY DEFINER RPCs for Edge `read` (`swarm_read` ONLY).
--    Returns ONLY wrapped DEK ciphertext or authorized v2 envelopes after verifying live
--    human membership and (when present) live agent workspace binding. Never granted to
--    PUBLIC, anon, or authenticated.
CREATE FUNCTION swarm_read.workspace_wrapped_dek(
  p_workspace_id uuid,
  p_key_version bigint
)
RETURNS TABLE (
  workspace_id uuid,
  key_version bigint,
  kek_id text,
  wrap_alg text,
  wrap_nonce text,
  wrapped_dek text,
  status text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
  caller uuid;
  caller_agent uuid;
BEGIN
  IF p_workspace_id IS NULL OR p_key_version IS NULL OR p_key_version < 1 THEN
    RETURN;
  END IF;
  IF claims IS NULL OR claims->>'role' IS DISTINCT FROM 'authenticated'
     OR coalesce(claims->>'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN;
  END IF;
  caller := (claims->>'sub')::uuid;
  IF NOT swarm.is_member(p_workspace_id, caller) THEN
    RETURN;
  END IF;
  IF claims ? 'agent_principal_id' THEN
    IF coalesce(claims->>'agent_principal_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RETURN;
    END IF;
    caller_agent := (claims->>'agent_principal_id')::uuid;
    IF NOT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS p
      JOIN swarm.agent_workspace_memberships AS am USING (principal_id, owner_user_id)
      WHERE am.workspace_id = p_workspace_id
        AND p.principal_id = caller_agent
        AND p.owner_user_id = caller
        AND p.revoked_at IS NULL
        AND am.revoked_at IS NULL
    ) THEN
      RETURN;
    END IF;
  END IF;

  RETURN QUERY
  SELECT
    k.workspace_id,
    k.key_version,
    k.kek_id,
    k.wrap_alg,
    k.wrap_nonce,
    k.wrapped_dek,
    k.status
  FROM swarm.workspace_encryption_keys AS k
  WHERE k.workspace_id = p_workspace_id
    AND k.key_version = p_key_version;
END;
$$;

ALTER FUNCTION swarm_read.workspace_wrapped_dek(uuid, bigint) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.workspace_wrapped_dek(uuid, bigint)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm_read.workspace_wrapped_dek(uuid, bigint) TO swarm_read;

CREATE FUNCTION swarm_read.workspace_encryption_v2_envelopes(
  p_workspace_id uuid,
  p_table text,
  p_record_ids uuid[]
)
RETURNS TABLE (
  record_id uuid,
  content_encryption_version smallint,
  content_data_revision bigint,
  content_ciphertext_v2 jsonb,
  content_manifest_v2 jsonb,
  derived_ciphertext_v2 jsonb
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  claims jsonb := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
  caller uuid;
  caller_agent uuid;
BEGIN
  IF p_workspace_id IS NULL OR p_record_ids IS NULL OR coalesce(array_length(p_record_ids, 1), 0) = 0 THEN
    RETURN;
  END IF;
  IF array_length(p_record_ids, 1) > 200 THEN
    RETURN;
  END IF;
  IF claims IS NULL OR claims->>'role' IS DISTINCT FROM 'authenticated'
     OR coalesce(claims->>'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN;
  END IF;
  caller := (claims->>'sub')::uuid;
  IF NOT swarm.is_member(p_workspace_id, caller) THEN
    RETURN;
  END IF;
  IF claims ? 'agent_principal_id' THEN
    IF coalesce(claims->>'agent_principal_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RETURN;
    END IF;
    caller_agent := (claims->>'agent_principal_id')::uuid;
    IF NOT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS p
      JOIN swarm.agent_workspace_memberships AS am USING (principal_id, owner_user_id)
      WHERE am.workspace_id = p_workspace_id
        AND p.principal_id = caller_agent
        AND p.owner_user_id = caller
        AND p.revoked_at IS NULL
        AND am.revoked_at IS NULL
    ) THEN
      RETURN;
    END IF;
  END IF;

  IF p_table = 'swarm.signals' THEN
    RETURN QUERY
    SELECT s.id, s.content_encryption_version, s.content_data_revision, s.content_ciphertext_v2, NULL::jsonb, NULL::jsonb
    FROM swarm.signals AS s
    WHERE s.workspace_id = p_workspace_id AND s.id = ANY(p_record_ids) AND s.content_encryption_version = 2;
  ELSIF p_table = 'swarm.memories' THEN
    RETURN QUERY
    SELECT m.memory_id, m.content_encryption_version, m.content_data_revision, m.content_ciphertext_v2, NULL::jsonb, NULL::jsonb
    FROM swarm.memories AS m
    WHERE m.workspace_id = p_workspace_id AND m.memory_id = ANY(p_record_ids) AND m.content_encryption_version = 2;
  ELSIF p_table = 'swarm.household_todos' THEN
    RETURN QUERY
    SELECT t.todo_id, t.content_encryption_version, t.content_data_revision, t.content_ciphertext_v2, NULL::jsonb, NULL::jsonb
    FROM swarm.household_todos AS t
    WHERE t.workspace_id = p_workspace_id AND t.todo_id = ANY(p_record_ids) AND t.content_encryption_version = 2;
  ELSIF p_table = 'swarm.household_comments' THEN
    RETURN QUERY
    SELECT c.comment_id, c.content_encryption_version, c.content_data_revision, c.content_ciphertext_v2, NULL::jsonb, NULL::jsonb
    FROM swarm.household_comments AS c
    WHERE c.workspace_id = p_workspace_id AND c.comment_id = ANY(p_record_ids) AND c.content_encryption_version = 2;
  ELSIF p_table = 'swarm.files' THEN
    RETURN QUERY
    SELECT f.file_id, f.content_encryption_version, f.content_data_revision, f.content_ciphertext_v2, NULL::jsonb, NULL::jsonb
    FROM swarm.files AS f
    WHERE f.workspace_id = p_workspace_id AND f.file_id = ANY(p_record_ids) AND f.content_encryption_version = 2;
  ELSIF p_table = 'swarm.file_versions' THEN
    RETURN QUERY
    SELECT fv.version_id, fv.content_encryption_version, fv.content_data_revision, NULL::jsonb, fv.content_manifest_v2, fv.derived_ciphertext_v2
    FROM swarm.file_versions AS fv
    WHERE fv.workspace_id = p_workspace_id AND fv.version_id = ANY(p_record_ids) AND fv.content_encryption_version = 2;
  END IF;
END;
$$;

ALTER FUNCTION swarm_read.workspace_encryption_v2_envelopes(uuid, text, uuid[]) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.workspace_encryption_v2_envelopes(uuid, text, uuid[])
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION swarm_read.workspace_encryption_v2_envelopes(uuid, text, uuid[]) TO swarm_read;

-- 5. Additive dark ciphertext envelope/version/revision columns across covered content tables.

-- 5a. Message bodies (`swarm.signals`).
ALTER TABLE swarm.signals
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 65536
      )
    ),
  ADD CONSTRAINT signals_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE INDEX signals_v1_backfill_scan
  ON swarm.signals (workspace_id, id)
  WHERE content_encryption_version = 1;

CREATE TRIGGER signals_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.signals
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

CREATE FUNCTION swarm.guard_signals_append_only_or_v2_encrypt()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'swarm.signals is append-only; DELETE is forbidden' USING ERRCODE = '22023';
  END IF;
  IF (pg_catalog.to_jsonb(NEW) - ARRAY['content_encryption_version', 'content_data_revision', 'content_ciphertext_v2', 'body', 'about'])
     IS DISTINCT FROM
     (pg_catalog.to_jsonb(OLD) - ARRAY['content_encryption_version', 'content_data_revision', 'content_ciphertext_v2', 'body', 'about']) THEN
    RAISE EXCEPTION 'swarm.signals immutable fields cannot be modified' USING ERRCODE = '22023';
  END IF;
  IF NEW.content_encryption_version <> 2 OR NEW.content_ciphertext_v2 IS NULL THEN
    RAISE EXCEPTION 'swarm.signals only permits monotonic v2 encryption transitions' USING ERRCODE = '22023';
  END IF;
  IF NEW.content_data_revision <> OLD.content_data_revision + 1 THEN
    RAISE EXCEPTION 'swarm.signals v2 encryption requires monotonic content_data_revision + 1' USING ERRCODE = '22023';
  END IF;
  IF OLD.body = '[encrypted:v2]' AND NEW.body IS DISTINCT FROM '[encrypted:v2]' THEN
    RAISE EXCEPTION 'cannot restore plaintext body after v2 purge' USING ERRCODE = '22023';
  END IF;
  IF NEW.body IS DISTINCT FROM OLD.body AND NEW.body <> '[encrypted:v2]' THEN
    RAISE EXCEPTION 'swarm.signals body may only transition to redacted v2 sentinel' USING ERRCODE = '22023';
  END IF;
  IF NEW.about IS DISTINCT FROM OLD.about AND NEW.about IS NOT NULL THEN
    RAISE EXCEPTION 'swarm.signals about may only be nulled during v2 purge' USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_signals_append_only_or_v2_encrypt() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_signals_append_only_or_v2_encrypt()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

DROP TRIGGER signals_append_only ON swarm.signals;
CREATE TRIGGER signals_append_only
  BEFORE UPDATE OR DELETE ON swarm.signals
  FOR EACH ROW EXECUTE FUNCTION swarm.guard_signals_append_only_or_v2_encrypt();

-- 5b. Brain documents / memories (`swarm.memories` and `swarm.memory_versions`).
ALTER TABLE swarm.memories
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 65536
      )
    ),
  ADD CONSTRAINT memories_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE INDEX memories_v1_backfill_scan
  ON swarm.memories (workspace_id, memory_id)
  WHERE content_encryption_version = 1;

CREATE TRIGGER memories_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.memories
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

ALTER TABLE swarm.memory_versions
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 65536
      )
    ),
  ADD CONSTRAINT memory_versions_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE TRIGGER memory_versions_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.memory_versions
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

-- 5c. To-Dos (`swarm.household_todos`) and comments (`swarm.household_comments`).
ALTER TABLE swarm.household_todos
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 65536
      )
    ),
  ADD CONSTRAINT household_todos_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE INDEX household_todos_v1_backfill_scan
  ON swarm.household_todos (workspace_id, todo_id)
  WHERE content_encryption_version = 1;

CREATE TRIGGER household_todos_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.household_todos
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

ALTER TABLE swarm.household_comments
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 65536
      )
    ),
  ADD CONSTRAINT household_comments_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE TRIGGER household_comments_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.household_comments
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

CREATE FUNCTION swarm.guard_household_comments_append_only_or_v2_encrypt()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'swarm.household_comments is append-only; DELETE is forbidden' USING ERRCODE = '22023';
  END IF;
  IF (pg_catalog.to_jsonb(NEW) - ARRAY['content_encryption_version', 'content_data_revision', 'content_ciphertext_v2', 'body'])
     IS DISTINCT FROM
     (pg_catalog.to_jsonb(OLD) - ARRAY['content_encryption_version', 'content_data_revision', 'content_ciphertext_v2', 'body']) THEN
    RAISE EXCEPTION 'swarm.household_comments immutable fields cannot be modified' USING ERRCODE = '22023';
  END IF;
  IF NEW.content_encryption_version <> 2 OR NEW.content_ciphertext_v2 IS NULL THEN
    RAISE EXCEPTION 'swarm.household_comments only permits monotonic v2 encryption transitions' USING ERRCODE = '22023';
  END IF;
  IF NEW.content_data_revision <> OLD.content_data_revision + 1 THEN
    RAISE EXCEPTION 'swarm.household_comments v2 encryption requires monotonic content_data_revision + 1' USING ERRCODE = '22023';
  END IF;
  IF OLD.body = '[encrypted:v2]' AND NEW.body IS DISTINCT FROM '[encrypted:v2]' THEN
    RAISE EXCEPTION 'cannot restore plaintext comment body after v2 purge' USING ERRCODE = '22023';
  END IF;
  IF NEW.body IS DISTINCT FROM OLD.body AND NEW.body <> '[encrypted:v2]' THEN
    RAISE EXCEPTION 'swarm.household_comments body may only transition to redacted v2 sentinel' USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_household_comments_append_only_or_v2_encrypt() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_household_comments_append_only_or_v2_encrypt()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

DROP TRIGGER household_comments_append_only ON swarm.household_comments;
CREATE TRIGGER household_comments_append_only
  BEFORE UPDATE OR DELETE ON swarm.household_comments
  FOR EACH ROW EXECUTE FUNCTION swarm.guard_household_comments_append_only_or_v2_encrypt();

-- 5d. File names, per-object encrypted chunk manifests, and derivative previews / extracted text.
ALTER TABLE swarm.files
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_ciphertext_v2 jsonb
    CHECK (
      content_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(content_ciphertext_v2) = 'object'
        AND octet_length(content_ciphertext_v2::text) <= 16384
      )
    ),
  -- Optional per-workspace HMAC-SHA-384 blind index for exact filename lookup (equality/frequency leakage disclosed).
  ADD COLUMN name_blind_index_v2 text
    CHECK (name_blind_index_v2 IS NULL OR name_blind_index_v2 ~ '^[0-9a-f]{96}$'),
  ADD CONSTRAINT files_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_ciphertext_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_ciphertext_v2 IS NOT NULL)
  );

CREATE INDEX files_v1_backfill_scan
  ON swarm.files (workspace_id, file_id)
  WHERE content_encryption_version = 1;

CREATE INDEX files_workspace_name_blind_index_v2
  ON swarm.files (workspace_id, name_blind_index_v2)
  WHERE name_blind_index_v2 IS NOT NULL AND purged_at IS NULL;

CREATE TRIGGER files_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.files
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

ALTER TABLE swarm.file_versions
  ADD COLUMN content_encryption_version smallint NOT NULL DEFAULT 1
    CHECK (content_encryption_version IN (1, 2)),
  ADD COLUMN content_data_revision bigint NOT NULL DEFAULT 0
    CHECK (content_data_revision >= 0),
  ADD COLUMN content_manifest_v2 jsonb
    CHECK (
      content_manifest_v2 IS NULL
      OR (
        jsonb_typeof(content_manifest_v2) = 'object'
        AND octet_length(content_manifest_v2::text) <= 262144
      )
    ),
  ADD COLUMN derived_ciphertext_v2 jsonb
    CHECK (
      derived_ciphertext_v2 IS NULL
      OR (
        jsonb_typeof(derived_ciphertext_v2) = 'object'
        AND octet_length(derived_ciphertext_v2::text) <= 262144
      )
    ),
  ADD CONSTRAINT file_versions_content_encryption_v2_consistent CHECK (
    (content_encryption_version = 1 AND content_manifest_v2 IS NULL)
    OR (content_encryption_version = 2 AND content_manifest_v2 IS NOT NULL)
  ),
  ADD CONSTRAINT file_versions_v2_live_manifest_authenticated CHECK (
    content_encryption_version = 1
    OR state NOT IN ('live', 'retired')
    OR (
      content_manifest_v2 IS NOT NULL
      AND content_manifest_v2->>'v' = '2'
      AND (content_manifest_v2 ? 'wrapped_file_dek')
      AND (content_manifest_v2 ? 'manifest_mac_sha384')
      AND (content_manifest_v2 ? 'chunk_count')
      AND (content_manifest_v2->>'state') IS DISTINCT FROM 'pending_upload'
    )
  );

CREATE INDEX file_versions_v1_backfill_scan
  ON swarm.file_versions (workspace_id, version_id)
  WHERE content_encryption_version = 1 AND state = 'live';

CREATE TRIGGER file_versions_ciphertext_only_floor
  BEFORE INSERT OR UPDATE ON swarm.file_versions
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();

CREATE TRIGGER staged_attachments_ciphertext_only_floor
  BEFORE INSERT ON swarm.staged_attachments
  FOR EACH ROW EXECUTE FUNCTION swarm.enforce_workspace_ciphertext_only_floor();
