-- Option 2 (PR-Opt2-B): Seat host/project placement + deterministic inbox wake pointer.
--
-- Relaxes `swarm.agent_thread_bindings` from a rigid 1:1 (seat, workspace) lock to
-- host/project placement rows with an optional deterministic inbox wake pointer:
--   1. `wake_thread_mode` (`'inbox'` default | `'new_thread'`):
--        - `'inbox'`: `engine_thread_id` & `engine_thread_id_sha256` are required
--          and `inbox_thread_id` mirrors `engine_thread_id` as a stored generated
--          column. Two live bindings on the same host device still cannot claim the
--          same `engine_thread_id`.
--        - `'new_thread'`: `engine_thread_id`, `engine_thread_id_sha256`, and
--          `inbox_thread_id` are NULL; wakes spawn a fresh thread on the target
--          host/project and live owner control connects over the device-scoped
--          Owner lane (`binding_id = '-'`, `binding_epoch = 0`).
--   2. Replaces `agent_thread_bindings_live_seat (principal_id, primary_workspace_id)`
--      with `agent_thread_bindings_live_placement (principal_id, primary_workspace_id,
--      device_id, engine_env_id, engine_project_id)` so a seat can hold placements
--      across multiple hosts/projects while remaining unique per host/project placement.
--   3. Preserves all owner-only isolation, least-privilege grants, trigger invariants,
--      and backward-compatible JSON fields on `swarm_read.my_agent_thread_bindings()`
--      and `swarm_read.relay_host_producer_context()`.

ALTER TABLE swarm.agent_thread_bindings
  ADD COLUMN wake_thread_mode text NOT NULL DEFAULT 'inbox'
    CHECK (wake_thread_mode IN ('inbox', 'new_thread')),
  ALTER COLUMN engine_thread_id DROP NOT NULL,
  ALTER COLUMN engine_thread_id_sha256 DROP NOT NULL,
  ADD CONSTRAINT agent_thread_bindings_wake_thread_shape CHECK (
    (
      wake_thread_mode = 'inbox'
      AND engine_thread_id IS NOT NULL
      AND engine_thread_id_sha256 IS NOT NULL
    )
    OR (
      wake_thread_mode = 'new_thread'
      AND engine_thread_id IS NULL
      AND engine_thread_id_sha256 IS NULL
    )
  ),
  ADD COLUMN inbox_thread_id text GENERATED ALWAYS AS (
    CASE
      WHEN wake_thread_mode = 'inbox' THEN engine_thread_id
      ELSE NULL
    END
  ) STORED;

COMMENT ON TABLE swarm.agent_thread_bindings IS
  'Owner-only host/project placement and optional deterministic inbox wake pointer for active local agent seats. Never directly readable by teammates.';
COMMENT ON COLUMN swarm.agent_thread_bindings.wake_thread_mode IS
  'Deterministic wake target mode: ''inbox'' routes wakes to inbox_thread_id (engine_thread_id); ''new_thread'' spawns a fresh thread on the host project.';
COMMENT ON COLUMN swarm.agent_thread_bindings.inbox_thread_id IS
  'Read-only stored alias of engine_thread_id when wake_thread_mode = ''inbox'', NULL when wake_thread_mode = ''new_thread''.';

GRANT UPDATE (wake_thread_mode) ON TABLE swarm.agent_thread_bindings TO swarm_command;

DROP INDEX swarm.agent_thread_bindings_live_seat;

CREATE UNIQUE INDEX agent_thread_bindings_live_placement
  ON swarm.agent_thread_bindings (
    principal_id,
    primary_workspace_id,
    device_id,
    engine_env_id,
    engine_project_id
  )
  WHERE revoked_at IS NULL;

DROP INDEX swarm.agent_thread_bindings_live_thread;

CREATE UNIQUE INDEX agent_thread_bindings_live_thread
  ON swarm.agent_thread_bindings (device_id, engine_thread_id)
  WHERE revoked_at IS NULL AND engine_thread_id IS NOT NULL;

CREATE OR REPLACE FUNCTION swarm.guard_agent_thread_bindings()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_expected_sha256 text;
  v_device_ok boolean;
  v_principal_ok boolean;
  v_seat_membership_ok boolean;
  v_owner_membership_ok boolean;
BEGIN
  IF NEW.wake_thread_mode NOT IN ('inbox', 'new_thread') THEN
    RAISE EXCEPTION 'wake_thread_mode must be inbox or new_thread' USING ERRCODE = '22023';
  END IF;

  IF NEW.wake_thread_mode = 'new_thread' THEN
    IF NEW.engine_thread_id IS NOT NULL OR NEW.engine_thread_id_sha256 IS NOT NULL THEN
      RAISE EXCEPTION 'wake_thread_mode new_thread requires null engine_thread_id and engine_thread_id_sha256'
        USING ERRCODE = '22023';
    END IF;
  ELSE
    IF NEW.engine_thread_id IS NULL THEN
      RAISE EXCEPTION 'wake_thread_mode inbox requires non-null engine_thread_id'
        USING ERRCODE = '22023';
    END IF;
    v_expected_sha256 := pg_catalog.encode(
      pg_catalog.sha256(pg_catalog.convert_to(NEW.engine_env_id || ':' || NEW.engine_thread_id, 'UTF8')),
      'hex'
    );
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.wake_thread_mode = 'inbox' THEN
      IF NEW.engine_thread_id_sha256 IS NULL THEN
        NEW.engine_thread_id_sha256 := v_expected_sha256;
      ELSIF NEW.engine_thread_id_sha256 <> v_expected_sha256 THEN
        RAISE EXCEPTION 'engine_thread_id_sha256 does not match sha256(engine_env_id:engine_thread_id)'
          USING ERRCODE = '22023';
      END IF;
    END IF;
  ELSE
    IF NEW.binding_id IS DISTINCT FROM OLD.binding_id
       OR NEW.principal_id IS DISTINCT FROM OLD.principal_id
       OR NEW.primary_workspace_id IS DISTINCT FROM OLD.primary_workspace_id
       OR NEW.owner_user_id IS DISTINCT FROM OLD.owner_user_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'agent thread binding identity fields are immutable' USING ERRCODE = '22023';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'revoked agent thread binding is immutable' USING ERRCODE = '22023';
    END IF;
    IF NEW.binding_epoch < OLD.binding_epoch THEN
      RAISE EXCEPTION 'binding_epoch must not decrease' USING ERRCODE = '22023';
    END IF;

    IF NEW.wake_thread_mode = 'inbox' THEN
      IF NEW.engine_env_id IS DISTINCT FROM OLD.engine_env_id
         OR NEW.engine_thread_id IS DISTINCT FROM OLD.engine_thread_id
         OR NEW.wake_thread_mode IS DISTINCT FROM OLD.wake_thread_mode THEN
        IF NEW.engine_thread_id_sha256 IS NULL
           OR NEW.engine_thread_id_sha256 = OLD.engine_thread_id_sha256 THEN
          NEW.engine_thread_id_sha256 := v_expected_sha256;
        ELSIF NEW.engine_thread_id_sha256 <> v_expected_sha256 THEN
          RAISE EXCEPTION 'engine_thread_id_sha256 does not match sha256(engine_env_id:engine_thread_id)'
            USING ERRCODE = '22023';
        END IF;
      ELSIF NEW.engine_thread_id_sha256 IS DISTINCT FROM v_expected_sha256 THEN
        RAISE EXCEPTION 'engine_thread_id_sha256 does not match sha256(engine_env_id:engine_thread_id)'
          USING ERRCODE = '22023';
      END IF;
    END IF;

    IF (
         NEW.device_id IS DISTINCT FROM OLD.device_id
         OR NEW.device_generation IS DISTINCT FROM OLD.device_generation
         OR NEW.engine_env_id IS DISTINCT FROM OLD.engine_env_id
         OR NEW.engine_project_id IS DISTINCT FROM OLD.engine_project_id
         OR NEW.engine_thread_id IS DISTINCT FROM OLD.engine_thread_id
         OR NEW.wake_thread_mode IS DISTINCT FROM OLD.wake_thread_mode
         OR NEW.inbound_policy IS DISTINCT FROM OLD.inbound_policy
         OR NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
       )
       AND NEW.binding_epoch = OLD.binding_epoch THEN
      NEW.binding_epoch := OLD.binding_epoch + 1;
    END IF;

    NEW.updated_at := statement_timestamp();
  END IF;

  -- Enforce live referential/ownership invariants whenever the resulting row is active.
  IF NEW.revoked_at IS NULL THEN
    SELECT EXISTS (
      SELECT 1
      FROM swarm.devices AS d
      WHERE d.device_id = NEW.device_id
        AND d.user_id = NEW.owner_user_id
        AND d.device_kind = 'host'
        AND d.revoked_at IS NULL
        AND d.device_generation = NEW.device_generation
    ) INTO v_device_ok;

    IF NOT v_device_ok THEN
      RAISE EXCEPTION 'binding requires an active host device at matching device_generation'
        USING ERRCODE = '23514';
    END IF;

    SELECT EXISTS (
      SELECT 1
      FROM swarm.agent_principals AS p
      WHERE p.principal_id = NEW.principal_id
        AND p.owner_user_id = NEW.owner_user_id
        AND p.transport = 'local'
        AND p.revoked_at IS NULL
    ) INTO v_principal_ok;

    IF NOT v_principal_ok THEN
      RAISE EXCEPTION 'binding requires an active local agent principal owned by owner_user_id'
        USING ERRCODE = '23514';
    END IF;

    SELECT EXISTS (
      SELECT 1
      FROM swarm.agent_workspace_memberships AS awm
      WHERE awm.principal_id = NEW.principal_id
        AND awm.workspace_id = NEW.primary_workspace_id
        AND awm.owner_user_id = NEW.owner_user_id
        AND awm.revoked_at IS NULL
    ) INTO v_seat_membership_ok;

    IF NOT v_seat_membership_ok THEN
      RAISE EXCEPTION 'binding requires active agent workspace membership'
        USING ERRCODE = '23514';
    END IF;

    SELECT EXISTS (
      SELECT 1
      FROM swarm.memberships AS m
      JOIN swarm.workspaces AS w
        ON w.workspace_id = m.workspace_id
      WHERE m.workspace_id = NEW.primary_workspace_id
        AND m.user_id = NEW.owner_user_id
        AND m.revoked_at IS NULL
        AND w.archived_at IS NULL
    ) INTO v_owner_membership_ok;

    IF NOT v_owner_membership_ok THEN
      RAISE EXCEPTION 'binding requires active owner membership in an unarchived workspace'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_agent_thread_bindings() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_agent_thread_bindings()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE OR REPLACE FUNCTION swarm_read.relay_owner_ticket_context(
  p_binding_id uuid,
  p_device_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_claims jsonb := nullif(pg_catalog.current_setting('request.jwt.claims', true), '')::jsonb;
  v_caller uuid;
  v_row record;
  v_is_teammate boolean;
BEGIN
  IF v_claims IS NULL
     OR v_claims ->> 'role' IS DISTINCT FROM 'authenticated'
     OR v_claims ? 'agent_principal_id'
     OR coalesce(v_claims ->> 'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
     OR coalesce(v_claims ->> 'session_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  IF (p_binding_id IS NULL) = (p_device_id IS NULL) THEN
    RETURN NULL;
  END IF;

  v_caller := (v_claims ->> 'sub')::uuid;

  -- Serialize with `swarm.credential_change_revoke` and verify live `auth.sessions` + `auth.users`.
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(1668441444, pg_catalog.hashtext(v_caller::text));
  IF NOT swarm_session.current_human_session_live() THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  IF p_binding_id IS NOT NULL THEN
    SELECT
      b.binding_id,
      b.principal_id,
      b.primary_workspace_id,
      b.owner_user_id,
      b.device_id,
      b.device_generation AS binding_device_generation,
      b.binding_epoch,
      b.inbound_policy,
      b.wake_thread_mode,
      b.engine_thread_id_sha256,
      b.revoked_at AS binding_revoked_at,
      d.user_id AS device_owner_user_id,
      d.device_kind,
      d.device_generation AS current_device_generation,
      d.control_key_epoch,
      d.revoked_at AS device_revoked_at,
      p.owner_user_id AS principal_owner_user_id,
      p.transport AS principal_transport,
      p.revoked_at AS principal_revoked_at,
      awm.revoked_at AS seat_membership_revoked_at,
      awm.principal_id AS seat_membership_present,
      om.revoked_at AS owner_membership_revoked_at,
      om.user_id AS owner_membership_present,
      w.archived_at AS workspace_archived_at
    INTO v_row
    FROM swarm.agent_thread_bindings AS b
    JOIN swarm.devices AS d ON d.device_id = b.device_id
    JOIN swarm.agent_principals AS p ON p.principal_id = b.principal_id
    JOIN swarm.workspaces AS w ON w.workspace_id = b.primary_workspace_id
    LEFT JOIN swarm.agent_workspace_memberships AS awm
      ON awm.principal_id = b.principal_id
     AND awm.workspace_id = b.primary_workspace_id
     AND awm.owner_user_id = b.owner_user_id
    LEFT JOIN swarm.memberships AS om
      ON om.workspace_id = b.primary_workspace_id
     AND om.user_id = b.owner_user_id
    WHERE b.binding_id = p_binding_id;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_row.owner_user_id <> v_caller
       OR v_row.device_owner_user_id <> v_caller
       OR v_row.principal_owner_user_id <> v_caller THEN
      SELECT EXISTS (
        SELECT 1
        FROM swarm.memberships AS m
        WHERE m.workspace_id = v_row.primary_workspace_id
          AND m.user_id = v_caller
          AND m.revoked_at IS NULL
      ) AND v_row.workspace_archived_at IS NULL INTO v_is_teammate;

      IF v_is_teammate THEN
        RETURN jsonb_build_object('status', 'forbidden');
      END IF;
      RETURN jsonb_build_object('status', 'not_found');
    END IF;

    -- Binding-scoped owner viewer tickets require an active inbox-bound thread;
    -- wake_thread_mode = 'new_thread' placements use device-scoped owner tickets.
    IF v_row.binding_revoked_at IS NOT NULL
       OR v_row.wake_thread_mode <> 'inbox'
       OR v_row.engine_thread_id_sha256 IS NULL
       OR v_row.device_kind <> 'host'
       OR v_row.device_revoked_at IS NOT NULL
       OR v_row.current_device_generation <> v_row.binding_device_generation
       OR v_row.principal_transport <> 'local'
       OR v_row.principal_revoked_at IS NOT NULL
       OR v_row.seat_membership_present IS NULL
       OR v_row.seat_membership_revoked_at IS NOT NULL
       OR v_row.owner_membership_present IS NULL
       OR v_row.owner_membership_revoked_at IS NOT NULL
       OR v_row.workspace_archived_at IS NOT NULL
       OR EXISTS (
         SELECT 1
         FROM swarm.revocation_tombstones AS rt
         WHERE (rt.kind = 'device' AND rt.target_id = v_row.device_id)
            OR (rt.kind = 'agent_principal' AND rt.target_id = v_row.principal_id)
       ) THEN
      RETURN jsonb_build_object('status', 'forbidden');
    END IF;

    RETURN jsonb_build_object(
      'status', 'ok',
      'owner_user_id', v_row.owner_user_id,
      'device_id', v_row.device_id,
      'device_generation', v_row.current_device_generation,
      'binding_id', v_row.binding_id,
      'binding_epoch', v_row.binding_epoch,
      'control_key_epoch', v_row.control_key_epoch,
      'workspace_id', v_row.primary_workspace_id,
      'principal_id', v_row.principal_id,
      'inbound_policy', v_row.inbound_policy
    );
  END IF;

  -- Device-scoped owner viewer ticket (binding_id = '-', binding_epoch = 0).
  SELECT
    d.device_id,
    d.user_id,
    d.device_kind,
    d.device_generation,
    d.control_key_epoch,
    d.revoked_at
  INTO v_row
  FROM swarm.devices AS d
  WHERE d.device_id = p_device_id;

  IF NOT FOUND OR v_row.user_id <> v_caller THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  IF v_row.device_kind <> 'host'
     OR v_row.revoked_at IS NOT NULL
     OR EXISTS (
       SELECT 1
       FROM swarm.revocation_tombstones AS rt
       WHERE rt.kind = 'device'
         AND rt.target_id = v_row.device_id
     ) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'owner_user_id', v_row.user_id,
    'device_id', v_row.device_id,
    'device_generation', v_row.device_generation,
    'binding_id', '-',
    'binding_epoch', 0,
    'control_key_epoch', v_row.control_key_epoch
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_owner_ticket_context(uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_owner_ticket_context(uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_owner_ticket_context(uuid, uuid)
  TO swarm_read;

CREATE OR REPLACE FUNCTION swarm_read.relay_host_producer_context(
  p_device_id uuid,
  p_device_generation bigint
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_active_key_ids jsonb;
  v_bindings jsonb;
BEGIN
  IF p_device_id IS NULL OR p_device_generation IS NULL OR p_device_generation < 1 THEN
    RETURN NULL;
  END IF;

  SELECT
    d.device_id,
    d.user_id,
    d.device_generation,
    d.identity_pubkey_ed25519,
    d.control_key_epoch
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

  SELECT coalesce(
    jsonb_agg(k.key_id ORDER BY k.created_at, k.key_id),
    '[]'::jsonb
  )
  INTO v_active_key_ids
  FROM swarm.owner_control_keys AS k
  WHERE k.user_id = v_device.user_id
    AND k.revoked_at IS NULL;

  SELECT coalesce(
    jsonb_agg(
      jsonb_build_object(
        'binding_id', b.binding_id,
        'binding_epoch', b.binding_epoch,
        'workspace_id', b.primary_workspace_id,
        'principal_id', b.principal_id,
        'engine_thread_id_sha256', b.engine_thread_id_sha256
      )
      ORDER BY b.created_at, b.binding_id
    ),
    '[]'::jsonb
  )
  INTO v_bindings
  FROM swarm.agent_thread_bindings AS b
  JOIN swarm.agent_principals AS p
    ON p.principal_id = b.principal_id
   AND p.owner_user_id = v_device.user_id
  JOIN swarm.agent_workspace_memberships AS awm
    ON awm.principal_id = b.principal_id
   AND awm.workspace_id = b.primary_workspace_id
   AND awm.owner_user_id = v_device.user_id
  JOIN swarm.memberships AS om
    ON om.workspace_id = b.primary_workspace_id
   AND om.user_id = v_device.user_id
  JOIN swarm.workspaces AS w
    ON w.workspace_id = b.primary_workspace_id
  WHERE b.device_id = v_device.device_id
    AND b.owner_user_id = v_device.user_id
    AND b.device_generation = v_device.device_generation
    AND b.revoked_at IS NULL
    AND b.wake_thread_mode = 'inbox'
    AND b.engine_thread_id_sha256 IS NOT NULL
    AND p.transport = 'local'
    AND p.revoked_at IS NULL
    AND awm.revoked_at IS NULL
    AND om.revoked_at IS NULL
    AND w.archived_at IS NULL
    AND NOT EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE rt.kind = 'agent_principal'
        AND rt.target_id = b.principal_id
    );

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'control_key_epoch', v_device.control_key_epoch,
    'active_control_key_ids', v_active_key_ids,
    'bindings', v_bindings
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_host_producer_context(uuid, bigint) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint)
  TO swarm_read;

CREATE OR REPLACE FUNCTION swarm_read.my_agent_thread_bindings()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_claims jsonb := nullif(pg_catalog.current_setting('request.jwt.claims', true), '')::jsonb;
  v_viewer uuid;
BEGIN
  IF v_claims IS NULL
     OR v_claims ->> 'role' IS DISTINCT FROM 'authenticated'
     OR v_claims ? 'agent_principal_id'
     OR coalesce(v_claims ->> 'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RETURN NULL;
  END IF;
  v_viewer := (v_claims ->> 'sub')::uuid;
  RETURN jsonb_build_object(
    'bindings',
    coalesce(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'binding_id', b.binding_id,
            'principal_id', b.principal_id,
            'primary_workspace_id', b.primary_workspace_id,
            'owner_user_id', b.owner_user_id,
            'device_id', b.device_id,
            'device_generation', b.device_generation,
            'engine_env_id', b.engine_env_id,
            'engine_project_id', b.engine_project_id,
            'engine_thread_id', b.engine_thread_id,
            'inbox_thread_id', b.inbox_thread_id,
            'engine_thread_id_sha256', b.engine_thread_id_sha256,
            'wake_thread_mode', b.wake_thread_mode,
            'binding_epoch', b.binding_epoch,
            'inbound_policy', b.inbound_policy,
            'created_at', b.created_at,
            'updated_at', b.updated_at,
            'revoked_at', b.revoked_at
          )
          ORDER BY b.created_at DESC, b.binding_id
        )
        FROM swarm.agent_thread_bindings AS b
        WHERE b.owner_user_id = v_viewer
      ),
      '[]'::jsonb
    )
  );
END;
$$;

ALTER FUNCTION swarm_read.my_agent_thread_bindings() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.my_agent_thread_bindings()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.my_agent_thread_bindings()
  TO authenticated, swarm_read;
