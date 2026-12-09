-- A host wake policy commit changes admission without moving the seat.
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
         OR (NEW.inbound_policy IS DISTINCT FROM OLD.inbound_policy
             AND current_setting('swarm.channel_wake_binding', true) IS DISTINCT FROM NEW.binding_id::text)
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
