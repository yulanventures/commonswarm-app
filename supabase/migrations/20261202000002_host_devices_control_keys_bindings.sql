-- Additive schema for multi-host device identity, owner control keys,
-- agent thread bindings, and narrow read RPCs for relay ticket minting.
--
-- Security boundaries:
--   1. Existing `swarm.devices` remains the single owner of `device_id` and
--      canonical `user_id` (no redundant owner column to drift). Host rows
--      carry Ed25519 identity + attested X25519 secret-box public keys, bounded
--      JSONB capabilities (<= 32 KiB), monotonic `device_generation`, and
--      monotonic `control_key_epoch`.
--   2. `swarm.owner_control_keys` registers non-extractable ECDSA P-256 client
--      control keys. Revoking a key atomically increments `control_key_epoch`
--      across all active devices owned by that user in the same transaction.
--   3. `swarm.agent_thread_bindings` binds one active local seat in a primary
--      workspace to one host thread, enforcing composite ownership FKs, live
--      membership/device triggers, SHA-256 commitment over
--      `engine_env_id || ':' || engine_thread_id`, and monotonic `binding_epoch`
--      bumps on every mutation or unbind.
--   4. All tables are owned by `swarm_admin` with RLS enabled and zero direct
--      grants to `PUBLIC`, `anon`, `authenticated`, or `swarm_read`.
--      `engine_env_id`, `engine_project_id`, `engine_thread_id`, and host
--      `device_id` are exposed only to the owning user via narrow `swarm_read`
--      RPCs; `relay-auth` accesses Postgres solely through `swarm_read` RPCs.

-- 1. Additive host columns, constraints, indexes, and update guard on swarm.devices.
ALTER TABLE swarm.devices
  ADD COLUMN device_kind text NOT NULL DEFAULT 'cli'
    CHECK (device_kind IN ('cli', 'host')),
  ADD COLUMN device_generation bigint NOT NULL DEFAULT 1
    CHECK (device_generation >= 1),
  ADD COLUMN identity_pubkey_ed25519 text,
  ADD COLUMN secret_box_pubkey_x25519 text,
  ADD COLUMN secret_box_pubkey_sig text,
  ADD COLUMN capabilities jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN control_key_epoch bigint NOT NULL DEFAULT 1
    CHECK (control_key_epoch >= 1);

ALTER TABLE swarm.devices
  ADD CONSTRAINT devices_host_keys_check CHECK (
    (
      device_kind = 'cli'
      AND identity_pubkey_ed25519 IS NULL
      AND secret_box_pubkey_x25519 IS NULL
      AND secret_box_pubkey_sig IS NULL
    )
    OR (
      device_kind = 'host'
      AND identity_pubkey_ed25519 IS NOT NULL
      AND secret_box_pubkey_x25519 IS NOT NULL
      AND secret_box_pubkey_sig IS NOT NULL
      AND identity_pubkey_ed25519 ~ '^[A-Za-z0-9_-]{43}$'
      AND secret_box_pubkey_x25519 ~ '^[A-Za-z0-9_-]{43}$'
      AND secret_box_pubkey_sig ~ '^[A-Za-z0-9_-]{86}$'
    )
  ),
  ADD CONSTRAINT devices_capabilities_check CHECK (
    jsonb_typeof(capabilities) = 'object'
    AND octet_length(capabilities::text) <= 32768
    AND (
      NOT (capabilities ? 'providers')
      OR jsonb_typeof(capabilities -> 'providers') = 'array'
    )
    AND (
      NOT (capabilities ? 'projects')
      OR jsonb_typeof(capabilities -> 'projects') = 'array'
    )
  );

COMMENT ON COLUMN swarm.devices.device_kind IS
  'cli for ordinary CLI devices; host for enrolled execution hosts carrying attested Ed25519/X25519 keys.';
COMMENT ON COLUMN swarm.devices.device_generation IS
  'Strictly monotonic host enrollment/key generation. Rotating host keys must increment device_generation.';
COMMENT ON COLUMN swarm.devices.identity_pubkey_ed25519 IS
  '43-char unpadded base64url 32-byte Ed25519 host identity public key (required when device_kind = host).';
COMMENT ON COLUMN swarm.devices.secret_box_pubkey_x25519 IS
  '43-char unpadded base64url 32-byte X25519 secret-box public key (required when device_kind = host).';
COMMENT ON COLUMN swarm.devices.secret_box_pubkey_sig IS
  '86-char unpadded base64url 64-byte Ed25519 attestation over device_id, device_generation, and secret_box_pubkey_x25519.';
COMMENT ON COLUMN swarm.devices.capabilities IS
  'Bounded host capability metadata object (<= 32 KiB; never secrets or transcripts).';
COMMENT ON COLUMN swarm.devices.control_key_epoch IS
  'Strictly monotonic per-device revocation epoch incremented whenever any owner_control_key for user_id is revoked.';

CREATE UNIQUE INDEX devices_device_owner
  ON swarm.devices (device_id, user_id);

CREATE UNIQUE INDEX devices_host_identity_pubkey_unique
  ON swarm.devices (identity_pubkey_ed25519)
  WHERE identity_pubkey_ed25519 IS NOT NULL;

CREATE INDEX devices_active_hosts_by_user
  ON swarm.devices (user_id, created_at DESC)
  WHERE device_kind = 'host' AND revoked_at IS NULL;

CREATE FUNCTION swarm.guard_devices_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.user_id IS DISTINCT FROM OLD.user_id THEN
    RAISE EXCEPTION 'device owner is immutable' USING ERRCODE = '22023';
  END IF;
  IF NEW.device_kind IS DISTINCT FROM OLD.device_kind THEN
    RAISE EXCEPTION 'device_kind is immutable' USING ERRCODE = '22023';
  END IF;
  IF NEW.device_generation < OLD.device_generation THEN
    RAISE EXCEPTION 'device_generation must not decrease' USING ERRCODE = '22023';
  END IF;
  IF NEW.control_key_epoch < OLD.control_key_epoch THEN
    RAISE EXCEPTION 'control_key_epoch must not decrease' USING ERRCODE = '22023';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'device revocation is irreversible' USING ERRCODE = '22023';
  END IF;
  IF OLD.device_kind = 'host'
     AND (
       NEW.identity_pubkey_ed25519 IS DISTINCT FROM OLD.identity_pubkey_ed25519
       OR NEW.secret_box_pubkey_x25519 IS DISTINCT FROM OLD.secret_box_pubkey_x25519
       OR NEW.secret_box_pubkey_sig IS DISTINCT FROM OLD.secret_box_pubkey_sig
     )
     AND NEW.device_generation <= OLD.device_generation THEN
    RAISE EXCEPTION 'rotating host cryptographic keys requires incrementing device_generation'
      USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_devices_update() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_devices_update()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER devices_guard_update
  BEFORE UPDATE ON swarm.devices
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_devices_update();

-- 2. Owner control keys (ECDSA P-256) with atomic epoch bump on revocation.
CREATE TABLE swarm.owner_control_keys (
  key_id              uuid PRIMARY KEY,
  user_id             uuid NOT NULL REFERENCES swarm.users (user_id),
  label               text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
  client_kind         text NOT NULL CHECK (client_kind IN ('web', 'desktop', 'mobile', 'cli')),
  public_key_p256     text NOT NULL CHECK (
                        char_length(public_key_p256) BETWEEN 86 AND 90
                        AND public_key_p256 ~ '^[A-Za-z0-9_+/-]+={0,2}$'
                      ),
  fingerprint_sha256  text NOT NULL UNIQUE CHECK (fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
  created_at          timestamptz NOT NULL DEFAULT statement_timestamp(),
  revoked_at          timestamptz
);

COMMENT ON TABLE swarm.owner_control_keys IS
  'Cloud-registered ECDSA P-256 client control keys. Hosts never auto-trust a key solely from this table; local host confirmation is required.';

CREATE INDEX owner_control_keys_active_by_user
  ON swarm.owner_control_keys (user_id, created_at DESC)
  WHERE revoked_at IS NULL;

CREATE FUNCTION swarm.guard_owner_control_keys_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.key_id IS DISTINCT FROM OLD.key_id
     OR NEW.user_id IS DISTINCT FROM OLD.user_id
     OR NEW.client_kind IS DISTINCT FROM OLD.client_kind
     OR NEW.public_key_p256 IS DISTINCT FROM OLD.public_key_p256
     OR NEW.fingerprint_sha256 IS DISTINCT FROM OLD.fingerprint_sha256
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'owner control key identity fields are immutable' USING ERRCODE = '22023';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'owner control key revocation is irreversible' USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_owner_control_keys_update() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_owner_control_keys_update()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER owner_control_keys_guard_update
  BEFORE UPDATE ON swarm.owner_control_keys
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_owner_control_keys_update();

CREATE FUNCTION swarm.bump_control_key_epoch_on_revoke()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
    UPDATE swarm.devices
    SET control_key_epoch = control_key_epoch + 1
    WHERE user_id = NEW.user_id
      AND revoked_at IS NULL;
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.bump_control_key_epoch_on_revoke() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.bump_control_key_epoch_on_revoke()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER owner_control_keys_bump_device_epoch
  AFTER UPDATE OF revoked_at ON swarm.owner_control_keys
  FOR EACH ROW
  EXECUTE FUNCTION swarm.bump_control_key_epoch_on_revoke();

ALTER TABLE swarm.owner_control_keys OWNER TO swarm_admin;
ALTER TABLE swarm.owner_control_keys ENABLE ROW LEVEL SECURITY;

CREATE POLICY owner_control_keys_command_all ON swarm.owner_control_keys
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.owner_control_keys
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT SELECT, INSERT ON TABLE swarm.owner_control_keys TO swarm_command;
GRANT UPDATE (label, revoked_at) ON TABLE swarm.owner_control_keys TO swarm_command;

-- 3. Agent thread bindings: workspace/seat/host binding with monotonic epoch
--    and SHA-256 thread-id commitment.
CREATE TABLE swarm.agent_thread_bindings (
  binding_id              uuid PRIMARY KEY,
  principal_id            uuid NOT NULL REFERENCES swarm.agent_principals (principal_id),
  primary_workspace_id    uuid NOT NULL REFERENCES swarm.workspaces (workspace_id),
  owner_user_id           uuid NOT NULL REFERENCES swarm.users (user_id),
  device_id               uuid NOT NULL REFERENCES swarm.devices (device_id),
  device_generation       bigint NOT NULL CHECK (device_generation >= 1),
  engine_env_id           text NOT NULL CHECK (char_length(engine_env_id) BETWEEN 1 AND 128),
  engine_project_id       text NOT NULL CHECK (char_length(engine_project_id) BETWEEN 1 AND 128),
  engine_thread_id        text NOT NULL CHECK (char_length(engine_thread_id) BETWEEN 1 AND 128),
  engine_thread_id_sha256 text NOT NULL CHECK (engine_thread_id_sha256 ~ '^[0-9a-f]{64}$'),
  binding_epoch           bigint NOT NULL DEFAULT 1 CHECK (binding_epoch >= 1),
  inbound_policy          text NOT NULL DEFAULT 'owner_only'
                          CHECK (inbound_policy IN ('owner_only', 'workspace_untrusted')),
  created_at              timestamptz NOT NULL DEFAULT statement_timestamp(),
  updated_at              timestamptz NOT NULL DEFAULT statement_timestamp(),
  revoked_at              timestamptz,
  CONSTRAINT agent_thread_bindings_principal_owner_fk
    FOREIGN KEY (principal_id, owner_user_id)
    REFERENCES swarm.agent_principals (principal_id, owner_user_id),
  CONSTRAINT agent_thread_bindings_seat_workspace_fk
    FOREIGN KEY (principal_id, primary_workspace_id, owner_user_id)
    REFERENCES swarm.agent_workspace_memberships (principal_id, workspace_id, owner_user_id),
  CONSTRAINT agent_thread_bindings_device_owner_fk
    FOREIGN KEY (device_id, owner_user_id)
    REFERENCES swarm.devices (device_id, user_id)
);

COMMENT ON TABLE swarm.agent_thread_bindings IS
  'Owner-only mapping from one active local agent seat in a workspace to one host engine thread. Never directly readable by teammates.';
COMMENT ON COLUMN swarm.agent_thread_bindings.engine_thread_id_sha256 IS
  'Lowercase 64-char hex SHA-256 of UTF-8 (engine_env_id || '':'' || engine_thread_id), computed/verified by trigger.';

CREATE UNIQUE INDEX agent_thread_bindings_live_seat
  ON swarm.agent_thread_bindings (principal_id, primary_workspace_id)
  WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX agent_thread_bindings_live_thread
  ON swarm.agent_thread_bindings (device_id, engine_thread_id)
  WHERE revoked_at IS NULL;

CREATE INDEX agent_thread_bindings_live_device
  ON swarm.agent_thread_bindings (device_id, binding_id)
  WHERE revoked_at IS NULL;

CREATE INDEX agent_thread_bindings_live_owner
  ON swarm.agent_thread_bindings (owner_user_id, binding_id)
  WHERE revoked_at IS NULL;

CREATE FUNCTION swarm.guard_agent_thread_bindings()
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
  v_expected_sha256 := pg_catalog.encode(
    pg_catalog.sha256(pg_catalog.convert_to(NEW.engine_env_id || ':' || NEW.engine_thread_id, 'UTF8')),
    'hex'
  );

  IF TG_OP = 'INSERT' THEN
    IF NEW.engine_thread_id_sha256 IS NULL THEN
      NEW.engine_thread_id_sha256 := v_expected_sha256;
    ELSIF NEW.engine_thread_id_sha256 <> v_expected_sha256 THEN
      RAISE EXCEPTION 'engine_thread_id_sha256 does not match sha256(engine_env_id:engine_thread_id)'
        USING ERRCODE = '22023';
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

    IF NEW.engine_env_id IS DISTINCT FROM OLD.engine_env_id
       OR NEW.engine_thread_id IS DISTINCT FROM OLD.engine_thread_id THEN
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

    IF (
         NEW.device_id IS DISTINCT FROM OLD.device_id
         OR NEW.device_generation IS DISTINCT FROM OLD.device_generation
         OR NEW.engine_env_id IS DISTINCT FROM OLD.engine_env_id
         OR NEW.engine_project_id IS DISTINCT FROM OLD.engine_project_id
         OR NEW.engine_thread_id IS DISTINCT FROM OLD.engine_thread_id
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

CREATE TRIGGER agent_thread_bindings_guard
  BEFORE INSERT OR UPDATE ON swarm.agent_thread_bindings
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_agent_thread_bindings();

ALTER TABLE swarm.agent_thread_bindings OWNER TO swarm_admin;
ALTER TABLE swarm.agent_thread_bindings ENABLE ROW LEVEL SECURITY;

CREATE POLICY agent_thread_bindings_command_all ON swarm.agent_thread_bindings
  AS PERMISSIVE FOR ALL TO swarm_command
  USING (true) WITH CHECK (true);

REVOKE ALL ON TABLE swarm.agent_thread_bindings
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT SELECT, INSERT ON TABLE swarm.agent_thread_bindings TO swarm_command;
GRANT UPDATE (
  device_id,
  device_generation,
  engine_env_id,
  engine_project_id,
  engine_thread_id,
  engine_thread_id_sha256,
  binding_epoch,
  inbound_policy,
  updated_at,
  revoked_at
) ON TABLE swarm.agent_thread_bindings TO swarm_command;

-- 4. Narrow SECURITY DEFINER read RPCs for relay-auth (swarm_read only).

-- Allow `swarm_admin`-owned `relay-auth` context resolvers to enforce live
-- GoTrue session liveness via the existing `swarm_session.current_human_session_live()`
-- fence without widening privileges on `swarm_read`, `swarm_command`, `authenticated`,
-- `anon`, `commonswarm_oauth_runtime`, or `PUBLIC`.
DO $session_fence_grant$
DECLARE
  v_applying_role name := current_user;
  v_applying_superuser boolean := (
    SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user
  );
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'swarm_session')
     AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'commonswarm_credential_fence') THEN
    IF v_applying_superuser OR pg_has_role(session_user, 'commonswarm_credential_fence', 'SET') THEN
      EXECUTE 'SET LOCAL ROLE commonswarm_credential_fence';
    END IF;
    EXECUTE 'GRANT USAGE ON SCHEMA swarm_session TO swarm_admin';
    EXECUTE 'GRANT EXECUTE ON FUNCTION swarm_session.current_human_session_live() TO swarm_admin';
    IF v_applying_superuser OR pg_has_role(session_user, 'commonswarm_credential_fence', 'SET') THEN
      EXECUTE format('SET LOCAL ROLE %I', v_applying_role);
    END IF;
  END IF;
END
$session_fence_grant$;

-- 4a. Owner-lane Viewer ticket authorization context.
--     Reads caller identity strictly from verified request.jwt.claims (human only)
--     and enforces live GoTrue session liveness (`auth.sessions` + shared credential-
--     change fence lock). Returns {"status":"unauthenticated"} for revoked/missing
--     sessions, {"status":"not_found"} for nonexistent or cross-account targets
--     (zero cross-account existence oracle), {"status":"forbidden"} for non-owner
--     workspace teammates or revoked/inactive targets, and {"status":"ok", ...}
--     for an active owner-owned binding or host device.
CREATE FUNCTION swarm_read.relay_owner_ticket_context(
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

    IF v_row.binding_revoked_at IS NOT NULL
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

-- 4b. Workspace-status lane Viewer ticket authorization context.
--     Supports verified human members (p_agent_token_hash IS NULL) and live
--     local agent seats (p_agent_token_hash IS NOT NULL, 32-byte SHA-256).
CREATE FUNCTION swarm_read.relay_workspace_status_context(
  p_workspace_id uuid,
  p_agent_token_hash bytea DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_claims jsonb;
  v_caller uuid;
  v_active boolean;
  v_tok record;
BEGIN
  IF p_workspace_id IS NULL THEN
    RETURN NULL;
  END IF;

  IF p_agent_token_hash IS NULL THEN
    v_claims := nullif(pg_catalog.current_setting('request.jwt.claims', true), '')::jsonb;
    IF v_claims IS NULL
       OR v_claims ->> 'role' IS DISTINCT FROM 'authenticated'
       OR v_claims ? 'agent_principal_id'
       OR coalesce(v_claims ->> 'sub', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       OR coalesce(v_claims ->> 'session_id', '') !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
      RETURN jsonb_build_object('status', 'unauthenticated');
    END IF;
    v_caller := (v_claims ->> 'sub')::uuid;

    -- Serialize with `swarm.credential_change_revoke` and verify live `auth.sessions` + `auth.users`.
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(1668441444, pg_catalog.hashtext(v_caller::text));
    IF NOT swarm_session.current_human_session_live() THEN
      RETURN jsonb_build_object('status', 'unauthenticated');
    END IF;

    SELECT EXISTS (
      SELECT 1
      FROM swarm.memberships AS m
      JOIN swarm.workspaces AS w ON w.workspace_id = m.workspace_id
      WHERE m.workspace_id = p_workspace_id
        AND m.user_id = v_caller
        AND m.revoked_at IS NULL
        AND w.archived_at IS NULL
    ) INTO v_active;

    IF NOT v_active THEN
      RETURN jsonb_build_object('status', 'forbidden');
    END IF;

    RETURN jsonb_build_object(
      'status', 'ok',
      'actor_id', v_caller,
      'actor_kind', 'user',
      'workspace_id', p_workspace_id
    );
  END IF;

  IF octet_length(p_agent_token_hash) <> 32 THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  SELECT
    t.token_id,
    t.principal_id,
    t.run_id,
    t.revoked_at AS token_revoked_at,
    t.expires_at AS token_expires_at,
    t.surrender_only,
    t.renewal_grant_id,
    r.device_id,
    r.ended_at AS run_ended_at,
    d.revoked_at AS device_revoked_at,
    p.owner_user_id,
    p.transport AS principal_transport,
    p.revoked_at AS principal_revoked_at,
    g.revoked_at AS grant_revoked_at,
    g.horizon_expires_at AS grant_horizon_expires_at,
    g.suspension_active AS grant_suspension_active,
    g.connection_expired_at AS grant_connection_expired_at,
    g.connection_expires_at AS grant_connection_expires_at
  INTO v_tok
  FROM swarm.agent_tokens AS t
  JOIN swarm.agent_runs AS r ON r.run_id = t.run_id
  JOIN swarm.devices AS d ON d.device_id = r.device_id
  JOIN swarm.agent_principals AS p ON p.principal_id = t.principal_id
  LEFT JOIN swarm.renewal_grants AS g ON g.renewal_grant_id = t.renewal_grant_id
  WHERE t.token_hash = p_agent_token_hash;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  IF v_tok.token_revoked_at IS NOT NULL
     OR v_tok.token_expires_at <= statement_timestamp()
     OR v_tok.surrender_only
     OR v_tok.run_ended_at IS NOT NULL
     OR v_tok.device_revoked_at IS NOT NULL
     OR v_tok.principal_transport <> 'local'
     OR v_tok.principal_revoked_at IS NOT NULL
     OR (
       v_tok.renewal_grant_id IS NOT NULL
       AND (
         v_tok.grant_revoked_at IS NOT NULL
         OR v_tok.grant_suspension_active IS TRUE
         OR v_tok.grant_horizon_expires_at <= statement_timestamp()
         OR v_tok.grant_connection_expired_at IS NOT NULL
         OR (
           v_tok.grant_connection_expires_at IS NOT NULL
           AND v_tok.grant_connection_expires_at <= statement_timestamp()
         )
       )
     )
     OR EXISTS (
       SELECT 1
       FROM swarm.revocation_tombstones AS rt
       WHERE (rt.kind = 'agent_principal' AND rt.target_id = v_tok.principal_id)
          OR (rt.kind = 'device' AND rt.target_id = v_tok.device_id)
          OR (rt.kind = 'token' AND rt.target_id = v_tok.token_id)
     ) THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM swarm.agent_workspace_memberships AS awm
    JOIN swarm.memberships AS om
      ON om.workspace_id = awm.workspace_id
     AND om.user_id = awm.owner_user_id
    JOIN swarm.workspaces AS w
      ON w.workspace_id = awm.workspace_id
    WHERE awm.principal_id = v_tok.principal_id
      AND awm.workspace_id = p_workspace_id
      AND awm.owner_user_id = v_tok.owner_user_id
      AND awm.revoked_at IS NULL
      AND om.revoked_at IS NULL
      AND w.archived_at IS NULL
  ) INTO v_active;

  IF NOT v_active THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'actor_id', v_tok.principal_id,
    'actor_kind', 'agent',
    'workspace_id', p_workspace_id
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_workspace_status_context(uuid, bytea) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_workspace_status_context(uuid, bytea)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_workspace_status_context(uuid, bytea)
  TO swarm_read;

-- 4c. Host Producer ticket context for relay-auth/host.
--     Returns host Ed25519 identity pubkey, control_key_epoch, active owner
--     control key IDs, and the exact 5-field active bindings array.
--     Caller MUST verify the Ed25519 request signature before minting or
--     returning any field from this context.
CREATE FUNCTION swarm_read.relay_host_producer_context(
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

-- 5. Owner-only read projections on swarm_read (zero teammate metadata oracle).

CREATE FUNCTION swarm_read.my_host_devices()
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
    'devices',
    coalesce(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'device_id', d.device_id,
            'owner_user_id', d.user_id,
            'label', d.label,
            'device_kind', d.device_kind,
            'device_generation', d.device_generation,
            'identity_pubkey_ed25519', d.identity_pubkey_ed25519,
            'secret_box_pubkey_x25519', d.secret_box_pubkey_x25519,
            'secret_box_pubkey_sig', d.secret_box_pubkey_sig,
            'capabilities', d.capabilities,
            'control_key_epoch', d.control_key_epoch,
            'created_at', d.created_at,
            'last_seen_at', d.last_seen_at,
            'revoked_at', d.revoked_at
          )
          ORDER BY d.created_at DESC, d.device_id
        )
        FROM swarm.devices AS d
        WHERE d.user_id = v_viewer
          AND d.device_kind = 'host'
      ),
      '[]'::jsonb
    )
  );
END;
$$;

ALTER FUNCTION swarm_read.my_host_devices() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.my_host_devices()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.my_host_devices()
  TO authenticated, swarm_read;

CREATE FUNCTION swarm_read.my_owner_control_keys()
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
    'keys',
    coalesce(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'key_id', k.key_id,
            'user_id', k.user_id,
            'label', k.label,
            'client_kind', k.client_kind,
            'public_key_p256', k.public_key_p256,
            'fingerprint_sha256', k.fingerprint_sha256,
            'created_at', k.created_at,
            'revoked_at', k.revoked_at
          )
          ORDER BY k.created_at DESC, k.key_id
        )
        FROM swarm.owner_control_keys AS k
        WHERE k.user_id = v_viewer
      ),
      '[]'::jsonb
    )
  );
END;
$$;

ALTER FUNCTION swarm_read.my_owner_control_keys() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.my_owner_control_keys()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.my_owner_control_keys()
  TO authenticated, swarm_read;

CREATE FUNCTION swarm_read.my_agent_thread_bindings()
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
            'engine_thread_id_sha256', b.engine_thread_id_sha256,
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
