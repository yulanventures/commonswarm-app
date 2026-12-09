-- Account trust pairing (cloud control plane). Strictly additive.
--
-- 1. `swarm.owner_control_keys.account_trusted_at`: set only by the command edge after a fresh
--    primary sign-in and a hybrid proof of possession bound to the caller's account. The update
--    guard makes it write-once and refuses it on a revoked key; an insert guard refuses a row
--    that is created already revoked and trusted.
-- 2. `swarm.host_account_identities`: the hybrid identity a host publishes for its own account.
--    Identity fields are immutable for a given device generation; only `pairing_mode` may change;
--    a higher device generation replaces the row. No role holds a table grant: the only writer is
--    `swarm_read.relay_publish_host_account_identity`, and the only reader is `my_host_devices`.
-- 3. Read projections: `my_host_devices` adds `account_identity`, `my_owner_control_keys` adds
--    `account_trusted_at`, the producer ticket context adds `control_key_pins`, and
--    `swarm_read.relay_host_control_key_material` returns public key material to a host.
--
-- `swarm.devices`, its guard, its constraints and `enroll_host_device` are not touched.

-- 1. Account trust flag on owner control keys.
ALTER TABLE swarm.owner_control_keys
  ADD COLUMN account_trusted_at timestamptz;

ALTER TABLE swarm.owner_control_keys
  ADD CONSTRAINT owner_control_keys_account_trust_requires_hybrid CHECK (
    account_trusted_at IS NULL
    OR (
      pq_protocol_floor = 2
      AND pq_hybrid_fingerprint_sha384 IS NOT NULL
    )
  );

GRANT UPDATE (account_trusted_at) ON TABLE swarm.owner_control_keys TO swarm_command;

COMMENT ON TABLE swarm.owner_control_keys IS
  'Cloud-registered ECDSA P-256 client control keys, optionally with a hybrid ML-DSA-65 binding. A host admits a key only after local confirmation on that host, or, when the host has opted in to account pairing, when the key is active, hybrid and account trusted.';

COMMENT ON COLUMN swarm.owner_control_keys.account_trusted_at IS
  'When the owner proved possession of this hybrid key under a fresh primary sign-in. Write-once; never set on a revoked key.';

CREATE OR REPLACE FUNCTION swarm.guard_owner_control_keys_update()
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
     OR NEW.pq_protocol_floor IS DISTINCT FROM OLD.pq_protocol_floor
     OR NEW.pq_suite IS DISTINCT FROM OLD.pq_suite
     OR NEW.pq_pubkey_ml_dsa_65 IS DISTINCT FROM OLD.pq_pubkey_ml_dsa_65
     OR NEW.pq_hybrid_fingerprint_sha384 IS DISTINCT FROM OLD.pq_hybrid_fingerprint_sha384
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'owner control key identity fields are immutable' USING ERRCODE = '22023';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'owner control key revocation is irreversible' USING ERRCODE = '22023';
  END IF;
  IF NEW.account_trusted_at IS DISTINCT FROM OLD.account_trusted_at THEN
    IF OLD.account_trusted_at IS NOT NULL THEN
      RAISE EXCEPTION 'owner control key account trust is write-once' USING ERRCODE = '22023';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'a revoked owner control key cannot gain account trust'
        USING ERRCODE = '22023';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION swarm.guard_owner_control_keys_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.revoked_at IS NOT NULL AND NEW.account_trusted_at IS NOT NULL THEN
    RAISE EXCEPTION 'a revoked owner control key cannot gain account trust'
      USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_owner_control_keys_insert() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_owner_control_keys_insert()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER owner_control_keys_guard_insert
  BEFORE INSERT ON swarm.owner_control_keys
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_owner_control_keys_insert();

-- 2. Host account identities.
CREATE TABLE swarm.host_account_identities (
  device_id                  uuid PRIMARY KEY REFERENCES swarm.devices (device_id),
  device_generation          bigint NOT NULL CHECK (device_generation >= 1),
  identity_pubkey_ed25519    text NOT NULL CHECK (identity_pubkey_ed25519 ~ '^[A-Za-z0-9_-]{43}$'),
  identity_pubkey_ml_dsa_65  text NOT NULL CHECK (
                               char_length(identity_pubkey_ml_dsa_65) = 2603
                               AND identity_pubkey_ml_dsa_65 ~ '^[A-Za-z0-9_-]+$'
                             ),
  hybrid_fingerprint_sha384  text NOT NULL CHECK (hybrid_fingerprint_sha384 ~ '^[0-9a-f]{96}$'),
  identity_key_id            text NOT NULL CHECK (char_length(identity_key_id) BETWEEN 1 AND 128),
  attestation                jsonb NOT NULL CHECK (
                               jsonb_typeof(attestation) = 'object'
                               AND octet_length(attestation::text) <= 32768
                             ),
  pairing_mode               text NOT NULL CHECK (pairing_mode IN ('account_auto', 'manual_sas')),
  published_at               timestamptz NOT NULL DEFAULT statement_timestamp()
);

COMMENT ON TABLE swarm.host_account_identities IS
  'Hybrid identity a host published for its own account, with the host pairing mode. Written only through a host-signed publication; identity fields are immutable for a given device generation.';

CREATE FUNCTION swarm.guard_host_account_identities_update()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  IF NEW.device_id IS DISTINCT FROM OLD.device_id THEN
    RAISE EXCEPTION 'host account identity device is immutable' USING ERRCODE = '22023';
  END IF;
  IF NEW.device_generation < OLD.device_generation THEN
    RAISE EXCEPTION 'host account identity device_generation must not decrease'
      USING ERRCODE = '22023';
  END IF;
  IF NEW.device_generation = OLD.device_generation
     AND (
       NEW.identity_pubkey_ed25519 IS DISTINCT FROM OLD.identity_pubkey_ed25519
       OR NEW.identity_pubkey_ml_dsa_65 IS DISTINCT FROM OLD.identity_pubkey_ml_dsa_65
       OR NEW.hybrid_fingerprint_sha384 IS DISTINCT FROM OLD.hybrid_fingerprint_sha384
       OR NEW.identity_key_id IS DISTINCT FROM OLD.identity_key_id
       OR NEW.attestation IS DISTINCT FROM OLD.attestation
       OR NEW.published_at IS DISTINCT FROM OLD.published_at
     ) THEN
    RAISE EXCEPTION 'host account identity is immutable for a device generation'
      USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

ALTER FUNCTION swarm.guard_host_account_identities_update() OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.guard_host_account_identities_update()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

CREATE TRIGGER host_account_identities_guard_update
  BEFORE UPDATE ON swarm.host_account_identities
  FOR EACH ROW
  EXECUTE FUNCTION swarm.guard_host_account_identities_update();

ALTER TABLE swarm.host_account_identities OWNER TO swarm_admin;
ALTER TABLE swarm.host_account_identities ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE swarm.host_account_identities
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;

-- 3. Host-signed identity publication. The relay-auth edge calls this only after it has verified
--    the host's request signature and the hybrid attestation. The function re-checks everything
--    the database can see: an active host device, the exact generation, the exact Ed25519 key,
--    and that every stored field agrees with the attestation it is stored beside.
CREATE FUNCTION swarm_read.relay_publish_host_account_identity(
  p_device_id uuid,
  p_device_generation bigint,
  p_identity_pubkey_ed25519 text,
  p_identity_pubkey_ml_dsa_65 text,
  p_hybrid_fingerprint_sha384 text,
  p_identity_key_id text,
  p_attestation jsonb,
  p_pairing_mode text
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_existing swarm.host_account_identities%ROWTYPE;
  v_status text;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_identity_pubkey_ed25519 IS NULL
     OR p_identity_pubkey_ed25519 !~ '^[A-Za-z0-9_-]{43}$'
     OR p_identity_pubkey_ml_dsa_65 IS NULL
     OR char_length(p_identity_pubkey_ml_dsa_65) <> 2603
     OR p_identity_pubkey_ml_dsa_65 !~ '^[A-Za-z0-9_-]+$'
     OR p_hybrid_fingerprint_sha384 IS NULL
     OR p_hybrid_fingerprint_sha384 !~ '^[0-9a-f]{96}$'
     OR p_identity_key_id IS NULL
     OR char_length(p_identity_key_id) NOT BETWEEN 1 AND 128
     OR p_attestation IS NULL
     OR jsonb_typeof(p_attestation) <> 'object'
     OR octet_length(p_attestation::text) > 32768
     OR p_pairing_mode IS NULL
     OR p_pairing_mode NOT IN ('account_auto', 'manual_sas') THEN
    RETURN jsonb_build_object('status', 'invalid');
  END IF;

  SELECT
    d.device_id,
    d.user_id,
    d.device_generation,
    d.identity_pubkey_ed25519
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

  IF v_device.identity_pubkey_ed25519 IS DISTINCT FROM p_identity_pubkey_ed25519
     OR lower(p_attestation ->> 'device_id') IS DISTINCT FROM v_device.device_id::text
     OR lower(p_attestation ->> 'owner_user_id') IS DISTINCT FROM v_device.user_id::text
     OR p_attestation ->> 'device_generation' IS DISTINCT FROM p_device_generation::text
     OR p_attestation ->> 'identity_classical_pk' IS DISTINCT FROM p_identity_pubkey_ed25519
     OR p_attestation ->> 'identity_ml_dsa_pk' IS DISTINCT FROM p_identity_pubkey_ml_dsa_65
     OR p_attestation ->> 'identity_key_id' IS DISTINCT FROM p_identity_key_id THEN
    RETURN jsonb_build_object('status', 'identity_mismatch');
  END IF;

  INSERT INTO swarm.host_account_identities AS h (
    device_id,
    device_generation,
    identity_pubkey_ed25519,
    identity_pubkey_ml_dsa_65,
    hybrid_fingerprint_sha384,
    identity_key_id,
    attestation,
    pairing_mode
  )
  VALUES (
    p_device_id,
    p_device_generation,
    p_identity_pubkey_ed25519,
    p_identity_pubkey_ml_dsa_65,
    p_hybrid_fingerprint_sha384,
    p_identity_key_id,
    p_attestation,
    p_pairing_mode
  )
  ON CONFLICT (device_id) DO NOTHING;

  IF FOUND THEN
    v_status := 'published';
  ELSE
    SELECT h.*
    INTO v_existing
    FROM swarm.host_account_identities AS h
    WHERE h.device_id = p_device_id
    FOR UPDATE;

    IF NOT FOUND THEN
      RETURN NULL;
    END IF;

    IF v_existing.device_generation > p_device_generation THEN
      RETURN jsonb_build_object('status', 'identity_conflict');
    ELSIF v_existing.device_generation = p_device_generation THEN
      IF v_existing.identity_pubkey_ed25519 IS DISTINCT FROM p_identity_pubkey_ed25519
         OR v_existing.identity_pubkey_ml_dsa_65 IS DISTINCT FROM p_identity_pubkey_ml_dsa_65
         OR v_existing.hybrid_fingerprint_sha384 IS DISTINCT FROM p_hybrid_fingerprint_sha384
         OR v_existing.identity_key_id IS DISTINCT FROM p_identity_key_id THEN
        RETURN jsonb_build_object('status', 'identity_conflict');
      END IF;
      IF v_existing.pairing_mode IS DISTINCT FROM p_pairing_mode THEN
        UPDATE swarm.host_account_identities AS h
        SET pairing_mode = p_pairing_mode
        WHERE h.device_id = p_device_id;
        v_status := 'pairing_mode_updated';
      ELSE
        v_status := 'unchanged';
      END IF;
    ELSE
      UPDATE swarm.host_account_identities AS h
      SET device_generation = p_device_generation,
          identity_pubkey_ed25519 = p_identity_pubkey_ed25519,
          identity_pubkey_ml_dsa_65 = p_identity_pubkey_ml_dsa_65,
          hybrid_fingerprint_sha384 = p_hybrid_fingerprint_sha384,
          identity_key_id = p_identity_key_id,
          attestation = p_attestation,
          pairing_mode = p_pairing_mode,
          published_at = statement_timestamp()
      WHERE h.device_id = p_device_id;
      v_status := 'replaced';
    END IF;
  END IF;

  SELECT h.*
  INTO v_existing
  FROM swarm.host_account_identities AS h
  WHERE h.device_id = p_device_id;

  RETURN jsonb_build_object(
    'status', v_status,
    'device_id', v_existing.device_id,
    'device_generation', v_existing.device_generation,
    'owner_user_id', v_device.user_id,
    'hybrid_fingerprint_sha384', v_existing.hybrid_fingerprint_sha384,
    'pairing_mode', v_existing.pairing_mode,
    'published_at', v_existing.published_at
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_publish_host_account_identity(
  uuid, bigint, text, text, text, text, jsonb, text
) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_publish_host_account_identity(
  uuid, bigint, text, text, text, text, jsonb, text
) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_publish_host_account_identity(
  uuid, bigint, text, text, text, text, jsonb, text
) TO swarm_read;

-- 4. Public control key material for a host. Returns NULL unless the device is an active host at
--    the given generation. Material is restricted to active keys of that device's own owner, and
--    at most 8 key ids may be asked for at once. An empty id list returns the device context only.
--    The response carries no trust decision: a host admits an account key only from the
--    `control_key_pins` claim of a signed producer ticket.
CREATE FUNCTION swarm_read.relay_host_control_key_material(
  p_device_id uuid,
  p_device_generation bigint,
  p_key_ids uuid[]
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_keys jsonb;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_key_ids IS NULL
     OR coalesce(array_ndims(p_key_ids), 1) <> 1
     OR cardinality(p_key_ids) > 8
     OR array_position(p_key_ids, NULL) IS NOT NULL THEN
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
    jsonb_agg(
      jsonb_build_object(
        'key_id', k.key_id,
        'client_kind', k.client_kind,
        'public_key_p256', k.public_key_p256,
        'fingerprint_sha256', k.fingerprint_sha256,
        'pq_protocol_floor', k.pq_protocol_floor,
        'pq_suite', k.pq_suite,
        'pq_pubkey_ml_dsa_65', k.pq_pubkey_ml_dsa_65,
        'pq_hybrid_fingerprint_sha384', k.pq_hybrid_fingerprint_sha384
      )
      ORDER BY k.created_at, k.key_id
    ),
    '[]'::jsonb
  )
  INTO v_keys
  FROM swarm.owner_control_keys AS k
  WHERE k.user_id = v_device.user_id
    AND k.revoked_at IS NULL
    AND k.key_id = ANY (p_key_ids);

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'control_key_epoch', v_device.control_key_epoch,
    'keys', v_keys
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_host_control_key_material(uuid, bigint, uuid[])
  OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_control_key_material(uuid, bigint, uuid[])
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_control_key_material(uuid, bigint, uuid[])
  TO swarm_read;

-- 5. Producer ticket context: add `control_key_pins`, a map of key id to hybrid fingerprint for
--    the owner's keys that are active, hybrid and account trusted. The map is never truncated:
--    above 32 trusted keys the value is JSON null, which makes the ticket mint fail closed.
--    CREATE OR REPLACE keeps the existing owner and ACL.
CREATE OR REPLACE FUNCTION swarm_read.relay_host_producer_context(p_device_id uuid, p_device_generation bigint)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  WITH authority AS MATERIALIZED (
    SELECT swarm_read.relay_host_producer_binding_context(p_device_id, p_device_generation) AS context
  )
  SELECT context || jsonb_build_object(
    'stock_workspace_roles', (
      SELECT coalesce(jsonb_agg(m.role ORDER BY item.position), '[]'::jsonb)
      FROM jsonb_array_elements_text(context->'owner_workspace_ids') WITH ORDINALITY AS item(workspace_id, position)
      JOIN swarm.memberships AS m ON m.workspace_id = item.workspace_id::uuid
        AND m.user_id = (context->>'owner_user_id')::uuid AND m.revoked_at IS NULL
    ),
    'control_key_pins', (
      SELECT CASE
        WHEN count(*) > 32 THEN NULL
        ELSE coalesce(
          jsonb_object_agg(k.key_id::text, k.pq_hybrid_fingerprint_sha384),
          '{}'::jsonb
        )
      END
      FROM swarm.owner_control_keys AS k
      WHERE k.user_id = (context->>'owner_user_id')::uuid
        AND k.revoked_at IS NULL
        AND k.account_trusted_at IS NOT NULL
        AND k.pq_protocol_floor = 2
        AND k.pq_hybrid_fingerprint_sha384 IS NOT NULL
    )
  )
  FROM authority
  WHERE context IS NOT NULL;
$$;

-- 6. Owner projections (CREATE OR REPLACE keeps the existing owner and ACL).
CREATE OR REPLACE FUNCTION swarm_read.my_host_devices()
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
            'pq_protocol_floor', d.pq_protocol_floor,
            'pq_suite', d.pq_suite,
            'pq_identity_key_id', d.pq_attestation_v2 ->> 'identity_key_id',
            'pq_identity_pubkey_ml_dsa_65', d.identity_pubkey_ml_dsa_65,
            'pq_kem_key_id', d.pq_attestation_v2 ->> 'kem_key_id',
            'pq_kem_pubkey_xwing', d.kem_pubkey_xwing,
            'pq_hybrid_fingerprint_sha384', d.pq_hybrid_fingerprint_sha384,
            'pq_device_attestation_v2', d.pq_attestation_v2,
            'created_at', d.created_at,
            'last_seen_at', d.last_seen_at,
            'revoked_at', d.revoked_at
          )
          || jsonb_build_object(
            'account_identity', (
              SELECT jsonb_build_object(
                'device_generation', h.device_generation,
                'identity_pubkey_ed25519', h.identity_pubkey_ed25519,
                'identity_pubkey_ml_dsa_65', h.identity_pubkey_ml_dsa_65,
                'hybrid_fingerprint_sha384', h.hybrid_fingerprint_sha384,
                'identity_key_id', h.identity_key_id,
                'attestation', h.attestation,
                'pairing_mode', h.pairing_mode,
                'published_at', h.published_at
              )
              FROM swarm.host_account_identities AS h
              WHERE h.device_id = d.device_id
                AND h.device_generation = d.device_generation
                AND h.identity_pubkey_ed25519 = d.identity_pubkey_ed25519
                AND d.revoked_at IS NULL
            )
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

CREATE OR REPLACE FUNCTION swarm_read.my_owner_control_keys()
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
            'pq_protocol_floor', k.pq_protocol_floor,
            'pq_suite', k.pq_suite,
            'pq_pubkey_ml_dsa_65', k.pq_pubkey_ml_dsa_65,
            'pq_hybrid_fingerprint_sha384', k.pq_hybrid_fingerprint_sha384,
            'account_trusted_at', k.account_trusted_at,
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
