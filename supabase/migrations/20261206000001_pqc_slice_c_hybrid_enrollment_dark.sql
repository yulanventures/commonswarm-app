-- PQC Slice C (Dark Hybrid Enrollment & Hybrid Signatures):
-- Additive, nullable/defaulted hybrid-PQ v2 enrollment metadata and monotonic protocol floor
-- columns on `swarm.devices`, `swarm.owner_control_keys`, and
-- `swarm.lead_host_orchestration_grants`.
--
-- Security invariants:
-- 1. Zero breaking changes to v1 rows or pre-v2 clients (`pq_protocol_floor DEFAULT 1`,
--    all PQ key/attestation/fingerprint columns NULL while floor = 1).
-- 2. Strict closed suite enums and exact unpadded base64url / SHA-384 hex CHECK constraints
--    (host/delegated: `ed25519+ml-dsa-65`; hardware owner: `ecdsa-p256+ml-dsa-65`).
-- 3. Monotonic protocol floor enforcement in BEFORE UPDATE triggers: once `pq_protocol_floor = 2`
--    is set on a host device, owner control key, or delegated grant, downgrading to floor 1
--    or mutating immutable PQ key bindings fails closed (`22023`).
-- 4. Zero new role GRANTs (all read RPC updates use `CREATE OR REPLACE FUNCTION` on existing
--    `swarm_read` entrypoints so least-privilege ACLs remain unchanged).

-- 1. Host device hybrid-PQ v2 columns and monotonic floor constraints (`swarm.devices`).
ALTER TABLE swarm.devices
  ADD COLUMN pq_protocol_floor smallint NOT NULL DEFAULT 1
    CHECK (pq_protocol_floor IN (1, 2)),
  ADD COLUMN pq_suite text
    CHECK (pq_suite IS NULL OR pq_suite = 'ed25519+ml-dsa-65'),
  ADD COLUMN identity_pubkey_ml_dsa_65 text
    CHECK (
      identity_pubkey_ml_dsa_65 IS NULL
      OR (
        char_length(identity_pubkey_ml_dsa_65) = 2603
        AND identity_pubkey_ml_dsa_65 ~ '^[A-Za-z0-9_-]+$'
      )
    ),
  ADD COLUMN kem_pubkey_xwing text
    CHECK (
      kem_pubkey_xwing IS NULL
      OR (
        char_length(kem_pubkey_xwing) = 1622
        AND kem_pubkey_xwing ~ '^[A-Za-z0-9_-]+$'
      )
    ),
  ADD COLUMN pq_attestation_v2 jsonb
    CHECK (
      pq_attestation_v2 IS NULL
      OR (
        jsonb_typeof(pq_attestation_v2) = 'object'
        AND octet_length(pq_attestation_v2::text) <= 32768
      )
    ),
  ADD COLUMN pq_hybrid_fingerprint_sha384 text
    CHECK (
      pq_hybrid_fingerprint_sha384 IS NULL
      OR pq_hybrid_fingerprint_sha384 ~ '^[0-9a-f]{96}$'
    );

ALTER TABLE swarm.devices
  ADD CONSTRAINT devices_pq_v2_fields_consistent CHECK (
    (
      pq_protocol_floor = 1
      AND pq_suite IS NULL
      AND identity_pubkey_ml_dsa_65 IS NULL
      AND kem_pubkey_xwing IS NULL
      AND pq_attestation_v2 IS NULL
      AND pq_hybrid_fingerprint_sha384 IS NULL
    )
    OR (
      pq_protocol_floor = 2
      AND device_kind = 'host'
      AND pq_suite = 'ed25519+ml-dsa-65'
      AND identity_pubkey_ml_dsa_65 IS NOT NULL
      AND kem_pubkey_xwing IS NOT NULL
      AND pq_attestation_v2 IS NOT NULL
      AND pq_hybrid_fingerprint_sha384 IS NOT NULL
    )
  );

CREATE UNIQUE INDEX devices_host_pq_hybrid_fingerprint_unique
  ON swarm.devices (pq_hybrid_fingerprint_sha384)
  WHERE device_kind = 'host' AND pq_hybrid_fingerprint_sha384 IS NOT NULL;

CREATE OR REPLACE FUNCTION swarm.guard_devices_update()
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
  IF NEW.pq_protocol_floor < OLD.pq_protocol_floor THEN
    RAISE EXCEPTION 'pq_protocol_floor must not decrease' USING ERRCODE = '22023';
  END IF;
  IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'device revocation is irreversible' USING ERRCODE = '22023';
  END IF;
  IF OLD.device_kind = 'host'
     AND (
       NEW.identity_pubkey_ed25519 IS DISTINCT FROM OLD.identity_pubkey_ed25519
       OR NEW.secret_box_pubkey_x25519 IS DISTINCT FROM OLD.secret_box_pubkey_x25519
       OR NEW.secret_box_pubkey_sig IS DISTINCT FROM OLD.secret_box_pubkey_sig
       OR NEW.pq_protocol_floor IS DISTINCT FROM OLD.pq_protocol_floor
       OR NEW.pq_suite IS DISTINCT FROM OLD.pq_suite
       OR NEW.identity_pubkey_ml_dsa_65 IS DISTINCT FROM OLD.identity_pubkey_ml_dsa_65
       OR NEW.kem_pubkey_xwing IS DISTINCT FROM OLD.kem_pubkey_xwing
       OR NEW.pq_hybrid_fingerprint_sha384 IS DISTINCT FROM OLD.pq_hybrid_fingerprint_sha384
     )
     AND NEW.device_generation <= OLD.device_generation THEN
    RAISE EXCEPTION 'rotating host cryptographic keys requires incrementing device_generation'
      USING ERRCODE = '22023';
  END IF;
  RETURN NEW;
END;
$$;

-- 2. Owner control key hybrid-PQ v2 columns and immutability (`swarm.owner_control_keys`).
ALTER TABLE swarm.owner_control_keys
  ADD COLUMN pq_protocol_floor smallint NOT NULL DEFAULT 1
    CHECK (pq_protocol_floor IN (1, 2)),
  ADD COLUMN pq_suite text
    CHECK (pq_suite IS NULL OR pq_suite = 'ecdsa-p256+ml-dsa-65'),
  ADD COLUMN pq_pubkey_ml_dsa_65 text
    CHECK (
      pq_pubkey_ml_dsa_65 IS NULL
      OR (
        char_length(pq_pubkey_ml_dsa_65) = 2603
        AND pq_pubkey_ml_dsa_65 ~ '^[A-Za-z0-9_-]+$'
      )
    ),
  ADD COLUMN pq_hybrid_fingerprint_sha384 text
    CHECK (
      pq_hybrid_fingerprint_sha384 IS NULL
      OR pq_hybrid_fingerprint_sha384 ~ '^[0-9a-f]{96}$'
    );

ALTER TABLE swarm.owner_control_keys
  ADD CONSTRAINT owner_control_keys_pq_v2_fields_consistent CHECK (
    (
      pq_protocol_floor = 1
      AND pq_suite IS NULL
      AND pq_pubkey_ml_dsa_65 IS NULL
      AND pq_hybrid_fingerprint_sha384 IS NULL
    )
    OR (
      pq_protocol_floor = 2
      AND pq_suite = 'ecdsa-p256+ml-dsa-65'
      AND pq_pubkey_ml_dsa_65 IS NOT NULL
      AND pq_hybrid_fingerprint_sha384 IS NOT NULL
    )
  );

CREATE UNIQUE INDEX owner_control_keys_pq_hybrid_fingerprint_unique
  ON swarm.owner_control_keys (pq_hybrid_fingerprint_sha384)
  WHERE pq_hybrid_fingerprint_sha384 IS NOT NULL;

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
  RETURN NEW;
END;
$$;

-- 3. Delegated Lead grant hybrid-PQ fingerprint pin columns (`swarm.lead_host_orchestration_grants`).
ALTER TABLE swarm.lead_host_orchestration_grants
  ADD COLUMN pq_protocol_floor smallint NOT NULL DEFAULT 1
    CHECK (pq_protocol_floor IN (1, 2)),
  ADD COLUMN delegated_key_pq_suite text
    CHECK (delegated_key_pq_suite IS NULL OR delegated_key_pq_suite = 'ed25519+ml-dsa-65'),
  ADD COLUMN delegated_key_hybrid_fingerprint_sha384 text
    CHECK (
      delegated_key_hybrid_fingerprint_sha384 IS NULL
      OR delegated_key_hybrid_fingerprint_sha384 ~ '^[0-9a-f]{96}$'
    );

ALTER TABLE swarm.lead_host_orchestration_grants
  ADD CONSTRAINT lead_host_grants_pq_v2_fields_consistent CHECK (
    (
      pq_protocol_floor = 1
      AND delegated_key_pq_suite IS NULL
      AND delegated_key_hybrid_fingerprint_sha384 IS NULL
    )
    OR (
      pq_protocol_floor = 2
      AND delegated_key_pq_suite = 'ed25519+ml-dsa-65'
      AND delegated_key_hybrid_fingerprint_sha384 IS NOT NULL
    )
  );

CREATE OR REPLACE FUNCTION swarm.guard_lead_host_orchestration_grants()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_elem text;
  v_distinct_count integer;
  v_old_rank integer;
  v_new_rank integer;
  v_live_ok boolean;
BEGIN
  -- 1. Validate capabilities uniqueness and non-null entries.
  IF array_position(NEW.capabilities, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'capabilities must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT x) INTO v_distinct_count FROM unnest(NEW.capabilities) AS x;
  IF v_distinct_count <> array_length(NEW.capabilities, 1) THEN
    RAISE EXCEPTION 'capabilities must not contain duplicates' USING ERRCODE = '22023';
  END IF;

  -- 2. Validate allowed_providers syntax, uniqueness, and mandatory owner-only exclusion.
  IF array_position(NEW.allowed_providers, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'allowed_providers must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT lower(x)) INTO v_distinct_count FROM unnest(NEW.allowed_providers) AS x;
  IF v_distinct_count <> array_length(NEW.allowed_providers, 1) THEN
    RAISE EXCEPTION 'allowed_providers must not contain duplicates' USING ERRCODE = '22023';
  END IF;
  FOREACH v_elem IN ARRAY NEW.allowed_providers LOOP
    IF v_elem !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' THEN
      RAISE EXCEPTION 'invalid provider identifier in allowed_providers' USING ERRCODE = '22023';
    END IF;
    IF lower(v_elem) IN ('openclaw', 'openclaw-t3-acp', 'hermes', 'hermes-t3-acp')
       OR lower(v_elem) ~ '^(openclaw|hermes)[-_]' THEN
      RAISE EXCEPTION 'mandatory owner-only provider is forbidden in delegated lead grants'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

  -- 3. Validate allowed_workspace_roots canonical non-root absolute paths.
  IF array_position(NEW.allowed_workspace_roots, NULL) IS NOT NULL THEN
    RAISE EXCEPTION 'allowed_workspace_roots must not contain NULL' USING ERRCODE = '22023';
  END IF;
  SELECT count(DISTINCT x) INTO v_distinct_count FROM unnest(NEW.allowed_workspace_roots) AS x;
  IF v_distinct_count <> array_length(NEW.allowed_workspace_roots, 1) THEN
    RAISE EXCEPTION 'allowed_workspace_roots must not contain duplicates' USING ERRCODE = '22023';
  END IF;
  FOREACH v_elem IN ARRAY NEW.allowed_workspace_roots LOOP
    IF char_length(v_elem) < 2
       OR char_length(v_elem) > 512
       OR left(v_elem, 1) <> '/'
       OR right(v_elem, 1) = '/'
       OR v_elem ~ '[\x00-\x1f\x7f]'
       OR strpos(v_elem, '//') > 0
       OR v_elem ~ '(^|/)(\.|\.\.)(/|$)' THEN
      RAISE EXCEPTION 'allowed_workspace_roots must contain canonical non-root absolute paths'
        USING ERRCODE = '22023';
    END IF;
  END LOOP;

  IF TG_OP = 'INSERT' THEN
    IF NEW.revoked_at IS NOT NULL OR NEW.revoked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'new delegated lead grant must not start revoked' USING ERRCODE = '22023';
    END IF;
    IF NEW.grant_epoch <> 1 THEN
      RAISE EXCEPTION 'new delegated lead grant must start at grant_epoch 1' USING ERRCODE = '22023';
    END IF;
    IF NEW.expires_at <= statement_timestamp()
       OR NEW.expires_at > statement_timestamp() + interval '30 days' THEN
      RAISE EXCEPTION 'delegated lead grant expires_at must be between now and 30 days'
        USING ERRCODE = '22023';
    END IF;
  ELSE
    -- Identity and hybrid PQ key pin columns are immutable.
    IF NEW.grant_id IS DISTINCT FROM OLD.grant_id
       OR NEW.workspace_id IS DISTINCT FROM OLD.workspace_id
       OR NEW.grantor_user_id IS DISTINCT FROM OLD.grantor_user_id
       OR NEW.lead_principal_id IS DISTINCT FROM OLD.lead_principal_id
       OR NEW.device_id IS DISTINCT FROM OLD.device_id
       OR NEW.delegated_key_id IS DISTINCT FROM OLD.delegated_key_id
       OR NEW.delegated_key_fingerprint_sha256 IS DISTINCT FROM OLD.delegated_key_fingerprint_sha256
       OR NEW.pq_protocol_floor IS DISTINCT FROM OLD.pq_protocol_floor
       OR NEW.delegated_key_pq_suite IS DISTINCT FROM OLD.delegated_key_pq_suite
       OR NEW.delegated_key_hybrid_fingerprint_sha384 IS DISTINCT FROM OLD.delegated_key_hybrid_fingerprint_sha384
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'delegated lead grant identity fields are immutable' USING ERRCODE = '22023';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'revoked delegated lead grant is immutable' USING ERRCODE = '22023';
    END IF;
    IF NEW.grant_epoch <= OLD.grant_epoch THEN
      RAISE EXCEPTION 'grant_epoch must strictly increase on update' USING ERRCODE = '22023';
    END IF;

    -- Clean revocation path: allowed even after workspace archive, lead demotion, or device revocation.
    IF NEW.revoked_at IS NOT NULL THEN
      IF NEW.device_generation IS DISTINCT FROM OLD.device_generation
         OR NEW.capabilities IS DISTINCT FROM OLD.capabilities
         OR NEW.allowed_providers IS DISTINCT FROM OLD.allowed_providers
         OR NEW.max_runtime_mode IS DISTINCT FROM OLD.max_runtime_mode
         OR NEW.allowed_workspace_roots IS DISTINCT FROM OLD.allowed_workspace_roots
         OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        RAISE EXCEPTION 'revocation must not modify grant scope fields' USING ERRCODE = '22023';
      END IF;
      RETURN NEW;
    END IF;

    -- Non-revocation update (narrow or renew): strictly monotonic narrowing only.
    IF NEW.revoked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'revoked_reason requires revoked_at' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.capabilities <@ OLD.capabilities) THEN
      RAISE EXCEPTION 'delegated lead grant capabilities can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.allowed_providers <@ OLD.allowed_providers) THEN
      RAISE EXCEPTION 'delegated lead grant allowed_providers can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NOT (NEW.allowed_workspace_roots <@ OLD.allowed_workspace_roots) THEN
      RAISE EXCEPTION 'delegated lead grant allowed_workspace_roots can only be narrowed' USING ERRCODE = '22023';
    END IF;
    v_old_rank := CASE OLD.max_runtime_mode
      WHEN 'approval-required' THEN 1
      WHEN 'auto-accept-edits' THEN 2
      WHEN 'auto' THEN 3
    END;
    v_new_rank := CASE NEW.max_runtime_mode
      WHEN 'approval-required' THEN 1
      WHEN 'auto-accept-edits' THEN 2
      WHEN 'auto' THEN 3
    END;
    IF v_new_rank > v_old_rank THEN
      RAISE EXCEPTION 'delegated lead grant max_runtime_mode can only be narrowed' USING ERRCODE = '22023';
    END IF;
    IF NEW.expires_at <= statement_timestamp()
       OR NEW.expires_at > statement_timestamp() + interval '30 days' THEN
      RAISE EXCEPTION 'delegated lead grant expires_at must be between now and 30 days'
        USING ERRCODE = '22023';
    END IF;
  END IF;

  -- 4. Live workspace, owner, active Workspace Lead, local seat, and enrolled host device liveness.
  SELECT EXISTS (
    SELECT 1
    FROM swarm.workspaces AS w
    JOIN swarm.memberships AS m
      ON m.workspace_id = w.workspace_id
     AND m.user_id = NEW.grantor_user_id
    JOIN swarm.agent_principals AS p
      ON p.principal_id = NEW.lead_principal_id
     AND p.owner_user_id = NEW.grantor_user_id
    JOIN swarm.agent_workspace_memberships AS awm
      ON awm.workspace_id = w.workspace_id
     AND awm.principal_id = NEW.lead_principal_id
     AND awm.owner_user_id = NEW.grantor_user_id
    JOIN swarm.devices AS d
      ON d.device_id = NEW.device_id
     AND d.user_id = NEW.grantor_user_id
    WHERE w.workspace_id = NEW.workspace_id
      AND w.archived_at IS NULL
      AND w.lead_agent_principal_id = NEW.lead_principal_id
      AND m.role = 'owner'
      AND m.revoked_at IS NULL
      AND p.transport = 'local'
      AND NOT p.turn_only
      AND p.revoked_at IS NULL
      AND awm.revoked_at IS NULL
      AND d.device_kind = 'host'
      AND d.revoked_at IS NULL
      AND d.device_generation = NEW.device_generation
      AND NOT EXISTS (
        SELECT 1
        FROM swarm.revocation_tombstones AS rt
        WHERE (rt.kind = 'agent_principal' AND rt.target_id = NEW.lead_principal_id)
           OR (rt.kind = 'device' AND rt.target_id = NEW.device_id)
      )
  ) INTO v_live_ok;

  IF NOT v_live_ok THEN
    RAISE EXCEPTION 'delegated lead grant requires active workspace owner, active local Workspace Lead, and matching active host device'
      USING ERRCODE = '22023';
  END IF;

  RETURN NEW;
END;
$$;

-- 4. Update swarm_read SECURITY DEFINER projections (CREATE OR REPLACE preserves exact ACLs).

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

CREATE OR REPLACE FUNCTION swarm_read.my_lead_host_orchestration_grants()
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
    'grants',
    coalesce(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'grant_id', g.grant_id,
            'workspace_id', g.workspace_id,
            'grantor_user_id', g.grantor_user_id,
            'lead_principal_id', g.lead_principal_id,
            'device_id', g.device_id,
            'device_generation', g.device_generation,
            'grant_epoch', g.grant_epoch,
            'delegated_key_id', g.delegated_key_id,
            'delegated_key_fingerprint_sha256', g.delegated_key_fingerprint_sha256,
            'pq_protocol_floor', g.pq_protocol_floor,
            'delegated_key_pq_suite', g.delegated_key_pq_suite,
            'delegated_key_hybrid_fingerprint_sha384', g.delegated_key_hybrid_fingerprint_sha384,
            'capabilities', to_jsonb(g.capabilities),
            'allowed_providers', to_jsonb(g.allowed_providers),
            'max_runtime_mode', g.max_runtime_mode,
            'allowed_workspace_roots', to_jsonb(g.allowed_workspace_roots),
            'expires_at', g.expires_at,
            'created_at', g.created_at,
            'updated_at', g.updated_at,
            'revoked_at', g.revoked_at,
            'revoked_reason', g.revoked_reason
          )
          ORDER BY g.created_at DESC, g.grant_id
        )
        FROM swarm.lead_host_orchestration_grants AS g
        WHERE g.grantor_user_id = v_viewer
      ),
      '[]'::jsonb
    )
  );
END;
$$;

CREATE OR REPLACE FUNCTION swarm_read.relay_delegated_lead_ticket_context(
  p_grant_id uuid,
  p_device_id uuid,
  p_token_hash bytea
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_tok record;
  v_grant record;
  v_out jsonb;
BEGIN
  IF p_grant_id IS NULL OR p_device_id IS NULL OR p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  SELECT
    t.token_id,
    t.principal_id,
    t.device_id,
    t.revoked_at AS token_revoked_at,
    t.expires_at AS token_expires_at,
    t.surrender_only,
    t.renewal_grant_id,
    r.ended_at AS run_ended_at,
    d.revoked_at AS device_revoked_at,
    p.owner_user_id,
    p.transport AS principal_transport,
    p.turn_only AS principal_turn_only,
    p.revoked_at AS principal_revoked_at,
    rg.revoked_at AS grant_revoked_at,
    rg.suspension_active AS grant_suspension_active,
    rg.horizon_expires_at AS grant_horizon_expires_at,
    rg.connection_expired_at AS grant_connection_expired_at,
    rg.connection_expires_at AS grant_connection_expires_at
  INTO v_tok
  FROM swarm.agent_tokens AS t
  JOIN swarm.agent_runs AS r
    ON r.run_id = t.run_id
  JOIN swarm.devices AS d
    ON d.device_id = t.device_id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = t.principal_id
  LEFT JOIN swarm.renewal_grants AS rg
    ON rg.renewal_grant_id = t.renewal_grant_id
  WHERE t.token_hash = p_token_hash;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'unauthenticated');
  END IF;

  IF v_tok.token_revoked_at IS NOT NULL
     OR v_tok.token_expires_at <= statement_timestamp()
     OR v_tok.surrender_only
     OR v_tok.run_ended_at IS NOT NULL
     OR v_tok.device_revoked_at IS NOT NULL
     OR v_tok.principal_transport <> 'local'
     OR v_tok.principal_turn_only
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

  SELECT
    g.grant_id,
    g.grant_epoch,
    g.workspace_id,
    g.grantor_user_id,
    g.lead_principal_id,
    g.device_id,
    g.device_generation,
    g.delegated_key_id,
    g.delegated_key_fingerprint_sha256,
    g.pq_protocol_floor,
    g.delegated_key_pq_suite,
    g.delegated_key_hybrid_fingerprint_sha384,
    g.capabilities,
    g.allowed_providers,
    g.max_runtime_mode,
    g.allowed_workspace_roots,
    g.expires_at,
    d.control_key_epoch
  INTO v_grant
  FROM swarm.lead_host_orchestration_grants AS g
  JOIN swarm.workspaces AS w
    ON w.workspace_id = g.workspace_id
  JOIN swarm.memberships AS m
    ON m.workspace_id = g.workspace_id
   AND m.user_id = g.grantor_user_id
  JOIN swarm.agent_workspace_memberships AS awm
    ON awm.workspace_id = g.workspace_id
   AND awm.principal_id = g.lead_principal_id
   AND awm.owner_user_id = g.grantor_user_id
  JOIN swarm.devices AS d
    ON d.device_id = g.device_id
   AND d.user_id = g.grantor_user_id
  WHERE g.grant_id = p_grant_id
    AND g.device_id = p_device_id
    AND g.lead_principal_id = v_tok.principal_id
    AND g.grantor_user_id = v_tok.owner_user_id
    AND g.revoked_at IS NULL
    AND g.expires_at > statement_timestamp()
    AND w.archived_at IS NULL
    AND w.lead_agent_principal_id = g.lead_principal_id
    AND m.role = 'owner'
    AND m.revoked_at IS NULL
    AND awm.revoked_at IS NULL
    AND d.device_kind = 'host'
    AND d.revoked_at IS NULL
    AND d.device_generation = g.device_generation
    AND NOT EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE (rt.kind = 'device' AND rt.target_id = d.device_id)
         OR (rt.kind = 'agent_principal' AND rt.target_id = g.lead_principal_id)
    );

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'forbidden');
  END IF;

  v_out := jsonb_build_object(
    'status', 'ok',
    'grant_id', v_grant.grant_id,
    'grant_epoch', v_grant.grant_epoch,
    'workspace_id', v_grant.workspace_id,
    'grantor_user_id', v_grant.grantor_user_id,
    'lead_principal_id', v_grant.lead_principal_id,
    'device_id', v_grant.device_id,
    'device_generation', v_grant.device_generation,
    'control_key_epoch', v_grant.control_key_epoch,
    'delegated_key_id', v_grant.delegated_key_id,
    'delegated_key_fingerprint_sha256', v_grant.delegated_key_fingerprint_sha256,
    'capabilities', to_jsonb(v_grant.capabilities),
    'allowed_providers', to_jsonb(v_grant.allowed_providers),
    'max_runtime_mode', v_grant.max_runtime_mode,
    'allowed_workspace_roots', to_jsonb(v_grant.allowed_workspace_roots),
    'grant_expires_at', v_grant.expires_at
  );
  IF v_grant.pq_protocol_floor = 2 THEN
    v_out := v_out || jsonb_build_object(
      'pq_protocol_floor', v_grant.pq_protocol_floor,
      'delegated_key_pq_suite', v_grant.delegated_key_pq_suite,
      'delegated_key_hybrid_fingerprint_sha384', v_grant.delegated_key_hybrid_fingerprint_sha384
    );
  END IF;
  RETURN v_out;
END;
$$;

CREATE OR REPLACE FUNCTION swarm_read.relay_host_delegated_grant_status(
  p_device_id uuid,
  p_device_generation bigint,
  p_grant_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_grant record;
  v_reason text := NULL;
  v_grant_json jsonb;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_grant_id IS NULL THEN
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

  SELECT
    g.grant_id,
    g.grant_epoch,
    g.workspace_id,
    g.grantor_user_id,
    g.lead_principal_id,
    g.device_id,
    g.device_generation,
    g.delegated_key_id,
    g.delegated_key_fingerprint_sha256,
    g.pq_protocol_floor,
    g.delegated_key_pq_suite,
    g.delegated_key_hybrid_fingerprint_sha384,
    g.capabilities,
    g.allowed_providers,
    g.max_runtime_mode,
    g.allowed_workspace_roots,
    g.expires_at,
    g.revoked_at,
    w.archived_at AS workspace_archived_at,
    w.lead_agent_principal_id AS workspace_lead_principal_id,
    m.role AS grantor_role,
    m.revoked_at AS grantor_membership_revoked_at,
    p.transport AS principal_transport,
    p.turn_only AS principal_turn_only,
    p.revoked_at AS principal_revoked_at,
    awm.principal_id AS seat_membership_principal_id,
    awm.revoked_at AS seat_membership_revoked_at,
    EXISTS (
      SELECT 1
      FROM swarm.revocation_tombstones AS rt
      WHERE rt.kind = 'agent_principal'
        AND rt.target_id = g.lead_principal_id
    ) AS principal_tombstoned
  INTO v_grant
  FROM swarm.lead_host_orchestration_grants AS g
  JOIN swarm.workspaces AS w
    ON w.workspace_id = g.workspace_id
  LEFT JOIN swarm.memberships AS m
    ON m.workspace_id = g.workspace_id
   AND m.user_id = g.grantor_user_id
  JOIN swarm.agent_principals AS p
    ON p.principal_id = g.lead_principal_id
   AND p.owner_user_id = g.grantor_user_id
  LEFT JOIN swarm.agent_workspace_memberships AS awm
    ON awm.workspace_id = g.workspace_id
   AND awm.principal_id = g.lead_principal_id
   AND awm.owner_user_id = g.grantor_user_id
  WHERE g.grant_id = p_grant_id
    AND g.device_id = v_device.device_id
    AND g.grantor_user_id = v_device.user_id;

  IF NOT FOUND THEN
    v_reason := 'grant_not_found';
  ELSIF v_grant.revoked_at IS NOT NULL THEN
    v_reason := 'grant_revoked';
  ELSIF v_grant.expires_at <= statement_timestamp() THEN
    v_reason := 'grant_expired';
  ELSIF v_grant.device_generation <> v_device.device_generation THEN
    v_reason := 'device_generation_mismatch';
  ELSIF v_grant.workspace_archived_at IS NOT NULL THEN
    v_reason := 'workspace_archived';
  ELSIF v_grant.workspace_lead_principal_id IS DISTINCT FROM v_grant.lead_principal_id THEN
    v_reason := 'lead_demoted';
  ELSIF v_grant.grantor_role IS DISTINCT FROM 'owner' OR v_grant.grantor_membership_revoked_at IS NOT NULL THEN
    v_reason := 'grantor_not_owner';
  ELSIF v_grant.principal_transport <> 'local'
     OR v_grant.principal_turn_only
     OR v_grant.principal_revoked_at IS NOT NULL
     OR v_grant.principal_tombstoned THEN
    v_reason := 'principal_revoked';
  ELSIF v_grant.seat_membership_principal_id IS NULL OR v_grant.seat_membership_revoked_at IS NOT NULL THEN
    v_reason := 'seat_removed_from_workspace';
  END IF;

  IF v_reason IS NOT NULL THEN
    RETURN jsonb_build_object(
      'device_id', v_device.device_id,
      'device_generation', v_device.device_generation,
      'owner_user_id', v_device.user_id,
      'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
      'control_key_epoch', v_device.control_key_epoch,
      'active', false,
      'reason', v_reason
    );
  END IF;

  v_grant_json := jsonb_build_object(
    'grant_id', v_grant.grant_id,
    'grant_epoch', v_grant.grant_epoch,
    'workspace_id', v_grant.workspace_id,
    'grantor_user_id', v_grant.grantor_user_id,
    'lead_principal_id', v_grant.lead_principal_id,
    'device_id', v_grant.device_id,
    'device_generation', v_grant.device_generation,
    'delegated_key_id', v_grant.delegated_key_id,
    'delegated_key_fingerprint_sha256', v_grant.delegated_key_fingerprint_sha256,
    'capabilities', to_jsonb(v_grant.capabilities),
    'allowed_providers', to_jsonb(v_grant.allowed_providers),
    'max_runtime_mode', v_grant.max_runtime_mode,
    'allowed_workspace_roots', to_jsonb(v_grant.allowed_workspace_roots),
    'grant_expires_at', v_grant.expires_at
  );
  IF v_grant.pq_protocol_floor = 2 THEN
    v_grant_json := v_grant_json || jsonb_build_object(
      'pq_protocol_floor', v_grant.pq_protocol_floor,
      'delegated_key_pq_suite', v_grant.delegated_key_pq_suite,
      'delegated_key_hybrid_fingerprint_sha384', v_grant.delegated_key_hybrid_fingerprint_sha384
    );
  END IF;

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'control_key_epoch', v_device.control_key_epoch,
    'active', true,
    'grant', v_grant_json
  );
END;
$$;
