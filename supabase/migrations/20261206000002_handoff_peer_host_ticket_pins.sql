-- Provision live peer host pins (`peer_hosts`) and active `owner_workspace_ids` inside the
-- signed Producer Relay Ticket returned by `swarm_read.relay_host_producer_context(p_device_id, p_device_generation)`.
--
-- Security invariants:
-- - Includes ONLY other active, non-revoked `device_kind = 'host'` devices owned by the
--   exact same `user_id`, excluding any device present in `swarm.revocation_tombstones`.
-- - Carries `owner_workspace_ids` once at top level (bounded to 64 active, non-archived
--   workspaces where the owner currently holds an unrevoked `swarm.memberships` row) and
--   compact `peer_hosts` entries (bounded to 32 peers) so the signed JWT stays well under
--   the 16 KiB relay Authorization header ceiling.
-- - Because `peer_hosts` and `owner_workspace_ids` ride inside the ES256-signed (and
--   PQ-attested) 60s Producer Relay Ticket refreshed by RelayBridge on startup and every
--   refresh interval, peer revocations, workspace membership revocations, and identity key
--   rotations propagate automatically with zero manual config.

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
  v_owner_workspace_ids jsonb;
  v_peer_hosts jsonb;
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

  SELECT coalesce(
    jsonb_agg(sub.workspace_id ORDER BY sub.workspace_id),
    '[]'::jsonb
  )
  INTO v_owner_workspace_ids
  FROM (
    SELECT m.workspace_id
    FROM swarm.memberships AS m
    JOIN swarm.workspaces AS w
      ON w.workspace_id = m.workspace_id
    WHERE m.user_id = v_device.user_id
      AND m.revoked_at IS NULL
      AND w.archived_at IS NULL
    ORDER BY m.workspace_id
    LIMIT 64
  ) AS sub;

  SELECT coalesce(
    jsonb_agg(
      jsonb_build_object(
        'device_id', peer.device_id,
        'device_generation', peer.device_generation,
        'identity_pubkey_ed25519', peer.identity_pubkey_ed25519
      )
      ORDER BY peer.created_at, peer.device_id
    ),
    '[]'::jsonb
  )
  INTO v_peer_hosts
  FROM (
    SELECT
      pd.device_id,
      pd.device_generation,
      pd.identity_pubkey_ed25519,
      pd.created_at
    FROM swarm.devices AS pd
    WHERE pd.user_id = v_device.user_id
      AND pd.device_kind = 'host'
      AND pd.device_id <> v_device.device_id
      AND pd.revoked_at IS NULL
      AND pd.identity_pubkey_ed25519 IS NOT NULL
      AND NOT EXISTS (
        SELECT 1
        FROM swarm.revocation_tombstones AS rt
        WHERE rt.kind = 'device'
          AND rt.target_id = pd.device_id
      )
    ORDER BY pd.created_at, pd.device_id
    LIMIT 32
  ) AS peer;

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'control_key_epoch', v_device.control_key_epoch,
    'active_control_key_ids', v_active_key_ids,
    'bindings', v_bindings,
    'owner_workspace_ids', v_owner_workspace_ids,
    'peer_hosts', v_peer_hosts
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_host_producer_context(uuid, bigint) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint)
  TO swarm_read;
