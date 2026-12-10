-- Cryptographically attested same-owner inbox wake context for relay-auth.
-- Returns metadata only (zero signal body) so relay-auth can mint a short-lived signed
-- wake attestation JWT strictly when the sender is a live same-owner user or agent.

CREATE FUNCTION swarm_read.relay_host_wake_attestation_context(
  p_device_id uuid,
  p_device_generation bigint,
  p_binding_id uuid,
  p_binding_epoch bigint,
  p_workspace_id uuid,
  p_principal_id uuid,
  p_signal_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
  v_device record;
  v_signal record;
  v_sender_owner_relation text;
BEGIN
  IF p_device_id IS NULL
     OR p_device_generation IS NULL
     OR p_device_generation < 1
     OR p_binding_id IS NULL
     OR p_binding_epoch IS NULL
     OR p_binding_epoch < 1
     OR p_workspace_id IS NULL
     OR p_principal_id IS NULL
     OR p_signal_id IS NULL THEN
    RETURN NULL;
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

  -- Verify live owner membership in an unarchived workspace, live local seat + workspace seat membership, and active inbox binding.
  IF NOT EXISTS (
    SELECT 1
    FROM swarm.memberships AS owner_member
    JOIN swarm.workspaces AS w
      ON w.workspace_id = owner_member.workspace_id
     AND w.archived_at IS NULL
    WHERE owner_member.workspace_id = p_workspace_id
      AND owner_member.user_id = v_device.user_id
      AND owner_member.revoked_at IS NULL
  ) THEN
    RETURN NULL;
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM swarm.agent_principals AS p
    JOIN swarm.agent_workspace_memberships AS seat
      ON seat.principal_id = p.principal_id
     AND seat.workspace_id = p_workspace_id
     AND seat.owner_user_id = v_device.user_id
     AND seat.revoked_at IS NULL
    JOIN swarm.agent_thread_bindings AS b
      ON b.binding_id = p_binding_id
     AND b.binding_epoch = p_binding_epoch
     AND b.principal_id = p.principal_id
     AND b.owner_user_id = v_device.user_id
     AND b.primary_workspace_id = p_workspace_id
     AND b.device_id = v_device.device_id
     AND b.device_generation = v_device.device_generation
     AND b.wake_thread_mode = 'inbox'
     AND b.engine_thread_id IS NOT NULL
     AND b.revoked_at IS NULL
    WHERE p.principal_id = p_principal_id
      AND p.owner_user_id = v_device.user_id
      AND p.transport = 'local'
      AND p.revoked_at IS NULL
  ) THEN
    RETURN NULL;
  END IF;

  -- Verify live, unacked, unexpired delivery row, live sender, and live channel access if channel-scoped.
  SELECT
    s.id AS signal_id,
    s.channel_id,
    s.from_principal AS sender_principal_id,
    s.from_kind AS sender_kind,
    s.kind AS signal_kind,
    CASE
      WHEN s.from_kind = 'user'
       AND author_member.user_id IS NOT NULL
       AND s.from_principal = v_device.user_id
        THEN 'same_owner'
      WHEN s.from_kind = 'user'
       AND author_member.user_id IS NOT NULL
        THEN 'cross_owner'
      WHEN s.from_kind = 'agent'
       AND author.principal_id IS NOT NULL
       AND author_member.user_id IS NOT NULL
       AND author.owner_user_id = v_device.user_id
        THEN 'same_owner'
      WHEN s.from_kind = 'agent'
       AND author.principal_id IS NOT NULL
       AND author_member.user_id IS NOT NULL
        THEN 'cross_owner'
      ELSE 'unknown'
    END::text AS sender_owner_relation
  INTO v_signal
  FROM swarm.signal_deliveries AS d
  JOIN swarm.signals AS s
    ON s.id = d.signal_id
   AND s.workspace_id = d.workspace_id
  LEFT JOIN swarm.agent_principals AS author
    ON s.from_kind = 'agent'
   AND author.principal_id = s.from_principal
   AND author.revoked_at IS NULL
   AND (
     EXISTS (
       SELECT 1
       FROM swarm.agent_workspace_memberships AS author_seat
       WHERE author_seat.principal_id = author.principal_id
         AND author_seat.workspace_id = s.workspace_id
         AND author_seat.owner_user_id = author.owner_user_id
         AND author_seat.revoked_at IS NULL
     )
     OR (
       author.workspace_id = s.workspace_id
       AND NOT EXISTS (
         SELECT 1
         FROM swarm.agent_workspace_memberships AS any_seat
         WHERE any_seat.principal_id = author.principal_id
           AND any_seat.workspace_id = s.workspace_id
       )
     )
   )
  LEFT JOIN swarm.memberships AS author_member
    ON author_member.workspace_id = s.workspace_id
   AND author_member.user_id = coalesce(
     author.owner_user_id,
     CASE WHEN s.from_kind = 'user' THEN s.from_principal END
   )
   AND author_member.revoked_at IS NULL
  WHERE d.workspace_id = p_workspace_id
    AND d.signal_id = p_signal_id
    AND d.recipient_agent_principal_id = p_principal_id
    AND d.acked_at IS NULL
    AND d.lease_id IS NOT NULL
    AND d.leased_until > statement_timestamp()
    AND s.until > statement_timestamp()
    AND author_member.user_id IS NOT NULL
    AND (s.from_kind = 'user' OR author.principal_id IS NOT NULL)
    AND (
      s.channel_id IS NULL
      OR (
        swarm.actor_can_access_channel(s.workspace_id, s.channel_id, s.from_kind, s.from_principal)
        AND swarm.actor_can_access_channel(s.workspace_id, s.channel_id, 'agent', p_principal_id)
      )
    );

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_sender_owner_relation := v_signal.sender_owner_relation;

  RETURN jsonb_build_object(
    'device_id', v_device.device_id,
    'device_generation', v_device.device_generation,
    'owner_user_id', v_device.user_id,
    'identity_pubkey_ed25519', v_device.identity_pubkey_ed25519,
    'binding_id', p_binding_id,
    'binding_epoch', p_binding_epoch,
    'workspace_id', p_workspace_id,
    'principal_id', p_principal_id,
    'signal_id', v_signal.signal_id,
    'channel_id', v_signal.channel_id,
    'sender_principal_id', v_signal.sender_principal_id,
    'sender_kind', v_signal.sender_kind,
    'signal_kind', v_signal.signal_kind,
    'sender_owner_relation', v_sender_owner_relation
  );
END;
$$;

ALTER FUNCTION swarm_read.relay_host_wake_attestation_context(
  uuid, bigint, uuid, bigint, uuid, uuid, uuid
) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_wake_attestation_context(
  uuid, bigint, uuid, bigint, uuid, uuid, uuid
) FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_wake_attestation_context(
  uuid, bigint, uuid, bigint, uuid, uuid, uuid
) TO swarm_read;
