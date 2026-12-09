-- Preserve the producer ticket context and add membership roles in the same workspace order.
ALTER FUNCTION swarm_read.relay_host_producer_context(uuid, bigint) RENAME TO relay_host_producer_binding_context;
REVOKE ALL ON FUNCTION swarm_read.relay_host_producer_binding_context(uuid, bigint) FROM swarm_read;

CREATE FUNCTION swarm_read.relay_host_producer_context(p_device_id uuid, p_device_generation bigint)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  WITH authority AS MATERIALIZED (
    SELECT swarm_read.relay_host_producer_binding_context(p_device_id, p_device_generation) AS context
  )
  SELECT context || jsonb_build_object('stock_workspace_roles', (
    SELECT coalesce(jsonb_agg(m.role ORDER BY item.position), '[]'::jsonb)
    FROM jsonb_array_elements_text(context->'owner_workspace_ids') WITH ORDINALITY AS item(workspace_id, position)
    JOIN swarm.memberships AS m ON m.workspace_id = item.workspace_id::uuid
      AND m.user_id = (context->>'owner_user_id')::uuid AND m.revoked_at IS NULL
  ))
  FROM authority
  WHERE context IS NOT NULL;
$$;

ALTER FUNCTION swarm_read.relay_host_producer_context(uuid, bigint) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command;
GRANT EXECUTE ON FUNCTION swarm_read.relay_host_producer_context(uuid, bigint) TO swarm_read;
