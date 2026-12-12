-- NULL means ineligible. Only an otherwise eligible seat can yield an ownership refusal.
-- Keep the auth schema and input ownership helpers private to the definer.
CREATE FUNCTION swarm.lead_candidate_owned(p_workspace uuid, p_principal uuid, p_kind text, p_actor uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT swarm.verified_input_owner(p.owner_user_id)
    AND swarm.input_author_matches(p_workspace, p.owner_user_id, p_kind, p_actor)
  FROM swarm.agent_principals p
  JOIN swarm.agent_workspace_memberships am ON am.principal_id = p.principal_id
    AND am.workspace_id = p_workspace AND am.revoked_at IS NULL
  JOIN swarm.memberships m ON m.workspace_id = p_workspace
    AND m.user_id = p.owner_user_id AND m.revoked_at IS NULL
  WHERE p.principal_id = p_principal AND p.revoked_at IS NULL
    AND p.transport = 'local' AND NOT p.turn_only
    AND NOT EXISTS (SELECT 1 FROM swarm.agent_join_credentials c WHERE c.registrar_principal_id = p_principal)
$$;
ALTER FUNCTION swarm.lead_candidate_owned(uuid,uuid,text,uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.lead_candidate_owned(uuid,uuid,text,uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.lead_candidate_owned(uuid,uuid,text,uuid) TO swarm_command;

-- CREATE OR REPLACE preserves both setters' ownership and ACLs.
CREATE OR REPLACE FUNCTION swarm.set_workspace_lead(p_workspace uuid, p_principal uuid, p_actor uuid)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM swarm.memberships m JOIN swarm.workspaces w ON w.workspace_id = m.workspace_id
    WHERE m.workspace_id = p_workspace AND m.user_id = p_actor AND m.revoked_at IS NULL
      AND m.role IN ('owner','admin') AND w.archived_at IS NULL
  ) THEN RETURN false; END IF;
  IF p_principal IS NOT NULL AND
     swarm.lead_candidate_owned(p_workspace, p_principal, 'user', p_actor) IS NOT TRUE THEN
    RETURN false;
  END IF;
  UPDATE swarm.workspaces SET lead_agent_principal_id = p_principal
  WHERE workspace_id = p_workspace AND archived_at IS NULL;
  RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION swarm.set_workspace_lead_as_lead(
  p_workspace uuid, p_target_principal uuid, p_lead_principal uuid
) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_workspace IS NULL OR p_lead_principal IS NULL
    OR swarm.workspace_lead_admin_live(p_workspace, p_lead_principal) IS NOT TRUE THEN
    RETURN false;
  END IF;
  IF p_target_principal IS NOT NULL AND
     swarm.lead_candidate_owned(p_workspace, p_target_principal, 'agent', p_lead_principal) IS NOT TRUE THEN
    RETURN false;
  END IF;
  UPDATE swarm.workspaces SET lead_agent_principal_id = p_target_principal
  WHERE workspace_id = p_workspace AND archived_at IS NULL;
  RETURN FOUND;
END $$;
