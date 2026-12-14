-- A workspace member can address another member's agent in channels without
-- learning its private thread id, computer identity, provider or binding epoch.
-- Keep the original roster, including historical authors, and its membership gate.
CREATE OR REPLACE VIEW swarm_read.agent_principals WITH (security_barrier = true) AS
SELECT p.principal_id, am.workspace_id, p.owner_user_id, p.name, p.created_at,
       coalesce(p.revoked_at, am.revoked_at) AS revoked_at, p.model, p.managed_at, p.transport, p.turn_only,
       (p.transport = 'local' AND p.revoked_at IS NULL AND am.revoked_at IS NULL AND EXISTS (
         SELECT 1
         FROM swarm.agent_thread_bindings AS b
         JOIN swarm.devices AS d
           ON d.device_id = b.device_id AND d.device_generation = b.device_generation
          AND d.user_id = b.owner_user_id AND d.device_kind = 'host' AND d.revoked_at IS NULL
         JOIN swarm.memberships AS m
           ON m.workspace_id = b.primary_workspace_id AND m.user_id = b.owner_user_id AND m.revoked_at IS NULL
         WHERE b.principal_id = p.principal_id AND b.owner_user_id = p.owner_user_id
           AND b.primary_workspace_id = am.workspace_id AND b.revoked_at IS NULL
           AND b.engine_thread_id IS NOT NULL
       )) AS is_thread_agent
FROM swarm.agent_principals AS p
JOIN swarm.agent_workspace_memberships AS am USING (principal_id, owner_user_id)
WHERE swarm.is_member(am.workspace_id, auth.uid())
  AND NOT EXISTS (
    SELECT 1 FROM swarm.agent_join_credentials AS c WHERE c.registrar_principal_id = p.principal_id
  );

-- A first sign-in can open the sole eligible workspace without fetching any
-- host IDs, keys or thread IDs. The human bootstrap reads only its own choices.
CREATE VIEW swarm_read.my_automatic_thread_workspaces WITH (security_barrier = true) AS
SELECT DISTINCT b.primary_workspace_id AS workspace_id
FROM swarm.agent_thread_bindings AS b
JOIN swarm_read.agent_principals AS a
  ON a.principal_id = b.principal_id AND a.owner_user_id = b.owner_user_id
 AND a.workspace_id = b.primary_workspace_id AND a.is_thread_agent
JOIN swarm.devices AS d
  ON d.device_id = b.device_id AND d.device_generation = b.device_generation
 AND d.user_id = b.owner_user_id AND d.device_kind = 'host' AND d.revoked_at IS NULL
JOIN swarm.host_account_identities AS h
  ON h.device_id = d.device_id AND h.device_generation = d.device_generation
 AND h.identity_pubkey_ed25519 = d.identity_pubkey_ed25519 AND h.pairing_mode = 'account_auto'
WHERE b.owner_user_id = auth.uid() AND b.revoked_at IS NULL AND b.engine_thread_id IS NOT NULL
  AND nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role' = 'authenticated'
  AND NOT (nullif(current_setting('request.jwt.claims', true), '')::jsonb ? 'agent_principal_id');

ALTER VIEW swarm_read.my_automatic_thread_workspaces OWNER TO swarm_admin;
REVOKE ALL ON swarm_read.my_automatic_thread_workspaces FROM PUBLIC, anon, authenticated, swarm_command;
GRANT SELECT ON swarm_read.my_automatic_thread_workspaces TO swarm_read;
