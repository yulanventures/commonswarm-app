-- Positive, narrowly scoped retirement projection for hosted MCP cross-grant reclaim.
-- Exposes ONLY a boolean (`refresh_family_tombstoned`) for an exact (grant_id, owner_user_id)
-- tuple so `swarm_command` can positively verify refresh-family retirement inside the mutation
-- transaction without reading `commonswarm_oauth.refresh_family_tombstones` directly and
-- without ever conflating grant expiry or owner revocation with refresh-family retirement.
SET search_path = swarm, pg_catalog, public;

CREATE FUNCTION swarm.hosted_grant_refresh_family_tombstoned(
  p_grant_id uuid,
  p_owner_user_id uuid
)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $fn$
  SELECT EXISTS (
    SELECT 1
    FROM swarm.hosted_mcp_grants AS g
    JOIN commonswarm_oauth.refresh_family_tombstones AS t
      ON t.grant_id = g.provider_grant_id
    WHERE g.grant_id = p_grant_id
      AND g.owner_user_id = p_owner_user_id
  )
$fn$;

ALTER FUNCTION swarm.hosted_grant_refresh_family_tombstoned(uuid, uuid) OWNER TO swarm_admin;
REVOKE ALL ON FUNCTION swarm.hosted_grant_refresh_family_tombstoned(uuid, uuid)
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime;
GRANT EXECUTE ON FUNCTION swarm.hosted_grant_refresh_family_tombstoned(uuid, uuid)
  TO swarm_command;
