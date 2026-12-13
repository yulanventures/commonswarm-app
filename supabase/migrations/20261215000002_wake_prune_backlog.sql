SET LOCAL ROLE swarm_admin;

CREATE OR REPLACE FUNCTION swarm_wake.prune() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  batch_size CONSTANT pg_catalog.int4 := 1000;
  stop_at CONSTANT pg_catalog.timestamptz := pg_catalog.clock_timestamp() + interval '10 seconds';
  nonce_count pg_catalog.int4 := batch_size;
  claim_count pg_catalog.int4 := batch_size;
BEGIN
  -- Share the budget in rounds so a nonce backlog cannot starve claims.
  WHILE nonce_count = batch_size OR claim_count = batch_size LOOP
    IF nonce_count = batch_size THEN
      DELETE FROM swarm_wake.nonces WHERE ctid IN (
        SELECT ctid FROM swarm_wake.nonces WHERE purge_after <= pg_catalog.statement_timestamp()
        ORDER BY purge_after LIMIT batch_size FOR UPDATE SKIP LOCKED
      );
      GET DIAGNOSTICS nonce_count = ROW_COUNT;
    END IF;
    IF claim_count = batch_size THEN
      DELETE FROM swarm_wake.claims WHERE ctid IN (
        SELECT ctid FROM swarm_wake.claims WHERE deadline <= pg_catalog.statement_timestamp()
        ORDER BY deadline LIMIT batch_size FOR UPDATE SKIP LOCKED
      );
      GET DIAGNOSTICS claim_count = ROW_COUNT;
    END IF;
    EXIT WHEN pg_catalog.clock_timestamp() >= stop_at;
  END LOOP;
END
$$;

REVOKE ALL ON FUNCTION swarm_wake.prune()
  FROM PUBLIC, anon, authenticated, swarm_read, swarm_command, commonswarm_oauth_runtime, service_role;
RESET ROLE;
