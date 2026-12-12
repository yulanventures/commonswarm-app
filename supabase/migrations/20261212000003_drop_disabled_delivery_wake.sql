SET LOCAL lock_timeout = '150ms';
DO $cleanup$
DECLARE
  started timestamptz;
  granted timestamptz;
  attempt integer := 0;
BEGIN
  LOOP
    attempt := attempt + 1;
    started := clock_timestamp();
    RAISE NOTICE 'hold cleanup wait start=% table=swarm.signal_deliveries attempt=%', started, attempt;
    BEGIN
      LOCK TABLE swarm.signal_deliveries IN ACCESS EXCLUSIVE MODE;
      granted := clock_timestamp();
      EXIT;
    EXCEPTION WHEN lock_not_available OR deadlock_detected THEN
      IF attempt >= 10 THEN
        RAISE EXCEPTION 'wake cleanup could not lock deliveries after % attempts: %', attempt, SQLERRM
          USING ERRCODE = '55P03';
      END IF;
    END;
    -- The failed subtransaction released every partial grant before sleep.
    RAISE NOTICE 'hold cleanup released partial grants after attempt=%', attempt;
    PERFORM pg_sleep(0.05 + random() * 0.05);
  END LOOP;
  RAISE NOTICE 'hold cleanup acquired=% table=swarm.signal_deliveries attempt=% wait_ms=%', granted, attempt,
    round(extract(epoch FROM granted - started) * 1000, 3);
  DROP TRIGGER signal_deliveries_wake_agent ON swarm.signal_deliveries;
  RAISE NOTICE 'hold cleanup locked phase: % ms', round(extract(epoch FROM clock_timestamp() - granted) * 1000, 3);
END;
$cleanup$;
