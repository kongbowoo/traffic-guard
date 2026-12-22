-- Provision the timescaledb extension once as a database administrator.
-- Integer UTC seconds. A single producer owns this database.
SELECT create_hypertable('samples','t',chunk_time_interval=>21600::bigint,if_not_exists=>true);
DO $$
DECLARE
    tier text;
    chunk_seconds bigint;
BEGIN
    FOR tier, chunk_seconds IN SELECT * FROM (VALUES
        ('m10s',86400),('m1',604800),('m5',2592000),('h1',31536000),('d1',31536000)) AS x(n,s)
    LOOP
        EXECUTE format('CREATE TABLE IF NOT EXISTS %I(
            t bigint PRIMARY KEY, dt bigint, packets numeric, bytes numeric,
            tcp numeric, udp numeric, peak_bps double precision, peak_pps double precision, n bigint)',tier);
        PERFORM create_hypertable(tier::regclass,'t',chunk_time_interval=>chunk_seconds,if_not_exists=>true);
    END LOOP;
END $$;

DROP TRIGGER IF EXISTS tg_rollup_insert ON samples;
