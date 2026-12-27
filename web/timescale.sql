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
SELECT create_hypertable('object_samples','t',chunk_time_interval=>21600::bigint,if_not_exists=>true);
CREATE TABLE IF NOT EXISTS object_m1(
 t BIGINT NOT NULL, object_id TEXT NOT NULL, cidr TEXT NOT NULL, mode TEXT NOT NULL,
 dt BIGINT NOT NULL, packets NUMERIC NOT NULL, bytes NUMERIC NOT NULL,
 hits NUMERIC NOT NULL, drops NUMERIC NOT NULL, rate_hits NUMERIC NOT NULL,
 acl_hits NUMERIC NOT NULL, block_hits NUMERIC NOT NULL, tcp_hits NUMERIC NOT NULL,
 state_miss NUMERIC NOT NULL, PRIMARY KEY(t,object_id,cidr,mode));
SELECT create_hypertable('object_m1','t',chunk_time_interval=>604800::bigint,if_not_exists=>true);
CREATE INDEX IF NOT EXISTS object_m1_lookup ON object_m1(object_id,cidr,t DESC);
