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

-- A successful raw insert and its five incremental aggregates commit together.
-- Duplicates skipped by ON CONFLICT never reach the AFTER INSERT trigger.
CREATE OR REPLACE FUNCTION tg_rollup() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    tier text;
    width bigint;
BEGIN
    FOR tier,width IN SELECT * FROM (VALUES
        ('m10s',10),('m1',60),('m5',300),('h1',3600),('d1',86400)) AS x(n,s)
    LOOP
        EXECUTE format('INSERT INTO %I AS a VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)
            ON CONFLICT(t) DO UPDATE SET dt=a.dt+excluded.dt, packets=a.packets+excluded.packets,
            bytes=a.bytes+excluded.bytes, tcp=a.tcp+excluded.tcp, udp=a.udp+excluded.udp,
            peak_bps=greatest(a.peak_bps,excluded.peak_bps),
            peak_pps=greatest(a.peak_pps,excluded.peak_pps), n=a.n+1',tier)
        USING time_bucket(width,NEW.t-1)+width,NEW.dt,NEW.packets,NEW.bytes,NEW.tcp,NEW.udp,
            8.0*NEW.bytes/NEW.dt,1.0*NEW.packets/NEW.dt;
    END LOOP;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS tg_rollup_insert ON samples;
CREATE TRIGGER tg_rollup_insert AFTER INSERT ON samples FOR EACH ROW EXECUTE FUNCTION tg_rollup();
