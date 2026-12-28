"""Single-node configuration and time-series repositories."""
import os
import sqlite3
from contextlib import contextmanager, closing
from pathlib import Path

DSN = os.getenv("TG_DATABASE_URL")
if DSN:
    import psycopg
    from psycopg.rows import dict_row
    ERRORS = (sqlite3.Error, psycopg.Error)
else:
    ERRORS = (sqlite3.Error,)

# Whitelisted table names, bucket widths and maximum retention in days.
TIERS = (("m10s",10,7), ("m1",60,90), ("m5",300,180), ("h1",3600,1095), ("d1",86400,3650))


class Postgres:
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, args=()):
        return self.conn.execute(sql.replace("?", "%s"), args)

    def commit(self):
        self.conn.commit()


@contextmanager
def connect(data):
    if DSN:
        with psycopg.connect(DSN, row_factory=dict_row, connect_timeout=3,
                             options="-c statement_timeout=10000 -c lock_timeout=2000") as conn:
            yield Postgres(conn)
    else:
        with closing(sqlite3.connect(data / "console.db")) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn


def initialize(c):
    if DSN:
        c.execute("SELECT pg_advisory_xact_lock(728035)")
    else:
        c.execute("PRAGMA journal_mode=WAL")
    for statement in (Path(__file__).with_name("schema.sql")).read_text().split(";"):
        if statement.strip():
            c.execute(statement)
    if DSN:
        c.conn.execute(Path(__file__).with_name("timescale.sql").read_text())
    # Additive migration preserves historical counters; zero means no
    # independent discard counter was recorded by older producers.
    for table in ("object_samples","incidents",*(("object_m1",) if DSN else ())):
        if DSN:
            c.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS protocol_hits BIGINT NOT NULL DEFAULT 0")
        elif not any(r["name"]=="protocol_hits" for r in c.execute(f"PRAGMA table_info({table})")):
            c.execute(f"ALTER TABLE {table} ADD COLUMN protocol_hits BIGINT NOT NULL DEFAULT 0")


def expire(c, now, days):
    if DSN:
        # Time-based chunk removal never touches the current partial chunk.
        for table, _, retention in (("samples",1,1), *TIERS):
            c.execute(f"SELECT drop_chunks('{table}', older_than => ?::bigint)",
                      (now-retention*86400,))
    else:
        c.execute("DELETE FROM samples WHERE t < ?", (now-days*86400,))
    c.execute("DELETE FROM alerts WHERE t < ?", (now-days*86400,))
    c.execute("DELETE FROM sessions WHERE expires <= ?", (now,))


def series(c, end, span):
    table, width = "samples", 1
    if DSN:
        table, width = {900:("samples",1),3600:("m10s",10),86400:("m1",60),
                        604800:("m5",300),2592000:("h1",3600),31536000:("d1",86400)}[span]
    # A sample ending at t belongs to [t-1, t). Snap to completed bucket
    # boundaries to avoid counting a partial first interval as a whole.
    end = end//width*width
    step = max(width, span//150//width*width)
    if width == 1:
        fields = "max(8.0*bytes/dt) peak_bps,max(1.0*packets/dt) peak_pps,count(*) samples"
    else:
        fields = "max(peak_bps) peak_bps,max(peak_pps) peak_pps,sum(n) samples"
    rows = c.execute(f"""SELECT max(t) t,sum(dt) dt,sum(packets) packets,sum(bytes) bytes,
        sum(tcp) tcp,sum(udp) udp,{fields} FROM {table}
        WHERE t>? AND t<=? GROUP BY (t-1)/? ORDER BY max(t)""", (end-span,end,step))
    return [dict(r) for r in rows], end, width


def append(c, batch):
    """One atomic raw insert and one grouped upsert per affected tier.

    Only rows returned from the deduplicating insert contribute to aggregates
    and alerts, even if a crash forces an entire outbox batch to be replayed.
    """
    if not batch:
        return
    unique = {}
    for sample, hits in batch:
        unique.setdefault(sample[0], (sample,hits))
    values = ",".join(["(?,?,?,?,?,?)"]*len(unique))
    args = [n for sample,_ in unique.values() for n in sample]
    inserted = c.execute("INSERT INTO samples VALUES "+values+
                         " ON CONFLICT(t) DO NOTHING RETURNING t", args).fetchall()
    if not inserted:
        return
    samples = []
    for row in inserted:
        sample,hits = unique[row["t"]]
        samples.append(sample)
        for hit in hits:
            c.execute("INSERT INTO alerts VALUES(?,?,?,?,?)",(sample[0],*hit))
    if not DSN:
        return
    for table,width,_ in TIERS:
        bins = {}
        for t,dt,packets,size,tcp,udp in samples:
            end = ((t-1)//width+1)*width
            totals = bins.setdefault(end,[end,0,0,0,0,0,0.,0.,0])
            for idx,value in enumerate((dt,packets,size,tcp,udp),1):
                totals[idx] += value
            totals[6] = max(totals[6],8*size/dt)
            totals[7] = max(totals[7],packets/dt)
            totals[8] += 1
        values = ",".join(["(?,?,?,?,?,?,?,?,?)"]*len(bins))
        c.execute(f"""INSERT INTO {table} AS a VALUES {values}
            ON CONFLICT(t) DO UPDATE SET dt=a.dt+excluded.dt, packets=a.packets+excluded.packets,
            bytes=a.bytes+excluded.bytes, tcp=a.tcp+excluded.tcp, udp=a.udp+excluded.udp,
            peak_bps=greatest(a.peak_bps,excluded.peak_bps),
            peak_pps=greatest(a.peak_pps,excluded.peak_pps), n=a.n+excluded.n""",
            [n for totals in bins.values() for n in totals])
