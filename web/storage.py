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
