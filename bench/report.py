"""Run only on a fresh isolated benchmark database, never the production instance."""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"web"))
import server
import storage

if storage.DSN and os.environ.get("TG_TEST_DB")!="isolated":
    sys.exit("Use an empty, isolated database with TG_TEST_DB=isolated")
with tempfile.TemporaryDirectory() as tmp:
    server.DATA = Path(tmp)
    server.setup()
    end = int(time.time())//300*300
    count = int(os.getenv("TG_BENCH_ROWS","604800"))
    with server.db() as c:
        if c.execute("SELECT 1 FROM samples LIMIT 1").fetchone():
            sys.exit("refusing to reuse a non-empty database")
        begin = time.perf_counter()
        if storage.DSN:
            c.execute("""INSERT INTO samples SELECT ?::bigint-i,1,1000,64000,800,200
                         FROM generate_series(0,?::integer) i""",(end,count-1))
        else:
            c.executemany("INSERT INTO samples VALUES(?,1,1000,64000,800,200)",
                          ((end-i,) for i in range(count)))
        c.commit()
        print(json.dumps(dict(rows=count,load_s=time.perf_counter()-begin)))
        for span in (900,3600,86400,604800):
            times = []
            for i in range(21):
                begin = time.perf_counter()
                rows,_,width = storage.series(c,end,span)
                times.append((time.perf_counter()-begin)*1000)
                assert sum(r["packets"] for r in rows)==min(count,span)*1000
            times = sorted(times[1:])
            print(json.dumps(dict(span=span,width=width,p50_ms=times[9],p95_ms=times[18])))
