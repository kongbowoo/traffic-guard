import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from unittest.mock import patch

import server
import collector
import storage
import policy


class Platform(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = server.DATA = Path(tmp.name)
        if storage.DSN and os.environ.get("TG_TEST_DB")!="isolated":
            self.fail("run tests only in a disposable database")
        server.setup()
        if storage.DSN:
            # Integration job supplies an isolated ephemeral database.
            self.assertEqual(os.environ.get("TG_TEST_DB"),"isolated")
            with server.db() as c:
                for table in ["samples","alerts","rules",*(x[0] for x in storage.TIERS)]:
                    c.execute("DELETE FROM "+table)

    def test_intervals(self):
        now = int(time.time())//86400*86400
        with closing(collector.spool(self.data)) as q:
            for i,n in [(2,100),(1,900)]:
                collector.enqueue(q,(now-i,1,n,100*n,50,10),[])
            with patch.object(storage,'connect',side_effect=storage.sqlite3.OperationalError):
                with self.assertRaises(storage.sqlite3.OperationalError):
                    collector.flush(self.data,q)
            self.assertEqual(q.execute("SELECT count(*) FROM pending").fetchone()[0],2)
            collector.flush(self.data,q)
            self.assertFalse(collector.flush(self.data,q))
        with server.db() as c:
            collector.save(c,(now-1,1,900,90000,50,10),[])
            for span in [900,3600,86400,604800]+([2592000,31536000] if storage.DSN else []):
                rows,_,_=storage.series(c,now,span)
                self.assertEqual(sum(r["packets"] for r in rows),1000)
                self.assertEqual(max(r["peak_bps"] for r in rows),720000)
                self.assertEqual(sum(r["samples"] for r in rows),2)
            collector.prune(c)

    def test_overflow_and_validation(self):
        with closing(collector.spool(self.data)) as q, patch.object(collector,"MAX_PENDING",2):
            for i in (1,2,3):
                collector.enqueue(q,(i,1,0,0,0,0),[])
            self.assertEqual(q.execute("SELECT t FROM pending ORDER BY t").fetchall(),[(2,),(3,)])
        for bad in (-1,0,True,10**16):
            with self.assertRaises(ValueError):
                policy.Policy([dict(name="bad",metric="pps",threshold=bad)])


    def test_generation(self):
        with server.db() as c:
            for key in policy.METRICS:
                server.change(c,"rule",dict(name=key,metric=key,threshold=10,enabled=1),"admin")
        rev = policy.publish(self.data,None)
        worker = collector.Active()
        worker.refresh(self.data)
        self.addCleanup(worker.policy.close)
        self.assertEqual(len(worker.policy.match(1,20,500,10,10)),4)
        (self.data/"policy.json").write_text(json.dumps(dict(revision=rev+1,rules=[dict(metric="bad")])))
        with self.assertRaises(ValueError):
            worker.refresh(self.data)
        self.assertEqual(worker.revision,rev)
        self.assertEqual(len(worker.policy.match(1,20,500,10,10)),4)

    @unittest.skipUnless(os.getenv("TG_PROCESS_TEST"),"Linux socket integration")
    def test_separate_processes(self):
        with server.db() as c:
            server.change(c,"rule",dict(name="test",metric="pps",threshold=1,enabled=1),"admin")
        def launch(role):
            p = subprocess.Popen([sys.executable,server.__file__,role],
                                 env=dict(os.environ,TG_HOME=str(self.data)))
            self.addCleanup(p.wait,5)
            self.addCleanup(p.terminate)
            return p
        control = launch("control")
        launch("collector")
        for i in range(100):
            if (self.data/"active").exists() and int((self.data/"active").read_text())>0:
                break
            time.sleep(.1)
        else:
            self.fail("policy not acknowledged")
        control.terminate()
        control.wait(5)
        t = int(time.time())
        with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
            sock.sendto(f"{t} {t-1} 100 8000 20 80".encode(),str(self.data/"metrics.sock"))
        for i in range(60):
            with server.db() as c:
                if c.execute("SELECT 1 FROM alerts WHERE t=? AND name='test'",(t,)).fetchone():
                    return
            time.sleep(.1)
        self.fail("no alert with controller down")
