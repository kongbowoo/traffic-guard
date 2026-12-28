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
                for table in ["incident_evidence","incident_cursor","incidents","object_samples","object_m1","temporary_blocks","samples","alerts","rules",*(x[0] for x in storage.TIERS)]:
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

    def test_object_transport_and_rollup(self):
        import monitor
        t=int(time.time())//60*60-1
        raw=f"TG2 {t} {t-1} monitor\nweb 192.0.2.0/24 10 400 4 0 2 1 1 1 0\n".encode()
        _,rows=monitor.parse(raw,now=t)
        for bad in [raw.replace(b" 4 0 ",b" 4 1 "),raw.replace(b"/24",b"/35"),
                    raw+raw.split(b"\n")[1]+b"\n"]:
            with self.assertRaises(ValueError):monitor.parse(bad,now=t)
        with closing(collector.spool(self.data)) as q:
            collector.enqueue_objects(q,t,rows)
            with patch.object(storage,'connect',side_effect=storage.sqlite3.OperationalError):
                with self.assertRaises(storage.sqlite3.OperationalError):
                    collector.flush_objects(self.data,q)
            self.assertEqual(q.execute("SELECT count(*) FROM pending_objects").fetchone()[0],1)
            self.assertTrue(collector.flush_objects(self.data,q))
            collector.enqueue_objects(q,t,rows)
            self.assertTrue(collector.flush_objects(self.data,q))
        with server.db() as c:
            self.assertEqual(c.execute("SELECT sum(packets) n FROM object_samples").fetchone()["n"],10)
            if storage.DSN:
                self.assertEqual(c.execute("SELECT sum(packets) n FROM object_m1").fetchone()["n"],10)
                self.assertEqual(c.execute("SELECT sum(block_hits) n FROM object_m1").fetchone()["n"],1)

    def test_incident_lifecycle(self):
        import monitor
        import incidents
        t=int(time.time())-180
        def row(end,hit=0,miss=0):
            return [end,"lab","192.0.2.0/24","monitor",1,100,4000,hit,0,hit,0,0,0,miss]
        with server.db() as c:
            # Duplicate raw rows and 30 contiguous clean windows.
            monitor.append(c,[[row(t,5)],[row(t,5)],[row(t+1,3)]]+
                           [[row(t+i)] for i in range(2,32)])
            r=incidents.report(c,{"status":"quiet"},now=t+31)["rows"][0]
            self.assertEqual((r["hits"],r["windows"],r["ended"]),(8,2,t+1))
            incidents.acknowledge(c,{"id":r["id"],"note":"verified"},"admin")
            monitor.append(c,[[row(t+32,2)],[row(t+80,0,1)]])
            r=incidents.report(c,{"status":"interrupted"},now=t+80)["rows"][0]
            self.assertEqual(r["hits"],2)
            r=incidents.report(c,{"status":"active"},now=t+80)["rows"][0]
            self.assertEqual(r["state_miss"],1)
            self.assertEqual(incidents.report(c,{"status":"interrupted"},now=t+120)["rows"][0]["id"],r["id"])
            # Late unseen row is retained as raw data, not reopens a past incident.
            monitor.append(c,[[row(t+33,20)]])
            self.assertEqual(len(incidents.report(c,{},now=t+120)["rows"]),3)

    def test_attack_evidence_transport_and_lifecycle(self):
        import monitor
        import incidents
        import attack_analysis as aa
        t=int(time.time())-2
        def wire(end,mode="enforce",sources=None,kind=0,hits=40,signal=40,blocked=0):
            fs=[0]*len(aa.FEATURES);ss=fs.copy()
            fs[kind]=hits;ss[kind]=signal
            drops=hits if mode=="enforce" else 0
            sources=sources if sources is not None else ["203.0.113.1",30,1200,30 if drops else 0]
            values=[100,4000,hits,drops,signal,blocked,0,0,0,hits*40,*fs,*ss,len(sources)//4,*sources]
            return (f"TG3 {end} {end-1} {mode}\nweb 192.0.2.0/24 "+" ".join(map(str,values))+"\n").encode()
        raw=wire(t)
        _,rows=monitor.parse(raw,now=t)
        for bad in (wire(t,sources=["203.0.113.1",41,1640,40]),
                    wire(t,sources=["203.0.113.1",20,800,20,"203.0.113.1",10,400,10]),
                    wire(t,signal=41),wire(t,mode="monitor",sources=["203.0.113.1",30,1200,30]),
                    raw.replace(b" 1600 ",b" 399 ")):
            with self.assertRaises(ValueError):monitor.parse(bad,now=t)
        with closing(collector.spool(self.data)) as q:
            collector.enqueue_objects(q,t,rows)
            self.assertTrue(collector.flush_objects(self.data,q))
            collector.enqueue_objects(q,t,rows)
            self.assertTrue(collector.flush_objects(self.data,q))
            _,rows2=monitor.parse(wire(t+1,sources=["203.0.113.1",20,800,20,"203.0.113.2",15,600,15]),now=t+1)
            collector.enqueue_objects(q,t+1,rows2)
            self.assertTrue(collector.flush_objects(self.data,q))
        with server.db() as c:
            r=incidents.report(c,{},now=t+1)["rows"][0]
            self.assertEqual(r["hits"],80)
            a=r["analysis"]
            self.assertEqual(a["label"],"疑似 SYN Flood")
            self.assertEqual(a["covered_hits"],80)
            self.assertEqual(a["diagnostic_hits"],80)
            self.assertEqual(a["sources"][0]["hits"],50)
            self.assertAlmostEqual(a["source_coverage"],65/80)
            self.assertEqual(a["hit_bytes"],3200)
            # Older-format data must make a mixed-version event incomplete.
            monitor.append(c,[[[t+2,"web","192.0.2.0/24","enforce",1,100,4000,5,5,5,0,0,0,0]]])
            a=incidents.report(c,{},now=t+2)["rows"][0]["analysis"]
            self.assertEqual(a["label"],"证据不完整，待研判")
            self.assertEqual(a["covered_hits"],80)
            _,r2=monitor.parse(wire(t+50,mode="monitor",signal=0,blocked=40),now=t+50)
            monitor.append(c,[r2])
            a=incidents.report(c,{},now=t+50)["rows"][0]["analysis"]
            self.assertEqual(a["label"],"名单命中，未判定攻击类型")
            incidents.prune(c,t+50+incidents.RETENTION+1)
            self.assertEqual(c.execute("SELECT count(*) n FROM incident_evidence").fetchone()["n"],0)
        # High churn cannot create unbounded incident JSON or overcount.
        doc=aa.empty()
        for i in range(300):
            ip=f"198.51.{i//256}.{i%256}"
            aa.merge(doc,dict(hit_bytes=40,features=[1]+[0]*13,signals=[1]+[0]*13,
                              sources=[[ip,1,40,0]]),1)
        self.assertEqual(len(doc["sources"]),aa.CAPACITY)
        self.assertEqual(sum(v[1] for v in doc["sources"].values()),aa.CAPACITY)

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
            sock.sendto(f"TG2 {t} {t-1} monitor\nlab 192.0.2.0/24 10 400 0 0 0 0 0 0 0\n".encode(),
                        str(self.data/"metrics.sock"))
        for i in range(60):
            with server.db() as c:
                if (c.execute("SELECT 1 FROM alerts WHERE t=? AND name='test'",(t,)).fetchone()
                    and c.execute("SELECT 1 FROM object_samples WHERE t=? AND object_id='lab'",(t,)).fetchone()):
                    return
            time.sleep(.1)
        self.fail("no alert with controller down")
