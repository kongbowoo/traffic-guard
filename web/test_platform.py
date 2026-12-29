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
                for table in ["incident_adaptive","adaptive_models","adaptive_profiles","incident_evidence","incident_cursor","incidents","object_samples","object_m1","temporary_blocks","host_samples","samples","alerts","rules",*(x[0] for x in storage.TIERS)]:
                    c.execute("DELETE FROM "+table)

    def test_resource_sampling(self):
        import hoststats
        proc=self.data/"proc"
        proc.mkdir()
        (proc/"stat").write_text("cpu 10 0 10 80 0 0 0 0 999 999\ncpu0 1 0 1 8 0 0 0 0\n")
        (proc/"meminfo").write_text("MemTotal: 1024 kB\nMemAvailable: 512 kB\n")
        (proc/"uptime").write_text("100.0 50.0\n")
        sampler=hoststats.Sampler(proc)
        first=sampler.sample(self.data,1)
        self.assertIsNone(first[1])
        self.assertEqual(first[2:5],(1,1048576,524288))
        (proc/"stat").write_text("cpu 40 0 20 140 0 0 0 0 999 999\ncpu0 1 0 1 8 0 0 0 0\n")
        self.assertEqual(sampler.sample(self.data,16)[1],40.0)
        self.assertIsNone(hoststats.cpu_delta((100,80),(10,5)))
        (proc/"meminfo").unlink()
        self.assertEqual(sampler.sample(self.data,31)[3:5],(None,None))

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

    def test_protocol_discard_telemetry(self):
        import monitor, incidents
        t=int(time.time())-2
        features=[0]*14;features[4]=5
        base=[10,400,5,5,0,0,0,0,0,5]
        traffic=features.copy();traffic[0]=5
        def wire(end,values):
            return f"TG5 {end} {end-1} enforce\nlab 192.0.2.0/24 ".encode()+" ".join(map(str,values)).encode()+b"\n"
        values=base+traffic+[200]+features+[0]*14+[0]
        _,rows=monitor.parse(wire(t,values),now=t)
        self.assertEqual(rows[0][14]["protocol_hits"],5)
        _,minimal=monitor.parse(wire(t+1,base),now=t+1)
        self.assertEqual(minimal[0][14],{"protocol_hits":5})
        for bad in (base[:9]+[6],base[:4]+[1]+base[5:],base[:9],base+traffic+[200]+features+features+[0]):
            with self.assertRaises(ValueError):
                monitor.parse(wire(t,bad),now=t)
        with server.db() as c:
            monitor.append(c,[rows,rows,minimal])
            event=incidents.report(c,dict(object="lab"),now=t+1)["rows"][0]
            self.assertEqual((event["hits"],event["drops"],event["protocol_hits"],event["rate_hits"]),(10,10,10,0))
            self.assertEqual(c.execute("SELECT sum(protocol_hits) n FROM object_samples").fetchone()["n"],10)
            if storage.DSN:
                self.assertEqual(c.execute("SELECT sum(protocol_hits) n FROM object_m1").fetchone()["n"],10)
            if not storage.DSN:
                # Simulate an old database and re-run the additive migration.
                c.execute("ALTER TABLE object_samples DROP COLUMN protocol_hits")
                storage.initialize(c)
                self.assertEqual(c.execute("SELECT count(*) n FROM object_samples").fetchone()["n"],2)
                self.assertEqual(c.execute("SELECT sum(protocol_hits) n FROM object_samples").fetchone()["n"],0)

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

    def test_adaptive_baseline_lifecycle(self):
        import adaptive, detectors, defense, incidents, monitor
        t=int(time.time())-100
        def wire(end, packets=200, syn=20, hit=0, version="TG4"):
            traffic=[syn]+[0]*10+[packets-syn,0,0]
            features=[hit]+[0]*13
            prefix=[packets,packets*50,hit,0,hit,0,0,0,0]
            values=prefix+(traffic if version=="TG4" else [])+[hit*50]+features+features+[0]
            return (f"{version} {end} {end-1} monitor\n{key[0]} {key[1]} "+" ".join(map(str,values))+"\n").encode()
        def row(end, packets=200, syn=20, hit=0, version="TG4"):
            return monitor.parse(wire(end,packets,syn,hit,version),now=end)[1]
        with server.db() as c:
            revision=defense.read(c)["revision"]
            item=dict(id="",name="Adaptive lab",cidr="198.51.100.17",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=1000)],acl=[],tcp=None))
            result=defense.change(c,dict(revision=revision,kind="objects",op="save",item=item))
            obj=next(o for o in result["objects"] if o["id"]==result["selected"])
            key=("obj_"+obj["id"],obj["cidr"])
            config=dict(adaptive.DEFAULT,mode="learn",warmup=30)
            args=dict(object=key[0],cidr=key[1],revision=0,config=config)
            adaptive.change(c,args,"admin",now=t-2)
            # Enabled configuration: no learning of older replayed samples.
            self.assertEqual(adaptive.report(c,args,now=t)["models"],[])
            monitor.append(c,[row(t-4)])
            self.assertEqual(adaptive.report(c,args,now=t)["models"],[])
            with self.assertRaises(ValueError):
                monitor.parse(wire(t).replace(b" 20 0 0 ",b" 21 0 0 ",1),now=t)
            monitor.append(c,[row(t+i) for i in range(30)])
            def metrics(now):
                m=adaptive.report(c,args,now=now)["models"][0]
                return m,{x["key"]:x for x in m["metrics"]}
            m,ms=metrics(t+29)
            self.assertEqual((m["status"],ms["pps"]["n"],ms["pps"]["mean"],ms["pps"]["threshold"]),("ready",30,200,300))
            monitor.append(c,[row(t+29)])
            self.assertEqual(metrics(t+29)[1]["pps"]["n"],30)
            monitor.append(c,[row(t+30,1000,900),row(t+31,1000,900)])
            self.assertEqual(incidents.report(c,dict(object=key[0]),now=t+31)["rows"],[])
            monitor.append(c,[row(t+32,1000,900),row(t+33,1000,900)])
            r=incidents.report(c,dict(object=key[0]),now=t+33)["rows"][0]
            self.assertEqual((r["hits"],r["drops"],r["windows"]),(0,0,2))
            self.assertEqual(r["analysis"]["label"],"自适应流量异常（疑似）")
            self.assertTrue({"pps","syn_pps","syn_share"}<={x["metric"] for x in r["adaptive"]})
            self.assertEqual(metrics(t+33)[1]["pps"]["mean"],200)
            point=metrics(t+33)[0]["history"][-1]
            self.assertEqual((point["t"],point["metrics"]["pps"]),(t+33,[1000.,200,300]))
            monitor.append(c,[row(t+i) for i in range(34,64)])
            self.assertEqual(incidents.report(c,dict(object=key[0]),now=t+63)["rows"][0]["status"],"quiet")
            n=metrics(t+63)[1]["pps"]["n"]
            monitor.append(c,[row(t+64,hit=1)])
            self.assertEqual(metrics(t+64)[1]["pps"]["n"],n)
            monitor.append(c,[row(t+66)])
            self.assertEqual(metrics(t+66)[0]["status"],"gap")
            self.assertEqual(metrics(t+66)[1]["pps"]["n"],n)
            # TG3 has total volume but no all-traffic protocol distribution.
            monitor.append(c,[row(t+67,version="TG3")])
            self.assertEqual(metrics(t+67)[1]["syn_pps"]["status"],"unavailable")
            self.assertEqual(metrics(t+67)[1]["pps"]["n"],n+1)
            args.update(revision=1,config=dict(config,mode="frozen"))
            adaptive.change(c,args,"admin",now=t+67)
            monitor.append(c,[row(t+68)])
            self.assertEqual(metrics(t+68)[1]["pps"]["n"],n+1)
            self.assertEqual(metrics(t+68)[0]["status"],"frozen")
            self.assertEqual(metrics(t+90)[0]["status"],"stale")
            args.update(revision=2,config=config,reset=True)
            adaptive.change(c,args,"admin",now=t+68)
            self.assertEqual(adaptive.report(c,args,now=t+68)["models"],[])
            monitor.append(c,[row(t+69)])
            self.assertEqual(metrics(t+69)[1]["pps"]["n"],1)
            monitor.append(c,[row(t+i) for i in range(70,99)]+[row(t+i,1000,900) for i in range(99,102)])
            self.assertEqual(incidents.report(c,dict(object=key[0]),now=t+101)["rows"][0]["status"],"active")
            monitor.append(c,[row(t+102,version="TG3")])
            self.assertEqual(incidents.report(c,dict(object=key[0]),now=t+102)["rows"][0]["status"],"interrupted")
            adaptive.prune(c,t+102+adaptive.RETENTION+1)
            self.assertEqual(adaptive.report(c,args,now=t+102)["models"],[])

    def test_detector_plugin_isolation(self):
        import detectors, adaptive
        faulty=detectors.Plugin("faulty","Faulty",1,(detectors.Metric("fault","Fault","pps",1),),
                                lambda row: {"fault":float("nan")})
        with self.assertRaises(ValueError):
            detectors.register(detectors.REGISTRY["volume"])
        row=[1,"lab","192.0.2.0/24","monitor",1,100,4000,0,0,0,0,0,0,0]
        with patch.dict(detectors.REGISTRY,{"faulty":faulty}):
            values,failed=detectors.measure(row,["faulty","volume"])
            self.assertEqual(values,{"pps":100.,"bps":32000.})
            self.assertEqual(failed,["faulty"])
            profile=dict(generation=1,revision=1,updated=0,config=dict(adaptive.DEFAULT,mode="learn",plugins=["volume","faulty"]))
            model=adaptive.blank(profile)
            adaptive.process(model,profile,row)
            self.assertEqual(model["status"],"plugin_error")
            self.assertEqual(model["metrics"]["pps"]["n"],0)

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
