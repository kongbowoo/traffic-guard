import json
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
import server as app


class Console(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app.DATA = Path(tmp.name)
        if app.storage.DSN and app.os.environ.get("TG_TEST_DB") != "isolated":
            self.fail("use isolated test database")
        app.setup()
        self.secret = "test-only-secret"
        if app.storage.DSN:
            with app.db() as c:
                c.execute("UPDATE defense_catalog SET revision=0,document=? WHERE id=1",
                          (json.dumps({"templates": [], "objects": []}),))
                c.execute("UPDATE block_state SET revision=0 WHERE id=1")
                c.execute("UPDATE defense_release_state SET revision=0 WHERE id=1")
                for table in ["temporary_block_event","operation_audit","release_confirmation","incident_adaptive","adaptive_models","adaptive_profiles","incident_evidence","incident_cursor","incidents","defense_releases","object_samples","object_m1","temporary_blocks","users","sessions","rules","samples","alerts","host_samples",*(t[0] for t in app.storage.TIERS)]:
                    c.execute("DELETE FROM "+table)
        with app.db() as c:
            c.execute("INSERT INTO users VALUES('admin',?,'admin',1)", (app.password(self.secret),))
        http = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        old_port, old_hosts = app.PORT, app.ALLOWED_HOSTS
        self.addCleanup(setattr, app, "PORT", old_port)
        self.addCleanup(setattr, app, "ALLOWED_HOSTS", old_hosts)
        app.PORT = http.server_port
        app.ALLOWED_HOSTS = frozenset(f"{host}:{app.PORT}" for host in ("127.0.0.1", "localhost"))
        threading.Thread(target=http.serve_forever, daemon=True).start()
        self.addCleanup(http.server_close)
        self.addCleanup(http.shutdown)
        self.cookie = ""

    def post(self, route, code=200, origin=None, **data):
        conn = HTTPConnection("127.0.0.1", app.PORT)
        conn.request("POST", "/"+route, json.dumps(data), {
            "Cookie": self.cookie, "Content-Type":"application/json",
            "Origin":origin or f"http://127.0.0.1:{app.PORT}"})
        r = conn.getresponse()
        self.assertEqual(r.status, code)
        if r.getheader("Set-Cookie"):
            self.cookie = r.getheader("Set-Cookie").split(";")[0]
        result = json.loads(r.read())
        conn.close()
        return result

    def test_permissions(self):
        self.post("report", 401, span=900)
        self.post("defense", 401)
        self.post("defense/object-status",401)
        self.post("dashboard",401)
        self.post("resources",401)
        self.post("audit",401)
        self.post("defense/effectiveness",401)
        self.post("login", 403, origin="https://example.org")
        self.post("login", name="admin", password=self.secret)
        self.post("user", 400, name="admin", role="viewer", enabled=1, password="")
        self.post("user", name="reader", role="viewer", enabled=1, password=self.secret)
        admin = self.cookie
        self.post("login", name="reader", password=self.secret)
        self.assertEqual(self.post("report", span=900)["users"], [])
        self.assertEqual(self.post("defense")["objects"], [])
        self.assertEqual(self.post("defense/object-status")["objects"],[])
        self.assertEqual(self.post("adaptive")["objects"], [])
        self.assertEqual(self.post("dashboard")["totals"]["windows"],0)
        self.assertIsNone(self.post("resources")["latest"])
        self.assertEqual(self.post("defense/effectiveness")["history"],[])
        for action in ("audit","incidents/block","user","settings","rule","remove","defense/change","defense/export","incidents/ack","defense/release","defense/release-preview","adaptive/change"):
            self.post(action, 403)
        reader, self.cookie = self.cookie, admin
        self.post("user", name="reader", role="viewer", enabled=0, password="")
        self.cookie = reader
        self.post("report", 401, span=900)

    def test_observability(self):
        import hoststats
        self.post("login",name="admin",password=self.secret)
        self.post("dashboard",400,span=7)
        self.post("dashboard",400,mode="invalid")
        self.post("resources",400,span=7)
        self.post("incidents",400,span=7)
        empty=self.post("dashboard")
        self.assertEqual(empty["totals"]["windows"],0)
        self.assertEqual(empty["events"]["total"],0)
        t=int(time.time())-2
        with app.db() as c:
            rows=[
                [t,"obj1","192.0.2.0/24","monitor",1,100,1000,6,0,5,1,0,2,1],
                [t,"obj2","198.51.100.0/24","enforce",1,50,500,4,3,2,0,0,0,0,{"protocol_hits":2}],
                [t-7200,"old","203.0.113.0/24","monitor",1,9,90,9,0,9,0,0,0,0],
            ]
            app.monitor.append(c,[[rows[0],rows[1]],[rows[0],rows[1]],[rows[2]]])
            app.storage.append(c,[((t,1,150,1500,100,20),[("test","pps",150,100)])])
            hoststats.append(c,(t-15,None,2,1000,500,2000,400,0.1,100))
            hoststats.append(c,(t,25.5,2,1000,750,2000,600,0.25,115))
        all_stats=self.post("dashboard")
        self.assertEqual((all_stats["totals"]["hits"],all_stats["totals"]["drops"],all_stats["totals"]["windows"]),(10,3,2))
        self.assertEqual(all_stats["totals"]["protocol_hits"],2)
        self.assertEqual(all_stats["totals"]["state_miss"],1)
        self.assertEqual(all_stats["modes"]["monitor"]["drops"],0)
        self.assertEqual(sum(x["hits"] for x in all_stats["series"]),10)
        self.assertEqual(sum(x["drops"] for x in all_stats["series"]),3)
        self.assertEqual(all_stats["alert_count"],1)
        self.assertEqual(all_stats["events"]["total"],2)
        self.assertEqual(self.post("dashboard",mode="enforce")["totals"]["hits"],4)
        self.assertEqual(self.post("dashboard",mode="monitor")["totals"]["drops"],0)
        filtered=self.post("dashboard",object="obj1",cidr="192.0.2.0/24")
        self.assertEqual(filtered["totals"]["hits"],6)
        self.assertEqual(filtered["alert_count"],1)
        self.assertEqual(len(filtered["ranking"]),1)
        self.assertEqual(self.post("dashboard",object="obj1",cidr="198.51.100.0/24")["totals"]["windows"],0)
        self.post("dashboard",400,object="obj1",cidr="invalid")
        if app.storage.DSN:
            # A finished minute rollup can lag the current partial minute.
            self.assertGreaterEqual(self.post("dashboard",span=86400)["totals"]["hits"],9)
        else:
            self.post("dashboard",400,span=86400)
        event=self.post("incidents",span=3600)
        self.assertEqual(event["summary"]["total"],2)
        self.assertEqual(sum(x["n"] for x in event["summary"]["trend"]),2)
        self.assertEqual(self.post("incidents",span=3600,object="obj1")["summary"]["total"],1)
        self.assertEqual(self.post("incidents",span=3600,offset=50)["summary"]["total"],2)
        self.post("incidents/ack",id=event["rows"][0]["id"],note="已研判")
        self.assertEqual(self.post("incidents",span=3600)["summary"]["reviewed"],1)
        res=self.post("resources",span=900)
        self.assertEqual(res["latest"]["cpu_pct"],25.5)
        self.assertEqual(res["latest"]["mem_used"],750)
        self.assertTrue(any(r["memory"]==75.0 for r in res["series"]))
        self.assertTrue(any(r["cpu"] is None for r in res["series"]))
        with app.db() as c:
            hoststats.append(c,(t-hoststats.RETENTION-1,None,None,None,None,None,None,None,None))
            hoststats.prune(c,t)
            self.assertEqual(c.execute("SELECT count(*) n FROM host_samples").fetchone()["n"],2)

    def test_p1_response_and_audit(self):
        self.post("login",name="admin",password=self.secret)
        obj=dict(id="",name="联动对象",cidr="192.0.2.0/24",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None))
        obj=self.post("defense/change",revision=0,kind="objects",op="save",item=obj)["objects"][0]
        key="obj_"+obj["id"]
        t=int(time.time())-2
        ev=dict(hit_bytes=400,features=[5]+[0]*13,signals=[5]+[0]*13,sources=[["203.0.113.7",4,320,0]])
        with app.db() as c:
            app.monitor.append(c,[[[t,key,obj["cidr"],"monitor",1,100,8000,5,0,5,0,0,0,0,ev]]])
        incident=self.post("incidents")["rows"][0]
        self.assertTrue(incident["managed"])
        self.assertTrue(incident["can_block"])
        req=dict(id=incident["id"],src="203.0.113.7",minutes=5,reason="测试人工处置")
        self.post("incidents/block",400,**dict(req,src="203.0.113.99"))
        self.post("incidents/block",400,**dict(req,minutes=0))
        self.assertFalse(self.post("monitor")["blocks"])
        from unittest.mock import patch
        with patch.object(app.audit,"record",side_effect=app.sqlite3.OperationalError("test audit unavailable")):
            self.post("incidents/block",503,**req)
        self.assertFalse(self.post("monitor")["blocks"])
        self.post("incidents/block",**req)
        self.post("incidents/block",409,**req)
        b=self.post("monitor")["blocks"][0]
        self.assertEqual((b["object_id"],b["cidr"],b["src"]),(key,obj["cidr"],req["src"]))
        self.post("monitor/block",op="remove",object=key,src=req["src"])
        obj["policy"]["limits"]=[dict(selector="syn",scope="object",unit="pps",rate=100)]
        self.post("defense/change",revision=1,kind="objects",op="save",item=obj,event=incident["id"])
        self.post("incidents/ack",id=incident["id"],note="已研判")
        self.post("defense/change",400,revision=2,kind="objects",op="save",item=dict(obj,cidr="198.51.100.0/24"),event=incident["id"])
        linked=self.post("audit",event=incident["id"],span=604800)["rows"]
        self.assertEqual({r["action"] for r in linked},{"block.add","block.remove","object.save","incident.review"})
        self.assertEqual(len(linked),4)
        self.assertEqual(len(self.post("audit",action="block.add")["rows"]),1)
        self.post("user",name="audited-reader",role="viewer",enabled=1,password="secret-only-for-test")
        user_records=self.post("audit",action="user.change")["rows"]
        self.assertTrue(user_records[0]["detail"]["password_changed"])
        self.assertNotIn("secret-only-for-test",json.dumps(user_records))
        self.post("audit",400,action="invalid")
        self.post("audit",400,offset=-1)
        with app.db() as c:
            c.execute("UPDATE incidents SET last_seen=?,last_hit=? WHERE id=?",(t-60,t-60,incident["id"]))
        self.post("incidents/block",400,**req)
        self.assertFalse(self.post("monitor")["blocks"])

    def test_p1_effectiveness(self):
        self.post("login",name="admin",password=self.secret)
        obj=self.post("defense/change",revision=0,kind="objects",op="save",
            item=dict(id="",name="效果对象",cidr="192.0.2.0/24",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None)))["objects"][0]
        key="obj_"+obj["id"];net=obj["cidr"]
        self.post("defense/release",op="publish",revision=0,draft=1,lanes=1,reason="基准版本")
        now=int(time.time());anchor=now-20
        self.assertEqual(self.post("defense/effectiveness")["evaluation"]["anchor_kind"],"publication")
        with app.db() as c:
            c.execute("UPDATE defense_releases SET created=? WHERE revision=1",(anchor-5,))
        path=app.DATA/(app.releases.FILE+".status")
        path.write_text(f"TG-DEFENSE-STATUS 1 {now} 1 1 1 pending")
        self.assertIsNone(app.effectiveness.observe(app.DATA))
        path.write_text(f"TG-DEFENSE-STATUS 1 {now} 1 1 1 applied")
        self.assertEqual(app.effectiveness.observe(app.DATA),1)
        with app.db() as c:
            c.execute("UPDATE release_confirmation SET observed=? WHERE revision=1",(anchor,))
            def row(t,dt,hits,drops,mode="enforce"):
                return [t,key,net,mode,dt,100,8000,hits,drops,hits,0,0,0,0]
            app.monitor.append(c,[[row(anchor-6,1,10,8)],[row(anchor-3,1,90,90)],
                                  [row(anchor+1,2,80,80)],[row(anchor+3,1,5,2)],
                                  [row(anchor+4,1,3,1)],[row(anchor+5,1,3,0,"monitor")]])
        self.post("defense/release",op="rollback",revision=1,target=1,reason="下一版本")
        with app.db() as c:
            c.execute("UPDATE defense_releases SET created=? WHERE revision=2",(anchor+4,))
        r=self.post("defense/effectiveness",revision=1,mode="enforce",span=300)
        v=r["evaluation"]
        self.assertEqual(v["anchor_kind"],"confirmation")
        self.assertEqual(r["rule_changes"][0]["rule"],"limit")
        self.assertEqual(v["before"]["totals"]["hits"],10)
        self.assertEqual(v["after"]["totals"]["hits"],8)
        self.assertEqual(v["after"]["totals"]["drops"],3)
        self.assertEqual(v["after"]["end"],anchor+4)
        self.assertEqual(v["after"]["totals"]["dt"],2)
        self.assertEqual(self.post("defense/effectiveness",revision=1,mode="monitor")["evaluation"]["after"]["totals"]["dt"],0)
        self.post("defense/effectiveness",400,revision=1,span=7)
        self.post("defense/effectiveness",400,revision=999)
        self.assertEqual(len(self.post("audit",action="release.rollback")["rows"]),1)

    def test_release_and_incident(self):
        self.post("login",name="admin",password=self.secret)
        obj=dict(id="",name="站点",cidr="192.0.2.7",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None))
        obj=self.post("defense/change",revision=0,kind="objects",op="save",item=obj)["objects"][0]
        self.assertEqual(self.post("incidents")["objects"][0]["id"],"obj_"+obj["id"])
        preview=self.post("defense/release-preview",op="publish",revision=0,draft=1,lanes=2,reason="初始版本")
        self.assertEqual(preview["baseline_kind"],"none")
        self.assertEqual(preview["summary"],dict(add=2,modify=0,remove=0))
        self.assertEqual(self.post("defense/releases")["revision"],0)
        self.post("defense/release-preview",409,op="publish",revision=0,draft=0,lanes=2)
        self.post("defense/release",op="publish",revision=0,draft=1,lanes=2,reason="初始版本")
        self.post("defense/release",409,op="publish",revision=0,draft=1,lanes=2,reason="冲突")
        self.assertEqual(app.releases.publish(app.DATA),1)
        self.assertIn("generation 1", (app.DATA/app.releases.FILE).read_text())
        obj["policy"]["limits"][0]["rate"]=200
        self.post("defense/change",revision=1,kind="objects",op="save",item=obj)
        candidate=dict(op="publish",revision=1,draft=2,lanes=2,reason="更新")
        preview=self.post("defense/release-preview",**candidate)
        self.assertEqual(preview["baseline_kind"],"history")
        self.assertEqual(preview["changes"][0]["before"],["100"])
        status=app.DATA/(app.releases.FILE+".status")
        status.write_text(f"TG-DEFENSE-STATUS 1 {int(time.time())} 1 1 2 applied")
        preview=self.post("defense/release-preview",**candidate)
        self.assertEqual(preview["compatibility"],"candidate_hot")
        self.assertEqual(preview["changes"][0]["after"],["200"])
        self.post("defense/release",**candidate)
        # The latest DB version is not the same as the live one.
        self.assertEqual(self.post("defense/release-preview",op="rollback",revision=2,target=1)["changes"],[])
        status.unlink()
        self.post("defense/release",op="rollback",revision=2,target=1,reason="回退")
        app.releases.publish(app.DATA)
        text=(app.DATA/app.releases.FILE).read_text()
        self.assertIn("end 3",text)
        self.assertIn("pps 100",text)
        self.assertEqual(self.post("defense/releases")["runtime"]["state"],"offline")
        self.assertEqual(self.post("defense")["objects"][0]["policy"]["limits"][0]["rate"],200)
        t=int(time.time())-2
        row=[t,"obj_"+obj["id"],obj["cidr"],"enforce",1,100,4000,5,5,5,0,0,0,0]
        with app.db() as c:
            app.monitor.append(c,[[row],[row]])
        r=self.post("incidents",status="active")["rows"][0]
        self.assertEqual(r["hits"],5)
        self.post("incidents/ack",id=r["id"],note="已确认")
        self.post("incidents/ack",409,id=r["id"],note="重复")
        self.assertEqual(self.post("incidents")["rows"][0]["ack_by"],"admin")

    def test_release_preview_structural_changes(self):
        self.post("login",name="admin",password=self.secret)
        obj=dict(id="",name="站点",cidr="192.0.2.0/24",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None))
        obj=self.post("defense/change",revision=0,kind="objects",op="save",item=obj)["objects"][0]
        self.post("defense/release",op="publish",revision=0,draft=1,lanes=2,reason="初始版本")
        (app.DATA/(app.releases.FILE+".status")).write_text(f"TG-DEFENSE-STATUS 1 {int(time.time())} 1 1 2 applied")
        obj["cidr"]="198.51.100.0/24"
        self.post("defense/change",revision=1,kind="objects",op="save",item=obj)
        p=self.post("defense/release-preview",op="publish",revision=1,draft=2,lanes=1)
        self.assertEqual(p["compatibility"],"restart_required")
        self.assertEqual(p["summary"],dict(add=0,modify=1,remove=0))
        self.assertEqual(p["changes"][0]["after"],["站点","198.51.100.0/24"])
        self.assertTrue(any("工作核" in w for w in p["warnings"]))
        self.assertEqual(self.post("defense/releases")["revision"],1)

    def test_protocol_discard_configuration(self):
        self.post("login",name="admin",password=self.secret)
        policy=dict(limits=[],acl=[],tcp=None,discard=["tcp_malformed","dns_malformed"])
        obj=dict(id="",name="协议防护",cidr="192.0.2.7",policy=policy)
        for bad in (["ip"],["tcp_malformed","tcp_malformed"],[{}],[]):
            self.post("defense/change",400,revision=0,kind="objects",op="save",item=dict(obj,policy=dict(policy,discard=bad)))
        result=self.post("defense/change",revision=0,kind="objects",op="save",item=obj)
        item=result["objects"][0]
        key="obj_"+item["id"]
        self.assertIn("discard "+key+" tcp_malformed",self.post("defense/export",revision=1,lanes=2)["config"])
        self.post("defense/release",op="publish",revision=0,draft=1,lanes=2,reason="协议规则")
        app.releases.publish(app.DATA)
        self.assertIn("discard "+key+" dns_malformed",(app.DATA/app.releases.FILE).read_text())

    def test_adaptive_configuration(self):
        self.post("login",name="admin",password=self.secret)
        obj=dict(id="",name="Adaptive",cidr="192.0.2.7",policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None))
        obj=self.post("defense/change",revision=0,kind="objects",op="save",item=obj)["objects"][0]
        args=dict(object="obj_"+obj["id"],cidr=obj["cidr"],revision=0,config=dict(app.adaptive.DEFAULT,mode="learn",warmup=30))
        self.assertEqual(self.post("adaptive")["profile"]["config"]["mode"],"off")
        for bad in (dict(args["config"],warmup=1),dict(args["config"],plugins=["missing"]),dict(args["config"],plugins=["volume","volume"]),dict(args["config"],alpha=True)):
            self.post("adaptive/change",400,**dict(args,config=bad))
        self.assertEqual(self.post("adaptive/change",**args)["revision"],1)
        self.post("adaptive/change",409,**args)
        self.assertEqual(self.post("adaptive")["profile"]["config"]["mode"],"learn")
        self.assertEqual(self.post("adaptive/change",**dict(args,revision=1,reset=True))["generation"],2)

    def test_threshold(self):
        self.post("login", name="admin", password=self.secret)
        self.post("settings", 400, name="node", refresh=0, days=2)
        self.post("settings", name="node", refresh=3, days=2)
        self.post("rule", name="tcp", metric="tcp", threshold=5, enabled=1)
        self.post("rule", name="all", metric="pps", threshold=1, enabled=0)
        t = int(time.time())
        app.policy.publish(app.DATA,None)
        active = app.collector.Active()
        active.refresh(app.DATA)
        for _ in range(2):
            sample = app.collector.parse(f"{t} {t-2} 20 3000 10 8".encode())
            with app.db() as c:
                app.collector.save(c,sample,active.policy.match(*sample[1:]))
        result = self.post("report", span=900)
        self.assertEqual(result["series"][0]["packets"], 20)
        self.assertEqual([a["value"] for a in result["alerts"]], [5])
        self.assertEqual(result["settings"]["days"], 2)
        self.post("remove", name="tcp")
        self.post("logout")
        self.post("report", 401, span=900)

    def test_template_snapshots(self):
        self.post("login", name="admin", password=self.secret)
        rule = dict(selector="syn", scope="dst", unit="pps", rate=100)
        tcp = dict(mode="loose", syn=10, idle=120, close=10,
                   new={"src": 30}, concurrent={"object": 500})
        acl = [dict(action="deny", cidr="203.0.113.0/24"), dict(action="allow", cidr="203.0.113.7")]
        template = dict(id="", name="网站基础", policy=dict(limits=[rule], tcp=tcp, acl=acl))
        def save(revision, kind, item):
            return self.post("defense/change", revision=revision, kind=kind, op="save", item=item)
        template = save(0, "templates", template)["templates"][0]
        self.post("defense/export", 400, lanes=1, revision=1)
        for i in (1, 2):
            save(i, "objects", dict(id="", name=f"站点{i}", cidr=f"192.0.2.{i}",
                                    policy=template["policy"]))
        template["policy"]["tcp"]["mode"] = "strict"
        template["policy"]["acl"][0]["action"] = "allow"
        result = save(3, "templates", template)
        self.assertEqual(result["objects"][1]["policy"]["tcp"]["mode"], "loose")
        self.assertEqual(result["objects"][1]["policy"]["acl"][0]["action"], "deny")
        first = result["objects"][0]
        first["policy"]["limits"][0]["rate"] = 60
        save(4, "objects", first)
        self.post("defense/change", 409, revision=4, kind="objects", op="save", item=first)
        self.post("defense/change", revision=5, kind="templates", op="delete", item={"id":template["id"]})
        app.setup()
        catalog = self.post("defense")
        self.assertEqual(catalog["templates"], [])
        self.assertEqual(catalog["revision"], 6)
        self.post("defense/export", 409, lanes=4, revision=5)
        for lanes in (0, True, 61):
            self.post("defense/export", 400, revision=6, lanes=lanes)
        conf = self.post("defense/export", revision=6, lanes=4)["config"]
        self.assertNotIn("网站基础", conf)
        self.assertEqual(conf.count("\nobject "), 2)
        for i, obj in enumerate(catalog["objects"], 1):
            key = "obj_" + obj["id"]
            self.assertIn(f"object {key} 192.0.2.{i}/32\n", conf)
            self.assertIn(f"limit {key} syn dst pps {60 if i == 1 else 100}\n", conf)
            self.assertIn(f"acl {key} deny 203.0.113.0/24\n", conf)
            self.assertIn(f"acl {key} allow 203.0.113.7/32\n", conf)
            self.assertIn(f"tcp_session {key} loose 10 120 10\n", conf)
            self.assertIn(f"tcp_new {key} src 30\n", conf)
            self.assertIn(f"tcp_concurrent {key} object 500\n", conf)
        self.post("defense/change", revision=6, kind="objects", op="delete", item={"id":first["id"]})
        self.assertNotIn("192.0.2.1/", self.post("defense/export", revision=7, lanes=1)["config"])

    def test_defense_validation(self):
        self.post("login", name="admin", password=self.secret)
        rule = dict(selector="ip", scope="object", unit="kbps", rate=100)
        policy = dict(limits=[rule], tcp=None)
        obj = dict(id="", name="服务", cidr="192.0.2.0/24", policy=policy)
        def save(item, code=400, revision=0):
            self.post("defense/change", code, revision=revision, kind="objects", op="save", item=item)
        for address in ["192.0.2.1/24", "::1", "bad", "192.0.2.1\n"]:
            save(dict(obj, cidr=address))
        save(dict(obj, name="bad\n#"))
        save(dict(obj, id="unknown"))
        for limits in [[], [rule, rule], [dict(rule, rate=True)], [dict(rule, rate=0)],
                       [dict(rule, selector="unknown")], [dict(rule, rate=147573953)]]:
            save(dict(obj, policy=dict(limits=limits, tcp=None)))
        tcp = dict(mode="strict", syn=1, idle=10, close=5, new={}, concurrent={})
        for bad in [dict(tcp, close=4), dict(tcp, new={"bad": 3}),
                    dict(tcp, concurrent={"dst": 32769}), dict(tcp, mode="bad")]:
            save(dict(obj, policy=dict(policy, tcp=bad)))
        rules = [dict(selector=s, scope=k, unit=u, rate=100) for s in app.defense.SELECTORS
                 for k in app.defense.SCOPES for u in ("kbps", "pps")]
        save(dict(obj, policy=dict(policy, limits=rules)))
        save(dict(obj, policy=dict(policy, limits=rules[:128])), 200)
        save(dict(obj, name="重复网段"), revision=1)
        save(dict(obj, cidr="192.0.2.1"), revision=1)
        save(dict(obj, cidr="192.0.2.1", name="超过上限",
                  policy=dict(policy, limits=rules[:9])), revision=1)
        self.assertEqual(self.post("defense")["revision"], 1)

    def test_service_objects_and_release_confirmation(self):
        self.post("login",name="admin",password=self.secret)
        policy=dict(limits=[dict(selector="ip",scope="object",unit="pps",rate=100)],acl=[],tcp=None)
        base=dict(id="",name="ip fallback",cidr="192.0.2.10",policy=policy)
        self.post("defense/change",revision=0,kind="objects",op="save",item=base)
        def svc(name,proto,first,last,priority):
            return dict(base,name=name,service=dict(protocol=proto,first=first,last=last,priority=priority))
        broad=svc("broad TCP","tcp",400,500,100)
        result=self.post("defense/change",revision=1,kind="objects",op="save",item=broad)
        broad=next(o for o in result["objects"] if o["name"]=="broad TCP")
        self.post("defense/change",400,revision=2,kind="objects",op="save",item=svc("ambiguous","tcp",443,443,100))
        result=self.post("defense/change",revision=2,kind="objects",op="save",item=svc("HTTPS","tcp",443,443,200))
        https=next(o for o in result["objects"] if o["name"]=="HTTPS")
        self.post("defense/change",400,revision=3,kind="objects",op="save",item=svc("duplicate","tcp",443,443,201))
        self.post("defense/change",400,revision=3,kind="objects",op="save",item=svc("bad range","udp",100,50,100))
        self.post("defense/change",400,revision=3,kind="objects",op="save",
                  item=dict(https,service=dict(https["service"],first=442)))
        r=self.post("defense/release-preview",op="publish",revision=0,draft=3,lanes=2)
        self.assertTrue(any(x["rule"]=="service" for x in r["changes"]))
        self.post("defense/release",op="publish",revision=0,draft=3,lanes=2,reason="service")
        self.assertEqual(app.releases.publish(app.DATA),1)
        self.assertIn(" tcp 443 443 200",(app.DATA/app.releases.FILE).read_text())
        status=app.DATA/(app.releases.FILE+".status")
        status.write_text(f"TG-DEFENSE-STATUS 1 {int(time.time())} 1 1 2 applied")
        self.assertEqual(app.effectiveness.observe(app.DATA),1)
        row=self.post("defense/releases")["history"][0]
        self.assertEqual(row["deployment"],"active")
        self.assertIsNotNone(row["confirmed_at"])
        self.post("defense/change",revision=3,kind="objects",op="save",item=dict(https,service=dict(https["service"],priority=300)))
        r=self.post("defense/release-preview",op="publish",revision=1,draft=4,lanes=2)
        self.assertEqual(r["compatibility"],"restart_required")
        self.assertEqual(r["changes"][0]["rule"],"service")
        self.post("defense/release",op="rollback",revision=1,target=1,reason="rollback")
        status.write_text(f"TG-DEFENSE-STATUS 1 {int(time.time())} 1 2 2 restart_required")
        rows=self.post("defense/releases")["history"]
        self.assertEqual([v["deployment"] for v in rows],["rejected","active"])

    def test_object_inventory_live_state_and_provenance(self):
        self.post("login",name="admin",password=self.secret)
        policy=dict(limits=[dict(selector="syn",scope="object",unit="pps",rate=100)],acl=[],tcp=None)
        template=self.post("defense/change",revision=0,kind="templates",op="save",
                           item=dict(id="",name="TCP基础",policy=policy))["templates"][0]
        item=dict(id="",name="入口",cidr="192.0.2.1",policy=policy)
        self.post("defense/change",400,revision=1,kind="objects",op="save",item=item,source_template={"id":"missing","mode":"merge"})
        result=self.post("defense/change",revision=1,kind="objects",op="save",item=item,
                         source_template={"id":template["id"],"mode":"replace"})
        obj=result["objects"][0]
        self.assertEqual(result["template_sources"][obj["id"]]["name"],"TCP基础")
        second=self.post("defense/change",revision=2,kind="objects",op="save",
                         item=dict(id="",name="备用",cidr="198.51.100.1",policy=policy))
        self.post("defense/release",op="publish",revision=0,draft=3,lanes=1,reason="初始版本")
        now=int(time.time())
        status=app.DATA/(app.releases.FILE+".status")
        status.write_text(f"TG-DEFENSE-STATUS 1 {now} 1 1 1 applied")
        key="obj_"+obj["id"]
        other=next(x for x in second["objects"] if x["id"]!=obj["id"])
        with app.db() as c:
            app.monitor.append(c,[[[now,key,obj["cidr"],"monitor",2,100,2000,4,0,4,0,0,0,0]],
               [[now-20,"obj_"+other["id"],other["cidr"],"enforce",1,200,3000,5,5,5,0,0,0,0]]])
        r=self.post("defense/object-status")
        by_id={x["id"]:x for x in r["objects"]}
        self.assertEqual((r["latest"],r["active"]),(1,1))
        self.assertEqual((by_id[obj["id"]]["pps"],by_id[obj["id"]]["bps"]),(50,8000))
        self.assertEqual(by_id[obj["id"]]["active_events"],1)
        self.assertEqual(by_id[obj["id"]]["active_match"],"match")
        self.assertEqual(by_id[other["id"]]["telemetry"],"stale")
        self.assertIsNone(by_id[other["id"]]["pps"])
        obj["policy"]["limits"][0]["rate"]=200
        self.post("defense/change",revision=3,kind="objects",op="save",item=obj)
        self.post("defense/change",revision=4,kind="templates",op="delete",item={"id":template["id"]})
        changed=next(x for x in self.post("defense/object-status")["objects"] if x["id"]==obj["id"])
        self.assertEqual((changed["latest_match"],changed["active_match"]),("different","different"))
        self.assertEqual(changed["template"]["name"],"TCP基础")
        self.assertFalse(changed["template"]["exists"])
        # An ID with a changed address must not inherit previous telemetry.
        obj["cidr"]="203.0.113.7/32"
        self.post("defense/change",revision=5,kind="objects",op="save",item=obj)
        status.write_text(f"TG-DEFENSE-STATUS 1 {now-20} 1 1 1 applied")
        changed=next(x for x in self.post("defense/object-status")["objects"] if x["id"]==obj["id"])
        self.assertEqual(changed["telemetry"],"missing")
        self.assertEqual(changed["active_events"],0)
        self.assertEqual(changed["active_match"],"unknown")
        self.assertEqual(changed["latest_match"],"different")
        self.assertEqual(self.post("defense/releases")["revision"],1)

    def test_protocol_policy_export_and_release(self):
        import copy
        self.post("login",name="admin",password=self.secret)
        selectors=("http_request","http_post","tls_client_hello","tls_app_data",
                   "dns_tcp_query","dns_tcp_reply","tcp_syn_payload","tcp_urgent_pointer")
        policy=dict(limits=[dict(selector=x,scope="dst",unit="pps",rate=200) for x in selectors],
                    discard=["tcp_syn_payload","tcp_urgent_pointer"],acl=[],tcp=None)
        item=dict(id="",name="应用协议策略",cidr="192.0.2.10",policy=policy)
        for bad in ("http_post","tls_client_hello","dns_tcp_query"):
            rejected=copy.deepcopy(item);rejected["policy"]["discard"]=[bad]
            self.post("defense/change",400,revision=0,kind="objects",op="save",item=rejected)
        obj=self.post("defense/change",revision=0,kind="objects",op="save",item=item)["objects"][0]
        key="obj_"+obj["id"]
        template=dict(id="",name="协议模板",policy=policy)
        result=self.post("defense/change",revision=1,kind="templates",op="save",item=template)
        self.assertEqual(result["templates"][0]["policy"]["limits"],policy["limits"])
        exported=self.post("defense/export",revision=2,lanes=2)["config"]
        for selector in selectors:
            self.assertIn(f"limit {key} {selector} dst pps 200\n",exported)
        self.assertIn(f"discard {key} tcp_syn_payload\n",exported)
        self.assertIn(f"discard {key} tcp_urgent_pointer\n",exported)
        self.post("defense/release",op="publish",revision=0,draft=2,lanes=2,reason="协议策略")
        self.assertEqual(app.releases.publish(app.DATA),1)
        published=(app.DATA/app.releases.FILE).read_text()
        self.assertIn(f"limit {key} tls_client_hello dst pps 200",published)
        self.assertIn(f"limit {key} dns_tcp_reply dst pps 200",published)

    def test_source_acl_upgrade_and_capacity(self):
        self.post("login", name="admin", password=self.secret)
        legacy = dict(id="0123456789abcdef", name="旧对象", cidr="192.0.2.1/32",
                      policy=dict(limits=[dict(selector="ip", scope="object", unit="pps", rate=10)], tcp=None))
        with app.db() as c:
            c.execute("UPDATE defense_catalog SET revision=1,document=? WHERE id=1",
                      (json.dumps(dict(objects=[legacy], templates=[])),))
        self.assertEqual(self.post("defense")["objects"][0]["policy"]["acl"], [])
        self.assertIn("limit obj_0123456789abcdef ip object pps 10",
                      self.post("defense/export", revision=1, lanes=1)["config"])
        def save(revision, index, acl, code=200):
            item = dict(id="", name=f"对象{index}", cidr=f"192.0.2.{index+2}",
                        policy=dict(acl=acl, limits=[], tcp=None))
            return self.post("defense/change", code, revision=revision, kind="objects", op="save", item=item)
        valid = [dict(action="deny", cidr=f"203.0.113.{i}") for i in range(64)]
        for bad in ([], [dict(action="ban", cidr="203.0.113.0/24")],
                    [dict(action="deny", cidr="203.0.113.1/24")],
                    [dict(action="allow", cidr="::1")],
                    [valid[0], dict(action="allow", cidr="203.0.113.0/32")],
                    valid + [dict(action="allow", cidr="203.0.113.64")]):
            save(1, 0, bad, 400)
        for i in range(8):
            save(i+1, i, valid)
        save(9, 8, valid[:1], 400)
        catalog = self.post("defense")
        self.assertEqual(catalog["revision"], 9)
        self.assertEqual(sum(len(x["policy"]["acl"]) for x in catalog["objects"]), 512)
        conf = self.post("defense/export", revision=9, lanes=1)["config"]
        self.assertEqual(conf.count("\nacl "), 512)

    def test_object_monitor_and_timed_blocks(self):
        import monitor
        self.post("monitor",401)
        self.post("login",name="admin",password=self.secret)
        item=dict(id="",name="业务",cidr="192.0.2.0/24",
                  policy=dict(limits=[],tcp=None,acl=[dict(action="allow",cidr="203.0.113.1")]))
        obj=self.post("defense/change",revision=0,op="save",kind="objects",item=item)["objects"][0]
        key="obj_"+obj["id"]
        t=int(time.time())-2
        raw=f"TG2 {t} {t-1} enforce\n{key} 192.0.2.0/24 100 8000 20 10 12 3 5 4 1\n".encode()
        _,rows=monitor.parse(raw)
        with app.db() as c:
            monitor.append(c,[rows,rows])
        query=dict(object=key,cidr=obj["cidr"],span=900)
        r=self.post("monitor",**query)
        self.assertEqual(r["latest"][0]["packets"],100)
        self.assertEqual(r["events"][0]["block_hits"],5)
        self.assertEqual(sum(r["hits"] for r in r["series"]),20)
        block=dict(op="add",object=key,cidr=obj["cidr"],src="203.0.113.10",minutes=5,reason="人工研判")
        self.post("monitor/block",**dict(block,minutes=0),code=400)
        self.post("monitor/block",**dict(block,cidr="192.0.3.0/24"),code=400)
        self.post("monitor/block",**block)
        monitor.publish(app.DATA)
        r=self.post("monitor",**query)
        self.assertEqual(r["published"],r["revision"])
        self.assertEqual(r["blocks"][0]["actor"],"admin")
        self.assertIn("203.0.113.10",(app.DATA/"blocklist.conf").read_text())
        self.post("user",name="observer",role="viewer",enabled=1,password=self.secret)
        admin=self.cookie
        self.post("login",name="observer",password=self.secret)
        self.post("monitor",**query)
        self.post("monitor/block",code=403,**block)
        self.cookie=admin
        self.post("monitor/block",op="remove",object=key,src=block["src"])
        monitor.publish(app.DATA)
        self.assertNotIn("203.0.113.10",(app.DATA/"blocklist.conf").read_text())
        self.post("monitor/block",**block)
        # Readdressing invalidates a temporary block bound to the OLD prefix.
        obj["cidr"]="192.0.3.0/24"
        self.post("defense/change",revision=1,op="save",kind="objects",item=obj)
        self.assertEqual(self.post("monitor",**query)["blocks"],[])
