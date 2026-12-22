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
                for table in ["users","sessions","rules","samples","alerts",*(t[0] for t in app.storage.TIERS)]:
                    c.execute("DELETE FROM "+table)
        with app.db() as c:
            c.execute("INSERT INTO users VALUES('admin',?,'admin',1)", (app.password(self.secret),))
        http = app.ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        app.PORT = http.server_port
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
        self.post("login", 403, origin="https://example.org")
        self.post("login", name="admin", password=self.secret)
        self.post("user", 400, name="admin", role="viewer", enabled=1, password="")
        self.post("user", name="reader", role="viewer", enabled=1, password=self.secret)
        admin = self.cookie
        self.post("login", name="reader", password=self.secret)
        self.assertEqual(self.post("report", span=900)["users"], [])
        for action in ("user","settings","rule","remove"):
            self.post(action, 403)
        reader, self.cookie = self.cookie, admin
        self.post("user", name="reader", role="viewer", enabled=0, password="")
        self.cookie = reader
        self.post("report", 401, span=900)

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
