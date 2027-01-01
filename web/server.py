"""TrafficGuard local management service, Python 3.10+."""
import getpass
import hashlib
import json
import os
import re
import secrets
import fcntl
import collector
import defense
import attack_catalog
import specialty_stats
import monitor
import incidents
import adaptive
import dashboard
import hoststats
import releases
import audit
import response
import effectiveness
import policy
import storage
import sqlite3
import sys

import time

from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("TG_HOME", "~/.traffic-guard")).expanduser().resolve()
# Optional deployment-specific settings are packaged by the deployment hub.
try:
    import deployment_config
except ModuleNotFoundError as exc:
    if exc.name != "deployment_config":
        raise
    deployment_config = None

def web_config():
    bind = os.environ.get("TG_WEB_BIND", getattr(deployment_config, "BIND", "127.0.0.1"))
    port = int(os.environ.get("TG_WEB_PORT", getattr(deployment_config, "PORT", 8765)))
    hosts = os.environ.get("TG_WEB_ALLOWED_HOSTS", getattr(deployment_config, "HOSTS", "localhost,127.0.0.1")).split(",")
    if bind not in ("127.0.0.1", "0.0.0.0") or not 1 <= port <= 65535:
        raise ValueError("Invalid web bind or port")
    if not all(re.fullmatch(r"[A-Za-z0-9.-]+", h) for h in hosts):
        raise ValueError("Invalid web host allowlist")
    if bind == "0.0.0.0" and not set(hosts) - {"localhost", "127.0.0.1"}:
        raise ValueError("External bind requires explicit external host")
    return bind, port, frozenset(f"{h.lower()}:{port}" for h in hosts)

BIND, PORT, ALLOWED_HOSTS = web_config()
METRICS = policy.METRICS


def db():
    return storage.connect(DATA)


def private_dir():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if DATA.stat().st_uid != os.getuid() or DATA.stat().st_mode & 0o077:
        sys.exit("TG_HOME must be a private directory owned by you (0700)")


def setup():
    private_dir()
    with db() as c:
        storage.initialize(c)


def password(value, salt=None):
    if not isinstance(value, str) or not 12 <= len(value) <= 128 or not value.strip():
        raise ValueError
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.scrypt(value.encode(), salt=salt.encode(), n=2**15,
                                       r=8, p=1, maxmem=67108864).hex()


def report(c, span, user):
    spans = (900,3600,86400,604800,2592000,31536000) if storage.DSN else (900,3600,86400,604800)
    if type(span) is not int or span not in spans:
        raise ValueError
    now = int(time.time())
    points, end, width = storage.series(c,now,span)
    try:
        applied = int((DATA/"active").read_text())
    except (OSError,ValueError):
        applied = 0
    def rows(sql, args=()):
        return [dict(x) for x in c.execute(sql, args)]
    return dict(user=dict(user), settings=rows("SELECT * FROM settings")[0],
                applied=applied,revision=rows("SELECT revision FROM policy_state")[0]["revision"],
                timescale=bool(storage.DSN),end=end,width=width,now=now,
                users=rows("SELECT name,role,enabled FROM users ORDER BY name") if user["role"]=="admin" else [],
                rules=rows("SELECT * FROM rules ORDER BY name"),
                latest=rows("SELECT * FROM samples ORDER BY t DESC LIMIT 1"),
                alerts=rows("SELECT * FROM alerts WHERE t>? ORDER BY t DESC LIMIT 100",(now-span,)),
                series=points)


def number(d, key, lo, hi):
    n = d[key]
    if type(n) is not int or not lo <= n <= hi:
        raise ValueError
    return n


def change(c, action, d, actor):
    name = d["name"]
    if not isinstance(name, str) or not re.fullmatch(r"[\w.-]{1,32}", name):
        raise ValueError
    if action in ("rule","remove"):
        c.execute("UPDATE policy_state SET revision=revision+1")
    if action == "settings":
        c.execute("UPDATE settings SET title=?,refresh=?,days=?",
                  (name, number(d,"refresh",2,60), number(d,"days",1,30)))
        if not storage.DSN:
            collector.prune(c)
        else:
            c.execute("DELETE FROM alerts WHERE t<?",(int(time.time())-d["days"]*86400,))
    elif action == "rule" and d["metric"] in METRICS:
        c.execute("INSERT INTO rules VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET metric=excluded.metric,threshold=excluded.threshold,enabled=excluded.enabled",
                  (name,d["metric"],number(d,"threshold",1,10**15),number(d,"enabled",0,1)))
        if c.execute("SELECT count(*) AS n FROM rules WHERE enabled=1").fetchone()["n"] > policy.CAPACITY:
            raise ValueError
    elif action == "remove":
        c.execute("DELETE FROM rules WHERE name=?", (name,))
    elif action == "user" and d["role"] in ("admin","viewer"):
        enabled = number(d,"enabled",0,1)
        if name == actor and (not enabled or d["role"] != "admin"):
            raise ValueError
        old = c.execute("SELECT password FROM users WHERE name=?", (name,)).fetchone()
        digest = old["password"] if old and d["password"]=="" else password(d["password"])
        c.execute("INSERT INTO users VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET password=excluded.password,role=excluded.role,enabled=excluded.enabled",(name,digest,d["role"],enabled))
        c.execute("DELETE FROM sessions WHERE name=?", (name,))
    else:
        raise ValueError


class Handler(BaseHTTPRequestHandler):
    def send(self, code, result, mime="application/json", cookie=None):
        body = result if isinstance(result,bytes) else json.dumps(result,default=int).encode()
        self.send_response(code)
        self.send_header("Content-Type",mime+"; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if cookie is not None:
            self.send_header("Set-Cookie",f"tg={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={28800 if cookie else 0}")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def valid_host(self):
        hosts = self.headers.get_all("Host", [])
        return len(hosts) == 1 and hosts[0].lower() in ALLOWED_HOSTS

    def do_GET(self):
        files = {"/defense.js":("defense.js","text/javascript"),
                 "/defense.css":("defense.css","text/css"),"/monitor.js":("monitor.js","text/javascript"),"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),
                 "/dashboard.js":("dashboard.js","text/javascript"),"/p1.js":("p1.js","text/javascript"),"/icons.js":("icons.js","text/javascript"),"/style.css":("style.css","text/css"),"/operations.js":("operations.js","text/javascript"),"/adaptive.js":("adaptive.js","text/javascript")}
        if not self.valid_host() or self.path not in files:
            return self.send(404,{})
        file, mime = files[self.path]
        self.send(200,(ROOT/file).read_bytes(),mime)

    def do_POST(self):
        if (not self.valid_host() or self.headers.get("Origin") != "http://"+self.headers["Host"]
                or self.headers.get_content_type() != "application/json"):
            return self.send(403,{})
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length <= (32768 if self.path == "/defense/change" else 4096):
                raise ValueError
            d = json.loads(self.rfile.read(length))
            jar = SimpleCookie(self.headers.get("Cookie",""))
            sid = hashlib.sha256(jar["tg"].value.encode()).hexdigest() if "tg" in jar else ""
            with db() as c:
                if self.path in ("/report", "/defense", "/defense/export", "/monitor", "/incidents", "/defense/releases", "/defense/release-preview", "/defense/object-status", "/adaptive", "/dashboard", "/resources", "/defense/effectiveness", "/defense/attack-catalog", "/defense/specialty-stats", "/audit"):
                    c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
                              if storage.DSN else "BEGIN")
                elif not storage.DSN:
                    c.execute("BEGIN IMMEDIATE")
                if self.path == "/login":
                    row = c.execute("SELECT * FROM users WHERE name=? AND enabled=1",(d["name"],)).fetchone()
                    digest = password(d["password"], row["password"].split(":")[0] if row else None)
                    if not row or not secrets.compare_digest(digest,row["password"]):
                        return self.send(401,{})
                    token = secrets.token_hex(32)
                    c.execute("INSERT INTO sessions VALUES(?,?,?)",
                              (hashlib.sha256(token.encode()).hexdigest(),row["name"],int(time.time())+28800))
                    c.commit()
                    return self.send(200,{},cookie=token)
                if self.path == "/logout":
                    c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                    c.commit()
                    return self.send(200,{},cookie="")
                user = c.execute("""SELECT name,role FROM users JOIN sessions USING(name)
                    WHERE id=? AND enabled=1 AND expires>?""",(sid,int(time.time()))).fetchone()
                if not user:
                    return self.send(401,{})
                if self.path == "/report":
                    result = report(c,d["span"],user)
                elif self.path == "/dashboard":
                    result=dashboard.report(c,d,DATA)
                elif self.path == "/resources":
                    defense.require(isinstance(d,dict),"请求格式无效")
                    result=hoststats.report(c,d.get("span",900))
                elif self.path == "/monitor":
                    result=monitor.report(c,d,DATA)
                elif self.path == "/incidents":
                    result=incidents.report(c,d)
                elif self.path == "/defense/effectiveness":
                    result=effectiveness.report(c,d)
                elif self.path == "/audit":
                    if user["role"]!="admin":
                        return self.send(403,{})
                    result=audit.report(c,d)
                elif self.path == "/adaptive":
                    result=adaptive.report(c,d)
                elif user["role"] == "admin" and self.path == "/adaptive/change":
                    result=adaptive.change(c,d,user["name"])
                    audit.record(c,user["name"],"adaptive.change",d["object"]+" · "+d["cidr"],
                                 dict(config=d["config"],reset=d.get("reset",False),**result))
                elif self.path == "/defense/object-status":
                    result=releases.object_status(c,DATA)
                elif self.path == "/defense/releases":
                    result=releases.report(c,DATA)
                elif user["role"] == "admin" and self.path == "/incidents/ack":
                    incidents.acknowledge(c,d,user["name"])
                    event=c.execute("SELECT object_id,cidr FROM incidents WHERE id=?",(d["id"],)).fetchone()
                    audit.record(c,user["name"],"incident.review",event["object_id"]+" · "+event["cidr"],
                                 dict(note=d["note"].strip()),d["id"])
                    result={}
                elif user["role"] == "admin" and self.path == "/incidents/block":
                    result=response.block(c,d,user["name"])
                elif self.path == "/defense/release-preview":
                    if user["role"] != "admin":
                        return self.send(403,{})
                    result=releases.preview(c,d,DATA)
                elif user["role"] == "admin" and self.path == "/defense/release":
                    result=releases.change(c,d,user["name"])
                    audit.record(c,user["name"],"release."+d["op"],"版本 "+str(result["revision"]),
                                 dict(**result,reason=d["reason"].strip(),draft=d.get("draft"),
                                      lanes=d.get("lanes"),target=d.get("target")))
                elif self.path == "/defense/specialty-stats":
                    result=specialty_stats.report(c,d,DATA)
                elif self.path == "/defense/attack-catalog":
                    result = {"attacks":attack_catalog.catalog(),"detectors":dict(attack_catalog.DETECTORS)}
                elif self.path == "/defense":
                    result = defense.read(c)
                elif user["role"] == "admin" and self.path == "/monitor/block":
                    defense.require(isinstance(d,dict),"请求格式无效")
                    c.execute("UPDATE block_state SET revision=revision WHERE id=1")
                    old=c.execute("SELECT * FROM temporary_blocks WHERE object_id=? AND src=?",(d.get("object"),d.get("src"))).fetchone()
                    link=c.execute("SELECT event_id,expires FROM temporary_block_event WHERE object_id=? AND src=?",(d.get("object"),d.get("src"))).fetchone()
                    monitor.change(c,d,user["name"])
                    c.execute("DELETE FROM temporary_block_event WHERE object_id=? AND src=?",(d.get("object"),d.get("src")))
                    new=c.execute("SELECT * FROM temporary_blocks WHERE object_id=? AND src=?",(d.get("object"),d.get("src"))).fetchone()
                    rev=c.execute("SELECT revision FROM block_state WHERE id=1").fetchone()["revision"]
                    audit.record(c,user["name"],"block."+d["op"],d["object"]+" · "+d["src"],
                                 dict(before=dict(old) if old else None,after=dict(new) if new else None,revision=rev),
                                 link["event_id"] if link and old and old["expires"]==link["expires"] else None)
                    result={}
                elif user["role"] == "admin" and self.path == "/defense/change":
                    result = audit.catalog_change(c,d,user["name"])
                elif user["role"] == "admin" and self.path == "/defense/export":
                    result = defense.export(c, d)
                elif user["role"] == "admin":
                    action=self.path[1:]
                    change(c,action,d,user["name"])
                    audit.record(c,user["name"],{"settings":"settings.change","rule":"rule.save","remove":"rule.remove","user":"user.change"}[action],
                                 d["name"],{k:d[k] for k in {"settings":("refresh","days"),"rule":("metric","threshold","enabled"),
                                     "remove":(),"user":("role","enabled")}[action]}
                                 | ({"password_changed":bool(d["password"])} if action=="user" else {}))
                    result = {}
                else:
                    return self.send(403,{})
            self.send(200,result)
        except defense.Conflict as exc:
            self.send(409, {"error":str(exc)})
        except defense.Invalid as exc:
            self.send(400, {"error":str(exc)})
        except (KeyError,TypeError,ValueError,sqlite3.ProgrammingError,RecursionError):
            self.send(400,{})
        except storage.ERRORS:
            self.send(503,{})


if __name__ == "__main__":
    os.umask(0o077)
    role = sys.argv[1] if len(sys.argv)==2 else "web" if len(sys.argv)==1 else None
    private_dir()
    if role not in ("init","control","collector","web"):
        sys.exit("usage: server.py init|control|collector|web")
    lock = (DATA/(role+".lock")).open("a")
    fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
    if role=="control":
        policy.serve(DATA)
    if role=="collector":
        collector.serve(DATA)
    if role=="init":
        setup()
        with db() as conn:
            if not conn.execute("SELECT 1 FROM users").fetchone():
                first = getpass.getpass("首次启动，请设置 admin 密码（12～128 位）: ")
                if first != getpass.getpass("再次输入密码: "):
                    sys.exit("密码不一致")
                conn.execute("INSERT INTO users VALUES('admin',?,'admin',1)",(password(first),))
        sys.exit(0)
    with ThreadingHTTPServer((BIND,PORT),Handler) as server:
        print(f"http://{BIND}:{PORT}",flush=True)
        server.serve_forever()
