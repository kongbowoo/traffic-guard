"""TrafficGuard local management service, Python 3.10+."""
import getpass
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager, closing
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("TG_HOME", "~/.traffic-guard")).expanduser().resolve()
PORT = 8765
METRICS = ("pps", "bps", "tcp", "udp")


@contextmanager
def db():
    with closing(sqlite3.connect(DATA / "console.db")) as conn:
        conn.row_factory = sqlite3.Row
        with conn:
            yield conn


def setup():
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if DATA.stat().st_uid != os.getuid() or DATA.stat().st_mode & 0o077:
        sys.exit("TG_HOME must be a private directory owned by you (0700)")
    with db() as c:
        c.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT, role TEXT, enabled INTEGER);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS rules(name TEXT PRIMARY KEY, metric TEXT, threshold INTEGER, enabled INTEGER);
        CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, title TEXT, refresh INTEGER, days INTEGER);
        INSERT OR IGNORE INTO settings VALUES(1,'本地采集节点',5,7);
        CREATE TABLE IF NOT EXISTS samples(t INTEGER PRIMARY KEY, dt INTEGER, packets INTEGER,
          bytes INTEGER, tcp INTEGER, udp INTEGER);
        CREATE TABLE IF NOT EXISTS alerts(t INTEGER, name TEXT, metric TEXT, value REAL, threshold INTEGER);
        CREATE INDEX IF NOT EXISTS alert_time ON alerts(t);
        """)


def password(value, salt=None):
    if not isinstance(value, str) or not 12 <= len(value) <= 128 or not value.strip():
        raise ValueError
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.scrypt(value.encode(), salt=salt.encode(), n=2**15,
                                       r=8, p=1, maxmem=67108864).hex()


def ingest(data):
    t, start, packets, size, tcp, udp = map(int, data.split())
    dt = t - start
    if (abs(time.time()-t) > 10 or not 1 <= dt <= 86400 or tcp+udp > packets
            or not all(0 <= n <= 10**15 for n in (packets, size, tcp, udp))):
        return
    rates = dict(zip(METRICS, (packets/dt, size*8/dt, tcp/dt, udp/dt)))
    with db() as c:
        if not c.execute("INSERT OR IGNORE INTO samples VALUES(?,?,?,?,?,?)",
                         (t, dt, packets, size, tcp, udp)).rowcount:
            return
        for name, key, limit, _ in c.execute("SELECT * FROM rules WHERE enabled=1"):
            if rates[key] >= limit:
                c.execute("INSERT INTO alerts VALUES(?,?,?,?,?)", (t, name, key, rates[key], limit))


def prune(c):
    cutoff = int(time.time()) - c.execute("SELECT days FROM settings").fetchone()[0]*86400
    c.execute("DELETE FROM samples WHERE t < ?", (cutoff,))
    c.execute("DELETE FROM alerts WHERE t < ?", (cutoff,))
    c.execute("DELETE FROM sessions WHERE expires <= ?", (time.time(),))


def collect(sock):
    next_run = 0
    sock.settimeout(60)
    while True:
        try:
            if time.monotonic() >= next_run:
                with db() as c:
                    prune(c)
                next_run = time.monotonic()+3600
            ingest(sock.recv(256))
        except (ValueError, TimeoutError):
            continue
        except sqlite3.Error as error:
            print(error, file=sys.stderr)


def report(c, span, user):
    if span not in (900, 3600, 86400, 604800):
        raise ValueError
    since = int(time.time())-span
    def rows(sql, args=()):
        return [dict(x) for x in c.execute(sql, args)]
    return dict(user=dict(user), settings=rows("SELECT * FROM settings")[0],
                users=rows("SELECT name,role,enabled FROM users ORDER BY name") if user["role"]=="admin" else [],
                rules=rows("SELECT * FROM rules ORDER BY name"),
                latest=rows("SELECT * FROM samples ORDER BY t DESC LIMIT 1"),
                alerts=rows("SELECT * FROM alerts WHERE t>? ORDER BY t DESC LIMIT 100", (since,)),
                series=rows("""SELECT max(t) t,sum(dt) dt,sum(packets) packets,sum(bytes) bytes,
                    sum(tcp) tcp,sum(udp) udp FROM samples WHERE t>? GROUP BY t/? ORDER BY t""",
                            (since, span//150)))


def number(d, key, lo, hi):
    n = d[key]
    if type(n) is not int or not lo <= n <= hi:
        raise ValueError
    return n


def change(c, action, d, actor):
    name = d["name"]
    if not isinstance(name, str) or not re.fullmatch(r"[\w.-]{1,32}", name):
        raise ValueError
    if action == "settings":
        c.execute("UPDATE settings SET title=?,refresh=?,days=?",
                  (name, number(d,"refresh",2,60), number(d,"days",1,30)))
        prune(c)
    elif action == "rule" and d["metric"] in METRICS:
        c.execute("INSERT OR REPLACE INTO rules VALUES(?,?,?,?)",
                  (name,d["metric"],number(d,"threshold",1,10**15),number(d,"enabled",0,1)))
    elif action == "remove":
        c.execute("DELETE FROM rules WHERE name=?", (name,))
    elif action == "user" and d["role"] in ("admin","viewer"):
        enabled = number(d,"enabled",0,1)
        if name == actor and (not enabled or d["role"] != "admin"):
            raise ValueError
        old = c.execute("SELECT password FROM users WHERE name=?", (name,)).fetchone()
        digest = old[0] if old and d["password"]=="" else password(d["password"])
        c.execute("INSERT OR REPLACE INTO users VALUES(?,?,?,?)",(name,digest,d["role"],enabled))
        c.execute("DELETE FROM sessions WHERE name=?", (name,))
    else:
        raise ValueError


class Handler(BaseHTTPRequestHandler):
    def send(self, code, result, mime="application/json", cookie=None):
        body = result if isinstance(result,bytes) else json.dumps(result).encode()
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
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}",f"localhost:{PORT}")

    def do_GET(self):
        files = {"/":("index.html","text/html"),"/app.js":("app.js","text/javascript"),
                 "/style.css":("style.css","text/css")}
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
            if not 0 < length <= 4096:
                raise ValueError
            d = json.loads(self.rfile.read(length))
            jar = SimpleCookie(self.headers.get("Cookie",""))
            sid = hashlib.sha256(jar["tg"].value.encode()).hexdigest() if "tg" in jar else ""
            with db() as c:
                c.execute("BEGIN IMMEDIATE")
                if self.path == "/login":
                    row = c.execute("SELECT * FROM users WHERE name=? AND enabled=1",(d["name"],)).fetchone()
                    digest = password(d["password"], row["password"].split(":")[0] if row else None)
                    if not row or not secrets.compare_digest(digest,row["password"]):
                        return self.send(401,{})
                    token = secrets.token_hex(32)
                    c.execute("INSERT INTO sessions VALUES(?,?,?)",
                              (hashlib.sha256(token.encode()).hexdigest(),row["name"],time.time()+28800))
                    c.commit()
                    return self.send(200,{},cookie=token)
                if self.path == "/logout":
                    c.execute("DELETE FROM sessions WHERE id=?", (sid,))
                    c.commit()
                    return self.send(200,{},cookie="")
                user = c.execute("""SELECT name,role FROM users JOIN sessions USING(name)
                    WHERE id=? AND enabled=1 AND expires>?""",(sid,time.time())).fetchone()
                if not user:
                    return self.send(401,{})
                if self.path == "/report":
                    result = report(c,d["span"],user)
                elif user["role"] == "admin":
                    change(c,self.path[1:],d,user["name"])
                    result = {}
                else:
                    return self.send(403,{})
            self.send(200,result)
        except (KeyError,TypeError,ValueError,sqlite3.ProgrammingError,RecursionError):
            self.send(400,{})


if __name__ == "__main__":
    os.umask(0o077)
    setup()
    with db() as conn:
        if not conn.execute("SELECT 1 FROM users").fetchone():
            first = getpass.getpass("首次启动，请设置 admin 密码（12～128 位）: ")
            if first != getpass.getpass("再次输入密码: "):
                sys.exit("密码不一致")
            conn.execute("INSERT INTO users VALUES('admin',?,'admin',1)",(password(first),))
            del first
    with ThreadingHTTPServer(("127.0.0.1",PORT),Handler) as server, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as listener:
        path = DATA/"metrics.sock"
        if path.is_socket():
            path.unlink()
        listener.bind(str(path))
        threading.Thread(target=collect,args=(listener,),daemon=True).start()
        print(f"http://127.0.0.1:{PORT}   TG_METRICS_SOCKET={path}",flush=True)
        server.serve_forever()
