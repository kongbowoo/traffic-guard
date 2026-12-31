"""Single-node telemetry worker. A bounded local outbox survives remote DB outages."""
import json
import socket
import sqlite3
import threading
import time
import zlib
from contextlib import closing

import storage
import monitor
import hoststats
import audit
from policy import Policy

MAX_PENDING = 86400
MAX_DATAGRAM = 65536


def parse(data):
    t, start, packets, size, tcp, udp = map(int, data.split())
    dt = t-start
    if (abs(time.time()-t)>10 or not 1 <= dt <= 86400 or tcp+udp>packets
            or not all(0 <= n <= 10**15 for n in (packets,size,tcp,udp))):
        raise ValueError("invalid interval")
    return t,dt,packets,size,tcp,udp


def save(c, sample, hits):
    storage.append(c,[(sample,hits)])


def prune(c):
    days = c.execute("SELECT days FROM settings").fetchone()["days"]
    now=int(time.time())
    storage.expire(c,now,days)
    monitor.prune(c,now,days)
    hoststats.prune(c,now)
    audit.prune(c,now)


def spool(data):
    q = sqlite3.connect(data/"pending.db")
    q.execute("PRAGMA journal_mode=WAL")
    q.execute("CREATE TABLE IF NOT EXISTS pending(t INTEGER PRIMARY KEY, payload TEXT)")
    q.execute("CREATE TABLE IF NOT EXISTS pending_objects(t INTEGER PRIMARY KEY,payload TEXT)")
    return q


def enqueue(q, sample, hits):
    with q:
        q.execute("INSERT OR IGNORE INTO pending VALUES(?,?)",
                  (sample[0],json.dumps([sample,hits])))
        removed = q.execute("""DELETE FROM pending WHERE t <=
            (SELECT t FROM pending ORDER BY t DESC LIMIT 1 OFFSET ?)""",(MAX_PENDING,)).rowcount
        if removed:
            print("Outbox full, expired oldest intervals:",removed,flush=True)


def flush(data, q):
    batch = q.execute("SELECT t,payload FROM pending ORDER BY t LIMIT 120").fetchall()
    if not batch:
        return False
    with storage.connect(data) as c:
        storage.append(c,[json.loads(payload) for _,payload in batch])
    with q:
        q.executemany("DELETE FROM pending WHERE t=?",[(row[0],) for row in batch])
    return True


def enqueue_objects(q,t,rows):
    with q:
        q.execute("INSERT OR IGNORE INTO pending_objects VALUES(?,?)",(t,zlib.compress(json.dumps(rows,separators=(",",":")).encode(),1)))
        removed=q.execute("""DELETE FROM pending_objects WHERE t <=
            (SELECT t FROM pending_objects ORDER BY t DESC LIMIT 1 OFFSET ?)""",(MAX_PENDING,)).rowcount
        if removed:
            print("Object outbox full, expired oldest intervals:",removed,flush=True)


def flush_objects(data,q):
    batch=q.execute("SELECT t,payload FROM pending_objects ORDER BY t LIMIT 30").fetchall()
    if not batch:
        return False
    with storage.connect(data) as c:
        monitor.append(c,[json.loads(zlib.decompress(payload) if isinstance(payload,bytes) else payload)
                          for _,payload in batch])
    with q:
        q.executemany("DELETE FROM pending_objects WHERE t=?",[(t,) for t,_ in batch])
    return True


def writer(data):
    deadline = resource_deadline = 0
    sampler = hoststats.Sampler()
    with closing(spool(data)) as q:
        while True:
            try:
                if time.monotonic() >= deadline:
                    with storage.connect(data) as c:
                        prune(c)
                    deadline = time.monotonic()+3600
                if time.monotonic() >= resource_deadline:
                    resource_deadline = time.monotonic()+hoststats.INTERVAL
                    with storage.connect(data) as c:
                        hoststats.append(c,sampler.sample(data))
                node=flush(data,q)
                objects=flush_objects(data,q)
                if not node and not objects:
                    time.sleep(.2)
            except storage.ERRORS as error:
                print("Storage unavailable; retrying:",error,flush=True)
                time.sleep(2)


class Active:
    def __init__(self):
        self.policy = Policy([])
        self.revision = 0

    def refresh(self,data):
        doc = json.loads((data/"policy.json").read_text())
        if type(doc["revision"]) is not int or doc["revision"] < 1:
            raise ValueError("invalid generation")
        if doc["revision"] <= self.revision:
            return
        candidate = Policy(doc["rules"])
        old, self.policy = self.policy, candidate
        self.revision = doc["revision"]
        old.close()


def serve(data):
    active = Active()
    path = data/"metrics.sock"
    with closing(spool(data)) as q, socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as listener:
        if path.is_socket():
            path.unlink()
        listener.bind(str(path))
        listener.settimeout(1)
        worker = threading.Thread(target=writer,args=(data,),daemon=True)
        worker.start()
        print(f"TG_METRICS_SOCKET={path}\nTG_OBJECT_SOCKET={path}",flush=True)
        acknowledged = None
        while True:
            if not worker.is_alive():
                raise RuntimeError("outbox writer stopped")
            try:
                active.refresh(data)
            except (ValueError,OSError,KeyError,TypeError) as error:
                print("Keeping current policy:",error,flush=True)
            if acknowledged != active.revision:
                tmp = data/"active.tmp"
                tmp.write_text(str(active.revision))
                tmp.replace(data/"active")
                acknowledged = active.revision
            try:
                raw=listener.recv(MAX_DATAGRAM+1)
                if len(raw)>MAX_DATAGRAM:
                    continue
                if raw.startswith((b"TG2 ",b"TG3 ",b"TG4 ",b"TG5 ")):
                    t,rows=monitor.parse(raw)
                    enqueue_objects(q,t,rows)
                else:
                    sample=parse(raw)
                    enqueue(q,sample,active.policy.match(*sample[1:]))
            except (TimeoutError,ValueError,IndexError):
                continue
