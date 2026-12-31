"""Control service: publish immutable, validated generations to the local evaluator."""
import ctypes as ct
import json
import os
import time
from pathlib import Path
import storage
import monitor
import releases
import effectiveness

METRICS = ("pps", "bps", "tcp", "udp")
CAPACITY = 16


class Policy:
    def __init__(self, rules):
        self.rules = rules
        if not isinstance(rules,list) or any(
            not isinstance(r,dict) or not isinstance(r.get("name"),str)
            or r.get("metric") not in METRICS or type(r.get("threshold")) is not int
            or not 1 <= r["threshold"] <= 10**15 for r in rules
        ):
            raise ValueError("invalid rule fields")
        n = len(rules)
        if n > CAPACITY:
            raise ValueError("policy capacity exceeded")
        path = Path(__file__).resolve().parents[1]/"build/libtg_policy.so"
        self.lib = lib = ct.CDLL(os.getenv("TG_POLICY_LIB", str(path)))
        lib.tg_compile.argtypes = [ct.c_size_t,ct.POINTER(ct.c_uint32),ct.POINTER(ct.c_uint64)]
        lib.tg_compile.restype = ct.c_void_p
        lib.tg_release.argtypes = [ct.c_void_p]
        lib.tg_release.restype = None
        lib.tg_match.argtypes = [ct.c_void_p,ct.POINTER(ct.c_uint64),ct.POINTER(ct.c_uint8),ct.c_size_t]
        metrics = (ct.c_uint32*n)(*(METRICS.index(r["metric"]) for r in rules))
        limits = (ct.c_uint64*n)(*(r["threshold"] for r in rules))
        self.ptr = lib.tg_compile(n,metrics,limits)
        if not self.ptr:
            raise ValueError("invalid policy")

    def close(self):
        self.lib.tg_release(self.ptr)
        self.ptr = None

    def match(self, dt, packets, size, tcp, udp):
        sample = (ct.c_uint64*5)(dt,packets,size,tcp,udp)
        flags = (ct.c_uint8*len(self.rules))()
        if self.lib.tg_match(self.ptr,sample,flags,len(flags)):
            raise ValueError("invalid sample")
        rates = dict(zip(METRICS,(packets/dt,size*8/dt,tcp/dt,udp/dt)))
        return [(r["name"],r["metric"],rates[r["metric"]],r["threshold"])
                for r,flag in zip(self.rules,flags) if flag]


def publish(data, previous):
    with storage.connect(data) as c:
        if storage.DSN:
            c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        else:
            c.execute("BEGIN")
        revision = c.execute("SELECT revision FROM policy_state").fetchone()["revision"]
        if revision == previous and (data/"policy.json").is_file():
            return revision
        rules = [dict(r) for r in c.execute("SELECT * FROM rules WHERE enabled=1 ORDER BY name")]
    Policy(rules).close()
    tmp = data/"policy.tmp"
    tmp.write_text(json.dumps(dict(revision=revision,rules=rules)))
    tmp.replace(data/"policy.json")
    return revision


def serve(data):
    revision = block_revision = live_revision = observed_revision = None
    while True:
        try:
            revision = publish(data, revision)
        except storage.ERRORS + (OSError, ValueError, TypeError, KeyError) as exc:
            print("Policy unchanged:", exc, flush=True)
        try:
            block_revision=monitor.publish(data,block_revision)
        except storage.ERRORS + (OSError,ValueError,TypeError,KeyError) as exc:
            print("Timed blocklist unchanged:",exc,flush=True)
        try:
            live_revision=releases.publish(data,live_revision)
        except storage.ERRORS + (OSError,ValueError,TypeError,KeyError) as exc:
            print("Defense release unchanged:",exc,flush=True)
        try:
            observed_revision=effectiveness.observe(data,observed_revision)
        except storage.ERRORS + (OSError,ValueError,TypeError,KeyError) as exc:
            print("Release confirmation observation unavailable:",exc,flush=True)
        time.sleep(1)
