"""Trusted, bounded detector registry for object telemetry (API version 1).

Plugins declare metrics and extract numeric values from a single immutable
sample. The engine owns model state, validation, thresholds and persistence.
Never import user-provided modules or evaluate rules as code.
"""
from dataclasses import dataclass
from collections.abc import Callable
from types import MappingProxyType
import math
import attack_analysis

API_VERSION = 1
MAX_METRICS = 32

@dataclass(frozen=True)
class Metric:
    key: str
    name: str
    unit: str
    margin: float  # minimum absolute increase (share in [0,1])

@dataclass(frozen=True)
class Plugin:
    key: str
    name: str
    version: int
    metrics: tuple[Metric,...]
    extract: Callable

REGISTRY = {}
METRICS = {}

def register(plugin):
    if (plugin.version!=API_VERSION or plugin.key in REGISTRY or not plugin.metrics or
        len(METRICS)+len(plugin.metrics)>MAX_METRICS or
        len({m.key for m in plugin.metrics})!=len(plugin.metrics) or
        any(m.key in METRICS or m.unit not in ("pps","bps","share") or
            not math.isfinite(m.margin) or m.margin<=0 for m in plugin.metrics)):
        raise ValueError("invalid or duplicate detector plugin")
    REGISTRY[plugin.key]=plugin
    METRICS.update({m.key:m for m in plugin.metrics})

def volume(row):
    dt,packets,size=row[4:7]
    return {"pps":packets/dt,"bps":8*size/dt}

def protocol(row):
    if len(row)<15 or "traffic" not in row[14]:
        return {}  # TG2/TG3 never infer normal protocol mix from hit evidence.
    dt,packets=row[4:6]
    features=dict(zip(attack_analysis.FEATURES,row[14]["traffic"]))
    groups={
        "syn":features["tcp_syn"],
        "udp":sum(features[k] for k in ("dns_query","dns_reply","dns_short","udp_443","udp_frag","udp_other")),
        "icmp":features["icmp"],
        "dns":features["dns_query"],
    }
    measured={key+"_pps":count/dt for key,count in groups.items()}
    if packets>=100:
        measured.update({key+"_share":count/packets for key,count in groups.items()})
    return measured

register(Plugin("volume","总流量检测",API_VERSION,(
    Metric("pps","总包速率","pps",100),
    Metric("bps","总带宽","bps",1_000_000),
),volume))
register(Plugin("protocol","协议特征与结构检测",API_VERSION,tuple(
    [Metric(k+"_pps",name+"包速率","pps",50) for k,name in
     (("syn","TCP SYN"),("udp","UDP"),("icmp","ICMP"),("dns","DNS Query"))]+
    [Metric(k+"_share",name+"占比","share",.20) for k,name in
     (("syn","TCP SYN"),("udp","UDP"),("icmp","ICMP"),("dns","DNS Query"))]
),protocol))

def describe():
    return [dict(key=p.key,name=p.name,version=p.version,
                 metrics=[dict(key=m.key,name=m.name,unit=m.unit,margin=m.margin) for m in p.metrics])
            for p in REGISTRY.values()]

def measure(row, enabled):
    # Isolate the collector sample from accidental plugin mutation.
    sample=tuple(row[:14])
    if len(row)>14:
        sample+=(MappingProxyType({k:tuple(tuple(x) if isinstance(x,list) else x for x in v)
                                  if isinstance(v,list) else v for k,v in row[14].items()}),)
    values={}
    failed=[]
    for key in enabled:
        try:
            plugin=REGISTRY[key]
            raw=plugin.extract(sample)
            specs={m.key:m for m in plugin.metrics}
            if not isinstance(raw,dict) or not set(raw)<=set(specs):
                raise ValueError("undeclared metric")
            checked={}
            for k,v in raw.items():
                if type(v) not in (int,float) or not math.isfinite(v) or v<0 or (specs[k].unit=="share" and v>1):
                    raise ValueError("invalid metric")
                checked[k]=float(v)
            values.update(checked)
        except Exception:
            # A faulty trusted extractor loses its evidence, not the collector
            # or forwarding. Engine freezes learning for that sample.
            failed.append(key)
    return values,failed
