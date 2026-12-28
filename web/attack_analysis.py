"""Bounded, evidence-only attack attribution for incident windows.

Only packets actually recommended for blocking/rate enforcement are counted.
Source counts are conservative lower bounds, not attack host identification.
Protocol feature labels are based on disjoint L3/L4 header observations.
"""
import ipaddress
import json

FEATURES = (
    "tcp_syn","tcp_syn_ack","tcp_ack_only","tcp_other","tcp_malformed","tcp_frag",
    "dns_query","dns_reply","dns_short","udp_443","udp_frag","udp_other","icmp","other",
)
TOP = 10
CAPACITY = 64
MIN_SIGNAL = 32
DOMINANCE = 0.60
LABELS = (
    "疑似 SYN Flood","疑似 SYN-ACK Flood","疑似 ACK Flood","TCP 流量异常",
    "TCP 畸形报文异常","TCP 分片异常","疑似 DNS Query Flood",
    "疑似 DNS Reply Flood","DNS 短报文异常","UDP/443 流量异常","UDP 分片异常",
    "疑似 UDP Flood","疑似 ICMP Flood","其他 IP 流量异常",
)


def parse_fields(fields, base, protocol=0):
    """Validate TG3 extension against the same datagram's exact TG2 counters."""
    n=len(FEATURES)
    if len(fields)<2+2*n:
        raise ValueError("missing attack evidence")
    hit_bytes=int(fields[0])
    features=list(map(int,fields[1:1+n]))
    signals=list(map(int,fields[1+n:1+2*n]))
    count=int(fields[1+2*n])
    tail=fields[2+2*n:]
    _,size,hits,drops,rate,acl,blocked,tcp,_=base
    if (not 0<=hit_bytes<=size or (hits==0 and hit_bytes) or hit_bytes<20*hits or
        not 0<=count<=TOP or len(tail)!=4*count or
        any(not 0<=s<=f<=hits for f,s in zip(features,signals)) or
        sum(features)!=hits or not max(rate,tcp)<=sum(signals)<=min(hits-acl-blocked-protocol,rate+tcp)):
        raise ValueError("inconsistent attack evidence")
    sources=[]
    seen=set()
    for i in range(count):
        raw,h,b,d=tail[4*i:4*i+4]
        ip=str(ipaddress.IPv4Address(raw))
        h,b,d=map(int,(h,b,d))
        if ip!=raw or ip in seen or not 0<h<=hits or not 20*h<=b<=hit_bytes or not 0<=d<=min(h,drops):
            raise ValueError("invalid source evidence")
        seen.add(ip)
        sources.append([ip,h,b,d])
    if (sum(r[1] for r in sources)>hits or sum(r[2] for r in sources)>hit_bytes
        or sum(r[3] for r in sources)>drops):
        raise ValueError("source evidence exceeds totals")
    return dict(hit_bytes=hit_bytes,features=features,signals=signals,sources=sources)


def empty():
    return dict(covered_hits=0,hit_bytes=0,windows=0,features=[0]*len(FEATURES),
                signals=[0]*len(FEATURES),sources={})


def merge(doc, evidence, hits):
    doc["covered_hits"]+=hits
    doc["hit_bytes"]+=evidence["hit_bytes"]
    doc["windows"]+=1
    for k in ("features","signals"):
        doc[k]=[a+b for a,b in zip(doc[k],evidence[k])]
    candidates=doc["sources"]
    for ip,h,b,d in evidence["sources"]:
        if ip in candidates:
            row=candidates[ip]
            row[:]=[row[0]+h,row[1]+h,row[2]+b,row[3]+d]
        else:
            score=0
            if len(candidates)>=CAPACITY:
                evict=min(candidates,key=lambda key:(candidates[key][0],key))
                score=candidates.pop(evict)[0]
            candidates[ip]=[score+h,h,b,d]


def load(c, event_id):
    row=c.execute("SELECT document FROM incident_evidence WHERE incident_id=?",(event_id,)).fetchone()
    return json.loads(row["document"]) if row else empty()


def save(c, event_id, doc):
    c.execute("""INSERT INTO incident_evidence VALUES(?,?)
        ON CONFLICT(incident_id) DO UPDATE SET document=excluded.document""",
        (event_id,json.dumps(doc,separators=(",",":"))))


def report(row, doc):
    hits=row["hits"]
    if not doc:
        label="协议规则命中" if row.get("protocol_hits",0) else "状态资源异常" if not hits and row["state_miss"] else "证据不足（旧版采样）"
        return dict(label=label,available=False)
    signal=sum(doc["signals"])
    order=sorted(range(len(FEATURES)),key=lambda i:(-doc["signals"][i],i))
    best=order[0]
    share=doc["signals"][best]/signal if signal else 0
    if not hits and row["state_miss"]:
        label="状态资源异常"
    elif doc["covered_hits"]!=hits:
        label="证据不完整，待研判"
    elif row.get("protocol_hits",0):
        label="协议规则命中" if row["protocol_hits"]==hits else "含协议规则命中的混合事件"
    elif not signal:
        label="名单命中，未判定攻击类型"
    elif doc["signals"][best]>=MIN_SIGNAL and share>=DOMINANCE:
        label=LABELS[best]
    elif signal>=MIN_SIGNAL:
        label="混合或未定型异常"
    else:
        label="样本不足，待研判"
    sources=sorted(doc["sources"].items(),key=lambda kv:(-kv[1][1],kv[0]))[:TOP]
    src=[dict(ip=ip,hits=v[1],bytes=v[2],drops=v[3],
              share=v[1]/hits if hits else 0) for ip,v in sources]
    covered=sum(r["hits"] for r in src)
    return dict(label=label,available=True,covered_hits=doc["covered_hits"],
                hit_bytes=doc["hit_bytes"],windows=doc["windows"],
                diagnostic_hits=signal,dominance=share,source_hits=covered,
                source_coverage=covered/hits if hits else None,
                features=[dict(kind=k,hits=doc["features"][i],diagnostic=doc["signals"][i])
                          for i,k in enumerate(FEATURES) if doc["features"][i]],
                sources=src)
