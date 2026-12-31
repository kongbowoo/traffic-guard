"""Read-only, bounded aggregate views over existing object and event telemetry."""
import time
import defense
import hoststats
import incidents
import monitor
import releases
import storage

COUNTERS=incidents.COUNTERS
MODES=("monitor","enforce")


def summarize(c, span, mode="all", now=None, object_id="", cidr=""):
    now=int(time.time()) if now is None else now
    spans=(900,3600,86400) if storage.DSN else (900,3600)
    defense.require(type(span) is int and span in spans and mode in ("all",*MODES),"统计范围无效")
    table,width=("object_m1",60) if storage.DSN and span==86400 else ("object_samples",1)
    end=now//width*width
    step=max(width,span//120//width*width)
    params=[end-span,end]
    where="t>? AND t<=?"
    if mode!="all":
        where+=" AND mode=?"
        params.append(mode)
    if object_id:
        where+=" AND object_id=? AND cidr=?"
        params.extend((object_id,cidr))
    fields=",".join("sum("+k+") "+k for k in COUNTERS)
    # Aggregate mode separately; no sum of causes is interpreted as unique hits.
    buckets=[dict(r) for r in c.execute(f"""SELECT (t-1)/? bucket,mode,max(t) t,
        count(*) windows,{fields} FROM {table} WHERE {where}
        GROUP BY 1,2 ORDER BY bucket,mode""",(step,*params))]
    sums={m:dict(windows=0,**dict.fromkeys(COUNTERS,0)) for m in MODES}
    timeline={}
    for r in buckets:
        m=r["mode"]
        if m not in sums:
            continue
        for k in ("windows",*COUNTERS):
            sums[m][k]+=int(r[k])
        b=timeline.setdefault(r["bucket"],dict(t=0,hits=0,drops=0))
        b["t"]=max(b["t"],r["t"])
        b["hits"]+=int(r["hits"])
        b["drops"]+=int(r["drops"])
    totals={k:sum(s[k] for s in sums.values()) for k in ("windows",*COUNTERS)}
    # Limit returned objects, not the aggregation population; totals above are complete.
    ranking=[dict(r) for r in c.execute(f"""SELECT object_id,cidr,mode,{fields}
        FROM {table} WHERE {where} GROUP BY object_id,cidr,mode
        ORDER BY sum(hits) DESC,object_id,cidr,mode LIMIT 100""",params)]
    names={(o["id"],o["cidr"]):o["name"] for o in monitor.catalog(c)}
    for r in ranking:
        r["name"]=names.get((r["object_id"],r["cidr"]),r["object_id"])
    # Threshold alert occurrence counts are node-level measurements, not packet counts.
    alerts=[dict(r) for r in c.execute("""SELECT name,metric,count(*) AS occurrences,
        max(t) AS last_at FROM alerts WHERE t>? AND t<=? GROUP BY name,metric
        ORDER BY count(*) DESC,name,metric LIMIT 100""",(end-span,end))]
    count=c.execute("SELECT count(*) AS n FROM alerts WHERE t>? AND t<=?",(end-span,end)).fetchone()["n"]
    return dict(now=now,end=end,span=span,step=step,width=width,mode=mode,timescale=bool(storage.DSN),
                totals=totals,modes=sums,series=list(timeline.values()),ranking=ranking,
                alerts=alerts,alert_count=count)


def report(c, data, home):
    defense.require(isinstance(data,dict),"请求格式无效")
    span=data.get("span",900)
    mode=data.get("mode","all")
    defense.require(isinstance(mode,str),"模式无效")
    now=int(time.time())
    object_id,cidr=data.get("object",""),data.get("cidr","")
    defense.require(isinstance(object_id,str) and isinstance(cidr,str) and
                    (not object_id and not cidr or bool(monitor.OBJECT_ID.fullmatch(object_id)) and bool(cidr)),"对象筛选无效")
    if object_id:
        cidr=defense.canonical_cidr(cidr)
    stats=summarize(c,span,mode,now,object_id,cidr)
    catalog=monitor.catalog(c)
    event_mode="" if mode=="all" else " AND mode=?"
    event_params=[] if mode=="all" else [mode]
    if object_id:
        event_mode+=" AND object_id=? AND cidr=?"
        event_params.extend((object_id,cidr))
    stats["events"]=incidents.summarize(c,"last_hit>=? AND last_hit<=?"+event_mode,
                                         [now-span,now,*event_params],now,span)
    stats["objects"]=catalog
    if object_id and not any(o["id"]==object_id and o["cidr"]==cidr for o in catalog):
        stats["objects"].append(dict(id=object_id,cidr=cidr,name=object_id))
    stats["configured_objects"]=len(monitor.catalog(c))
    stats["node_latest"]=dict(row) if (row:=c.execute("SELECT * FROM samples ORDER BY t DESC LIMIT 1").fetchone()) else None
    stats["object_latest"]=c.execute("SELECT max(t) AS t FROM object_samples").fetchone()["t"]
    stats["host_latest"]=hoststats.latest(c)
    stats["runtime"]=releases.status(home)
    stats["release"]=c.execute("SELECT revision FROM defense_release_state WHERE id=1").fetchone()["revision"]
    return stats
