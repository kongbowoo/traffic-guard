"""Persistent object incident correlation, in the same transaction as raw samples.

An incident is evidence of a policy hit or resource miss, not an assertion of
an attack. Per-cause counts may overlap. Optional TG3 evidence describes
visible packet sources and disjoint header features, not attacker identity.
"""
import time
import uuid
import defense
import json
import attack_analysis
import adaptive

GAP = 30
RETENTION = 90*86400
COUNTERS = ("packets","bytes","hits","drops","rate_hits","acl_hits","block_hits","tcp_hits","state_miss","protocol_hits")
EVENT_FIELDS = ("id","object_id","cidr","mode","started","last_hit","last_seen","ended","outcome","windows",
                *COUNTERS,"peak_pps","peak_bps")


def append(c, rows, adaptive_results=None):
    adaptive_results=adaptive_results or {}
    groups = {}
    for row in rows:
        groups.setdefault(tuple(row[1:4]), []).append(row)
    for key, samples in groups.items():
        cursor = c.execute("SELECT * FROM incident_cursor WHERE object_id=? AND cidr=? AND mode=?",key).fetchone()
        last = cursor["last_seen"] if cursor else 0
        quiet_since = cursor["quiet_since"] if cursor else None
        event = None
        if cursor and cursor["active_id"]:
            row = c.execute("SELECT * FROM incidents WHERE id=?",(cursor["active_id"],)).fetchone()
            if row:
                event = {k:row[k] for k in EVENT_FIELDS}
        current_adaptive=adaptive.evidence_get(c,event["id"]) if event else {}
        dirty = {}
        evidence_dirty = {}
        adaptive_dirty = {}
        for sample in sorted(samples,key=lambda r:r[0]):
            t,_,_,_,dt,*values=sample[:14]
            # Deduplication happens at raw insert. Older delayed samples remain
            # visible in raw history, but never rewrite an acknowledged lifecycle.
            if t <= last:
                continue
            start = t-dt
            if event and start-last > GAP:
                event.update(ended=event["last_hit"],outcome="interrupted")
                dirty[event["id"]]=event
                event=None
                current_adaptive={}
            if start>last:
                quiet_since=None
            last=t
            observed=adaptive_results.get((t,sample[1]),{})
            signals=observed.get("signals",[])
            static_abnormal=values[2]>0 or values[-1]>0
            abnormal=static_abnormal or bool(signals)
            # Disabled/missing detectors or a discontinuous window can never
            # prove recovery of an incident that depended on adaptive evidence.
            if event and current_adaptive and not abnormal and not set(current_adaptive)<=set(observed.get("checked",[])):
                event.update(ended=event["last_hit"],outcome="interrupted")
                dirty[event["id"]]=event
                event=None
                current_adaptive={}
                quiet_since=None
            if abnormal:
                quiet_since=None
                if event is None:
                    current_adaptive={}
                    event=dict(id=uuid.uuid4().hex,object_id=key[0],cidr=key[1],mode=key[2],
                               started=start,last_hit=t,last_seen=t,ended=None,outcome=None,windows=0,
                               peak_pps=0.,peak_bps=0.,**dict.fromkeys(COUNTERS,0))
                event["last_hit"]=t
                event["windows"]+=1
                protocol=sample[14].get("protocol_hits",0) if len(sample)>14 else 0
                for k,n in zip(COUNTERS,(*values,protocol)):
                    event[k]+=n
                event["peak_pps"]=max(event["peak_pps"],values[0]/dt)
                event["peak_bps"]=max(event["peak_bps"],8*values[1]/dt)
                if len(sample)>14 and "features" in sample[14]:
                    event_id=event["id"]
                    if event_id not in evidence_dirty:
                        evidence_dirty[event_id]=attack_analysis.load(c,event_id)
                    attack_analysis.merge(evidence_dirty[event_id],sample[14],values[2])
                if signals:
                    adaptive.evidence_merge(current_adaptive,signals)
                    adaptive_dirty[event["id"]]=current_adaptive
            if event:
                event["last_seen"]=t
                dirty[event["id"]]=event
                if not abnormal and observed.get("suspect"):
                    quiet_since=None
                elif not abnormal:
                    if quiet_since is None:
                        quiet_since=start
                    if t-quiet_since>=GAP:
                        event.update(ended=event["last_hit"],outcome="quiet")
                        event=None
                        current_adaptive={}
                        quiet_since=None
        for e in dirty.values():
            updates=",".join(f"{k}=excluded.{k}" for k in EVENT_FIELDS[5:])
            c.execute("INSERT INTO incidents("+",".join(EVENT_FIELDS)+") VALUES("+",".join("?" for _ in EVENT_FIELDS)+
                      ") ON CONFLICT(id) DO UPDATE SET "+updates,[e[k] for k in EVENT_FIELDS])
        for event_id,doc in evidence_dirty.items():
            attack_analysis.save(c,event_id,doc)
        for event_id,doc in adaptive_dirty.items():
            adaptive.evidence_save(c,event_id,doc)
        c.execute("""INSERT INTO incident_cursor VALUES(?,?,?,?,?,?)
          ON CONFLICT(object_id,cidr,mode) DO UPDATE SET last_seen=excluded.last_seen,active_id=excluded.active_id,quiet_since=excluded.quiet_since""",
          (*key,last,event["id"] if event else None,quiet_since))


def prune(c, now):
    c.execute("DELETE FROM incident_cursor WHERE last_seen<?",(now-RETENTION,))
    c.execute("DELETE FROM incident_evidence WHERE incident_id IN (SELECT id FROM incidents WHERE last_seen<?)",(now-RETENTION,))
    c.execute("DELETE FROM incident_adaptive WHERE incident_id IN (SELECT id FROM incidents WHERE last_seen<?)",(now-RETENTION,))
    c.execute("DELETE FROM incidents WHERE last_seen<?",(now-RETENTION,))


def summarize(c, where, args, now, span):
    cutoff=now-GAP
    state="CASE WHEN outcome IS NOT NULL THEN outcome WHEN last_seen>=? THEN 'active' ELSE 'interrupted' END"
    counts=dict(active=0,quiet=0,interrupted=0)
    reviewed=0
    for r in c.execute(f"""SELECT {state} status,count(*) n,
                      sum(CASE WHEN ack_at IS NOT NULL THEN 1 ELSE 0 END) reviewed
                      FROM incidents WHERE {where} GROUP BY 1""",
                      (cutoff,*args)):
        counts[r["status"]]=r["n"]
        reviewed+=r["reviewed"]
    step=max(1,span//60)
    start=now-span
    # Each event contributes exactly once, at its last abnormal window.
    trend=[dict(r) for r in c.execute(f"""SELECT (last_hit-?)/? AS bucket,count(*) n
          FROM incidents WHERE {where} GROUP BY 1 ORDER BY bucket""",
          (start,step,*args))]
    return dict(counts=counts,total=sum(counts.values()),reviewed=reviewed,
                trend=[dict(t=min(now,start+(r["bucket"]+1)*step),n=r["n"]) for r in trend],
                step=step,start=start,end=now)


def report(c, data, now=None):
    now=int(time.time()) if now is None else now
    defense.require(isinstance(data,dict),"请求格式无效")
    status=data.get("status","all")
    key=data.get("object","")
    defense.require(status in ("all","active","quiet","interrupted") and isinstance(key,str) and len(key)<=31,"筛选参数无效")
    offset=defense.integer(data.get("offset",0),0,10000,"页偏移")
    span=data.get("span",RETENTION)
    defense.require(type(span) is int and span in (3600,86400,604800,RETENTION),"事件统计周期无效")
    cutoff=now-GAP
    clauses=["last_hit>=?","last_hit<=?"];args=[now-span,now]
    if key:
        clauses.append("object_id=?");args.append(key)
    if status=="active":
        clauses.append("ended IS NULL AND last_seen>=?");args.append(cutoff)
    elif status=="quiet":
        clauses.append("outcome='quiet'")
    elif status=="interrupted":
        clauses.append("(outcome='interrupted' OR (ended IS NULL AND last_seen<?))");args.append(cutoff)
    where=" AND ".join(clauses)
    rows=[dict(r) for r in c.execute("SELECT incidents.*,incident_evidence.document AS evidence,incident_adaptive.document AS adaptive_evidence FROM incidents LEFT JOIN incident_evidence ON incidents.id=incident_evidence.incident_id LEFT JOIN incident_adaptive ON incidents.id=incident_adaptive.incident_id WHERE "+where+" ORDER BY last_hit DESC,id LIMIT 51 OFFSET ?",(*args,offset))]
    catalog=defense.read(c)["objects"]
    names={"obj_"+o["id"]:o["name"] for o in catalog}
    managed={("obj_"+o["id"],o["cidr"]) for o in catalog}
    objects=[dict(id=k,name=v) for k,v in names.items()]
    objects += [dict(id=r["object_id"],name=r["object_id"]) for r in
                c.execute("SELECT DISTINCT object_id FROM incidents ORDER BY object_id LIMIT 500") if r["object_id"] not in names]
    for r in rows:
        r["name"]=names.get(r["object_id"],r["object_id"])
        r["managed"]=(r["object_id"],r["cidr"]) in managed
        r["can_block"]=r["managed"] and r["ended"] is None and r["last_seen"]>=cutoff and r["last_hit"]>=cutoff
        r["status"]=r["outcome"] or ("active" if r["last_seen"]>=cutoff else "interrupted")
        doc=r.pop("evidence")
        r["analysis"]=attack_analysis.report(r,json.loads(doc) if doc else None)
        adoc=r.pop("adaptive_evidence")
        r["adaptive"]=list(json.loads(adoc).values()) if adoc else []
        if r["adaptive"] and not r["hits"] and not r["state_miss"]:
            r["analysis"]["label"]="自适应流量异常（疑似）"
    return dict(rows=rows[:50],more=len(rows)>50,offset=offset,objects=objects,now=now,span=span,summary=summarize(c,where,args,now,span))


def acknowledge(c, data, actor):
    note=data.get("note")
    defense.require(isinstance(note,str) and 1<=len(note.strip())<=120 and all(ord(ch)>=32 for ch in note),"请填写研判说明（1～120 字）")
    if c.execute("UPDATE incidents SET ack_at=?,ack_by=?,ack_note=? WHERE id=? AND ack_at IS NULL",
                 (int(time.time()),actor,note.strip(),data.get("id"))).rowcount!=1:
        raise defense.Conflict("事件不存在或已研判，请刷新")
