"""Version-centred observed telemetry, not causal or per-packet attribution."""
import time

import defense
import monitor
import releases
import storage

SPANS=(300,900,3600)


def observe(home, previous=None):
    r=releases.status(home)
    revision=r["active"]
    if r["state"]!="applied" or not revision or revision!=r["requested"] or revision==previous:
        return previous
    with storage.connect(home) as c:
        row=c.execute("SELECT created FROM defense_releases WHERE revision=?",(revision,)).fetchone()
        if not row or r["t"]<row["created"]:
            return previous
        c.execute("INSERT INTO release_confirmation VALUES(?,?) ON CONFLICT(revision) DO NOTHING",(revision,r["t"]))
    return revision


def metric_window(c,object_id,cidr,mode,start,end,step):
    fields=monitor.FIELDS
    sums=",".join("sum("+k+") "+k for k in fields)
    rows=[]
    if start<end:
        # Include only complete sample windows; no splitting or fabricated zero buckets.
        rows=[dict(r) for r in c.execute(f"""SELECT (t-1)/? bucket,max(t) t,count(*) windows,{sums}
            FROM object_samples WHERE object_id=? AND cidr=? AND mode=?
            AND t>? AND t<=? AND t-dt>=? GROUP BY 1 ORDER BY bucket""",
            (step,object_id,cidr,mode,start,end,start))]
    totals={k:sum(int(r[k]) for r in rows) for k in ("windows",*fields)}
    # The producer contract is non-overlapping intervals. Cap display coverage if
    # externally inserted or malformed historical records overlap.
    totals["coverage"]=min(1,totals["dt"]/(end-start)) if start<end else None
    return dict(start=start,end=end,totals=totals,series=rows)


def report(c,data,now=None):
    defense.require(isinstance(data,dict),"请求格式无效")
    now=int(time.time()) if now is None else now
    span=data.get("span",900);mode=data.get("mode","monitor")
    defense.require(type(span) is int and span in SPANS and mode in ("monitor","enforce"),"评估范围无效")
    history=[dict(r) for r in c.execute("""SELECT r.revision,r.created,r.reason,r.rollback_of,
       x.observed FROM defense_releases r LEFT JOIN release_confirmation x ON x.revision=r.revision
       ORDER BY r.revision DESC LIMIT 100""")]
    revision=data.get("revision")
    if revision is None:
        revision=history[0]["revision"] if history else None
    result=dict(history=history,revision=revision,span=span,mode=mode,objects=[],selected=None,evaluation=None)
    if revision is None:
        return result
    defense.require(type(revision) is int and revision>0,"版本无效")
    row=c.execute("""SELECT r.*,x.observed FROM defense_releases r
        LEFT JOIN release_confirmation x ON x.revision=r.revision WHERE r.revision=?""",(revision,)).fetchone()
    defense.require(row is not None,"版本不存在")
    row=dict(row)
    objects,current_rules,order=releases.config_map(row["config"])
    options=[dict(id=k,**objects[k]) for k in order]
    result["objects"]=options
    object_id=data.get("object","");cidr=data.get("cidr","")
    defense.require(isinstance(object_id,str) and isinstance(cidr,str),"对象筛选无效")
    selected=next((o for o in options if o["id"]==object_id and o["cidr"]==cidr),None)
    if not selected and options:
        selected=options[0]
    result["selected"]=selected
    if not selected:
        return result
    previous=c.execute("SELECT revision,config FROM defense_releases WHERE revision<? ORDER BY revision DESC LIMIT 1",(revision,)).fetchone()
    old_objects,old_rules,_=releases.config_map(previous["config"] if previous else "")
    # An ID reused with a different CIDR is a new protection scope, not a
    # comparable historical object.
    def rules(mapping):
        return {k[1:]:v for k,v in mapping.items() if k[0]==selected["id"] and k[1]!="object"}
    before_rules=rules(old_rules) if old_objects.get(selected["id"],{}).get("cidr")==selected["cidr"] else {}
    after_rules=rules(current_rules)
    changes=[dict(rule=k[0],match=k[1],before=before_rules.get(k),after=after_rules.get(k))
             for k in sorted(before_rules.keys()|after_rules.keys()) if before_rules.get(k)!=after_rules.get(k)]
    result["previous_revision"]=previous["revision"] if previous else None
    result["rule_changes"]=changes
    # Avoid including a subsequent release attempt in the post-change interval;
    # it may have switched even when its confirmation was not observed.
    after=c.execute("SELECT min(created) t FROM defense_releases WHERE revision>?",(revision,)).fetchone()["t"]
    anchor=row["observed"] if row["observed"] is not None else row["created"]
    anchor_kind="confirmation" if row["observed"] is not None else "publication"
    # Exclude the entire publish-to-confirm transition, not just its last second.
    before_end=min(row["created"],now)
    after_end=max(anchor,min(anchor+span,now,after if after is not None else now))
    step=max(5,span//60)
    result["evaluation"]=dict(anchor=anchor,anchor_kind=anchor_kind,published=row["created"],
       confirmed=row["observed"],next_publication=after,step=step,
       before=metric_window(c,selected["id"],selected["cidr"],mode,before_end-span,before_end,step),
       after=metric_window(c,selected["id"],selected["cidr"],mode,anchor,after_end,step))
    return result
