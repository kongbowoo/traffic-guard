"""Object-scoped, observation-only adaptive detection.

Models are persisted atomically with accepted telemetry and incident evidence.
No packet-path actions, source blocking, or external code execution.
"""
import json
import math
import statistics
import time
import defense
import detectors

DEFAULT = dict(mode="off",plugins=["volume","protocol"],warmup=120,sigma=4,
               growth=150,alpha=2,confirm=3)
MAX_DT=5
RETENTION=90*86400

def dumps(v):
    return json.dumps(v,separators=(",",":"),allow_nan=False)

def catalog(c):
    return {("obj_"+o["id"],o["cidr"]):o["name"] for o in defense.read(c)["objects"]}

def get_profile(c,key):
    row=c.execute("SELECT * FROM adaptive_profiles WHERE object_id=? AND cidr=?",key).fetchone()
    if not row:
        return dict(revision=0,generation=0,updated=0,actor=None,config=dict(DEFAULT))
    return dict(revision=row["revision"],generation=row["generation"],updated=row["updated"],
                actor=row["actor"],config=json.loads(row["document"]))

def change(c,data,actor,now=None):
    # A catalog row lock also serializes profile creation and optimistic edits
    # on PostgreSQL; SQLite request handlers acquire BEGIN IMMEDIATE.
    defense.require(isinstance(data,dict),"请求格式无效")
    c.execute("UPDATE defense_catalog SET revision=revision WHERE id=1")
    key=(data.get("object"),data.get("cidr"))
    defense.require(all(isinstance(k,str) for k in key) and key in catalog(c),"防护对象不存在或地址已变化")
    old=get_profile(c,key)
    if type(data.get("revision")) is not int or data["revision"]!=old["revision"]:
        raise defense.Conflict("检测配置已变化，请刷新后重试")
    config=data.get("config")
    defense.fields(config,DEFAULT.keys())
    defense.require(config["mode"] in ("off","learn","frozen"),"学习模式无效")
    plugins=config["plugins"]
    defense.require(isinstance(plugins,list) and all(isinstance(k,str) and k in detectors.REGISTRY for k in plugins)
                    and 1<=len(plugins)<=len(detectors.REGISTRY) and len(set(plugins))==len(plugins),"请选择有效检测器")
    config=dict(config)
    config["plugins"]=sorted(plugins)
    for k,lo,hi,label in (("warmup",30,600,"预热窗口"),("sigma",2,8,"标准差倍数"),
        ("growth",125,500,"增长阈值百分比"),("alpha",1,20,"学习速率百分比"),("confirm",2,10,"连续确认窗口")):
        defense.integer(config[k],lo,hi,label)
    reset=data.get("reset",False)
    defense.require(type(reset) is bool,"重置参数无效")
    generation=old["generation"]+int(reset or old["revision"]==0)
    revision=old["revision"]+1
    now=int(time.time()) if now is None else now
    c.execute("""INSERT INTO adaptive_profiles VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(object_id,cidr) DO UPDATE SET revision=excluded.revision,generation=excluded.generation,
      updated=excluded.updated,actor=excluded.actor,document=excluded.document""",
      (*key,revision,generation,now,actor,dumps(config)))
    return dict(revision=revision,generation=generation)

def blank(profile):
    return dict(generation=profile["generation"],revision=profile["revision"],
                last=0,metrics={},status="learning",failed=[],history=[])

def metric_state():
    return dict(n=0,warm=[],mean=None,var=0.,streak=0,value=None,threshold=None,t=0,status="learning")

def upper(spec,s,config):
    mu=s["mean"]
    threshold=max(mu+config["sigma"]*math.sqrt(max(0,s["var"])),mu+spec.margin)
    if spec.unit=="share":
        return min(1.,threshold)
    return max(threshold,mu*config["growth"]/100)

def learn(s,v,config):
    if s["mean"] is None:
        s["warm"].append(v)
        s["n"]=len(s["warm"])
        if s["n"]>=config["warmup"]:
            mu=statistics.median(s["warm"])
            mad=statistics.median(abs(x-mu) for x in s["warm"])
            s.update(mean=mu,var=(1.4826*mad)**2,warm=[])
        return
    alpha=config["alpha"]/100
    delta=v-s["mean"]
    s["mean"]+=alpha*delta
    s["var"]=(1-alpha)*(s["var"]+alpha*delta*delta)
    s["n"]=min(s["n"]+1,10**9)

def process(model,profile,row):
    """Evaluate against the pre-update baseline. Only clean windows may learn."""
    config=profile["config"]
    t,dt=row[0],row[4]
    result=dict(signals=[],checked=[],suspect=[])
    if t<=model["last"] or t-dt<profile["updated"]:
        return result
    changed=model["revision"]!=profile["revision"]
    gap=model["last"] and t-dt!=model["last"]
    model["last"]=t
    model["revision"]=profile["revision"]
    specs={m.key:m for k in config["plugins"] if k in detectors.REGISTRY
           for m in detectors.REGISTRY[k].metrics}
    state=model["metrics"]
    for key in list(state):
        if key not in specs:
            del state[key]
    if changed or gap:
        for s in state.values():
            s["streak"]=0
    if config["mode"]=="off" or dt>MAX_DT or gap:
        for s in state.values():
            s.update(streak=0,status="excluded",value=None,threshold=None,t=t)
        model.update(status="off" if config["mode"]=="off" else "gap",failed=[])
        return result
    values,failed=detectors.measure(row,config["plugins"])
    model["failed"]=failed
    bad_static=row[7]>0 or row[13]>0
    for key,spec in specs.items():
        s=state.setdefault(key,metric_state())
        if key not in values:
            s.update(streak=0,value=None,threshold=None,t=t,status="unavailable")
            continue
        v=values[key]
        s.update(value=v,t=t)
        if s["mean"] is None:
            s.update(threshold=None,streak=0,status="learning")
            continue
        threshold=upper(spec,s,config)
        s["threshold"]=threshold
        result["checked"].append(key)
        if v>threshold:
            s["streak"]=min(s["streak"]+1,config["confirm"])
            result["suspect"].append(key)
            s["status"]="suspect"
            if s["streak"]>=config["confirm"]:
                s["status"]="alert"
                result["signals"].append(dict(metric=key,name=spec.name,unit=spec.unit,value=v,
                                               threshold=threshold,baseline=s["mean"],t=t,revision=profile["revision"]))
        else:
            s.update(streak=0,status="ready")
    allow_learning=config["mode"]=="learn" and not bad_static and not result["suspect"] and not failed
    if allow_learning:
        for key,v in values.items():
            s=state[key]
            learn(s,v,config)
            if s["mean"] is not None:
                if s["threshold"] is None: # first model; next sample is the first checked
                    s["threshold"]=upper(specs[key],s,config)
                s["status"]="ready"
    if result["signals"]:
        status="alert"
    elif result["suspect"]:
        status="suspect"
    elif failed:
        status="plugin_error"
    elif bad_static:
        status="excluded"
    elif config["mode"]=="frozen":
        status="frozen"
    elif any(s["mean"] is None and s["value"] is not None for s in state.values()):
        status="learning"
    elif result["checked"] or any(s["mean"] is not None for s in state.values()):
        status="ready"
    else:
        status="learning"
    model["status"]=status
    return result

def evaluate(c,rows):
    if not rows:
        return {}
    groups={}
    for row in rows:
        groups.setdefault(tuple(row[1:4]),[]).append(row)
    # Only opted-in managed objects receive models; external CLI objects remain
    # visible in existing monitoring, but never consume arbitrary state here.
    profiles={}
    known=catalog(c)
    out={}
    for key,samples in groups.items():
        pkey=key[:2]
        if pkey not in known:
            continue
        if pkey not in profiles:
            profiles[pkey]=get_profile(c,pkey)
        profile=profiles[pkey]
        if not profile["revision"] or profile["config"]["mode"]=="off":
            continue
        stored=c.execute("SELECT document FROM adaptive_models WHERE object_id=? AND cidr=? AND mode=?",key).fetchone()
        model=json.loads(stored["document"]) if stored else blank(profile)
        if model["generation"]!=profile["generation"]:
            model=blank(profile)
        for row in sorted(samples,key=lambda x:x[0]):
            before=model["last"]
            out[(row[0],row[1])]=process(model,profile,row)
            if model["last"]>before:
                history=model.setdefault("history",[])
                point=dict(t=model["last"],metrics={k:[s["value"],s["mean"],s["threshold"]]
                                                   for k,s in model["metrics"].items()})
                if history and history[-1]["t"]//10==model["last"]//10:
                    # Keep the latest value in each bucket, not the first one.
                    # Incident evidence separately retains confirmed peaks.
                    history[-1]=point
                else:
                    history.append(point)
                    del history[:-60]
        if model["last"]:
            c.execute("""INSERT INTO adaptive_models VALUES(?,?,?,?,?)
              ON CONFLICT(object_id,cidr,mode) DO UPDATE SET last_seen=excluded.last_seen,document=excluded.document""",
              (*key,model["last"],dumps(model)))
    return out

def report(c,data,now=None):
    defense.require(isinstance(data,dict),"请求格式无效")
    now=int(time.time()) if now is None else now
    objects=[dict(id=k[0],cidr=k[1],name=v) for k,v in catalog(c).items()]
    key=next(( (x["id"],x["cidr"]) for x in objects
               if x["id"]==data.get("object") and x["cidr"]==data.get("cidr")),None)
    if key is None and objects:
        key=(objects[0]["id"],objects[0]["cidr"])
    selected=next((x for x in objects if (x["id"],x["cidr"])==key),None)
    models=[]
    profile=get_profile(c,key) if key else None
    if key:
        for row in c.execute("SELECT mode,document,last_seen FROM adaptive_models WHERE object_id=? AND cidr=? ORDER BY mode",key):
            m=json.loads(row["document"])
            if m["generation"]!=profile["generation"]:
                continue
            metrics=[]
            for k,s in m["metrics"].items():
                if k not in detectors.METRICS:
                    continue
                spec=detectors.METRICS[k]
                metrics.append(dict(key=k,name=spec.name,unit=spec.unit,n=s["n"],mean=s["mean"],
                                    value=s["value"],threshold=s["threshold"],status=s["status"],streak=s["streak"],t=s["t"]))
            models.append(dict(mode=row["mode"],last_seen=row["last_seen"],revision=m["revision"],
                               status="off" if profile["config"]["mode"]=="off" else
                               "pending" if m["revision"]!=profile["revision"] else
                               "stale" if now-row["last_seen"]>10 else m["status"],failed=m["failed"],metrics=metrics,history=m.get("history",[])))
    return dict(objects=objects,selected=selected,profile=profile,models=models,plugins=detectors.describe(),now=now)

def prune(c,now):
    c.execute("DELETE FROM adaptive_models WHERE last_seen<?",(now-RETENTION,))
    known=catalog(c)
    for row in c.execute("SELECT object_id,cidr FROM adaptive_profiles").fetchall():
        key=(row["object_id"],row["cidr"])
        if key not in known:
            c.execute("DELETE FROM adaptive_profiles WHERE object_id=? AND cidr=?",key)
            c.execute("DELETE FROM adaptive_models WHERE object_id=? AND cidr=?",key)

def evidence_get(c,incident_id):
    row=c.execute("SELECT document FROM incident_adaptive WHERE incident_id=?",(incident_id,)).fetchone()
    return json.loads(row["document"]) if row else {}

def evidence_merge(doc,signals):
    for s in signals:
        k=s["metric"]
        old=doc.get(k)
        if not old:
            doc[k]=dict(s,windows=1,first=s["t"],last=s["t"])
        else:
            old["windows"]+=1
            old["last"]=s["t"]
            if s["value"]>old["value"]:
                old.update(s)

def evidence_save(c,incident_id,doc):
    c.execute("""INSERT INTO incident_adaptive VALUES(?,?)
      ON CONFLICT(incident_id) DO UPDATE SET document=excluded.document""",(incident_id,dumps(doc)))
