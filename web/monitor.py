"""Object telemetry, interval event reports and operator-confirmed timed denies."""
import ipaddress
import re
import time

import defense
import storage
import incidents
import attack_analysis
import adaptive

FIELDS = ("dt","packets","bytes","hits","drops","rate_hits","acl_hits","block_hits","tcp_hits","state_miss","protocol_hits")
OBJECT_ID = re.compile(r"[A-Za-z0-9_-]{1,31}")
SPANS = (900,3600,86400,604800,2592000)


def parse(data, now=None):
    lines = data.decode("ascii").splitlines()
    version,t,start,mode = lines[0].split()
    t,start = int(t),int(start)
    now = time.time() if now is None else now
    if version not in ("TG2","TG3","TG4","TG5") or mode not in ("monitor","enforce") or abs(now-t)>10 or not 1<=t-start<=86400:
        raise ValueError("invalid object interval")
    if not 2<=len(lines)<=33:
        raise ValueError("invalid object count")
    rows,seen = [],set()
    for line in lines[1:]:
        key,cidr,*values = line.split()
        if not OBJECT_ID.fullmatch(key) or key in seen or (len(values)!=9 if version=="TG2" else len(values)<9):
            raise ValueError("invalid object identifier or fields")
        if str(ipaddress.IPv4Network(cidr,strict=True)) != cidr:
            raise ValueError("noncanonical CIDR")
        seen.add(key)
        packets,size,hits,drops,rate,acl,blocked,tcp,miss = map(int,values[:9])
        if (not all(0<=n<=10**15 for n in (packets,size,hits,drops,rate,acl,blocked,tcp,miss)) or
            hits>packets or drops>hits or max(rate,acl,blocked,tcp)>hits or miss>packets or
            (mode=="monitor" and drops) or acl+blocked>hits):
            raise ValueError("invalid object counters")
        row=[t,key,cidr,mode,t-start,packets,size,hits,drops,rate,acl,blocked,tcp,miss]
        protocol=0
        base=9
        if version=="TG5":
            if len(values)<10:
                raise ValueError("missing protocol hits")
            protocol=int(values[9])
            if not 0<=protocol<=hits-acl-blocked or max(rate,tcp)>hits-acl-blocked-protocol:
                raise ValueError("inconsistent protocol hits")
            base=10
        if version in ("TG3","TG4") or (version=="TG5" and len(values)>base):
            n=len(attack_analysis.FEATURES) if version in ("TG4","TG5") else 0
            evidence=attack_analysis.parse_fields(values[base+n:],row[5:14],protocol)
            if n:
                traffic=list(map(int,values[base:base+n]))
                if (len(traffic)!=n or sum(traffic)!=packets or
                    any(not 0<=f<=packets or f<h for f,h in zip(traffic,evidence["features"]))):
                    raise ValueError("invalid all-traffic feature counters")
                evidence["traffic"]=traffic
            if version=="TG5": evidence["protocol_hits"]=protocol
            row.append(evidence)
        elif version=="TG5":
            row.append({"protocol_hits":protocol})
        rows.append(row)
    return t,rows


def protocol_hits(row):
    return row[14].get("protocol_hits",0) if len(row)>14 else 0


def append(c, frames):
    bins = {}
    accepted_rows = []
    for rows in frames:
        if not rows:
            continue
        values = ",".join(["("+",".join(["?"]*15)+")"]*len(rows))
        inserted = c.execute("INSERT INTO object_samples(t,object_id,cidr,mode,"+",".join(FIELDS)+") VALUES "+values+
                             " ON CONFLICT(t,object_id) DO NOTHING RETURNING t,object_id",
                             [v for row in rows for v in (*row[:14],protocol_hits(row))]).fetchall()
        accepted = {(r["t"],r["object_id"]) for r in inserted}
        for row in rows:
            if (row[0],row[1]) not in accepted:
                continue
            accepted.remove((row[0],row[1]))
            accepted_rows.append(row)
            if not storage.DSN:
                continue
            key = ((row[0]-1)//60*60+60,*row[1:4])
            sums = bins.setdefault(key,[0]*len(FIELDS))
            for i,value in enumerate((*row[4:14],protocol_hits(row))):
                sums[i] += value
    signals=adaptive.evaluate(c, accepted_rows)
    incidents.append(c, accepted_rows, signals)
    if storage.DSN and bins:
        values=",".join(["("+",".join(["?"]*15)+")"]*len(bins))
        update=",".join(f"{field}=a.{field}+excluded.{field}" for field in FIELDS)
        c.execute(f"INSERT INTO object_m1 AS a(t,object_id,cidr,mode,{','.join(FIELDS)}) VALUES {values} ON CONFLICT(t,object_id,cidr,mode) DO UPDATE SET {update}",
                  [v for key,sums in bins.items() for v in (*key,*sums)])


def prune(c, now, days):
    incidents.prune(c,now)
    adaptive.prune(c,now)
    if storage.DSN:
        c.execute("SELECT drop_chunks('object_samples', older_than => ?::bigint)",(now-86400,))
        c.execute("SELECT drop_chunks('object_m1', older_than => ?::bigint)",(now-90*86400,))
    else:
        c.execute("DELETE FROM object_samples WHERE t<?",(now-days*86400,))


def catalog(c):
    return [{"id":"obj_"+o["id"],"name":o["name"],"cidr":o["cidr"]}
            for o in defense.read(c)["objects"]]


def report(c, data, home):
    defense.require(isinstance(data,dict),"请求格式无效")
    span = data.get("span",900)
    if type(span) is not int or span not in SPANS or (not storage.DSN and span==2592000):
        raise defense.Invalid("时间范围无效")
    now = int(time.time())
    objects = catalog(c)
    known = {(o["id"],o["cidr"]) for o in objects}
    # CLI-managed objects also appear, but cannot be added to operator lists.
    for r in c.execute("SELECT DISTINCT object_id,cidr FROM object_samples WHERE t>? ORDER BY object_id,cidr LIMIT 64",(now-900,)):
        if (r["object_id"],r["cidr"]) not in known:
            objects.append(dict(id=r["object_id"],cidr=r["cidr"],name=r["object_id"],external=True))
    requested = data.get("object","")
    cidr = data.get("cidr","")
    if not isinstance(requested,str) or not isinstance(cidr,str):
        raise defense.Invalid("对象无效")
    selected = next((o for o in objects if o["id"]==requested and o["cidr"]==cidr),None)
    if not selected and objects:
        selected=objects[0]
    table,width=("object_m1",60) if storage.DSN and span>=86400 else ("object_samples",1)
    end=now//width*width
    step=max(width,span//120//width*width)
    latest,series,events=[],[],[]
    if selected:
        key,net=selected["id"],selected["cidr"]
        latest=[dict(r) for r in c.execute("SELECT * FROM object_samples WHERE object_id=? AND cidr=? ORDER BY t DESC LIMIT 1",(key,net))]
        metrics=",".join("sum("+f+") "+f for f in FIELDS)
        series=[dict(r) for r in c.execute(f"""SELECT max(t) t,{metrics} FROM {table}
           WHERE object_id=? AND cidr=? AND t>? AND t<=? GROUP BY (t-1)/? ORDER BY max(t)""",
           (key,net,end-span,end,step))]
        events=[dict(r) for r in c.execute("""SELECT * FROM object_samples
          WHERE object_id=? AND cidr=? AND t>? AND (hits>0 OR state_miss>0) ORDER BY t DESC LIMIT 100""",
          (key,net,now-min(span,86400)))]
    revision=c.execute("SELECT revision FROM block_state WHERE id=1").fetchone()["revision"]
    try:
        with (home/"blocklist.conf").open() as f:
            fields=f.readline().split()
        published=int(fields[2]) if fields[:2]==["TG-BLOCKLIST","1"] and len(fields)==3 else -1
    except (OSError,ValueError):
        published=-1
    blocks=[dict(r) for r in c.execute("SELECT * FROM temporary_blocks WHERE expires>? ORDER BY expires,object_id,src",(now,))]
    return dict(objects=objects,selected=selected,series=series,latest=latest,events=events,blocks=blocks,
                revision=revision,published=published,now=now,end=end,width=width,span=span,timescale=bool(storage.DSN))


def change(c, data, actor):
    defense.require(isinstance(data,dict),"请求格式无效")
    # Serialize changes; SQLite handlers already acquire BEGIN IMMEDIATE.
    c.execute("UPDATE block_state SET revision=revision+1 WHERE id=1")
    key=data.get("object")
    try:
        raw=data.get("src")
        if not isinstance(raw,str):
            raise ValueError
        src=str(ipaddress.IPv4Address(raw))
    except ValueError as exc:
        raise defense.Invalid("请输入单个源 IPv4 地址") from exc
    now=int(time.time())
    if data.get("op")=="remove":
        defense.require(c.execute("DELETE FROM temporary_blocks WHERE object_id=? AND src=?",(key,src)).rowcount==1,
                        "名单已不存在")
        return
    defense.require(data.get("op")=="add","未知操作")
    obj=next((o for o in catalog(c) if o["id"]==key and o["cidr"]==data.get("cidr")),None)
    defense.require(obj is not None,"防护对象不存在或地址已变更")
    ttl=defense.integer(data.get("minutes"),1,1440,"有效期（分钟）")
    reason=data.get("reason")
    defense.require(isinstance(reason,str) and 1<=len(reason.strip())<=120 and
                    all(ord(ch)>=32 for ch in reason),"请填写 1 至 120 字的封禁原因")
    c.execute("DELETE FROM temporary_blocks WHERE expires<=?",(now,))
    c.execute("""INSERT INTO temporary_blocks VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(object_id,src) DO UPDATE SET cidr=excluded.cidr,created=excluded.created,
        expires=excluded.expires,reason=excluded.reason,actor=excluded.actor""",
        (key,obj["cidr"],src,now,now+ttl*60,reason.strip(),actor))
    defense.require(c.execute("SELECT count(*) n FROM temporary_blocks WHERE object_id=?",(key,)).fetchone()["n"]<=64,
                    "每对象最多 64 条临时黑名单")
    defense.require(c.execute("SELECT count(*) n FROM temporary_blocks").fetchone()["n"]<=512,
                    "节点最多 512 条临时黑名单")


def publish(home, previous=None):
    with storage.connect(home) as c:
        c.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY" if storage.DSN else "BEGIN")
        revision=c.execute("SELECT revision FROM block_state WHERE id=1").fetchone()["revision"]
        if revision==previous and (home/"blocklist.conf").is_file():
            return revision
        rows=c.execute("SELECT object_id,cidr,src,expires FROM temporary_blocks WHERE expires>? ORDER BY object_id,src",
                       (int(time.time()),)).fetchall()
    lines=[f"TG-BLOCKLIST 1 {revision}"]
    for r in rows:
        lines.append(f'{r["object_id"]} {r["cidr"]} {r["src"]} {r["expires"]}')
    tmp=home/"blocklist.tmp"
    tmp.write_text("\n".join(lines)+"\n",encoding="ascii")
    tmp.replace(home/"blocklist.conf")
    return revision
