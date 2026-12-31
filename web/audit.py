"""Bounded, administrator-only record of successful management operations.

Call record() in the mutation transaction, never with unfiltered request data.
This is local operational history, not tamper-proof external compliance storage.
"""
import json
import secrets
import time

import defense

RETENTION=90*86400
CAPACITY=10000
ACTIONS=("object.save","object.delete","template.save","template.delete",
         "release.publish","release.rollback","block.add","block.remove","incident.review",
         "adaptive.change","rule.save","rule.remove","settings.change","user.change")


def prune(c,now):
    c.execute("DELETE FROM operation_audit WHERE t<?",(now-RETENTION,))
    c.execute("DELETE FROM temporary_block_event WHERE expires<=?",(now,))
    c.execute("""DELETE FROM operation_audit WHERE id IN
      (SELECT id FROM operation_audit ORDER BY t DESC,id DESC LIMIT 10000 OFFSET ?)""",(CAPACITY,))


def record(c, actor, action, target, detail, event_id=None, now=None):
    assert action in ACTIONS
    now=int(time.time()) if now is None else now
    doc=json.dumps(detail,ensure_ascii=False,separators=(",",":"))
    # Object policy snapshots are bounded by catalog limits. Never truncate silently.
    if len(doc.encode())>65536:
        raise defense.Invalid("操作审计记录过大")
    c.execute("INSERT INTO operation_audit VALUES(?,?,?,?,?,?,?)",
              (secrets.token_hex(16),now,actor,action,target,event_id,doc))
    prune(c,now)


def report(c,data,now=None):
    defense.require(isinstance(data,dict),"请求格式无效")
    now=int(time.time()) if now is None else now
    span=data.get("span",86400)
    defense.require(type(span) is int and span in (86400,604800,2592000,RETENTION),"审计时间范围无效")
    action=data.get("action","")
    actor=data.get("actor","")
    event=data.get("event","")
    defense.require(action in ("",*ACTIONS) and isinstance(actor,str) and len(actor)<=32
                    and isinstance(event,str) and len(event)<=64,"审计筛选无效")
    offset=defense.integer(data.get("offset",0),0,CAPACITY,"页偏移")
    where=["t>=?","t<=?"];args=[now-span,now]
    for column,value in (("action",action),("actor",actor),("event_id",event)):
        if value:
            where.append(column+"=?");args.append(value)
    rows=[dict(r) for r in c.execute("SELECT * FROM operation_audit WHERE "+" AND ".join(where)+
        " ORDER BY t DESC,id DESC LIMIT 51 OFFSET ?",(*args,offset))]
    for r in rows:
        r["detail"]=json.loads(r["detail"])
    return dict(rows=rows[:50],more=len(rows)>50,offset=offset,retention=RETENTION,capacity=CAPACITY)


def catalog_change(c,data,actor):
    defense.require(isinstance(data,dict),"请求格式无效")
    # Same serialization order as defense.change, including timed block invalidation.
    c.execute("UPDATE block_state SET revision=revision WHERE id=1")
    catalog=defense.read(c)
    kind,op=data.get("kind"),data.get("op")
    defense.require(kind in ("objects","templates") and op in ("save","delete"),"未知操作")
    item=data.get("item")
    defense.require(isinstance(item,dict),"缺少配置")
    old=next((x for x in catalog[kind] if x["id"]==item.get("id")),None)
    event_id=data.get("event")
    if event_id is not None:
        defense.require(kind=="objects" and op=="save" and old is not None
                        and isinstance(event_id,str) and len(event_id)<=64,"事件关联无效")
        event=c.execute("SELECT object_id,cidr FROM incidents WHERE id=?",(event_id,)).fetchone()
        defense.require(event and event["object_id"]=="obj_"+old["id"] and event["cidr"]==old["cidr"]
                        and defense.canonical_cidr(item.get("cidr"))==old["cidr"],"事件对象已变更；请重新进入对象配置")
    before_blocks=0
    if kind=="objects" and old:
        before_blocks=c.execute("SELECT count(*) n FROM temporary_blocks WHERE object_id=?",("obj_"+old["id"],)).fetchone()["n"]
    result=defense.change(c,data)
    after=next((x for x in result[kind] if x["id"]==result["selected"]),None)
    removed=0
    if kind=="objects" and old and (after is None or after["cidr"]!=old["cidr"]):
        removed=before_blocks
        c.execute("DELETE FROM temporary_block_event WHERE object_id=?",("obj_"+old["id"],))
    record(c,actor,("object" if kind=="objects" else "template")+"."+op,
           (after or old)["name"],dict(id=result["selected"],revision=result["revision"],before=old,after=after,
          removed_timed_blocks=removed,template_source=data.get("source_template")),event_id)
    return result
