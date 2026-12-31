"""Human-confirmed incident-to-response linkage, using the existing timed deny lifecycle."""
import json
import time
import ipaddress

import audit
import defense
import monitor
import incidents


def block(c,d,actor):
    defense.require(isinstance(d,dict),"请求格式无效")
    event_id=d.get("id")
    defense.require(isinstance(event_id,str) and len(event_id)<=64,"事件标识无效")
    # Serialize against readdress/delete and all other timed blacklist edits.
    c.execute("UPDATE block_state SET revision=revision WHERE id=1")
    event=c.execute("SELECT * FROM incidents WHERE id=?",(event_id,)).fetchone()
    now=int(time.time())
    defense.require(event is not None and event["ended"] is None and event["last_seen"]>=now-incidents.GAP
                    and event["last_hit"]>=now-incidents.GAP,"事件已恢复、过期或采集不连续，请人工复核")
    current=next((o for o in monitor.catalog(c) if o["id"]==event["object_id"] and o["cidr"]==event["cidr"]),None)
    defense.require(current is not None,"事件对象已删除或地址变化")
    source=d.get("src")
    try:
        defense.require(isinstance(source,str) and str(ipaddress.IPv4Address(source))==source,"源 IPv4 无效")
    except ValueError as exc:
        raise defense.Invalid("源 IPv4 无效") from exc
    evidence=c.execute("SELECT document FROM incident_evidence WHERE incident_id=?",(event_id,)).fetchone()
    doc=json.loads(evidence["document"]) if evidence else {}
    candidate=doc.get("sources",{}).get(source)
    defense.require(candidate and candidate[1]>0,"事件没有该源地址的命中证据")
    # Avoid replacing a potentially unrelated, longer-lived operator entry.
    existing=c.execute("SELECT expires FROM temporary_blocks WHERE object_id=? AND src=?",
                       (event["object_id"],source)).fetchone()
    if existing and existing["expires"]>now:
        raise defense.Conflict("该源已有有效临时名单，请在临时黑名单页面核对")
    monitor.change(c,dict(op="add",object=event["object_id"],cidr=event["cidr"],src=source,
                          minutes=d.get("minutes"),reason=d.get("reason")),actor)
    entry=dict(c.execute("SELECT * FROM temporary_blocks WHERE object_id=? AND src=?",
                          (event["object_id"],source)).fetchone())
    revision=c.execute("SELECT revision FROM block_state WHERE id=1").fetchone()["revision"]
    c.execute("""INSERT INTO temporary_block_event VALUES(?,?,?,?)
        ON CONFLICT(object_id,src) DO UPDATE SET event_id=excluded.event_id,expires=excluded.expires""",
        (event["object_id"],source,event_id,entry["expires"]))
    audit.record(c,actor,"block.add",current["name"]+" · "+source,
                 dict(entry=entry,revision=revision,source_hits_lower_bound=candidate[1],
                      event_mode=event["mode"]),event_id)
    return dict(revision=revision,expires=entry["expires"])
