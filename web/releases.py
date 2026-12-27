"""Explicit immutable object-policy releases. Rollback creates a new generation."""
import os
import time
import defense
import storage

FILE="defense.live.conf"
STATES=("idle","pending","applied","invalid","stale","restart_required","invalid_rate","persist_failed","stopped")


def status(home):
    try:
        header,ver,stamp,active,requested,lanes,state=(home/(FILE+".status")).read_text().split()
        stamp,active,requested,lanes=map(int,(stamp,active,requested,lanes))
        if header!="TG-DEFENSE-STATUS" or ver!="1" or state not in STATES or not 1<=lanes<=65535 or min(active,requested)<0:
            raise ValueError
        if abs(int(time.time())-stamp)>5:
            state="offline"
        return dict(active=active,requested=requested,lanes=lanes,state=state,t=stamp)
    except (OSError,ValueError):
        return dict(active=None,requested=None,lanes=None,state="offline",t=None)


def report(c,home):
    current=c.execute("SELECT revision FROM defense_release_state WHERE id=1").fetchone()["revision"]
    draft=c.execute("SELECT revision FROM defense_catalog WHERE id=1").fetchone()["revision"]
    rows=[dict(r) for r in c.execute("""SELECT revision,catalog_revision,lanes,created,actor,reason,rollback_of
              FROM defense_releases ORDER BY revision DESC LIMIT 100""")]
    try:
        with (home/FILE).open() as f:
            header,value=f.readline().split()
        published=int(value) if header=="generation" else None
    except (OSError,ValueError):
        published=None
    return dict(revision=current,draft=draft,published=published,runtime=status(home),history=rows)


def change(c,data,actor):
    c.execute("UPDATE defense_release_state SET revision=revision WHERE id=1")
    current=c.execute("SELECT revision FROM defense_release_state WHERE id=1").fetchone()["revision"]
    defense.check_revision(data,current)
    note=data.get("reason")
    defense.require(isinstance(note,str) and 1<=len(note.strip())<=120 and all(ord(ch)>=32 for ch in note),"请填写发布原因（1～120 字）")
    target=None
    if data.get("op")=="publish":
        # Lock catalog against concurrent saves during validation/export.
        c.execute("UPDATE defense_catalog SET revision=revision WHERE id=1")
        result=defense.export(c,dict(revision=data.get("draft"),lanes=data.get("lanes")))
        config,rev,lanes=result["config"],result["revision"],data["lanes"]
    elif data.get("op")=="rollback":
        target=defense.integer(data.get("target"),1,current,"回滚版本")
        row=c.execute("SELECT * FROM defense_releases WHERE revision=?",(target,)).fetchone()
        defense.require(row is not None,"历史版本不存在")
        config,rev,lanes=row["config"],row["catalog_revision"],row["lanes"]
    else:
        raise defense.Invalid("未知发布操作")
    c.execute("INSERT INTO defense_releases VALUES(?,?,?,?,?,?,?,?)",
              (current+1,rev,lanes,config,int(time.time()),actor,note.strip(),target))
    c.execute("UPDATE defense_release_state SET revision=? WHERE id=1",(current+1,))
    return {"revision":current+1}


def publish(home, previous=None):
    with storage.connect(home) as c:
        row=c.execute("SELECT revision,config FROM defense_releases ORDER BY revision DESC LIMIT 1").fetchone()
    if not row:
        return None
    revision=row["revision"]
    if revision==previous and (home/FILE).is_file():
        return revision
    tmp=home/(FILE+".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        f.write(f"generation {revision}\n"+row["config"]+f"end {revision}\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(home/FILE)
    return revision
