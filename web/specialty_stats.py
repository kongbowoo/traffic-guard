"""Revision-bound rule observations. Missing windows are not zero traffic."""
import json
import time
import defense
import releases

RETENTION=3600
WINDOW=900
MAX_COUNT=10**15

def parse(raw,now=None):
    now=int(time.time()) if now is None else now
    lines=raw.decode("ascii").splitlines()
    # Header + all possible rows. Keep bounded as supported selectors grow.
    max_lines=1+128+32*(len(defense.DISCARDS)+len(defense.TCP_COMMANDS)*len(defense.SCOPES)+len(defense.TCP_ADV))
    if not lines or len(lines)>max_lines:
        raise ValueError("invalid rule telemetry length")
    magic,t,revision,mode=lines[0].split()
    t,revision=int(t),int(revision)
    if magic!="TGR1" or abs(t-now)>10 or not 0<revision<2**63 or mode not in ("monitor","enforce"):
        raise ValueError("invalid rule telemetry header")
    rows={}
    for line in lines[1:]:
        parts=line.split()
        if len(parts)==5 and parts[0]=="r":
            index,matched,exceeded,miss=map(int,parts[1:])
            key=f"r:{index}"
            if not 0<=index<128 or not 0<matched<=MAX_COUNT or min(exceeded,miss)<0 or exceeded+miss>matched:
                raise ValueError("invalid rate counters")
        elif len(parts)==4 and parts[0]=="d":
            index,selector,matched=int(parts[1]),parts[2],int(parts[3])
            key=f"d:{index}:{selector}"
            if not 0<=index<32 or selector not in defense.DISCARDS or not 0<matched<=MAX_COUNT:
                raise ValueError("invalid discard counters")
            exceeded,miss=matched,0
        elif len(parts)==7 and parts[0]=="s":
            index,command,scope=int(parts[1]),parts[2],parts[3]
            matched,exceeded,miss=map(int,parts[4:])
            key=f"s:{index}:{command}:{scope}"
            if not 0<=index<32 or command not in defense.TCP_COMMANDS or scope not in defense.SCOPES or not 0<matched<=MAX_COUNT or min(exceeded,miss)<0 or exceeded+miss>matched:
                raise ValueError("invalid TCP quota counters")
        elif len(parts)==6 and parts[0]=="a":
            index,command=int(parts[1]),parts[2]
            matched,exceeded,miss=map(int,parts[3:])
            key=f"a:{index}:{command}"
            if not 0<=index<32 or command not in defense.TCP_ADV or not 0<matched<=MAX_COUNT or min(exceeded,miss)<0 or exceeded+miss>matched:
                raise ValueError("invalid advanced TCP counters")
        else:
            raise ValueError("invalid rule telemetry row")
        if key in rows:
            raise ValueError("duplicate rule telemetry row")
        rows[key]=[matched,exceeded,miss]
    return t,revision,mode,rows

def rule_index(config):
    objects, rows, order=releases.config_map(config)
    result={}
    i=0
    for (obj,command,match),value in rows.items():
        if command not in ("limit","discard",*defense.TCP_COMMANDS,*defense.TCP_ADV):
            continue
        key=(f"r:{i}" if command=="limit" else f"d:{order.index(obj)}:{match}" if command=="discard"
             else f"a:{order.index(obj)}:{command}" if command in defense.TCP_ADV else f"s:{order.index(obj)}:{command}:{match}")
        if command=="limit":
            i+=1
        meta=rows.get((obj,"specialty",command+" "+match))
        result[key]=dict(object=obj,cidr=objects[obj]["cidr"],rule=match,
                         command=command,attack=meta[0] if meta else None,
                         method=meta[1] if meta else None,detector=meta[2] if meta else None)
    return result

def report(c,data,home,now=None):
    defense.fields(data,("object",))
    obj=data["object"]
    defense.require(isinstance(obj,str) and len(obj)<=32,"对象标识无效")
    now=int(time.time()) if now is None else now
    runtime=releases.status(home)
    rev=runtime["active"]
    result=dict(revision=rev,state=runtime["state"],window=WINDOW,modes={})
    if not rev or runtime["state"] in ("offline","stopped","pending"):
        return result
    release=c.execute("SELECT config FROM defense_releases WHERE revision=?",(rev,)).fetchone()
    if not release:
        return result
    all_rules=rule_index(release["config"])
    rules={k:v for k,v in all_rules.items() if v["object"]==obj and v["attack"]}
    for mode in ("monitor","enforce"):
        samples=c.execute("""SELECT t,payload FROM rule_windows WHERE revision=? AND mode=?
             AND t>? AND t<=? ORDER BY t""",(rev,mode,now-WINDOW,now)).fetchall()
        sums={k:[0,0,0] for k in rules}
        valid=[]
        for sample in samples:
            payload=json.loads(sample["payload"])
            if not all(k in all_rules for k in payload):
                continue
            valid.append(sample["t"])
            for k in sums.keys() & payload.keys():
                sums[k]=[a+b for a,b in zip(sums[k],payload[k])]
        metrics=[]
        attacks,methods={},{}
        for k,r in rules.items():
            values=sums[k] if valid else [None,None,None]
            metrics.append(dict(**r,matched=values[0],exceeded=values[1],state_miss=values[2]))
            for group,name in ((attacks,r["attack"]),(methods,r["method"])):
                if name not in group:group[name]=[0,0,0] if valid else [None,None,None]
                if valid:group[name]=[a+b for a,b in zip(group[name],values)]
        result["modes"][mode]=dict(samples=len(valid),latest=valid[-1] if valid else None,
                                   rules=metrics,attacks=attacks,methods=methods)
    return result
