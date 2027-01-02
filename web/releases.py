"""Explicit immutable object-policy releases. Rollback creates a new generation."""
import os
import ipaddress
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
    runtime=status(home)
    rows=[dict(r) for r in c.execute("""SELECT r.revision,r.catalog_revision,r.lanes,r.created,r.actor,
              r.reason,r.rollback_of,x.observed AS confirmed_at
              FROM defense_releases r LEFT JOIN release_confirmation x ON r.revision=x.revision
              ORDER BY r.revision DESC LIMIT 100""")]
    connected=runtime["state"] not in ("offline","stopped")
    for row in rows:
        rev=row["revision"]
        if connected and runtime["active"]==rev:
            row["deployment"]="active"
        elif connected and runtime["requested"]==rev and runtime["state"] in ("invalid","invalid_rate","restart_required","persist_failed","stale"):
            row["deployment"]="rejected"
        elif row["confirmed_at"] is not None:
            row["deployment"]="confirmed"
        elif rev==current:
            row["deployment"]="pending" if connected else "unknown"
        else:
            row["deployment"]="unconfirmed"
    try:
        with (home/FILE).open() as f:
            header,value=f.readline().split()
        published=int(value) if header=="generation" else None
    except (OSError,ValueError):
        published=None
    return dict(revision=current,draft=draft,published=published,runtime=runtime,history=rows)


def config_map(config):
    """Read only our immutable exported grammar; comments carry display names."""
    objects, rows, order = {}, {}, []
    name = None
    specialty = None
    for line in config.splitlines():
        if line.startswith("#@specialty "):
            specialty=tuple(line.split()[1:])
            continue
        if line.startswith("# "):
            name = line[2:]
            continue
        parts = line.split()
        if not parts:
            continue
        command, key, *args = parts
        if command == "object":
            if len(args) not in (1,5):
                raise defense.Invalid("历史发布对象范围格式无效")
            service=(dict(protocol=args[1],first=int(args[2]),last=int(args[3]),priority=int(args[4]))
                     if len(args)==5 else dict(defense.SERVICE_DEFAULT))
            defense.validate_service(service)
            objects[key] = dict(name=name or key, cidr=args[0],service=service)
            order.append(key)
            rows[(key, "object", "")] = (objects[key]["name"], args[0])
            if service!=defense.SERVICE_DEFAULT:
                rows[(key,"service","")]=tuple(str(service[k]) for k in ("protocol","first","last","priority"))
        elif command == "acl":
            rows[(key, command, args[1])] = (args[0],)
        elif command == "limit":
            rows[(key, command, " ".join(args[:3]))] = (args[3],)
        elif command == "discard":
            rows[(key, command, args[0])] = ("enabled",)
        elif command == "tcp_session":
            rows[(key, command, "")] = tuple(args)
        elif command in defense.TCP_COMMANDS:
            rows[(key, command, args[0])] = (args[1],)
        elif command in defense.TCP_ADV:
            if len(args)!=int(defense.TCP_ADV[command] is not None):
                raise defense.Invalid("高级 TCP 配置格式无效")
            rows[(key,command,"object")]=tuple(args) or ("enabled",)
        else:
            raise defense.Invalid("历史发布配置包含未知字段，不能安全比较")
        if specialty:
            if command not in ("limit","discard",*defense.TCP_COMMANDS,*defense.TCP_ADV) or len(specialty)!=3:
                raise defense.Invalid("专项历史配置格式无效")
            rows[(key,"specialty",command+" "+("object" if command in defense.TCP_ADV else " ".join(args[:3] if command=="limit" else args[:1])))]=specialty
            specialty=None
    if specialty:
        raise defense.Invalid("专项历史配置缺少规则")
    return objects, rows, order


def object_status(c, home, now=None):
    """Bounded object inventory, no writes and no guesses about online policy.
    Telemetry and incident cursors are indexed by exact object ID and CIDR.
    Two immutable revisions are parsed once (not one full report per object).
    """
    from incidents import GAP
    now = int(time.time()) if now is None else now
    catalog = defense.read(c)
    runtime = status(home)
    latest = c.execute("SELECT revision FROM defense_release_state WHERE id=1").fetchone()["revision"]
    active = (runtime["active"] or None) if runtime["state"] not in ("offline", "stopped") else None

    def generation(revision):
        if not revision:
            return None
        row = c.execute("SELECT config FROM defense_releases WHERE revision=?", (revision,)).fetchone()
        if not row:
            return None
        objects, rules, _ = config_map(row["config"])
        by_object = {key:{} for key in objects}
        for (key, command, match), value in rules.items():
            by_object[key][(command, match)] = value
        return by_object

    latest_map = generation(latest)
    active_map = latest_map if active == latest else generation(active)
    template_ids = {t["id"] for t in catalog["templates"]}
    result = []
    for obj in catalog["objects"]:
        key, net = "obj_"+obj["id"], obj["cidr"]
        # Last day is bounded even for long Timescale retention; never show an
        # old sample's rate as current. Future samples are not live evidence.
        sample = c.execute("""SELECT t,dt,mode,packets,bytes,hits,drops FROM object_samples
            WHERE object_id=? AND cidr=? AND t>? AND t<=? ORDER BY t DESC LIMIT 1""",
            (key,net,now-86400,now)).fetchone()
        telemetry = "missing" if sample is None else "fresh" if now-sample["t"]<=5 else "stale"
        events = c.execute("""SELECT count(*) AS n FROM incident_cursor AS cur
            JOIN incidents AS i ON cur.active_id=i.id
            WHERE cur.object_id=? AND cur.cidr=? AND cur.last_seen>=? AND cur.last_seen<=?
            AND i.ended IS NULL""",(key,net,now-GAP,now)).fetchone()["n"]
        _, rules, _ = config_map("\n".join(defense.object_lines(obj)))
        draft = {(command,match):value for (_,command,match),value in rules.items()}
        def compare(mapping, revision):
            if mapping is None:
                return "absent" if revision==0 else "unknown"
            if key not in mapping:
                return "absent"
            return "match" if mapping[key]==draft else "different"
        source = catalog["template_sources"].get(obj["id"])
        result.append(dict(id=obj["id"],cidr=net,telemetry=telemetry,
            sample=dict(sample) if sample else None, active_events=events,
            pps=sample["packets"]/sample["dt"] if telemetry=="fresh" else None,
            bps=8*sample["bytes"]/sample["dt"] if telemetry=="fresh" else None,
            hits_pps=sample["hits"]/sample["dt"] if telemetry=="fresh" else None,
            drops_pps=sample["drops"]/sample["dt"] if telemetry=="fresh" else None,
            latest_match=compare(latest_map,latest),active_match=compare(active_map,active),
            template=dict(source,exists=source["id"] in template_ids) if source else None))
    return dict(revision=catalog["revision"],now=now,latest=latest,active=active,
                runtime=runtime["state"],objects=result)


def preview(c, data, home):
    """Validate the exact draft/rollback candidate and compare immutable generations.
    No writes or switch attempts. Runtime confirmation remains authoritative.
    """
    current = c.execute("SELECT revision FROM defense_release_state WHERE id=1").fetchone()["revision"]
    defense.check_revision(data, current)
    op = data.get("op")
    if op == "publish":
        result = defense.export(c, dict(revision=data.get("draft"), lanes=data.get("lanes")))
        config, draft, lanes = result["config"], result["revision"], data["lanes"]
        target = None
    elif op == "rollback":
        target = defense.integer(data.get("target"), 1, current, "回滚版本")
        row = c.execute("SELECT * FROM defense_releases WHERE revision=?", (target,)).fetchone()
        defense.require(row is not None, "历史版本不存在")
        config, draft, lanes = row["config"], row["catalog_revision"], row["lanes"]
        defense.native_validate(config,lanes)
    else:
        raise defense.Invalid("未知发布操作")
    runtime = status(home)
    baseline_kind = "none"
    baseline = None
    if runtime["state"] not in ("offline", "stopped") and runtime["active"]:
        baseline = c.execute("SELECT * FROM defense_releases WHERE revision=?", (runtime["active"],)).fetchone()
        if baseline:
            baseline_kind = "active"
    if not baseline and current:
        baseline = c.execute("SELECT * FROM defense_releases WHERE revision=?", (current,)).fetchone()
        if baseline:
            baseline_kind = "history"
    old, before, old_order = config_map(baseline["config"] if baseline else "")
    new, after, new_order = config_map(config)
    changes = []
    affected = set()
    for key in sorted(before.keys() | after.keys()):
        a, b = before.get(key), after.get(key)
        if a == b:
            continue
        obj, rule, match = key
        info = new.get(obj) or old[obj]
        changes.append(dict(object_id=obj, object=info["name"], cidr=info["cidr"],
                            rule=rule, match=match, before=a, after=b,
                            operation="add" if a is None else "remove" if b is None else "modify"))
        affected.add(obj)
    if old_order != new_order and set(old_order) == set(new_order):
        changes.append(dict(object_id="", object="全部对象", cidr="", rule="order", match="",
                            before=[old[k]["name"] for k in old_order], after=[new[k]["name"] for k in new_order],
                            operation="modify"))
        affected.update(new_order)
    old_shape = [(k, old[k]["cidr"], old[k]["service"]) for k in old_order]
    new_shape = [(k, new[k]["cidr"], new[k]["service"]) for k in new_order]
    old_tcp = {k:v for k,v in before.items() if k[1].startswith("tcp_")}
    new_tcp = {k:v for k,v in after.items() if k[1].startswith("tcp_")}
    old_udp={k[0] for k in before if k[1]=="limit" and k[2].split()[0]=="udp_unmatched_response"}
    new_udp={k[0] for k in after if k[1]=="limit" and k[2].split()[0]=="udp_unmatched_response"}
    incompatible = old_shape != new_shape or old_tcp != new_tcp or old_udp != new_udp
    compatibility = ("restart_required" if incompatible else "candidate_hot") if baseline_kind == "active" else "unknown"
    warnings = []
    if baseline_kind != "active":
        warnings.append("无法确认当前在线策略；差异仅供参考，不能判定热更新兼容性。")
    if compatibility == "restart_required":
        warnings.append("对象集合、地址、协议端口、优先级、顺序、TCP 会话配置或 UDP 关联启停发生变化，在线数据面可能拒绝；须安排重新部署。")
    if runtime["state"] not in ("offline","stopped") and runtime["lanes"] != lanes:
        warnings.append(f"配置工作核数 {lanes} 与在线 RX 工作核数 {runtime['lanes']} 不同。请核对实际部署；数据面仍将独立校验。")
    if runtime["state"] not in ("offline","stopped") and runtime["lanes"]:
        if any(k[1]=="limit" and int(v[0])*(125 if k[2].endswith(" kbps") else 1)<runtime["lanes"] for k,v in after.items()):
            warnings.append("至少一项限速低于实际工作核数，在线数据面会拒绝该限速配置。")
    nets=[(key,ipaddress.IPv4Network(o["cidr"])) for key,o in new.items()]
    overlaps=[(new[a]["name"],new[b]["name"]) for i,(a,x) in enumerate(nets) for b,y in nets[i+1:] if x.overlaps(y)]
    if overlaps:
        warnings.append("存在重叠防护网段，最长前缀、协议端口专用对象、较高优先级依次优先，策略不叠加："+"；".join(f"{a} / {b}" for a,b in overlaps))
    if new_udp:
        warnings.append("UDP 请求响应关联仅适用于双向可见链路；15 秒预热，未关联只是证据，建议先观察，不应用于单向镜像或非对称路由。")
    if any(k[1]=="tcp_session" and v[0]=="strict" for k,v in after.items()):
        warnings.append("候选策略启用严格 TCP 会话检测；直路执行前须确认双向握手可见。")
    if any(k[1]=="tcp_proxy" for k in after):
        warnings.append("主动 SYN Proxy 仅在双向直路 enforce 模式生效；需重启，受限 IPv4 /32 单端口、无 VLAN/分片/高级 TCP 选项。请先在隔离链路验证。")
    if any(k[1]=="tcp_slow" for k in after):
        warnings.append("TCP 无数据进展检测可能影响正常空闲长连接；按业务设置阈值。")
    if any(k[1]=="tcp_half_open" for k in after):
        warnings.append("半连接配额需要双向握手可见（宽松、严格均适用）；缺少回程时可能持续计入半连接直至超时。建议先观察。")
    if any(k[1]=="discard" and k[2] in ("ip_frag","tcp_frag","udp_frag","tcp_syn_payload","tcp_urgent_pointer") for k in after):
        warnings.append("候选策略含可能影响合法业务的分片、SYN 载荷或 Urgent Pointer 丢弃规则，请核对观察结果。")
    return dict(revision=current,draft=draft,lanes=lanes,target=target,baseline=baseline["revision"] if baseline else None,
                baseline_kind=baseline_kind,compatibility=compatibility, runtime=runtime,
                warnings=warnings, changes=changes, affected=len(affected), objects=len(new),
                summary={k:sum(r["operation"]==k for r in changes) for k in ("add","modify","remove")})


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
        defense.native_validate(config,lanes)
    else:
        raise defense.Invalid("未知发布操作")
    c.execute("INSERT INTO defense_releases VALUES(?,?,?,?,?,?,?,?)",
              (current+1,rev,lanes,config,int(time.time()),actor,note.strip(),target))
    c.execute("UPDATE defense_release_state SET revision=? WHERE id=1",(current+1,))
    return {"revision":current+1}


def publish(home, previous=None):
    with storage.connect(home) as c:
        row=c.execute("SELECT revision,config,lanes FROM defense_releases ORDER BY revision DESC LIMIT 1").fetchone()
    if not row:
        return None
    revision=row["revision"]
    if revision==previous and (home/FILE).is_file():
        return revision
    defense.native_validate(row["config"],row["lanes"])
    tmp=home/(FILE+".tmp")
    with tmp.open("w",encoding="utf-8") as f:
        f.write(f"generation {revision}\n"+row["config"]+f"end {revision}\n")
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(home/FILE)
    return revision
