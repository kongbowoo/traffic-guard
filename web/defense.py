"""Validated, versioned DPDK configuration. Never changes a live process."""
import attack_catalog
import ipaddress
import ctypes
import os
import tempfile
from pathlib import Path
import json
import re
import secrets
import time

SELECTORS = (
    "ip", "tcp", "syn", "syn_ack", "ack", "fin_rst", "tcp_malformed", "tcp_frag",
    "udp_all", "udp", "udp_frag", "icmp", "other", "dns_query", "dns_reply",
    "dns_short", "http_port", "tls_port", "quic_port", "sip_port",
    "udp_malformed", "icmp_malformed", "ip_frag", "dns_malformed",
    "tcp_syn_payload", "tcp_urgent_pointer", "http_request", "http_post",
    "tls_client_hello", "tls_app_data", "dns_tcp_query", "dns_tcp_reply",
    "tcp_rst", "tcp_fin", "tcp_psh_ack", "tcp_ack_only",
    "ip_frag_invalid", "icmp_echo_request", "icmp_echo_reply",
    "udp_ntp_src", "udp_ssdp_src", "udp_cldap_src", "udp_memcached_src", "udp_snmp_src", "udp_unmatched_response",
)
DISCARDS = ("tcp_malformed", "udp_malformed", "icmp_malformed", "dns_short", "dns_malformed",
            "ip_frag", "tcp_frag", "udp_frag", "tcp_syn_payload", "tcp_urgent_pointer", "ip_frag_invalid")
P5_TRANSPORT = {
    "ip_frag_invalid":"any", "icmp_echo_request":"any", "icmp_echo_reply":"any",
    "udp_ntp_src":"udp", "udp_ssdp_src":"udp", "udp_cldap_src":"udp",
    "udp_memcached_src":"udp", "udp_snmp_src":"udp", "udp_unmatched_response":"udp",
}
SCOPES = ("object", "dst", "src")
TCP_QUOTAS = {"new":10**9,"concurrent":32768,"half_open":32768}
TCP_COMMANDS = tuple("tcp_"+k for k in TCP_QUOTAS)
TCP_ADV = {"tcp_proxy":None,"tcp_session_check":None,"tcp_slow":86400,"tcp_retransmit":1000000}
ACL_PER_OBJECT = 64
ACL_TOTAL = 512
MAX_RATE = (2**64 - 10**9) // 10**9  # per-lane token bucket upper bound


class Invalid(ValueError):
    pass


class Conflict(Invalid):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def integer(value, lo, hi, label):
    require(type(value) is int and lo <= value <= hi, f"{label}应为 {lo} 至 {hi} 的整数")
    return value


def fields(data, keys):
    require(isinstance(data, dict) and set(data) == set(keys), "配置字段不完整或存在未知字段")


def canonical_cidr(raw):
    require(isinstance(raw, str) and re.fullmatch(r"[0-9.]+(?:/[0-9]{1,2})?", raw),
            "请填写 IPv4 地址或 CIDR 网段")
    try:
        return str(ipaddress.IPv4Network(raw, strict=True))
    except ValueError as exc:
        raise Invalid("地址无效，网段请使用网络地址，如 192.0.2.0/24") from exc


def validate_policy(policy):
    # Older saved catalogs and API clients do not include source ACLs.
    require(isinstance(policy, dict), "策略格式无效")
    policy.setdefault("acl", [])
    policy.setdefault("discard", [])
    fields(policy, ("limits", "tcp", "acl", "discard") + (("specialty",) if "specialty" in policy else ()))
    discard=policy["discard"]
    require(isinstance(discard,list) and all(isinstance(s,str) and s in DISCARDS for s in discard)
            and len(discard)==len(set(discard)), "非法或重复的协议丢弃规则")
    policy["discard"]=sorted(discard)
    acl = policy["acl"]
    require(isinstance(acl, list) and len(acl) <= ACL_PER_OBJECT,
            f"最多可配置 {ACL_PER_OBJECT} 条源 IP 名单")
    sources = set()
    for i, entry in enumerate(acl, 1):
        fields(entry, ("action", "cidr"))
        require(entry["action"] in ("allow", "deny"), f"第 {i} 条名单动作无效")
        entry["cidr"] = canonical_cidr(entry["cidr"])
        require(entry["cidr"] not in sources, f"第 {i} 条名单的源网段重复")
        sources.add(entry["cidr"])
    limits, tcp = policy["limits"], policy["tcp"]
    require(isinstance(limits, list) and len(limits) <= 128, "最多可配置 128 条限速策略")
    require(limits or acl or discard or tcp is not None or policy.get("specialty"), "请至少配置一项防护策略")
    seen = set()
    for i, rule in enumerate(limits, 1):
        fields(rule, ("selector", "scope", "unit", "rate"))
        sel, scope, unit = rule["selector"], rule["scope"], rule["unit"]
        require(sel in SELECTORS and scope in SCOPES and unit in ("pps", "kbps"),
                f"第 {i} 条策略的协议、范围或单位无效")
        key = sel, scope, unit
        require(key not in seen, f"第 {i} 条策略的流量类型、范围和单位重复")
        seen.add(key)
        integer(rule["rate"], 1, MAX_RATE // (125 if unit == "kbps" else 1), f"第 {i} 条阈值")
    compiled = specialty_rules(policy)
    require(len(limits)+sum(r[1]=="limit" for r in compiled)<=128, "最多可配置 128 条限速策略")
    seen_discard=set(discard)
    for _, command, rule, _ in compiled:
        if command=="discard":
            require(rule["selector"] not in seen_discard, "专项丢弃与其他规则重复")
            seen_discard.add(rule["selector"])
        elif command=="limit":
            key=rule["selector"],rule["scope"],rule["unit"]
            require(key not in seen, "专项限速与其他规则重复")
            seen.add(key)
    quota_keys=set()
    if tcp is None:
        require(not any(r[1] in (*TCP_COMMANDS,*TCP_ADV) for r in compiled),"TCP 专项连接限制必须开启 TCP 会话检测")
        return
    fields(tcp, ("mode", "syn", "idle", "close", "new", "concurrent") + (("half_open",) if isinstance(tcp,dict) and "half_open" in tcp else ()))
    require(tcp["mode"] in ("loose", "strict"), "TCP 会话模式无效")
    for key, lo, hi in (("syn", 1, 120), ("idle", 1, 86400), ("close", 5, 300)):
        integer(tcp[key], lo, hi, "TCP 超时")
    for key, maximum in TCP_QUOTAS.items():
        values=tcp.get(key,{})
        require(isinstance(values, dict), "TCP 连接限制格式无效")
        for scope, value in values.items():
            require(scope in SCOPES, "TCP 连接限制范围无效")
            integer(value, 1, maximum, "TCP 连接限制")
            quota_keys.add(("tcp_"+key,scope))
    advanced_keys=set()
    for _,command,rule,_ in compiled:
        if command in TCP_ADV:
            require(command not in advanced_keys,"同一高级 TCP 机制不能重复配置")
            advanced_keys.add(command)
            if command in ("tcp_proxy","tcp_session_check"):
                require(tcp["mode"]=="strict","源认证/会话检查需要严格模式")
            if command=="tcp_proxy":
                require(tcp["syn"]>=5,"SYN Proxy 握手超时至少 5 秒")
            if command=="tcp_slow":
                require(rule["rate"]<tcp["idle"],"无进展超时必须小于会话空闲超时")
        if command in TCP_COMMANDS:
            key=(command,rule["scope"])
            require(key not in quota_keys,"专项连接限制与其他 TCP 连接规则重复")
            quota_keys.add(key)


def specialty_rules(policy):
    """Resolve only registered, executable methods to native rules."""
    entries=policy.get("specialty",[])
    require(isinstance(entries,list) and len(entries)<=128,"专项策略格式或数量无效")
    result=[]
    for entry in entries:
        require(isinstance(entry,dict),"专项规则格式无效")
        attack,method=entry.get("attack"),entry.get("method")
        require(isinstance(attack,str) and isinstance(method,str),"攻击类型或方法无效")
        spec=attack_catalog.CAPABILITIES.get((attack,method))
        require(spec is not None,"该攻击防御方法尚未实现")
        keys=("attack","method","detector")+ (("scope","rate") if spec["unit"] else ())
        fields(entry,keys)
        require(entry["detector"]==spec["detector"],"检测器与防御方法不兼容")
        command=spec.get("command","limit" if spec["unit"] else "discard")
        maximum=TCP_QUOTAS[command[4:]] if command in TCP_COMMANDS else TCP_ADV[command] if command in TCP_ADV else MAX_RATE//(125 if spec["unit"]=="kbps" else 1)
        rule=dict(selector=spec["selector"])
        if spec["unit"]:
            require(entry["scope"] in spec["scopes"],"不支持该专项限速范围")
            rule.update(scope=entry["scope"],unit=spec["unit"],rate=integer(entry["rate"],1,
                        maximum,"专项阈值"))
        result.append((entry,command,rule,spec))
    return result


SERVICE_DEFAULT = dict(protocol="any", first=0, last=0, priority=100)

def service(item):
    return item.get("service",SERVICE_DEFAULT)

def validate_service(v):
    fields(v, SERVICE_DEFAULT)
    require(v["protocol"] in ("any","tcp","udp"),"传输协议无效")
    integer(v["priority"],0,65535,"优先级")
    if v["protocol"]=="any":
        require(type(v["first"]) is int and type(v["last"]) is int and v["first"]==v["last"]==0,
                "全部协议不能指定端口")
    else:
        integer(v["first"],1,65535,"起始端口")
        integer(v["last"],v["first"],65535,"结束端口")

def scope_key(obj):
    v=service(obj)
    return (obj["cidr"],v["protocol"],v["first"],v["last"])

def validate_overlaps(items):
    for i,a in enumerate(items):
        x=service(a)
        for b in items[i+1:]:
            y=service(b)
            if a["cidr"]!=b["cidr"] or x["protocol"]!=y["protocol"]:
                continue
            require(scope_key(a)!=scope_key(b),"已存在相同地址及协议端口范围")
            require(not (x["first"]<=y["last"] and y["first"]<=x["last"] and x["priority"]==y["priority"]),
                    "同一网段的协议端口范围重叠且优先级相同，请区分优先级")

def native_validate(config, lanes):
    # Validate with the actual shared C loader, not only Python's model.
    path=Path(__file__).resolve().parents[1]/"build/libtg_policy.so"
    try:
        lib=ctypes.CDLL(os.getenv("TG_POLICY_LIB",str(path)))
        validate=lib.tg_def_validate_file
    except (OSError,AttributeError) as exc:
        raise Invalid("数据面配置校验器不可用，不能发布") from exc
    validate.argtypes=[ctypes.c_char_p,ctypes.c_uint,ctypes.c_char_p,ctypes.c_size_t]
    validate.restype=ctypes.c_int
    err=ctypes.create_string_buffer(192)
    with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8") as f:
        f.write(config); f.flush()
        rc=validate(os.fsencode(f.name),lanes,err,len(err))
    require(rc==0,"数据面校验拒绝："+err.value.decode("utf-8",errors="replace"))

def validate_item(item, kind):
    keys = ["id", "name", "policy"]
    if kind == "objects":
        keys.append("cidr")
        if "service" in item: keys.append("service")
    fields(item, keys)
    name = item["name"]
    require(isinstance(name, str) and re.fullmatch(r"[\w.-](?:[\w. -]{0,30}[\w.-])?", name),
            "名称须为 1 至 32 个字，可用中文、字母、数字、空格、点、横线和下划线")
    if kind == "objects":
        item["cidr"] = canonical_cidr(item["cidr"])
        validate_service(service(item))
    validate_policy(item["policy"])
    if kind=="objects":
        require(service(item)["protocol"]!="udp" or item["policy"]["tcp"] is None,"UDP 防护对象不能启用 TCP 会话检测")
        transport=service(item)["protocol"]
        basic=[r["selector"] for r in item["policy"]["limits"]]+item["policy"]["discard"]
        for selector in basic:
            if selector in P5_TRANSPORT:
                require(transport=="any" or transport==P5_TRANSPORT[selector],"专项报文特征与对象协议/端口范围不兼容")
        for _, command, _, spec in specialty_rules(item["policy"]):
            if command=="tcp_proxy":
                v=service(item)
                require(item["cidr"].endswith("/32") and transport=="tcp" and v["first"]==v["last"],
                        "SYN Proxy 仅允许 IPv4 /32 TCP 单端口对象")
            require(transport=="any" or transport==spec["transport"],"专项方法与对象协议/端口范围不兼容")


def read(c):
    row = c.execute("SELECT revision,document FROM defense_catalog WHERE id=1").fetchone()
    document = json.loads(row["document"])
    for kind in ("objects", "templates"):
        for item in document[kind]:
            item["policy"].setdefault("acl", [])
            item["policy"].setdefault("discard", [])
    # Optional provenance metadata lives outside object records, so older
    # catalogs and older binaries can still read/export the same policies.
    sources = document.get("template_sources", {})
    document["template_sources"] = {o["id"]:sources[o["id"]] for o in document["objects"] if o["id"] in sources}
    return dict(revision=row["revision"], **document)


def check_revision(data, revision):
    require(isinstance(data, dict), "配置请求格式无效")
    if type(data.get("revision")) is not int or data["revision"] != revision:
        raise Conflict("配置已被其他操作更新，请刷新后重新编辑")


def change(c, data):
    # Serialize object readdress/delete with timed block changes.
    c.execute("UPDATE block_state SET revision=revision WHERE id=1")
    catalog = read(c)
    revision = catalog.pop("revision")
    check_revision(data, revision)
    kind, op = data["kind"], data["op"]
    require(kind in ("objects", "templates") and op in ("save", "delete"), "未知操作")
    items = catalog[kind]
    source = data.get("source_template")
    provenance = None
    if source is not None:
        require(kind=="objects" and op=="save", "仅保存对象时可记录模板来源")
        fields(source, ("id", "mode"))
        require(source["mode"] in ("merge", "replace", "new"), "模板应用方式无效")
        template = next((t for t in catalog["templates"] if t["id"]==source["id"]), None)
        require(template is not None, "来源模板不存在，请刷新配置")
        provenance = dict(id=template["id"], name=template["name"], mode=source["mode"], at=int(time.time()))
    item = data["item"]
    require(isinstance(item, dict), "缺少配置")
    key = item["id"]
    require(isinstance(key, str), "标识无效")
    existing = next((x for x in items if x["id"] == key), None)
    if op == "delete":
        require(existing is not None, "记录已不存在")
        items.remove(existing)
        if kind=="objects":
            catalog["template_sources"].pop(key,None)
    else:
        validate_item(item, kind)
        require(not key or existing is not None, "记录已不存在")
        if existing:
            items.remove(existing)
        else:
            item["id"] = secrets.token_hex(8)
        require(all(x["name"] != item["name"] for x in items), "名称已存在")
        if kind == "objects":
            if existing:
                # Keep the object ID/CIDR history and temporary block scope
                # unambiguous; a changed transport/port scope needs a new object.
                require(scope_key(existing)[1:]==scope_key(item)[1:],"协议端口范围变更请新建对象，避免混用历史统计")
            validate_overlaps([*items,item])
        items.append(item)
        items.sort(key=lambda x: x["name"])
        if provenance is not None:
            catalog["template_sources"][item["id"]] = provenance
    require(len(catalog["objects"]) <= 32, "最多可保存 32 个防护对象")
    require(len(catalog["templates"]) <= 64, "最多可保存 64 个模板")
    require(sum(len(x["policy"]["limits"])+sum(r[1]=="limit" for r in specialty_rules(x["policy"])) for x in catalog["objects"]) <= 128,
            "所有对象合计不能超过 128 条限速策略")
    require(sum(len(x["policy"]["acl"]) for x in catalog["objects"]) <= ACL_TOTAL,
            f"所有对象合计不能超过 {ACL_TOTAL} 条源 IP 名单")
    updated = c.execute("""UPDATE defense_catalog SET revision=revision+1, document=?
                           WHERE id=1 AND revision=?""",
                        (json.dumps(catalog, ensure_ascii=False), revision))
    if updated.rowcount != 1:
        raise Conflict("保存冲突，请刷新后重试")
    if kind=="objects" and existing and (op=="delete" or existing["cidr"]!=item["cidr"]):
        if c.execute("DELETE FROM temporary_blocks WHERE object_id=?",("obj_"+existing["id"],)).rowcount:
            c.execute("UPDATE block_state SET revision=revision+1 WHERE id=1")
    return dict(revision=revision+1, selected=item["id"], **catalog)


def object_lines(obj, lanes=None):
    validate_item(obj, "objects")
    key = "obj_" + obj["id"]
    require(re.fullmatch("obj_[a-f0-9]{16}", key), "对象标识无效")
    lines = ["", "# " + obj["name"], f'object {key} {obj["cidr"]}']
    v=service(obj)
    if v!=SERVICE_DEFAULT:
        lines[-1]+=f' {v["protocol"]} {v["first"]} {v["last"]} {v["priority"]}'
    policy = obj["policy"]
    for entry in policy["acl"]:
        lines.append(f'acl {key} {entry["action"]} {entry["cidr"]}')
    for selector in policy["discard"]:
        lines.append(f'discard {key} {selector}')
    compiled=specialty_rules(policy)
    for entry, command, rule, _ in compiled:
        if command=="discard":
            lines.append(f'#@specialty {entry["attack"]} {entry["method"]} {entry["detector"]}')
            lines.append(f'discard {key} {rule["selector"]}')
    limit_entries=[(None,r) for r in policy["limits"]]+[(e,r) for e,c,r,_ in compiled if c=="limit"]
    for entry,rule in limit_entries:
        if entry:
            lines.append(f'#@specialty {entry["attack"]} {entry["method"]} {entry["detector"]}')
        rate = rule["rate"]
        if lanes is not None:
            require(rate * (125 if rule["unit"] == "kbps" else 1) >= lanes,
                    f'{obj["name"]} 的 {rule["selector"]} 限速过低，无法分配给 {lanes} 个工作核')
        lines.append(f'limit {key} {rule["selector"]} {rule["scope"]} {rule["unit"]} {rate}')
    tcp = policy["tcp"]
    if tcp is not None:
        lines.append(f'tcp_session {key} {tcp["mode"]} {tcp["syn"]} {tcp["idle"]} {tcp["close"]}')
        for metric in TCP_QUOTAS:
            for scope in SCOPES:
                if scope in tcp.get(metric,{}):
                    lines.append(f'tcp_{metric} {key} {scope} {tcp[metric][scope]}')
        for entry,command,rule,_ in compiled:
            if command in TCP_COMMANDS:
                lines.append(f'#@specialty {entry["attack"]} {entry["method"]} {entry["detector"]}')
                lines.append(f'{command} {key} {rule["scope"]} {rule["rate"]}')
            elif command in TCP_ADV:
                lines.append(f'#@specialty {entry["attack"]} {entry["method"]} {entry["detector"]}')
                lines.append(f'{command} {key}'+(f' {rule["rate"]}' if TCP_ADV[command] else ''))
    return lines


def export(c, data):
    catalog = read(c)
    check_revision(data, catalog["revision"])
    lanes = integer(data["lanes"], 1, 65535, "RX 工作核总数")
    require(catalog["objects"], "请先保存防护对象")
    lines = [f'# TrafficGuard revision {catalog["revision"]}, RX workers {lanes}']
    for obj in catalog["objects"]:
        lines.extend(object_lines(obj, lanes))
    config="\n".join(lines)+"\n"
    native_validate(config,lanes)
    return {"config":config,"revision":catalog["revision"]}
