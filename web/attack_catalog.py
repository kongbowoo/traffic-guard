"""P3 attack and method registry with explicit packet-level capabilities."""
from types import MappingProxyType

METHODS = MappingProxyType({
    "acl": "IP 黑白名单",
    "pps": "报文速率限制",
    "bps": "带宽限制",
    "source_rate": "源 IP 限速",
    "tcp_new": "TCP 新建连接限制",
    "tcp_concurrent": "TCP 并发连接限制",
    "tcp_half_open": "TCP 半连接限制",
    "ack_only_rate": "纯 ACK 专项限速",
    "malformed_drop": "异常协议报文丢弃",
    "fragment_drop": "分片丢弃",
    "syn_rate": "SYN 专项限速",
    "source_auth": "源地址可达性认证",
    "client_progress_timeout": "客户端无数据进展检测",
    "retransmit_limit": "异常重传限速",
    "syn_cookie": "SYN Cookie",
    "syn_proxy": "SYN Proxy",
    "session_check": "会话合法性检查",
    "response_correlation": "请求响应关联",
    "dns_qps": "DNS 查询限速",
    "fqdn_allowlist": "FQDN 白名单",
    "ngram": "N-gram 检测",
    "tls_rate": "TLS 握手限速",
    "quic_cid": "QUIC CID 关联",
    "request_budget": "请求资源预算",
    "mcp_loop": "MCP 环路检测",
})
# Defense scope: network layer (L3) and above only. Link-layer attacks are excluded.
# All mappings are design targets; CAPABILITIES is the executable subset.
ATTACKS = MappingProxyType({
    "tcp.syn_flood": ("syn_rate", "source_rate", "tcp_half_open", "source_auth", "syn_cookie", "syn_proxy"),
    "tcp.ack_flood": ("session_check", "pps", "ack_only_rate"),
    "tcp.connection_flood": ("tcp_new", "tcp_concurrent"),
    "udp.flood": ("pps", "bps", "source_rate"),
    "udp.reflection": ("response_correlation", "pps"),
    "ip.fragment_flood": ("fragment_drop", "pps"),
    "ip.fragment_anomaly": ("malformed_drop",),
    "icmp.flood": ("pps", "bps"),
    "icmp.echo_request_flood": ("pps", "bps"),
    "icmp.echo_reply_flood": ("pps", "bps"),
    "dns.query_flood": ("dns_qps", "source_rate"),
    "dns.random_subdomain": ("fqdn_allowlist", "ngram"),
    "dns.malformed": ("malformed_drop",),
    "tls.handshake_flood": ("tls_rate",),
    "quic.session_flood": ("quic_cid", "pps"),
    "api.resource_exhaustion": ("request_budget",),
    "agent.mcp_loop": ("mcp_loop",),
    "tcp.syn_ack_flood": ("session_check", "pps",),
    "tcp.rst_flood": ("session_check", "pps",),
    "tcp.fin_flood": ("session_check", "pps",),
    "tcp.psh_ack_flood": ("session_check", "pps",),
    "tcp.slow_connection": ("tcp_concurrent", "client_progress_timeout"),
    "tcp.retransmission_anomaly": ("session_check", "retransmit_limit"),
    "tcp.flag_anomaly": ("malformed_drop",),
    "udp.random_port_flood": ("acl", "pps",),
    "udp.fragment_flood": ("fragment_drop", "pps",),
    "udp.session_flood": ("pps",),
    "udp.dns_reflection": ("response_correlation", "pps",),
    "udp.ntp_reflection": ("response_correlation", "pps",),
    "udp.ssdp_reflection": ("response_correlation", "pps",),
    "udp.cldap_reflection": ("response_correlation", "pps",),
    "udp.memcached_reflection": ("response_correlation", "pps",),
    "udp.snmp_reflection": ("response_correlation", "pps",),
    "ip.teardrop": ("malformed_drop",),
    "ip.ping_of_death": ("malformed_drop",),
    "ip.protocol_flood": ("pps",),
    "ip.spoofing": ("acl",),
    "ipv6.flood": ("pps", "bps",),
    "ipv6.extension_anomaly": ("malformed_drop",),
    "dns.response_flood": ("response_correlation", "pps",),
    "dns.nxdomain_flood": ("dns_qps", "ngram",),
    "dns.any_flood": ("dns_qps",),
    "dns.tcp_flood": ("tcp_new", "dns_qps",),
    "dns.amplification": ("response_correlation",),
    "http.get_flood": ("request_budget",),
    "http.post_flood": ("request_budget",),
    "http.slowloris": ("request_budget",),
    "http.slow_post": ("request_budget",),
    "tls.https_flood": ("tls_rate",),
    "tls.pq_exhaustion": ("tls_rate", "request_budget",),
    "http2.rapid_reset": ("request_budget",),
    "http2.continuation_flood": ("request_budget",),
    "http2.hpack_exhaustion": ("request_budget",),
    "quic.initial_flood": ("pps", "quic_cid",),
    "quic.handshake_flood": ("pps", "quic_cid",),
    "quic.connection_flood": ("quic_cid",),
    "quic.reflection": ("response_correlation",),
    "quic.migration_anomaly": ("quic_cid",),
    "api.request_flood": ("request_budget",),
    "llm.token_exhaustion": ("request_budget",),
    "agent.tool_call_flood": ("request_budget",),
    "agent.recursive_execution": ("request_budget",),
    "agent.concurrency_exhaustion": ("request_budget",),
})

# Explicit capability matrix. A selector is a packet-level observable, not
# proof that the named attack occurred. Never substitute a wider selector for
# unavailable application/session semantics.
def capability(selector, transport, note, unit="pps", scopes=("object","dst","src")):
    return dict(selector=selector, transport=transport, note=note, unit=unit,
                scopes=list(scopes), detector="protocol_validation" if unit is None else "fixed_threshold")

_PPS = {
    ("tcp.syn_flood","syn_rate"): capability("syn","tcp","SYN without ACK; counts packets, not unique connections"),
    ("tcp.syn_flood","source_rate"): capability("syn","tcp","SYN per source",scopes=("src",)),
    ("tcp.syn_ack_flood","pps"): capability("syn_ack","tcp","SYN+ACK packets"),
    ("tcp.ack_flood","pps"): capability("ack","tcp","ACK-class packets, may include legitimate traffic"),
    ("udp.flood","pps"): capability("udp_all","udp","UDP packet rate"),
    ("udp.flood","bps"): capability("udp_all","udp","UDP IPv4 byte bandwidth",unit="kbps"),
    ("udp.flood","source_rate"): capability("udp_all","udp","UDP per source",scopes=("src",)),
    ("ip.fragment_flood","pps"): capability("ip_frag","any","IPv4 fragments; address-only object"),
    ("ip.fragment_flood","fragment_drop"): capability("ip_frag","any","All IPv4 fragments, including legitimate fragments",unit=None,scopes=()),
    ("udp.fragment_flood","pps"): capability("udp_frag","any","UDP fragments; address-only object"),
    ("udp.fragment_flood","fragment_drop"): capability("udp_frag","any","All UDP fragments",unit=None,scopes=()),
    ("icmp.flood","pps"): capability("icmp","any","IPv4 ICMP packets"),
    ("icmp.flood","bps"): capability("icmp","any","IPv4 ICMP IPv4 byte bandwidth",unit="kbps"),
    ("dns.query_flood","dns_qps"): capability("dns_query","udp","UDP DNS query packet rate; not reassembled QPS"),
    ("dns.query_flood","source_rate"): capability("dns_query","udp","UDP DNS query packets per source",scopes=("src",)),
    ("dns.response_flood","pps"): capability("dns_reply","udp","UDP DNS response packets; no request correlation"),
    ("dns.tcp_flood","dns_qps"): capability("dns_tcp_query","tcp","TCP DNS query prefix packets; no stream reassembly"),
    ("dns.malformed","malformed_drop"): capability("dns_malformed","any","Bounded UDP DNS question structural validation",unit=None,scopes=()),
    ("tcp.flag_anomaly","malformed_drop"): capability("tcp_malformed","any","TCP structural and flag checks",unit=None,scopes=()),
    ("tls.handshake_flood","tls_rate"): capability("tls_client_hello","tcp","TLS ClientHello start packet rate; no stream reassembly"),
}
# Independent, bounded shared session quotas, not a SYN proxy.
def quota(command,unit,note):
    return dict(selector="tcp",transport="tcp",note=note,unit=unit,command=command,
                scopes=["object","dst","src"],detector="session_state")

_PPS.update({
    ("tcp.ack_flood","ack_only_rate"): capability("tcp_ack_only","tcp","ACK only, zero payload; legitimate ACKs also count"),
    ("tcp.syn_flood","tcp_half_open"): quota("tcp_half_open","connections","Pending handshakes; requires observation of both directions"),
    ("tcp.connection_flood","tcp_new"): quota("tcp_new","cps","Unique admission attempts per second; retransmits of tracked SYNs do not count"),
    ("tcp.connection_flood","tcp_concurrent"): quota("tcp_concurrent","connections","All tracked connections, including pending and closing"),
    ("tcp.slow_connection","tcp_concurrent"): quota("tcp_concurrent","connections","Bounds tracked connections; does not identify slow HTTP requests"),
})
for attack,selector,note in (
    ("syn_ack","syn_ack","SYN+ACK packets"),("rst","tcp_rst","RST or RST+ACK"),
    ("fin","tcp_fin","FIN or FIN+ACK"),("psh_ack","tcp_psh_ack","PSH+ACK packets, including legitimate data")):
    _PPS[("tcp."+attack+"_flood","pps")]=capability(selector,"tcp",note)
    _PPS[("tcp."+attack+"_flood","source_rate")]=capability(selector,"tcp",note+" per source",scopes=("src",))
def advanced(command,unit,note):
    return dict(selector="tcp",transport="tcp",note=note,unit=unit,command=command,
                scopes=["object"] if unit else [],detector="session_state")
for method in ("source_auth","syn_cookie","syn_proxy"):
    _PPS[("tcp.syn_flood",method)]=advanced("tcp_proxy",None,
        "同一 SYN Cookie + Proxy 机制，三选一；仅直路 enforce、双向、IPv4 /32 单端口，无 VLAN/分片；重启生效。")
for attack in ("ack_flood","syn_ack_flood","rst_flood","fin_flood","psh_ack_flood","retransmission_anomaly"):
    _PPS[("tcp."+attack,"session_check")]=advanced("tcp_session_check",None,
        "严格状态检查；不等于完整 TCP 窗口/重组校验。同一对象只需配置一次。")
_PPS[("tcp.slow_connection","client_progress_timeout")]=advanced("tcp_slow","seconds",
    "已建立入向会话客户端无有效数据进展时长；收到后续报文时判定，可能影响正常长连接。")
_PPS[("tcp.retransmission_anomaly","retransmit_limit")]=advanced("tcp_retransmit","pps",
    "每连接每秒已识别重传次数；仅握手重传和重复相同客户端数据段，不是完整 TCP 重组。")
# P5.1: directional header features and conservative stateless checks.
_PPS[("ip.fragment_anomaly","malformed_drop")]=capability(
    "ip_frag_invalid","any","IPv4 分片非末片长度未对齐、空分片或重组长度越界；不检测重叠。",unit=None,scopes=())
for attack,selector,note in (
    ("echo_request_flood","icmp_echo_request","ICMP Echo Request（Type 8、Code 0）"),
    ("echo_reply_flood","icmp_echo_reply","ICMP Echo Reply（Type 0、Code 0）")):
    for method,unit in (("pps","pps"),("bps","kbps")):
        _PPS[("icmp."+attack,method)]=capability(selector,"any",note+"；正常 Echo 报文也会计数。",unit=unit)
for service,port in (("ntp",123),("ssdp",1900),("cldap",389),("memcached",11211),("snmp",161)):
    _PPS[("udp."+service+"_reflection","pps")]=capability(
        "udp_"+service+"_src","udp",f"UDP 源端口 {port} 特征报文限速；不是应用协议验证或请求应答关联，正常响应也会计数。")
# P5.2a: bounded, shared request/response evidence, then explicit limit.
_PPS[("udp.reflection","response_correlation")]={
    **capability("udp_unmatched_response","udp",
        "仅双向可见的 IPv4 UDP：DNS（含事务 ID）、NTP、CLDAP、Memcached、SNMP。"
        "15 秒关联窗口，启动预热和状态不足保守放行；不覆盖 SSDP 多播或 QUIC。"
        "启停需重启数据面，先观察再执行；未关联并不证明反射攻击。"),
    "detector":"response_correlation",
}
CAPABILITIES = MappingProxyType(_PPS)
DETECTORS = MappingProxyType({
    "fixed_threshold": "固定阈值（报文特征/令牌桶）",
    "protocol_validation": "协议结构检查",
    "dynamic_baseline": "动态基线（告警，非阻断）",
    "session_state": "会话状态/连接准入（双向可见）",
    "response_correlation": "请求响应关联（双向可见）",
    "application_state": "应用层状态与资源预算（规划）",
})

def catalog():
    result=[]
    for attack, methods in ATTACKS.items():
        rows=[]
        for method in methods:
            spec=CAPABILITIES.get((attack,method))
            rows.append(dict(id=method,name=METHODS[method],status="available" if spec else "planned",
                             **({**spec,"scopes":list(spec["scopes"])} if spec else {})))
        count=sum(x["status"]=="available" for x in rows)
        result.append(dict(id=attack,status="available" if count==len(rows) else "partial" if count else "planned",
                           methods=rows,detectors=sorted({x["detector"] for x in rows if x["status"]=="available"})))
    return result
