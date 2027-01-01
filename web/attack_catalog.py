"""P3 initial catalog. Metadata only; does not enable packet enforcement."""
from types import MappingProxyType

METHODS = MappingProxyType({
    "acl": "IP 黑白名单",
    "pps": "报文速率限制",
    "bps": "带宽限制",
    "source_rate": "源 IP 限速",
    "tcp_new": "TCP 新建连接限制",
    "tcp_concurrent": "TCP 并发连接限制",
    "malformed_drop": "异常协议报文丢弃",
    "fragment_drop": "分片丢弃",
    "syn_rate": "SYN 专项限速",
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
# All mappings are design targets, not assertions of runtime support.
ATTACKS = MappingProxyType({
    "tcp.syn_flood": ("syn_rate", "source_rate", "syn_cookie", "syn_proxy"),
    "tcp.ack_flood": ("session_check", "pps"),
    "tcp.connection_flood": ("tcp_new", "tcp_concurrent"),
    "udp.flood": ("pps", "bps", "source_rate"),
    "udp.reflection": ("response_correlation", "pps"),
    "ip.fragment_flood": ("fragment_drop", "pps"),
    "icmp.flood": ("pps", "bps"),
    "dns.query_flood": ("dns_qps", "source_rate"),
    "dns.random_subdomain": ("fqdn_allowlist", "ngram"),
    "dns.malformed": ("malformed_drop",),
    "tls.handshake_flood": ("tls_rate",),
    "quic.session_flood": ("quic_cid", "pps"),
    "api.resource_exhaustion": ("request_budget",),
    "agent.mcp_loop": ("mcp_loop",),
})

def catalog():
    """Return fresh JSON-compatible design metadata, never executable rules."""
    return [
        {"id": attack, "status": "planned",
         "methods": [{"id": method, "name": METHODS[method]}
                     for method in methods]}
        for attack, methods in ATTACKS.items()
    ]
