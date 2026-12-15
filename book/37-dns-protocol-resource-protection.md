# 第 37 章：DNS 协议安全与解析资源保护

DNS 防护不只是识别恶意域名，还要控制协议解析、缓存、传输和状态资源。设备需要分别处理 UDP、TCP、EDNS(0)、截断响应和 TCP fallback 等行为。

## 37.1 DNS 处理路径

![图 37-1 DNS 消息边界与解析预算](figures/ch37/fig-37-01.zh-CN.svg)

*图 37-1 DNS 消息边界与解析预算（教学示意）*

## 37.2 安全解析边界

DNS header 中的 QDCOUNT/ANCOUNT/NSCOUNT/ARCOUNT 是输入字段，不能直接作为无界循环次数。每个 name compression pointer、label、resource record 和 option 都必须检查边界，并设置最大解析步骤/指针跳转预算，防止压缩指针循环或畸形消息造成 CPU 消耗。

UDP length、TCP length prefix 与 DNS message length 必须分别验证。TCP DNS 使用两字节长度前缀；TCP segment 可能切分一个 DNS message，完整流解析需要有界缓存和重组策略，不能把单个 TCP packet 当作完整 DNS message。

## 37.3 EDNS(0) 与截断

EDNS(0) 通过 OPT pseudo-RR 扩展 DNS 能力，包含 UDP payload size 和选项。不能假定客户端声明的 UDP payload size 就等于路径 MTU或服务端一定会返回该大小。限制 option 总长度、option 数量和单项长度。

TC（Truncated）标志提示响应被截断，客户端可能转用 TCP。若设备只看 UDP/请求方向流量，无法完整观察响应截断和后续 TCP fallback；需要明确数据面可见性。

## 37.4 资源保护

分别限制每客户端/来源查询速率、每 zone 速率、全局 QPS、TCP 并发连接、每连接未完成消息、解析缓存和重组内存。缓存应考虑 TTL、负缓存和容量淘汰；攻击者可通过随机 QNAME 增加缓存 churn，不能无限缓存 NXDOMAIN。

## 37.5 实验

构造 UDP DNS、TCP DNS 分段、EDNS options、TC response、压缩指针合法/循环/越界、超大 count 和截断报文。验证解析步数、内存、超时、QPS 和 TCP 状态上限。

## 本章练习

1. 为什么 DNS count 字段不能直接作为无界循环次数？
2. DNS over TCP 为什么需要处理长度前缀和 TCP stream framing？
3. EDNS UDP payload size 为什么不等于路径 MTU？
4. 请求方向-only 设备对 TC 与 TCP fallback 的可见性有什么限制？
5. 如何防止随机 QNAME 导致缓存 churn？

## 第二轮深度审校补充

DNS name compression pointer 是相对 DNS message 起点的偏移，不是当前 cursor 的相对偏移。解析时应限制 pointer 跳转次数并检测循环；TCP DNS 的两字节长度前缀与 DNS message 分开验证。多条 DNS message 可在 TCP stream 中连续出现，需有界缓存处理半包和粘包。

审校状态：已补充协议可见性与验证边界；尚未执行目标设备/服务端实验。
