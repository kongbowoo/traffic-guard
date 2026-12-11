# 第 11 章：从 mbuf 中安全解析 Ethernet / IPv4 / UDP

本章目标：理解如何在数据面中按边界逐层解析报文。重点是内存安全，不追求一次写出完整协议栈。

## 11.1 分层解析原则

~~~mermaid
flowchart TD
  A["mbuf packet"] --> B{"Ethernet header available?"}
  B -- No --> X["Reject / count malformed"]
  B -- Yes --> C{"EtherType IPv4?"}
  C -- No --> Y["Unsupported protocol"]
  C -- Yes --> D{"IPv4 base header available?"}
  D -- No --> X
  D -- Yes --> E["Validate version, IHL, total length"]
  E --> F{"UDP and not non-initial fragment?"}
  F -- No --> Y
  F -- Yes --> G["Validate UDP header and length"]
  G --> H["Expose bounded payload span"]
~~~

## 11.2 不要直接强转后盲目读取

危险写法：

~~~c
struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(eth + 1);
/* Unsafe unless packet length, alignment, and layout were validated. */
uint16_t total_len = rte_be_to_cpu_16(ip->total_length);
~~~

这段代码没有验证 Ethernet header 是否完整，也没有验证 IP header 的长度、IHL 和 packet 边界。输入报文不可信时，可能越界读取。

## 11.3 推荐的解析步骤

1. 取得 mbuf packet 总长度。
2. 用 rte_pktmbuf_read() 读取固定长度 Ethernet header；检查返回值。
3. 检查 EtherType。
4. 读取 IPv4 基础头，验证 version、IHL 至少为 5。
5. 验证 IP total length 不小于 IP header length，且不超过 Ethernet payload 可用长度。
6. 检查分片字段；非首片没有可直接解析的 UDP/TCP 头。
7. 读取 UDP header，检查 UDP length 至少为 UDP header 长度且不超过 IP payload 长度。
8. 仅将通过验证的 payload 范围交给上层解析器。

## 11.4 rte_pktmbuf_read 的意义

rte_pktmbuf_read() 可以从 mbuf packet 指定偏移读取指定长度的数据。如果所需数据位于单个 segment，返回指向 packet 数据的指针；否则可复制到调用者提供的 buffer。必须检查返回值，且不要把临时 buffer 的指针保存到函数生命周期之外。

## 11.5 与本项目的关系

本项目已有 packet parser 和 packet_parse_mbuf() 入口。学习时对照其实现，检查每一层长度验证是否覆盖 malformed packet、IPv4 options、fragment 和链式 mbuf。不要在未经回归测试的情况下替换现有解析器。

## 练习

1. 构造少于 Ethernet header 长度的输入，确认解析失败且不崩溃。
2. 构造 IPv4 IHL 小于 5 的报文，确认拒绝。
3. 构造 total length 超过捕获长度的报文，确认拒绝。
4. 构造非首片 IPv4 fragment，确认解析器不把 payload 误判为 UDP header。
5. 使用 AddressSanitizer 在离线 parser 测试中检查越界访问。
