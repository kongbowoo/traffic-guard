# 第 24 章：IPv6 数据面与安全解析

本章讨论如何让数据面安全地识别 IPv6 流量。重点不是把 IPv4 代码简单复制一份，而是理解 IPv6 固定头、扩展头链、分片语义以及解析资源上限。

## 24.1 IPv6 与 IPv4 的关键差异

IPv6 基本头固定为 40 字节，地址长度为 128 bit。与 IPv4 不同：
- 基本头没有 IHL 字段；
- 上层协议由 Next Header 字段及扩展头链共同决定；
- 路由器不对 IPv6 报文进行分片，分片由源端通过 Fragment 扩展头完成；
- 扩展头可能形成较长链，不能假设 TCP/UDP 紧跟基本头。

因此解析器必须把“报文边界验证”和“扩展头遍历策略”分开实现。

## 24.2 解析流程

~~~mermaid
flowchart TD
 E["Ethernet header"] --> T{"EtherType"}
 T -->|IPv4| V4["IPv4 parser"]
 T -->|IPv6| V6["Validate 40-byte IPv6 base header"]
 V6 --> P["Check payload length against captured bytes"]
 P --> N{"Next Header"}
 N -->|Hop-by-Hop / Routing / Destination| X["Validate extension length and advance"]
 X --> N
 N -->|Fragment| F["Validate fragment header and classify fragment"]
 N -->|TCP / UDP / ICMPv6| L4["Validate transport header"]
 N -->|Unsupported / malformed| U["Bounded reject or classify unsupported"]
~~~

每次读取前都要检查剩余字节数。扩展头长度由各自协议格式定义，不能对所有扩展头使用同一个长度公式。

## 24.3 必须处理的边界

- Ethernet frame 不足 14 字节；
- IPv6 基本头不足 40 字节；
- Payload Length 超出捕获范围；
- 扩展头声明长度超过剩余 payload；
- 扩展头数量过多或总遍历字节数超过预算；
- Fragment header 截断；
- 非首片没有传输层起始头；
- Payload Length 为 0 的 jumbogram 场景。

对于 jumbogram，必须正确处理 Hop-by-Hop Jumbo Payload option；若当前实现不支持，应显式标记 unsupported，不得将零长度误解释成普通空 payload 或继续越界读取。

## 24.4 分片处理

IPv6 Fragment Header 包含 fragment offset、M flag 和 identification。非首片不能按普通 TCP/UDP 报文解析端口。首片也可能因截断而没有完整传输层头。

建议策略：
1. 识别 Fragment Header；
2. 校验其固定长度；
3. 提取 offset、M flag 和 identification；
4. 非首片只记录 IP 层元数据，不尝试解析 L4；
5. 是否做重组由独立、有界的 fragment reassembly 模块负责；
6. 对重组队列设置总字节数、每源/目的状态上限和超时。

不要在通用 parser 中隐式执行无限状态的分片重组。

## 24.5 扩展头安全策略

扩展头链可能被滥用制造解析开销。应设置：
- 最大扩展头数量；
- 最大累计扩展头字节数；
- 最大解析步数；
- 明确的未知 Next Header 处理策略；
- 解析失败与策略拒绝分开的计数器。

这些上限属于产品策略，需要根据目标流量和合规要求配置，不应伪装成 IPv6 协议固定限制。

## 24.6 与当前仓库的关系

当前仓库的 `packet_parse_buffer()` 主要处理 Ethernet/IPv4，并未形成完整 IPv6 扩展头解析链。本章是后续实现的设计规范，不代表当前版本已支持 IPv6 流量分析。

建议新增独立的 IPv6 parser，输出统一的地址族、源/目的地址、L4 协议、端口有效性和 fragment 状态，再由上层 flow key 明确区分 IPv4 与 IPv6。不能把 128-bit IPv6 地址截断为 32-bit 后复用 IPv4 key。

## 24.7 测试矩阵

| 用例 | 预期结果 |
|---|---|
| 完整 IPv6/TCP | 解析地址和 TCP 端口 |
| 完整 IPv6/UDP | 解析地址和 UDP 端口 |
| 截断基本头 | 安全拒绝 |
| Payload Length 超出捕获范围 | 安全拒绝 |
| 合法 Hop-by-Hop 后接 TCP | 按预算解析 |
| 扩展头长度越界 | 安全拒绝 |
| 非首片 Fragment | 不解析 L4 端口 |
| 扩展头链超过策略上限 | 受控拒绝或标记 unsupported |
| 未支持的 jumbogram | 明确标记 unsupported |

## 本章练习

1. IPv6 为什么不能假设 TCP header 固定在 Ethernet header 后 40 字节？
2. IPv6 Fragment Header 的 offset 非零时，为什么不能解析 TCP/UDP 端口？
3. 为什么扩展头遍历必须设置数量和字节预算？
4. Payload Length 为 0 是否一定表示没有 payload？解释 jumbogram。
5. 设计一个同时支持 IPv4 和 IPv6、不会发生地址截断碰撞的 flow key。
