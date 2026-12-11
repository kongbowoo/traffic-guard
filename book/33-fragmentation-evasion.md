# 第 33 章：IPv4/IPv6 分片、重组预算与解析规避

分片使一个逻辑 IP 数据报分散在多个网络包中。安全设备若只检查单包，可能看不到传输层头或完整应用负载；若无界重组，又可能被攻击者耗尽内存和 CPU。

## 33.1 分片处理路径

~~~mermaid
flowchart TD
 P["IP packet"] --> F{"Fragment?"}
 F -->|No| L4["Validate transport header"]
 F -->|Yes| C["Validate fragment metadata"]
 C --> N{"Initial fragment?"}
 N -->|No| S["No L4 port parsing"]
 N -->|Yes| H["Parse available L4 header cautiously"]
 H --> R["Optional bounded reassembly"]
 S --> R
 R --> B{"Within context/byte/time budget?"}
 B -->|No| X["Drop / expire / mark incomplete"]
 B -->|Yes| A["Reassemble and validate"]
~~~

## 33.2 IPv4 分片

IPv4 使用 Identification、Flags 和 Fragment Offset。非首片通常不包含传输层头起始部分，不能按固定偏移解析 TCP/UDP 端口。还要验证 fragment offset、总长度、MF 标志和重叠片段行为。

重叠分片的处理必须与目标终端/协议栈语义保持一致，或采取明确的保守策略；否则中间设备与终端可能对同一数据报重组出不同内容，形成规避窗口。

## 33.3 IPv6 Fragment Header

IPv6 分片由源节点生成，路由器不执行分片。Fragment Header 位于扩展头链中；非首片不能假设包含完整 L4 头。解析器需要区分 atomic fragment、首片和非首片，并结合第 24 章的扩展头预算。

## 33.4 重组资源预算

重组必须设置：
- 最大并发 context 数；
- 每 context 最大字节数与片段数；
- 全局内存上限；
- context idle timeout；
- 每轮过期/清理工作量；
- overlap、duplicate、out-of-order 的策略；
- incomplete context 的计数与证据。

使用单调时钟计算 timeout。不要为每个分片 context 创建不受控的独立定时器。内存压力时要有明确的 admission/eviction 策略。

## 33.5 检测与策略边界

如果产品不做重组，应明确标记 fragmented traffic，并采用协议/业务策略处理；不能声称完成了应用层检测。若做重组，应在重组后重新验证 IP 与 L4 长度、校验和语义和应用偏移，不能信任单片预先解析的元数据。

## 33.6 本章实验

离线构造 IPv4 首片/非首片、IPv6 Fragment、乱序、重复、缺失、重叠、超时、超容量和截断报文。比较 parser-only 与 bounded reassembly 的行为，记录 CPU、内存、检测可见性和误判。

## 本章练习

1. 为什么非首片无法可靠提取 TCP/UDP 端口？
2. 分片重叠为何可能形成中间设备规避？
3. 重组至少需要哪六类资源上限？
4. 不做重组的设备应如何表达检测能力边界？
5. 重组完成后为什么还要重新验证协议长度？
