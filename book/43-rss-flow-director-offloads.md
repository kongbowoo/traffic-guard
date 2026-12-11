# 第 43 章：RSS、Flow Director 与网卡硬件卸载

硬件卸载可减少 CPU 逐包处理，但能力高度依赖 NIC、PMD、固件、驱动和 DPDK 版本。必须先探测能力，再选择硬件路径，并保留可验证的软件回退。

## 43.1 数据路径

~~~mermaid
flowchart TD
 P["Port capability query"] --> C{"Feature supported?"}
 C -->|Yes| H["Configure RSS / flow steering / offload"]
 C -->|No| S["Software classification fallback"]
 H --> V["Validate rule and queue distribution"]
 S --> V
 V --> M["Measure throughput / loss / CPU"]
 M --> R["Record NIC / PMD / firmware / DPDK"]
~~~

## 43.2 RSS

RSS 对选定报文头字段计算 hash，并通过 indirection table 将流映射到 RX queue。检查支持的 hash 类型、key 长度、reta 大小、对称 RSS 能力和设备队列上限。RSS 主要实现分流，不等于完整应用层分类；相同流通常保持队列亲和。

## 43.3 Flow Director 与 rte_flow

Flow Director 是部分网卡提供的流量分类/队列导向能力；rte_flow 是 DPDK 的通用流规则接口抽象。具体 pattern、action、优先级、计数器、RSS queue action、drop action 和硬件 offload 支持均需查询目标设备能力。不能因为 API 存在就假设规则一定在硬件执行。

规则创建应检查返回值与实际 offload 标志；必要时读取规则查询/计数器，并用抓包和队列计数验证命中。硬件规则表容量有限，需有规则配额和失败回退策略。

## 43.4 Offload 与软件回退

常见卸载包括 checksum、VLAN strip/insert、TSO/LRO（具体适用性取决于设备和应用）、RSS、流分类。卸载会改变 mbuf metadata 或线上报文表现，解析器必须知道哪些字段由硬件处理。安全设备应谨慎启用可能改变报文边界/可见性的聚合功能。

## 43.5 实验

先查询 ethdev device info、RX/TX offload capabilities、RSS types、queue limits 和 rte_flow validate 结果；再逐项启用功能。对比硬件分类与软件分类的吞吐、CPU、丢包、规则容量、队列分布和失败回退。记录 NIC、firmware、PMD、DPDK 版本与配置。

## 本章练习

1. RSS 与 Flow Director 的职责有什么不同？
2. rte_flow 创建成功是否必然表示硬件 offload 成功？
3. 如何验证流规则实际命中指定 RX queue？
4. VLAN strip/checksum offload 会如何影响 parser？
5. 硬件规则表耗尽时如何安全回退到软件分类？
