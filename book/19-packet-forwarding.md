# 第 19 章：DPDK 高性能报文转发

本章目标：理解最小 L2 forwarding 数据路径、RX/TX mbuf 所有权转换、转发失败处理与性能边界。重点是明确每个 mbuf 在每个分支中的唯一所有者。

## 19.1 转发数据路径

~~~mermaid
flowchart LR
  NIC1["Ingress NIC / RX queue"] --> RX["rte_eth_rx_burst"]
  RX --> BATCH["Validate / classify batch"]
  BATCH --> TX["rte_eth_tx_burst"]
  TX --> NIC2["Egress NIC / TX queue"]
  TX --> FREE["Free unsent mbufs"]
~~~

最小转发路径通常是 RX burst → 必要的报文检查/修改 → TX burst。若使用同一 port 做 loopback，必须确认硬件/驱动支持并配置外部或内部回环；不能把 TX 成功误认为报文一定从物理链路返回。

## 19.2 mbuf 所有权规则

- RX burst 返回的 mbuf 归调用者所有。
- 传入 TX burst 后，只有被设备接受发送的前 sent 个 mbuf 所有权转移给 PMD。
- sent 之后未发送的 mbuf 仍由应用负责：可重试，也可释放。
- 已交给 TX 的 mbuf 不得再次读取、修改或释放。
- 每个错误分支都必须保证 mbuf 恰好释放一次，或明确转交给另一个 owner。

~~~c
uint16_t sent = rte_eth_tx_burst(port_id, tx_queue,
                                 pkts, received);
for (uint16_t i = sent; i < received; i++) {
    rte_pktmbuf_free(pkts[i]); /* unsent: application still owns it */
}
~~~

## 19.3 转发前的必要检查

1. 校验 port、queue、设备状态和链路状态。
2. 确认 egress MTU、最大帧长和 offload 能力。
3. 处理目标 MAC、VLAN、TTL / hop limit、checksum 等 L2/L3 转发要求；纯 L2 bridge 与 L3 router 的行为不同。
4. 明确是否支持 multi-segment mbuf。
5. 统计 RX、TX、TX retry/drop、错误和 pool exhaustion。
6. 处理 shutdown：停止接收新包，排空或释放待发送队列，再停止设备。

## 19.4 Burst 与队列策略

- 使用固定大小数组批量收发，避免每包分配临时对象。
- 每个 TX queue 尽量由单一 worker 管理；如需多生产者，核实 PMD 和设备的并发约束。
- 可使用软件环形队列把 RX 与 TX worker 解耦，但会增加缓存访问和排队时延。
- 不能无限重试 TX；应设置 retry budget，避免拥塞时阻塞 RX。

## 19.5 项目实践边界

Traffic Analyzer 是分析器而非透明转发器。将它改造成 inline forwarder 还需要明确转发拓扑、双端口/单端口模式、MAC 学习或路由规则、报文修改、TX 队列、拥塞策略与故障旁路。本章只建立数据面基础，不宣称当前项目已经实现转发功能。

## 19.6 实验设计

在专用测试机上使用两张测试 NIC 或经过验证的回环拓扑：
- 固定帧长与流数，分别测试 L2 unchanged forwarding 和带 MAC rewrite 的 forwarding；
- 逐步提高 offered load，记录 RX/TX Mpps、丢包、TX unsent、CPU、P99 latency；
- 检查报文内容、方向和 checksum；
- 进行长时间稳定性测试，监控 mbuf pool 和队列积压。

安全边界：不要把远程 ECS 唯一管理网卡改绑 DPDK 驱动；不要在生产接口上做回环或转发实验。

## 练习

1. TX burst 返回值小于 RX burst 数量时，剩余 mbuf 的所有权属于谁？
2. 为什么无限 TX retry 会导致 RX queue 丢包？
3. 设计一个可观测的 RX → TX 计数器集合。
4. 区分 L2 bridge 与 L3 forwarding 所需的报文修改。
