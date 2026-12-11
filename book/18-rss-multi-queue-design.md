# 第 18 章：RSS、多 RX Queue 与多 Worker 负载均衡

本章目标：理解 RSS 如何把流量分配到多个 RX queue，以及如何从当前单队列实现演进到可扩展多核数据面。

## 18.1 RSS 的工作方式

RSS 通常根据报文头字段计算 hash，再通过 indirection table 将流映射到 RX queue。对于支持的协议和配置，相同流通常会稳定落到同一队列，从而保持 flow affinity。实际 hash 字段、算法、key 和队列映射由 NIC、PMD 和配置共同决定。

~~~mermaid
flowchart LR
  IN["Ingress packets"] --> H["NIC RSS hash"]
  H --> I["RSS indirection table"]
  I --> Q0["RX queue 0"]
  I --> Q1["RX queue 1"]
  I --> Q2["RX queue 2"]
  Q0 --> W0["Worker 0"]
  Q1 --> W1["Worker 1"]
  Q2 --> W2["Worker 2"]
  W0 --> A["Aggregator"]
  W1 --> A
  W2 --> A
~~~

## 18.2 配置前必须确认

1. rte_eth_dev_info_get() 返回的 max_rx_queues 和 RSS capability。
2. PMD 支持的 flow_type_rss_offloads，不能假定所有 NIC 支持相同 hash fields。
3. 目标 RSS hash flags 是否被设备支持。
4. 队列数、worker lcore 数量和 NUMA 节点布局是否匹配。
5. 是否需要读取 RSS hash metadata，以便排查流分布和 affinity。

## 18.3 Ethdev 配置概念

常见配置路径是：
- 在 rte_eth_conf.rx_adv_conf.rss_conf 中设置 RSS hash fields / key；
- 配置多个 RX queue；
- 对每个 queue 调用 rte_eth_rx_queue_setup()；
- 启动 port；
- 每个 worker 独占一个 queue，持续执行 rte_eth_rx_burst()。

字段、默认值和可用 API 会随 DPDK 版本及 PMD 变化。先检查设备能力和本机头文件，不要照抄其他网卡的 RSS flags。

## 18.4 当前 Traffic Analyzer 的边界

当前项目 DPDK adapter 配置 RSS IPv4 hash field，但实际运行仍限制为单 RX queue / 单 worker。启用 RSS hash 不等于多队列已经工作；要让多个队列被消费，应用还必须完成队列 setup、worker launch、worker-local collector、flow affinity、统计聚合和安全 shutdown。

## 18.5 推荐演进步骤

1. **能力探测**：启动时输出 port、PMD、最大队列数、RSS capability、NUMA node。
2. **静态队列映射**：配置 2 个 RX queue，绑定 2 个 worker；先用固定映射。
3. **Worker-local state**：每个 worker 使用独立 flow/IP/fingerprint 状态，避免逐包共享锁。
4. **聚合器**：低频汇总 worker counters，导出值拷贝 snapshot。
5. **流亲和验证**：相同五元组重复发送，确认不会在 worker 间来回迁移。
6. **负载均衡验证**：使用多源、多目的流，记录每队列 packet count 和偏斜程度。
7. **过载与退出**：验证队列满、worker 异常、信号退出和资源回收。

## 18.6 验收指标

- 每个 RX queue 的 packet/byte/error/missed 计数；
- 每个 worker 的 CPU 利用率与处理量；
- RSS hash distribution 和 queue skew；
- 同一流的 worker affinity；
- mbuf pool 可用量；
- 吞吐、丢包率、P50/P99 延迟；
- 单队列与多队列在相同硬件、流量模型和运行时长下的对比。

不要只用单一大流证明 RSS 扩展性：单流通常只命中一个 RSS bucket/queue。应使用足够多的不同五元组生成多流负载。

## 练习

1. 解释为什么开启 RSS 不代表应用已经多核处理。
2. 设计 4 个 RX queue 与 4 个 worker 的队列映射表。
3. 设计验证 RSS flow affinity 的测试流量。
4. 为当前 Traffic Analyzer 列出启用多队列前必须修改的模块。
