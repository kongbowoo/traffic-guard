# 第 12 章：从单核到多核——设计可扩展的数据面

本章先设计并发模型，再讨论 API。不要先增加线程，再用全局锁补救。

## 12.1 单 worker 模型

当前 Traffic Analyzer 的 DPDK 路径是单 RX queue、单 packet worker。该 worker 轮询 queue 0，解析报文并更新一个 stats collector。collector 的 flow/IP/fingerprint 表按单写者模型设计。

## 12.2 多 worker 目标结构

~~~mermaid
flowchart TB
  NIC["NIC"] --> RSS["RSS"]
  RSS --> Q0["RXQ 0"]
  RSS --> Q1["RXQ 1"]
  Q0 --> W0["Worker 0"]
  Q1 --> W1["Worker 1"]
  W0 --> L0["Local flow/IP tables + counters"]
  W1 --> L1["Local flow/IP tables + counters"]
  L0 --> A["Aggregator"]
  L1 --> A
  A --> S["Value-based immutable snapshot"]
  S --> R["Renderer / exporter"]
~~~

## 12.3 设计原则

- **Queue ownership**：每条 RX queue 由一个 worker 独占轮询。
- **Flow affinity**：RSS 或软件分发保证同一流尽可能由同一 worker 处理。
- **Worker-local state**：每个 worker 更新自己的统计表，避免逐包全局锁。
- **Aggregation**：聚合线程周期性读取 worker 统计，生成值拷贝快照。
- **NUMA locality**：队列、worker、mempool 和状态表尽量位于 NIC 所在 NUMA node。
- **Bounded resources**：流表容量、软件队列和 mbuf pool 必须有上限及过载策略。

## 12.4 快照与生命周期

当前项目 snapshot 中包含指向分析表项的借用指针。若 renderer 与 worker 并发访问，必须定义同步和生命周期。更稳妥的演进方向是 worker 在安全同步点生成值快照，由 aggregator 合并，再交给展示层；不要把 worker 内部表项指针直接跨线程传递。

## 12.5 性能验证方法

从单 worker baseline 开始，逐步增加 queue/worker 数量。每次只改变一个变量，记录：

- Mpps 和总吞吐；
- RX missed、RX errors 和应用丢包；
- 每核 CPU 利用率；
- 每 worker 包数分布；
- flow table 命中/冲突/淘汰；
- mbuf pool 可用量；
- 平均与 P99 处理延迟。

如果增加 worker 后吞吐不升反降，检查 RSS 分布、NUMA 远端访问、共享 cache line、锁竞争和聚合开销。

## 12.6 本项目实施前置条件

当前应用明确拒绝 queue 数量大于 1。正式开放多队列前，必须完成 worker-local collector、RSS/队列映射、聚合器、值快照、资源回收和多线程测试。仅修改命令行校验是不正确的实现。

## 练习

1. 画出每个 worker 独占 queue 和 collector 的所有权图。
2. 解释为什么每包更新一个全局 counter 可能产生 cache line 竞争。
3. 设计一个包含 worker_id、packet_count、byte_count、drop_count 的聚合结构。
4. 制定从 1 worker 到 2 worker 的基准测试计划。
