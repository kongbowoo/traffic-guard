# 第 12 章：从单核到多核——设计可扩展的数据面

本章先设计并发模型，再讨论 API。不要先增加线程，再用全局锁补救。

## 12.1 单 worker 模型

TrafficGuard 为每条 RX 队列分配一个 worker。单队列镜像独占详细分析表，多队列和直路由主核请求各 worker 复制本地计数，再汇总数值。

## 12.2 多 worker 目标结构

![图 12-1 Worker 私有状态与快照](figures/ch12/fig-12-01.zh-CN.svg)

*图 12-1 Worker 私有状态与快照（教学示意）*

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

当前已实现队列独占、NUMA 调度与数值快照。扩展到多队列详细分析时，还需解决分片流表、跨核 Top-N 合并和表项生命周期问题。

## 练习

1. 画出每个 worker 独占 queue 和 collector 的所有权图。
2. 解释为什么每包更新一个全局 counter 可能产生 cache line 竞争。
3. 设计一个包含 worker_id、packet_count、byte_count、drop_count 的聚合结构。
4. 制定从 1 worker 到 2 worker 的基准测试计划。

## 工程深入与验证

多核设计先定义状态所有权，再定义消息边界。聚合线程直接读取普通非原子计数器可能产生 C 数据竞争；应使用同步发布的值快照或适当的原子计数器。独立原子字段不保证整个快照一致。实验以固定流量分布比较单核和双核，记录每核 PPS、队列偏斜和快照延迟。

验证状态：实验方案待执行；未进行真实 DPDK 环境验证。
