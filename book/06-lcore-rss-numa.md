# 第 6 章：lcore、RSS 与 NUMA

## 6.1 lcore 与 CPU

DPDK lcore 是 EAL 管理的逻辑执行核心概念，通常映射到 Linux CPU。主 lcore 执行初始化和主线程逻辑，worker lcore 运行数据面任务。lcore ID 不应简单等同于物理 CPU 编号；应结合 CPU topology、SMT 和 EAL mapping 检查。

~~~bash
lscpu -e
lscpu | grep -i numa
~~~

## 6.2 Queue 到 lcore 的映射

常见设计是一条 RX queue 由一个 worker lcore 独占轮询，减少同一队列上的竞争。

![图 6-1 RSS 队列与本地状态](figures/ch06/fig-06-01.zh-CN.svg)

*图 6-1 RSS 队列与本地状态（教学示意）*


这是未来多队列设计示意，并非当前 Traffic Analyzer 的运行结构。

## 6.3 RSS 与流亲和

RSS（Receive Side Scaling）通常根据报文头字段计算 hash，再通过 indirection table 将报文分配到 RX queue。常见输入包括 IP 地址和 TCP/UDP 端口，具体能力由网卡和 PMD 决定。

RSS 可帮助同一流稳定落到同一队列，减少跨 worker 状态竞争，但不保证负载绝对均匀。需要关注 hash fields、key、indirection table、隧道内层报文和热点流。

## 6.4 NUMA 本地性

多 socket 系统中，NIC、CPU 和内存可能位于不同 NUMA node。远端内存访问会增加延迟和互连流量。应先检查拓扑，再尽量让 NIC、worker CPU、mbuf mempool 和 worker 状态位于同一 NUMA node。

## 6.5 当前项目到多队列的差距

当前 main.c 只运行一个 packet processor，并拒绝 queues 不等于 1。stats collector 的 Flow/IP/Fingerprint 表遵循单写者模型，snapshot 含借用指针。

安全演进至少需要：

1. 每个 worker 独占 RX queue；
2. worker-local collector 和状态表；
3. RSS 或明确的流亲和策略；
4. 周期性聚合计数与指标；
5. 不含悬空借用指针的值快照；
6. 有界内存、流过期回收和过载控制；
7. 明确 worker 退出、端口关闭和 mbuf 回收顺序。

不要仅仅把 queue 数改成 4，也不要用逐包全局锁掩盖数据所有权问题。

## 本章练习

1. 画出 2 个 RX queue、2 个 worker、2 个 local collector 的结构。
2. 解释 RSS 为什么能降低共享 flow table 的竞争。
3. 说明 NUMA 远端访问的代价。
4. 对照 docs/architecture.md 列出开放多队列前的改造项。

## 工程深入与验证

RSS 不保证双向五元组落在同一队列，除非设备配置和哈希模式明确支持所需的对称性。对于双向流状态，可选择对称 RSS、软件重新分发或独立方向统计。队列负载偏斜应使用每队列 PPS、丢包和处理周期衡量，而不是仅看总吞吐。

实验：在隔离环境记录每队列报文数，比较单一流和多流分布。通过 lscpu -e 与设备 numa_node 核对 CPU 和 NIC 的位置；-1 表示设备 NUMA 信息未知，不应直接解释为节点 0。

验证状态：本节实验为待执行的教学方案，未声称完成真实网卡测试。
