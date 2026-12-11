# 第 1 章：DPDK 是什么

## 1.1 传统 Linux 收包路径

传统网络应用通过 socket 收包。数据从网卡进入内核驱动和网络栈，经过 NAPI poll、协议处理和 socket 接收队列，应用再通过 recv()/recvfrom() 读取。该路径通用且成熟，但高包速率下，系统调用、上下文切换、协议栈处理和数据搬运可能产生明显开销。小包场景尤其容易受每秒 packet 数量（pps）限制，而不只是链路带宽限制。

DPDK（Data Plane Development Kit）提供用于快速用户态数据包处理的库和驱动框架。典型 DPDK 应用通过 Poll Mode Driver（PMD）主动轮询网卡队列，并以 burst 方式批量收发报文。

## 1.2 典型数据路径

~~~mermaid
flowchart LR
  NIC["NIC RX Queue"] --> PMD["PMD polling"]
  PMD --> MBUF["rte_mbuf"]
  MBUF --> APP["User-space application"]
  APP --> ANALYZE["Parse / classify / forward"]
  ANALYZE --> TX["TX burst"]
  TX --> NIC2["NIC TX Queue"]
~~~

- **PMD**：Poll Mode Driver，面向设备实现轮询收发的驱动。
- **RX/TX queue**：设备接收/发送报文的队列。
- **Burst I/O**：一次 API 调用处理一批报文，降低单包调用开销。
- **mbuf**：描述报文数据及元数据的核心对象。
- **EAL**：Environment Abstraction Layer，负责 lcore、内存、设备和启动环境初始化。

## 1.3 DPDK 不等于绝对零拷贝

PMD 通常将报文 DMA 到应用可访问的 mbuf 数据缓冲区，应用可以直接读取。但协议重组、报文修改、跨 NUMA 访问、跨设备转发等路径仍可能发生复制或数据搬运。准确地说，DPDK 提供减少内核路径开销和数据拷贝的机制，并不保证所有应用路径都是零拷贝。

## 1.4 优势与代价

| 方面 | 优势 | 代价 |
|---|---|---|
| 数据路径 | 用户态轮询，降低内核网络栈开销 | 应用承担更多网络处理责任 |
| 批量处理 | 提高每次调用处理的报文数 | 需要权衡吞吐和时延 |
| 内存 | mempool/mbuf 复用对象 | Hugepages、NUMA、池容量需规划 |
| 并行 | lcore 与 queue 映射清晰 | 流亲和、共享状态和聚合更复杂 |
| 设备 | PMD 直接管理支持的设备 | 可能需要专用驱动，影响普通网络使用 |

## 1.5 适用场景

高速流量采集、DDoS 清洗、流量分类与转发、虚拟交换和低延迟专用数据面。若应用瓶颈主要在磁盘、数据库或远端 API，DPDK 未必有收益；应先测量瓶颈。

## 1.6 与 Traffic Analyzer 的关系

项目将采集适配层与协议解析、分析和展示分开。DPDK 模式通过 src/dpdk_adapter.c 封装设备初始化和 burst 收发；libpcap 路径便于普通 Linux 环境开发与回归测试。当前只有一个 RX worker 处理 queue 0，统计表遵循单写者约束，因此它是学习基本数据路径的起点，而不是已完成的多队列框架。

## 本章小结

DPDK 的核心是用户态设备访问、轮询、批处理、可控内存和 CPU/队列亲和。理解这些设计的收益与代价，比记住 API 名称更重要。

## 自测题

1. 为什么 DPDK 常用轮询而不是逐包中断？
2. PMD、RX queue 和 mbuf 分别负责什么？
3. 为什么不能说所有 DPDK 路径都是零拷贝？
4. 低包速率且主要等待数据库的应用是否一定需要 DPDK？

答案见 [习题与参考答案](exercises.md)。
