# 第 3 章：Hugepages、mempool 与 mbuf

## 3.1 三个不同概念

- **Hugepages**：大页内存机制，DPDK 可用它支持高效、可预测的内存分配和设备 DMA 映射。
- **mempool**：预先管理固定大小对象的对象池，减少数据面频繁动态分配的开销。
- **mbuf**：描述报文数据缓冲区和元数据的对象。

三者有关联，但不是同一概念。

## 3.2 rte_mbuf 常见字段

字段和布局可能随 DPDK 版本变化，应以目标版本 rte_mbuf.h 为准。

| 字段 | 含义 |
|---|---|
| buf_addr | 数据缓冲区地址 |
| buf_len | 缓冲区总长度 |
| data_off | 当前数据起始偏移 |
| data_len | 当前 segment 的有效数据长度 |
| pkt_len | 整个 packet 的长度 |
| nb_segs | packet 包含的 segment 数 |
| next | 链式 mbuf 的下一个 segment |
| ol_flags | 硬件卸载相关标志 |

## 3.3 Headroom、data 与 tailroom

~~~text
+----------------------+-----------------------------------+
| headroom             | data room                         |
| prepend 可用空间     | 当前报文数据 + 可用 tailroom      |
+----------------------+-----------------------------------+
                       ^
                       data_off
~~~

报文数据通常从 buf_addr + data_off 开始，不一定位于 mbuf 对象起始位置。可用 rte_pktmbuf_headroom()、rte_pktmbuf_tailroom() 等辅助接口查询空间。

## 3.4 单段与多段报文

一个 packet 可能由一个 mbuf segment 表示，也可能由多个 segment 链接组成。data_len 是当前 segment 长度，pkt_len 是整个 packet 长度。因此，不能假设一次 rte_pktmbuf_mtod() 就能访问完整 packet。跨 segment 读取应使用 rte_pktmbuf_read() 或显式遍历 segment。

本项目的 DPDK 解析路径使用 rte_pktmbuf_read()，避免将链式 mbuf 错当连续内存。

## 3.5 mbuf 所有权和生命周期

典型 RX 生命周期：

1. PMD 从 RX queue 收到报文并返回 mbuf。
2. 应用读取、解析和处理报文。
3. 应用完成处理后释放 mbuf，或将所有权转交给明确负责释放的组件。
4. mbuf 回到 mempool 供后续复用。

一个 mbuf 不能被两个组件都认为由自己释放；也不能释放后继续访问。若异步排队处理，必须定义所有权转移和引用计数规则。

本项目 worker 在处理每个报文后调用 dpdk_pkt_free()。解析器不能在 mbuf 释放后继续引用其数据区，长期保存所需字段时应复制到独立对象。

## 3.6 Mempool 容量估算

需考虑 RX/TX descriptor 持有量、正在处理的 burst、软件队列暂存量、每 lcore cache、驱动保留量以及峰值余量。不能只用“队列长度 × 队列数量”作为最终值，应结合驱动要求和压测观测。

## 3.7 项目配置

include/dpdk_adapter.h 中定义了 DPDK_MBUF_CACHE_SIZE、DPDK_NUM_MBUFS、DPDK_MBUF_SIZE、DPDK_BURST_SIZE 等初始参数。这些不是所有网卡、队列数和流量模型下的通用最佳值。

## 本章练习

1. 画出 mbuf、headroom、data 和 tailroom 的关系。
2. 解释 data_len 与 pkt_len 的区别。
3. 为什么链式 mbuf 不能总是通过一个 data pointer 访问完整报文？
4. 在代码中找出 RX mbuf 的来源和最终释放位置。
