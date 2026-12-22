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

![图 3-1 mbuf 数据缓冲区布局](figures/ch03/fig-03-01.zh-CN.svg)

*图 3-1 单段 mbuf 数据缓冲区布局（非比例图）。data room 包含 headroom、有效数据及 tailroom。*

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

## 3.8 容量计算：从描述符到对象池

以两个 RX 队列、两个 TX 队列为例，每队列 1024 个描述符，两个 worker 每个最多暂存 64 个对象，另有每 worker 256 个缓存对象及 2048 个软件队列对象。保守示例预算为 4096 + 128 + 512 + 2048 = 6784 个对象，再加 25% 余量得到 8480。可将容量向上取整到 16384 作为实验池容量候选，而不是通用推荐值。

这个估算假设每个描述符或暂存项最多对应一个 mbuf；多段报文、驱动补充批次、共享池和额外持有者需要重新计数。缓存项和在途对象应避免重复计算。实际对象内存还包括 mbuf 元数据、私有区、data room、对齐及池管理开销，不能只按报文长度乘对象数。

## 3.9 mbuf 操作的失败语义

| API | 成功 | 失败或注意事项 |
|---|---|---|
| rte_pktmbuf_alloc | 获得对象 | NULL，池可能耗尽 |
| rte_pktmbuf_append | 扩展末段数据 | NULL，尾部空间不足 |
| rte_pktmbuf_prepend | 扩展首段数据 | NULL，头部空间不足 |
| rte_pktmbuf_read | 返回连续数据指针或复制到调用者缓冲区 | NULL，范围无效 |
| rte_pktmbuf_free | 释放引用 | 不得再访问已释放对象 |

read 的临时缓冲区必须足够大，返回指针的生命周期受原始 mbuf 或调用者缓冲区约束。不能将其直接保存为长期流表字段。

## 3.10 实验：验证头尾空间

以下程序片段在 EAL 成功初始化且 pool 创建成功后执行；pool 由调用者管理。它不是独立 main 程序。

~~~c
#include <rte_mbuf.h>
#include <stdio.h>
int inspect(struct rte_mempool *pool)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (!m) return -1;
    if (!rte_pktmbuf_append(m, 64)) {
        rte_pktmbuf_free(m);
        return -1;
    }
    printf("head=%u data=%u tail=%u\n",
           (unsigned)rte_pktmbuf_headroom(m),
           (unsigned)m->data_len,
           (unsigned)rte_pktmbuf_tailroom(m));
    rte_pktmbuf_free(m);
    return 0;
}
~~~

预期 data=64，head 与 tail 取决于池配置。进一步验证 append 失败时原有长度保持不变。当前未在真实 DPDK 环境运行此片段。

参考：[Mbuf Library](https://doc.dpdk.org/guides/prog_guide/mbuf_lib.html)、[Mempool Library](https://doc.dpdk.org/guides/prog_guide/mempool_lib.html)。

## 本章练习

1. 画出 mbuf、headroom、data 和 tailroom 的关系。
2. 解释 data_len 与 pkt_len 的区别。
3. 为什么链式 mbuf 不能总是通过一个 data pointer 访问完整报文？
4. 在代码中找出 RX mbuf 的来源和最终释放位置。
