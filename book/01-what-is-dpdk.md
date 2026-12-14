# 第 1 章：DPDK 是什么

> 学习目标：理解数据面路径、计算理论包速率和 CPU 预算，并判断 DPDK 是否适合具体业务。前置知识：以太网、Linux socket 和基本 C 语言。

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


## 1.7 从线速理解为什么需要 DPDK

假设一条 10 Gbit/s 以太网链路连续传输最小帧。按常见线速计算口径，64 字节帧包含 FCS，另计 8 字节前导码与帧起始定界符、12 字节帧间隔。因此每帧占用 84 字节的链路时间。

每秒帧数 = 10 × 10^9 / (84 × 8) ≈ 14.88 Mpps。

如果一个 3 GHz 核承担全部处理工作，理论预算仅约 202 cycles/packet。这个数字是理想化的预算，不是实测结果；实际还要考虑频率变化、内存访问、PCIe、队列与驱动开销。100 Gbit/s 对应约 148.81 Mpps，单核预算约 20 cycles/packet，说明为什么多队列、批处理和硬件辅助很重要。

| 链路速率 | 最小帧理论速率 | 单个 3 GHz 核预算 |
|---|---:|---:|
| 1 Gbit/s | 1.488 Mpps | 2016 cycles |
| 10 Gbit/s | 14.881 Mpps | 202 cycles |
| 25 Gbit/s | 37.202 Mpps | 81 cycles |
| 100 Gbit/s | 148.810 Mpps | 20 cycles |

这里采用 MAC 层线速口径，不另计物理层编码与 FEC；抓包长度也可能不包含 FCS，不能直接用捕获字节数替代链路占用。

## 1.8 两种路径究竟差在哪里

~~~mermaid
flowchart TB
 subgraph K["常规 Linux socket 路径"]
 K1["NIC DMA"] --> K2["内核驱动 / NAPI"]
 K2 --> K3["协议栈与 socket 队列"]
 K3 --> K4["用户态应用"]
 end
 subgraph D["典型 DPDK PMD 路径"]
 D1["NIC DMA"] --> D2["应用可访问的缓冲区"]
 D2 --> D3["PMD 批量取得 mbuf"]
 D3 --> D4["用户态解析与分类"]
 end
~~~

Linux NAPI 本身也采用轮询与批处理，不能把内核路径简单描述为每包一次中断。DPDK 的区别在于典型设备收发路径由用户态应用控制，应用可以省去不需要的通用协议栈处理，并控制队列、内存和调度方式。Linux 的 AF_XDP、XDP 等也是值得比较的高性能方案。

以 DDoS 清洗为例，应用可能只需检查报文头、查询策略并决定是否转发，无需为每个报文建立 socket 语义。但如果应用需要成熟的 TCP 重传、拥塞控制和 TLS 终止能力，则必须考虑由其他组件提供这些功能的成本。

## 1.9 动手实验：计算数据面处理预算

本实验不需要网卡或 DPDK。保存以下 C11 程序为 budget.c，计算最小以太网帧的理论处理预算。

~~~c
#include <stdio.h>
int main(void)
{
    const double speeds[] = {1, 10, 25, 100};
    const double clock_hz = 3e9;
    const double wire_bits = (64 + 8 + 12) * 8;
    for (unsigned i = 0; i < sizeof speeds / sizeof speeds[0]; ++i) {
        double pps = speeds[i] * 1e9 / wire_bits;
        printf("%3.0f Gbit/s: %8.3f Mpps, %8.1f cycles/packet\n",
               speeds[i], pps / 1e6, clock_hz / pps);
    }
    return 0;
}
~~~

~~~bash
cc -std=c11 -Wall -Wextra -Werror budget.c -o budget
./budget
~~~

预期：10 Gbit/s 一行约为 14.881 Mpps、201.6 cycles/packet。以上是计算值，不能用作实际吞吐测试报告。尝试将帧长度改为 1518 字节，解释为什么相同带宽下大帧的每包处理预算更充裕。

## 1.10 工程选型与常见误区

- CPU 占用率高不必然意味着性能差：持续轮询的空闲核也可能接近满载，应结合有效 PPS、功耗与尾延迟评价。
- DPDK 不会自动消除丢包：RX 描述符不足、mempool 耗尽或 worker 处理不及时都可能造成丢包。
- 用户态不等于无权限风险：设备绑定、DMA 映射与内存资源仍需要严格的隔离和权限管理。
- 不应只凭理论线速选择框架：先定义报文大小分布、流数、功能、延迟目标和运维约束，再对候选方案做同条件基准测试。

## 延伸阅读

- [DPDK Programmer's Guide](https://doc.dpdk.org/guides/prog_guide/)
- [Linux NAPI documentation](https://docs.kernel.org/networking/napi.html)
- [Linux AF_XDP documentation](https://docs.kernel.org/networking/af_xdp.html)

阅读时记录文档对应版本。下一章将从理论预算转向实际环境检查和 EAL 初始化。

## 本章小结

DPDK 的核心是用户态设备访问、轮询、批处理、可控内存和 CPU/队列亲和。理解这些设计的收益与代价，比记住 API 名称更重要。

## 自测题

1. 为什么 DPDK 常用轮询而不是逐包中断？
2. PMD、RX queue 和 mbuf 分别负责什么？
3. 为什么不能说所有 DPDK 路径都是零拷贝？
4. 低包速率且主要等待数据库的应用是否一定需要 DPDK？

答案见 [习题与参考答案](exercises.md)。
