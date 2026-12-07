# Traffic Analyzer — Modular Architecture and Refactoring Notes

本文档描述当前 refactor/architecture-v0.2 分支的实际模块划分、构建方式和运行时约束。它取代早期以 dpdkDemo 为根目录、并假设多队列并行已经实现的旧版说明。

## Repository layout

traffic-analyzer/
├── CMakeLists.txt
├── README.md
├── REFACTORING.md
├── docs/architecture.md
├── include/
│   ├── core/
│   ├── protocol/
│   ├── analyzer/
│   ├── stats/
│   ├── display/
│   ├── app/
│   └── dpdk_adapter.h
├── src/
│   ├── core/
│   ├── protocol/
│   ├── analyzer/
│   ├── stats/
│   ├── display/
│   ├── app/
│   └── dpdk_adapter.c
├── tests/
├── .github/workflows/
└── generate_traffic.py

目录中的 include 与 src 按模块一一对应；测试、文档、CI 和流量生成工具位于仓库根目录下的独立目录或文件中。

## Module responsibilities

| Module | Responsibility |
|---|---|
| core | 公共数据类型、配置、哈希表等基础能力，不依赖上层业务模块。 |
| protocol | Ethernet、IPv4、TCP、UDP、ICMP、DNS、TLS 等协议字段解析和元数据提取。 |
| analyzer | 五元组 Flow、IP、JA4 指纹及地理位置分析状态。 |
| stats | 通用计数器和流量指标定义。 |
| display | 格式化和渲染，与采集和协议解析解耦。 |
| app | 报文解析入口、统计收集和应用生命周期编排。 |
| DPDK adapter | 封装 DPDK 端口、队列、mbuf 和收发接口。 |

## Build target dependencies

顶层 CMake 将代码组织为 core_lib、protocol_lib、analyzer_lib、stats_lib、display_lib 和 app_lib，最终链接为 traffic_analyzer 可执行程序。模块源文件由所属 target 编译一次，避免可执行程序重复编译相同实现。

DPDK 构建时，DPDK 编译定义和头文件配置必须在所有使用相关结构的模块间保持一致；禁用或未检测到 DPDK 时使用 libpcap 构建路径。

## Runtime and concurrency status

- 当前 DPDK 数据面采用一个 RX worker，消费 RX queue 0。
- 当前统计收集器及其 Flow、IP、Fingerprint 表遵循单写者约束，不是可被多个 worker 并发更新的共享数据结构。
- 当前快照包含表项的借用指针，不应被视为跨线程不可变快照；其生命周期受原表项管理约束。
- 为避免配置表象上的多队列支持，当前应用对大于 1 的队列配置明确报错退出。
- 未来多队列实现需要 RSS/流亲和、每 worker 独立状态、周期性聚合和不可变值快照，并考虑 NUMA 与有界内存策略。

## Packet parsing safety

- 对 Ethernet、IPv4 version/IHL/total length、TCP data offset 和 UDP length 做边界检查。
- 非首个 IPv4 分片不尝试读取不存在的 TCP/UDP 头。
- DPDK mbuf 数据通过 rte_pktmbuf_read 访问，以支持链式/多段 mbuf。
- TLS 解析目前是报文级提取；跨 TCP 分段 ClientHello 需要后续独立的、有界的 TCP 流重组模块。

## Test and CI

单元测试使用仓库内置的 Unity，并由 CTest 组织。GitHub Actions 当前执行 Linux、libpcap（USE_DPDK=OFF）配置、构建和测试。该 CI 不等同于 DPDK 网卡实机验证；DPDK PMD、硬件队列和吞吐性能仍需在目标设备上单独测试。

## Current limitations and next steps

1. 实现 worker-local 分析表和统计计数器，再开放多 RX 队列。
2. 引入聚合线程和生命周期明确的不可变快照。
3. 增加有界 TCP 流重组，支持跨分段 TLS ClientHello。
4. 完善 IPv6、地理库加载和高基数流量下的内存回收策略。
5. 建立 DPDK 实机性能基准，记录 Mpps、丢包率、CPU、内存和 NUMA 影响。

## Historical note

早期文档中的 dpdkDemo 是旧工程目录名，不是当前仓库目录，也不是当前构建目标。当前仓库名和项目根目录均为 traffic-analyzer。