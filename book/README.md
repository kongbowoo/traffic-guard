# DPDK 学习教材：从原理到 Traffic Analyzer 实战

[English](README.en.md)（英文版持续完善中）

本教材以本仓库 Traffic Analyzer 为贯穿案例，学习 DPDK 架构、EAL、Hugepages、mempool/mbuf、Ethdev、RX/TX queue、burst I/O、lcore、RSS、NUMA 与性能验证。目标是能读懂并逐步扩展真实数据面，而不只是记忆 API。

> **实现边界**：DPDK API 和 PMD 能力会随版本变化，示例应以目标机器安装版本的头文件和官方文档为准。本仓库当前运行路径为单 RX queue / 单 worker；应用入口明确拒绝多 RX queue。教材会区分当前实现与教学设计，不把规划功能描述为已完成。

## 学习目标

1. 解释用户态轮询、PMD、批量收发和大页内存的设计动机。
2. 检查 DPDK 环境，理解 EAL 参数与应用参数的边界。
3. 理解 mempool、mbuf、headroom、data room、segment 和 packet length。
4. 配置 Ethdev 端口与队列，掌握 burst 收发和 mbuf 所有权。
5. 解释 lcore、CPU affinity、RSS、流亲和与 NUMA 本地性。
6. 读懂本项目 DPDK adapter，规划从单队列向多队列演进。

## 前置知识

熟悉 Linux 命令行、Ethernet/IP/TCP/UDP 基础，能阅读 C 语言指针、结构体和内存管理代码，会使用 Git、CMake 和 GCC。不要求已有 DPDK 经验。

## 完整课程路线

本课程规划为 48 章，分为基础篇、进阶篇、高级篇和网络安全实战篇。详见[课程路线图](course-roadmap.md)。

### 第一篇：基础篇（01–08）

### 第二篇：进阶篇（09–18）

### 第三篇：高级篇（19–30）

### 第四篇：网络安全实战篇（31–48）

## 教材目录

| 章节 | 内容 |
|---|---|
| [01 DPDK 是什么](01-what-is-dpdk.md) | 传统收包路径、DPDK 数据面、优势与代价 |
| [02 环境与 EAL](02-environment-eal.md) | 安装检查、Hugepages、EAL 启动参数 |
| [03 内存与 mbuf](03-memory-mbuf.md) | mempool、mbuf 布局、链式报文、所有权 |
| [04 Ethdev 与队列](04-ethdev-queues.md) | port、RX/TX queue、descriptor、初始化顺序 |
| [05 Burst 收发](05-packet-loop.md) | 收包循环、TX 语义、解析边界与释放 |
| [06 lcore、RSS、NUMA](06-lcore-rss-numa.md) | 队列到核心映射、多核数据面设计 |
| [07 项目代码走读](07-traffic-analyzer-walkthrough.md) | 对照当前代码理解初始化与处理流程 |
| [08 第一个 EAL 程序](08-eal-first-program.md) | 编写、编译和运行最小 DPDK 程序 |
| [09 mbuf 实战](09-mbuf-practice.md) | 创建 mempool、分配和释放 mbuf |
| [10 第一个收包程序](10-first-rx-app.md) | 配置 Ethdev 并轮询 RX queue |
| [11 安全解析报文](11-packet-parse.md) | Ethernet、IPv4、UDP 边界校验 |
| [12 多核数据面设计](12-multi-core-design.md) | 从单 worker 演进到多队列架构 |
| [13 rte_ring](13-rte-ring.md) | Ring 队列、并发模式与对象所有权 |
| [14 rte_hash](14-rte-hash.md) | Hash 索引与流状态管理 |
| [15 rte_timer](15-rte-timer.md) | 定时器与周期性维护任务 |
| [16 CPU Cache 与伪共享](16-cache-and-false-sharing.md) | Cache Line、数据布局与 worker-local 计数器 |
| [17 NUMA 内存放置](17-numa-memory-placement.md) | CPU、网卡、mempool 与内存本地性 |
| [18 RSS 与多队列](18-rss-multi-queue-design.md) | RSS、队列映射和多 worker 演进 |
| [19 DPDK 高性能转发](19-packet-forwarding.md) | RX/TX 所有权、转发路径与拥塞处理 |
| [20 ACL 与五元组分类](20-acl-five-tuple-classification.md) | Hash、LPM、ACL 与规则生命周期 |
| [21 数据面性能测试](21-dataplane-benchmarking.md) | Mpps、丢包、尾延迟与可复现实验 |
| [22 SYN 速率限制](22-syn-rate-limiting.md) | Token Bucket、worker-local 状态与限速验证 |
| [23 多级限速](23-hierarchical-rate-limiting.md) | 全局、服务、源地址预算与 SYN Flood 防护 |
| [24 IPv6 数据面](24-ipv6-dataplane.md) | 扩展头、分片、解析预算与安全边界 |
| [25 数据面可观测性](25-dataplane-observability.md) | 队列、丢包、资源水位与诊断 |
| [26 配置中心与控制面](26-configuration-control-plane.md) | 配置校验、版本化发布与回滚 |
| [27 规则生命周期与 RCU](27-rule-lifecycle-rcu.md) | 不可变规则、QSBR 与安全回收 |
| [28 流表生命周期](28-flow-state-lifecycle.md) | Flow Aging、状态耗尽与有界回收 |
| [29 攻击检测引擎](29-attack-detection-engine.md) | 多信号关联、动态阈值与证据 |
| [30 完整防护系统](30-end-to-end-defense-system.md) | 控制面、数据面、测试与发布门禁 |
| [31 网络安全实验环境](31-security-lab-environment.md) | 实验拓扑、隔离、设备盘点与安全边界 |
| [32 VLAN 与隧道解析](32-vlan-tunnel-parsing.md) | VLAN/QinQ、VXLAN/GRE 与封装深度限制 |
| [33 IP 分片与规避](33-fragmentation-evasion.md) | IPv4/IPv6 分片、重组预算与规避测试 |
| [34 SYN Flood 防护实战](34-syn-flood-defense-lab.md) | 初始 SYN 识别、多级限速与证据验证 |
| [35 UDP Flood 防护](35-udp-flood-defense.md) | PPS/BPS、反射放大与多级预算 |
| [36 DNS 随机子域名防护](36-dns-random-subdomain-defense.md) | QNAME 特征、n-gram 与请求侧检测 |
| [37 DNS 协议资源保护](37-dns-protocol-resource-protection.md) | EDNS、TCP fallback、压缩指针与缓存 |
| [38 HTTP/2 资源耗尽防护](38-http2-resource-exhaustion.md) | Rapid Reset、CONTINUATION 与可见性边界 |
| [39 TLS 指纹与后量子握手识别](39-tls-pqc-fingerprinting.md) | JA4、supported groups、PQC 声明与协商证据 |
| [40 DDoS 动态策略优化](40-dynamic-ddos-policy-control.md) | 资源反馈闭环、hysteresis 与安全回滚 |
| [41 安全事件与可取证设计](41-security-evidence-audit.md) | 证据链、时间同步、hash chain 与审计 |
| [42 串联、旁路与故障切换](42-inline-bypass-failover.md) | BGP 引流、回程对称与 fail-open/closed |
| [43 RSS、Flow Director 与硬件卸载](43-rss-flow-director-offloads.md) | rte_flow、硬件能力探测与软件回退 |
| [44 SR-IOV、Virtio 与虚拟化数据面](44-sriov-virtio-virtualization.md) | PF/VF、IOMMU、virtqueue、vhost |
| [45 Kubernetes 与云原生联动](45-kubernetes-cloud-native-integration.md) | Pod UID、EndpointSlice、Watch 与策略同步 |
| [46 Fuzz、PCAP 与对抗测试](46-fuzz-pcap-adversarial-testing.md) | Harness、Sanitizer、语料与回归 |
| [47 SIMD、Prefetch 与性能调优](47-simd-prefetch-performance-tuning.md) | 向量化、Cache locality、P99 |
| [48 综合项目：可取证 DDoS 防护原型](48-capstone-forensic-ddos-prototype.md) | 检测插件、策略控制、证据链与验收 |
| [示例代码](examples/README.md) | 可独立编译的入门示例 |
| [实验手册](labs/README.md) | 环境盘点、构建、性能测试与安全边界 |
| [习题答案](exercises.md) | 第 1～48 章自测题参考答案 |
| [第二轮深度审校记录](review/second-pass-review.md) | 全书技术审校发现、修订和待验证事项 |\n| [代码与 SVG 自动化审计](review/code-and-svg-audit.md) | C 示例、SVG 和 GitHub Actions 质量门禁 |

## 项目代码映射

| 概念 | 文件 | 当前用途 |
|---|---|---|
| 端口/队列配置 | include/dpdk_adapter.h | dpdk_context、dpdk_port_config |
| EAL、mempool、Ethdev 初始化 | src/dpdk_adapter.c | dpdk_init、dpdk_cleanup |
| Burst 收发 | src/dpdk_adapter.c | dpdk_rx_burst、dpdk_tx_burst |
| 报文处理和 mbuf 释放 | src/app/main.c | packet_processor |
| 多队列约束 | src/app/main.c | 当前拒绝 queues 不等于 1 |
| 并发约束 | docs/architecture.md | 单写者与未来 worker-local 设计 |

## 学习方法

每章按“概念 → 代码 → 实验 → 自测”推进。记录 OS、内核、DPDK 版本、网卡/驱动、CPU/NUMA 拓扑、命令和原始指标，确保实验可复现。

## 安全须知

- 不要把远程 ECS 唯一管理网卡绑定到 vfio-pci/UIO，可能立即中断 SSH。
- 云 ECS 的虚拟网卡未必能由 DPDK PMD 接管。先确认实例规格、网卡类型、驱动和云厂商支持情况。
- 首次实验使用本机、专用实验机或可恢复的测试环境，不要在生产流量口试验。
- 不要将关闭 IOMMU、安全机制或长期 root 运行作为默认方案。

本目录为教材文档，不改变程序构建目标。未实际编译运行的代码会明确标注为示意，不声称已通过测试。

## 官方资料

- [DPDK 文档](https://doc.dpdk.org/guides/)
- [DPDK API](https://doc.dpdk.org/api/)
- [DPDK 源码](https://github.com/DPDK/dpdk)
- [本项目架构](../docs/architecture.md)
