# 第 31 章：网络安全数据面实验环境与安全边界

本篇从通用 DPDK 数据面转入网络安全实战。首先建立可重复、可隔离、可恢复的实验环境。网络攻击检测实验的目标是验证防护逻辑，不是对公网或生产业务发起流量。

## 31.1 实验拓扑

~~~mermaid
flowchart LR
 GEN["Traffic Generator"] -->|isolated test VLAN| DUT["DPDK DUT"]
 DUT -->|test link| SINK["Receiver / Sink"]
 CTRL["Management Host"] -.->|SSH / API| DUT
 PCAP["PCAP Corpus"] --> REPLAY["Offline Replay"]
 REPLAY --> APP["Analyzer / Detector"]
~~~

建议分为三条逻辑平面：
- **管理面：** SSH、配置、监控和结果导出；不与攻击流量共用唯一管理链路。
- **测试数据面：** 专用 NIC/VF、隔离 VLAN 或虚拟链路，仅承载实验流量。
- **离线验证面：** PCAP 回放、单元测试、模糊测试，不需要绑定物理网卡。

## 31.2 设备与驱动盘点

~~~bash
uname -a
lscpu
lscpu -e
numactl --hardware 2>/dev/null || true
lspci -nn
ip -br link
ethtool -i <interface>
pkg-config --modversion libdpdk
grep -E 'HugePages|Hugepagesize' /proc/meminfo
~~~

先记录 NIC 型号、PCI BDF、当前驱动、NUMA node、DPDK 版本、PMD 支持情况和管理路径。不能仅凭网卡型号推断 PMD/硬件卸载能力。

## 31.3 测试分级

| 等级 | 场景 | 风险 |
|---|---|---|
| L0 | 单元测试、合成报文 | 最低 |
| L1 | PCAP 离线回放 | 低 |
| L2 | veth/虚拟机/容器隔离网络 | 中 |
| L3 | 专用物理 NIC 点对点 | 高 |
| L4 | 生产流量验证 | 不作为本教材默认实验 |

每一级都要先验证回滚路径。不要把 L3/L4 的命令直接复制到远程 ECS。

## 31.4 可复现实验记录

每次实验保存 commit SHA、OS/kernel、DPDK 版本、编译选项、NIC/PMD、CPU/NUMA、队列/descriptor、Hugepage、mempool、流量发生器版本、包长/流数/速率、运行时长和原始计数器。报告至少包含 offered、RX、processed、drop、TX、loss、P99、CPU 和 mempool 水位。

## 31.5 安全规则

- 不扫描、不压测、不洪泛未授权公网地址。
- 不将唯一管理网卡绑定到 vfio-pci/UIO。
- 不默认关闭 IOMMU 或安全启动。
- 测试流量限定在隔离接口/VLAN/命名空间。
- 发生异常时先停止流量源，再恢复 DUT 网络配置。
- PCAP 可能含个人数据和凭据，应控制访问、脱敏和保留期限。

## 31.6 本章实验

建立一个无需物理 NIC 的离线测试路径：读取固定 PCAP，调用 parser/analyzer，输出统计快照。再准备一份实验环境清单，明确哪些步骤需要专用硬件。

## 本章练习

1. 为什么管理面和测试数据面应隔离？
2. 如何确认网卡实际绑定驱动和 NUMA 节点？
3. PCAP 离线回放与真实 PMD 收包验证有什么差别？
4. 一台远程 ECS 只有一张网卡时，哪些 DPDK 实验不应直接进行？
5. 列出一份可复现实验报告必须保存的环境字段。
