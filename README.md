# TrafficGuard

**面向网络流量检测与防御的高性能引擎**，基于 C 语言构建，支持 DPDK 高性能采集与 libpcap 开发/测试采集路径。项目提供报文解析、五元组流分析、DNS/TLS 元数据提取、JA4 指纹统计和实时终端展示。

[简体中文](README.md) | [English](README.en.md)

> **数据面进度**：DPDK 支持多核多队列、按入口 NUMA 节点选核和双端口双向转发。单队列镜像保留详细分析，多队列和直路提供汇总计数，并可配置 IPv4 防护对象、源 IP 黑白名单、协议包速率/带宽限速及跨核 TCP 会话、新建和并发控制。参见[部署与验证](docs/dpdk-dataplane.md)。

## 管理 Web

管理、控制、统计与报文采集进程分别运行。支持 SQLite 和 PostgreSQL + TimescaleDB。可查看[分级报表与故障恢复](web/README.md)和[性能基准与模块扩展](bench/README.md)。

[启动中文管理控制台](web/README.md) · 用户与角色、[防护对象与策略模板](web/README.md#防护对象与策略模板)、[对象级防护监控与临时黑名单](web/README.md#防护对象监控与临时黑名单)、节点阈值告警、流量报表与 CSV 导出、系统参数。可导出 DPDK 防护配置，保存草稿不会直接发布静态规则。支持版本化 ACL/限速热更新与回滚（对象及 TCP 有状态配置暂需重新部署），临时名单可独立在线更新。攻击事件中心聚合生命周期、疑似攻击源 Top 10 与 14 类报文证据，展示候选覆盖率、疑似类型和人工研判，区别实际丢包与策略命中。参见[攻击源与类型证据和升级说明](web/README.md#攻击源与类型证据tg3)。新增[协议规则丢弃](docs/antiddos-development.md#协议规则丢弃)：异常 TCP/UDP/ICMP、DNS 有限结构检查和可选 IP 分片拒绝，支持对象、模板、热发布与回滚。新增[动态流量基线、自适应阈值与检测器插件](web/README.md#动态流量基线自适应阈值与检测器插件)：对象级学习、冻结、异常确认和证据关联；默认关闭，由管理员启用，仅告警。

## 部署配置

- [TrafficGuard Lite（低资源 Linux 验证配置）](deploy/lite/README.md)：复用同一源码和管理接口，默认使用 libpcap、SQLite 和独立 systemd 进程，不修改网络转发路径；新增显式 AF_PACKET 双向直路实验模式，复用 DPDK 防护判决引擎，尚需隔离及硬件验收。

## 部署方式

镜像接收流量副本，丢弃副本不会阻断业务。直路需显式指定两个数据端口，默认执行二层透传，可显式启用对象/协议限速和策略丢弃，尚未接入硬件旁路或故障切换。

构建后可使用 `traffic-guard`，原命令 `traffic_analyzer` 继续可用。

## 功能概览

- **双采集后端**：DPDK PMD（可用时）和 libpcap。
- **协议解析**：Ethernet、IPv4、TCP、UDP、ICMP、DNS、TLS。
- **流量分析**：基于五元组的流分析，以及源/目的 IP 统计。
- **TLS 指纹**：提取 TLS ClientHello 元数据并生成 JA4 指纹。
- **DNS 分析**：统计 DNS 查询和响应信息。
- **实时展示**：流量、带宽、Top Flow、Top IP 和 JA4 指纹。
- **模块化构建**：core、protocol、analyzer、stats、display、app 分层组织。

## 防护策略开发

防御范围限定为网络层（L3）及以上协议，不提供 ARP 等二层专项攻击防御。Ethernet/VLAN 解析和二层透明转发仍属于基础能力。

- [AntiDDoS 功能研发路线、覆盖边界及策略配置指南](docs/antiddos-development.md)
- [实验防护策略文件](deploy/defense.example.conf)
- [TCP 会话跟踪与连接攻击防御](docs/tcp-session.md)及[实验会话策略文件](deploy/tcp-session.example.conf)

默认观察模式，仅显式开启直路执行后才丢弃超限流量。

## DPDK 高性能网络编程与安全防御实战

项目正在建设 48 章 DPDK 完整课程，48 章中文教材已编写，进入整体验收阶段，结合 TrafficGuard 源码讲解 基础篇、进阶篇、高级篇和网络安全实战篇，覆盖 EAL、mbuf、Ethdev、多核、性能优化、规则生命周期、DDoS/DNS/HTTP/TLS 防护。教材明确区分已实现能力与教学设计，并特别提示云 ECS 网卡绑定风险。

- [DPDK 学习教材（简体中文）](book/README.md)

## 系统架构

下图展示从网卡采集到协议解析、分析统计和终端展示的数据路径。DPDK 与 libpcap 是可选采集后端，后续输出端可在不侵入数据面解析逻辑的情况下扩展。

```mermaid
flowchart TD
    NIC["Network Interface / Traffic Source"]
    subgraph Capture["Capture Layer"]
        DPDK["DPDK Adapter<br/>PMD / mbuf"]
        PCAP["libpcap Adapter"]
    end
    subgraph Processing["Packet Processing"]
        PARSER["Packet Parser"]
        PROTO["Protocol Parsers<br/>Ethernet / IPv4 / TCP / UDP / ICMP"]
        APP["Application Metadata<br/>DNS / TLS / JA4"]
    end
    subgraph Analysis["Analysis & Statistics"]
        FLOW["Flow Analyzer<br/>5-tuple"]
        IP["IP Analyzer"]
        FP["Fingerprint Analyzer"]
        STATS["Statistics Collector"]
    end
    subgraph Output["Presentation / Export"]
        RENDER["Terminal Renderer"]
        FUTURE["Future Exporters<br/>JSON / Prometheus / REST"]
    end
    NIC --> DPDK
    NIC --> PCAP
    DPDK --> PARSER
    DPDK --> DEF["Optional IPv4 Defense"]
    DEF --> DEC{"Enforce and over limit?"}
    DEC -->|Yes| DROP["Policy Drop"]
    DEC -->|No| TX["Inline TX / Mirror Release"]
    PCAP --> PARSER
    PARSER --> PROTO --> APP
    APP --> FLOW
    APP --> IP
    APP --> FP
    FLOW --> STATS
    IP --> STATS
    FP --> STATS
    STATS --> RENDER
    STATS -. "extension point" .-> FUTURE
```

### 模块依赖关系

```mermaid
flowchart TB
    CORE["core_lib<br/>Types / Hash Table"]
    PROTOCOL["protocol_lib<br/>Packet Protocol Parsers"]
    ANALYZER["analyzer_lib<br/>Flow / IP / Fingerprint"]
    SECURITY["security_lib<br/>Detection / Rate Limits"]
    STATS["stats_lib<br/>Counters / Traffic Stats"]
    DISPLAY["display_lib<br/>Formatter / Renderer"]
    APP["app_lib<br/>Parser Orchestration / Collector / Capture Adapter"]
    BIN["traffic-guard<br/>Application Entry"]
    TESTS["CTest / Unity Tests"]
    CORE --> PROTOCOL
    CORE --> ANALYZER
    CORE --> SECURITY
    SECURITY --> APP
    CORE --> STATS
    STATS --> DISPLAY
    ANALYZER --> DISPLAY
    PROTOCOL --> APP
    ANALYZER --> APP
    STATS --> APP
    DISPLAY --> APP
    APP --> BIN
    CORE -.-> TESTS
    PROTOCOL -.-> TESTS
    ANALYZER -.-> TESTS
    STATS -.-> TESTS
```

详细的模块职责、数据所有权、并发约束和演进设计见 [docs/architecture.md](docs/architecture.md)。

## 仓库结构

```text
traffic-guard/
├── CMakeLists.txt
├── README.md                  # 简体中文
├── README.en.md               # English
├── REFACTORING.md
├── book/                     # DPDK 学习教材（48 章中文教材）
│   ├── README.md
│   ├── 01-48 chapters
│   ├── examples/
│   └── labs/
├── docs/
│   └── architecture.md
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
├── tests/                     # Unity tests + CTest
├── .github/workflows/         # CI
└── generate_traffic.py
```

## 构建与运行

### 环境要求

- Linux
- CMake 3.16+
- GCC 或 Clang（支持 C11）
- libpcap 开发包（libpcap 模式）
- DPDK 和兼容网卡/PMD（可选，DPDK 模式）

Ubuntu/Debian 安装基础依赖：

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libpcap-dev
```

### libpcap 模式（推荐用于开发和测试）

```bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# 在指定接口抓包（通常需要 root 或 CAP_NET_RAW）
sudo ./build/traffic-guard -i eth0
```

### DPDK 模式

安装 DPDK 开发包后配置构建。CMake 会通过 pkg-config 检测 `libdpdk`：

```bash
cmake -S . -B build -DUSE_DPDK=ON -DBUILD_TESTING=ON
cmake --build build --parallel
```

运行前需按 DPDK 环境要求配置 Hugepages、IOMMU/VFIO，并将目标网卡绑定到合适的 DPDK 驱动。示例：

```bash
sudo dpdk-devbind.py --status
sudo dpdk-devbind.py -b vfio-pci 0000:01:00.0

# EAL 参数在 -- 之前；应用参数在 -- 之后
sudo ./build/traffic-guard -c 0x3 -n 4 -- --port 0000:01:00.0 --queues 1
```

> 每口两队列的双向直路需要 4 个工作 lcore 和 1 个主 lcore。请先阅读[拓扑要求与启动示例](docs/dpdk-dataplane.md)。

### 常用 CMake 选项

| 选项 | 说明 |
|---|---|
| `USE_DPDK=ON` | 尝试检测并启用 DPDK；未检测到时 CMake 会回退到 libpcap |
| `USE_DPDK=OFF` | 明确使用 libpcap |
| `BUILD_TESTING=ON` | 构建单元测试（CTest） |
| `CMAKE_BUILD_TYPE=Release` | Release 构建 |

## 测试

项目使用内置 [Unity](https://github.com/ThrowTheSwitch/Unity) 测试框架，并通过 CTest 运行：

```bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

测试覆盖 core、protocol、analyzer、stats、display，以及报文解析边界和异常输入。GitHub Actions 当前验证 Linux/libpcap 构建；DPDK PMD、真实网卡收包和吞吐性能需要在目标硬件环境单独验证。
