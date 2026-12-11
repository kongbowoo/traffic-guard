# Traffic Analyzer

**可扩展的网络流量分析平台**，基于 C 语言构建，支持 DPDK 高性能采集与 libpcap 开发/测试采集路径。项目提供报文解析、五元组流分析、DNS/TLS 元数据提取、JA4 指纹统计和实时终端展示。

[简体中文](README.md) | [English](README.en.md)

> **当前版本说明**：当前 DPDK 数据面采用单 RX worker / 单队列和单写者统计模型。多队列多核并行、TCP 流重组、JSON/Prometheus/REST 输出仍属于后续演进方向。请勿将配置参数存在误认为功能已经完整支持。

## 功能概览

- **双采集后端**：DPDK PMD（可用时）和 libpcap。
- **协议解析**：Ethernet、IPv4、TCP、UDP、ICMP、DNS、TLS。
- **流量分析**：基于五元组的流分析，以及源/目的 IP 统计。
- **TLS 指纹**：提取 TLS ClientHello 元数据并生成 JA4 指纹。
- **DNS 分析**：统计 DNS 查询和响应信息。
- **实时展示**：流量、带宽、Top Flow、Top IP 和 JA4 指纹。
- **模块化构建**：core、protocol、analyzer、stats、display、app 分层组织。

## DPDK 学习教材

项目正在建设 48 章 DPDK 完整课程，48 章教材已全部编写，进入整体验收阶段，结合 Traffic Analyzer 源码讲解 基础篇、进阶篇、高级篇和网络安全实战篇，覆盖 EAL、mbuf、Ethdev、多核、性能优化、规则生命周期、DDoS/DNS/HTTP/TLS 防护。教材明确区分已实现能力与教学设计，并特别提示云 ECS 网卡绑定风险。

- [DPDK 学习教材（简体中文）](book/README.md)
- [DPDK Learning Book (English)](book/README.en.md)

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
    STATS["stats_lib<br/>Counters / Traffic Stats"]
    DISPLAY["display_lib<br/>Formatter / Renderer"]
    APP["app_lib<br/>Parser Orchestration / Collector / Capture Adapter"]
    BIN["traffic_analyzer<br/>Application Entry"]
    TESTS["CTest / Unity Tests"]
    CORE --> PROTOCOL
    CORE --> ANALYZER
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
traffic-analyzer/
├── CMakeLists.txt
├── README.md                  # 简体中文
├── README.en.md               # English
├── REFACTORING.md
├── book/                     # DPDK 学习教材（48 章规划，当前已编写 43 章）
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
sudo ./build/traffic_analyzer -i eth0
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
sudo ./build/traffic_analyzer -c 0x3 -n 4 -- --port 0000:01:00.0 --queues 1
```

> 当前版本只支持一个 RX worker / RX queue。虽然保留队列配置参数，但大于 1 的队列配置会被应用拒绝；安全的多队列实现需要 worker-local 分析表和统计聚合机制。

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

## DPDK 教材进度\n\nDPDK 教材已完成 48 章规划内容，分为基础篇、进阶篇、高级篇和网络安全实战篇。中英文目录、习题及实验手册见 [book/README.md](book/README.md)。教材中的高级硬件路径和安全防护原型设计不代表当前应用已全部实现，具体能力以代码和测试状态为准。\n
## 当前能力与路线图

| 能力 | 当前状态 |
|---|---|
| DPDK / libpcap 采集路径 | 已提供 |
| IPv4、TCP、UDP、ICMP、DNS、TLS 解析 | 已提供，具体可见性受报文边界影响 |
| 五元组流、IP、JA4 统计 | 已提供 |
| DPDK 多 RX 队列并行 | 尚未实现；当前明确限制为单队列 |
| 跨 TCP 分段 TLS ClientHello 重组 | 尚未实现 |
| IPv6 深度分析 | 待完善 |
| JSON / Prometheus / REST API | 扩展方向 |
| DPDK 实机性能基准 | 待建立 |

## 测试流量生成

仓库提供 `generate_traffic.py`，可按脚本支持的参数生成 HTTP、HTTPS、DNS、ICMP 或混合测试流量：

```bash
python3 generate_traffic.py --help
```

## 贡献与反馈

欢迎通过 GitHub Issues 和 Pull Requests 提交问题、功能建议和代码改进。新增协议解析应保持边界安全，并为正常报文、截断报文和异常长度增加测试。

## 许可证

MIT License
