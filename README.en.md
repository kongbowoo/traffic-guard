# TrafficGuard

**A network traffic detection and defense engine** written in C, with DPDK-based high-performance capture and a libpcap capture path for development and testing. It provides packet parsing, 5-tuple flow analysis, DNS/TLS metadata extraction, JA4 fingerprint statistics, and real-time terminal output.

[简体中文](README.md) | [English](README.en.md)


Separate management, control, telemetry and capture processes support SQLite or PostgreSQL with TimescaleDB. See [benchmarks](bench/README.md).

[Local management console](web/README.md) · Users, protected objects, per-object source IP access lists, reusable policy templates, live object monitoring, expiring operator-managed source blocks, threshold alerts, traffic reports, CSV export and settings. Export an initial DPDK policy file; explicitly publish ACL/rate-limit revisions and roll back without stopping forwarding. Object topology and stateful TCP changes require redeployment. The incident center correlates detection windows, 14 disjoint header feature classes and bounded top-10 visible source candidates, with lower-bound coverage, suspected type labels and operator review. It does not infer attacker identity or automatically block sources. Opt-in stateless protocol discard rules cover bounded TCP/UDP/ICMP/DNS structural checks and optional IPv4 fragment rejection; hot publish and rollback supported. Object-scoped adaptive baselines and thresholds use robust warmup, EWMA, and a bounded detector registry; the Web console supports learning, freezing, reset and incident evidence. Opt-in, observation only, no automatic blocking. See [upgrade and evidence semantics](web/README.md).
Use traffic-guard or the compatible traffic_analyzer command. Mirror mode observes copies. Inline mode forwards frames between two explicit data ports. Optional protected IPv4 object rate limits can run in monitor or explicit inline enforce mode. Optional cross-worker IPv4 TCP tracking provides new-session and concurrency controls. Automatic bypass remains pending. See the [defense roadmap](docs/antiddos-development.md) and [TCP session guide](docs/tcp-session.md).

> **DPDK status**: NUMA-aware workers own individual RX queues. Single-queue mirror retains detailed analytics. Multi-queue mirror and inline forwarding report aggregate counters.

## Defense scope

Specialized attack defense covers the network layer (L3) and above, excluding ARP and other link-layer attacks. Ethernet/VLAN parsing and transparent Layer 2 forwarding remain basic data-plane capabilities.

## Features

- **Two capture backends:** DPDK PMD when available, and libpcap.
- **Protocol parsing:** Ethernet, IPv4, TCP, UDP, ICMP, DNS, and TLS.
- **Traffic analysis:** 5-tuple flow analysis and source/destination IP statistics.
- **TLS fingerprinting:** Extracts TLS ClientHello metadata and generates JA4 fingerprints.
- **DNS analysis:** Collects DNS query and response statistics.
- **Real-time terminal view:** Traffic, bandwidth, top flows, top IPs, and JA4 fingerprints.
- **Layered codebase:** Core, protocol, analyzer, stats, display, and application modules.

## DPDK Learning Book

The repository includes a 48-chapter DPDK learning book with practical examples and labs. It covers EAL, mbufs, Ethdev, burst I/O, Ring/Hash/Timer, cache locality, NUMA, RSS, forwarding ownership, ACL classification, reproducible data-plane benchmarking, and a tested token-bucket rate-limiting primitive. The book distinguishes current project capabilities from proposed extensions.

- [DPDK 学习教材（简体中文）](book/README.md)

## Architecture

The diagram below shows the data path from packet capture through protocol parsing and analysis to terminal rendering. DPDK and libpcap are alternative capture backends. Additional output integrations can be added without coupling them to packet parsing.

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

### Module dependencies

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

For module responsibilities, data ownership, concurrency constraints, and the evolution plan, see [docs/architecture.md](docs/architecture.md).

## Repository layout

```text
traffic-guard/
├── CMakeLists.txt
├── README.md                  # Simplified Chinese
├── README.en.md               # English
├── REFACTORING.md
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

## Build and run

### Requirements

- Linux
- CMake 3.16+
- GCC or Clang with C11 support
- libpcap development headers (libpcap mode)
- DPDK and a compatible NIC/PMD (optional, DPDK mode)

Install the basic dependencies on Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libpcap-dev
```

### libpcap mode (recommended for development and testing)

```bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# Capture on an interface (usually requires root or CAP_NET_RAW)
sudo ./build/traffic-guard -i eth0
```

### DPDK mode

Install the DPDK development packages first. CMake detects `libdpdk` through pkg-config:

```bash
cmake -S . -B build -DUSE_DPDK=ON -DBUILD_TESTING=ON
cmake --build build --parallel
```

Before running, configure Hugepages and IOMMU/VFIO as required by your environment, then bind the target NIC to a suitable DPDK driver. For example:

```bash
sudo dpdk-devbind.py --status
sudo dpdk-devbind.py -b vfio-pci 0000:01:00.0

# EAL options go before --; application options go after --
sudo ./build/traffic-guard -c 0x3 -n 4 -- --port 0000:01:00.0 --queues 1
```

> Two queues per inline port need four workers plus a main lcore. See the [deployment guide](docs/dpdk-dataplane.md) for examples and limitations.

### Common CMake options

| Option | Description |
|---|---|
| `USE_DPDK=ON` | Try to detect and enable DPDK; CMake falls back to libpcap if DPDK is unavailable |
| `USE_DPDK=OFF` | Explicitly build with libpcap |
| `BUILD_TESTING=ON` | Build unit tests (CTest) |
| `CMAKE_BUILD_TYPE=Release` | Release build |

## Tests

The project uses the bundled [Unity](https://github.com/ThrowTheSwitch/Unity) test framework and CTest:

```bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Tests cover core, protocol, analyzer, stats, display, and packet-parser boundary/malformed-input cases. GitHub Actions currently validates the Linux/libpcap build. DPDK PMDs, real-NIC capture, and throughput must be validated separately on target hardware.

## Current status and roadmap

| Capability | Status |
|---|---|
| DPDK / libpcap capture paths | Available |
| IPv4, TCP, UDP, ICMP, DNS, and TLS parsing | Available; visibility depends on packet boundaries |
| 5-tuple flow, IP, and JA4 statistics | Available |
| DPDK multi-RX-queue parallelism | Not implemented; currently restricted to one queue |
| TLS ClientHello reassembly across TCP segments | Not implemented |
| Deep IPv6 analysis | To be improved |
| JSON / Prometheus / REST API | Extension points |
| DPDK hardware performance baseline | To be established |

## Generate test traffic

The repository includes `generate_traffic.py` for generating HTTP, HTTPS, DNS, ICMP, or mixed test traffic according to the script's supported options:

```bash
python3 generate_traffic.py --help
```

## Contributing

Issues and pull requests are welcome. New protocol parsers should validate all input boundaries and include tests for valid, truncated, and malformed packets.

## License

MIT License
