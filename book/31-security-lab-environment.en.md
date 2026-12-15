# Chapter 31: Network-Security Lab Environment and Safety Boundaries

![Figure 31-1](figures/ch31/fig-31-01.en.svg)

*Figure 31-1 (conceptual illustration).*

This chapter establishes a repeatable, isolated and recoverable lab. The goal of attack-defense experiments is to validate defensive logic, not to send attack traffic to public or production systems.

## 31.1 Lab topology

~~~mermaid
flowchart LR
 GEN["Traffic Generator"] -->|isolated test VLAN| DUT["DPDK DUT"]
 DUT -->|test link| SINK["Receiver / Sink"]
 CTRL["Management Host"] -.->|SSH / API| DUT
 PCAP["PCAP Corpus"] --> REPLAY["Offline Replay"]
 REPLAY --> APP["Analyzer / Detector"]
~~~

Separate three planes: management (SSH/config/monitoring), test data (dedicated NIC/VF or isolated virtual link), and offline validation (PCAP, unit tests, fuzzing). Do not share the only management path with attack traffic.

## 31.2 Inventory

~~~bash
uname -a
lscpu
lscpu -e
numactl --hardware 2>/dev/null || true
lspci -nn
ip -br link
IFACE="enp1s0"  # replace with an interface shown by: ip -br link
ethtool -i "$IFACE"
pkg-config --modversion libdpdk
grep -E 'HugePages|Hugepagesize' /proc/meminfo
~~~

Record NIC model, PCI BDF, current driver, NUMA node, DPDK version and PMD support. Do not infer hardware-offload support from a marketing model name alone.

## 31.3 Risk levels

| Level | Scenario | Risk |
|---|---|---|
| L0 | Unit tests and synthetic packets | Lowest |
| L1 | Offline PCAP replay | Low |
| L2 | veth/VM/container isolated network | Medium |
| L3 | Dedicated point-to-point NIC | High |
| L4 | Production traffic | Not a default lab exercise |

Every level needs a rollback path. Never paste L3/L4 commands into a remote ECS session without verifying management access.

## 31.4 Reproducibility and safety

Record commit SHA, OS/kernel, DPDK/build options, NIC/PMD, CPU/NUMA, queue/descriptors, Hugepages, mempool, generator version, packet size, flow count, rate, duration and raw counters. Report offered, RX, processed, drops, TX, loss, P99, CPU and mempool watermarks.

Do not test unauthorized public addresses. Never bind the only management NIC to vfio-pci/UIO. Do not disable IOMMU/security features by default. Restrict traffic to isolated links and handle PCAPs as potentially sensitive data.

## Lab

Create an offline PCAP path that invokes the parser/analyzer and emits a stats snapshot. Document which later steps require dedicated hardware.

## Review questions

1. Why isolate management and test data planes?
2. How do you verify the NIC driver and NUMA node?
3. How does offline PCAP replay differ from PMD validation?
4. Which DPDK operations should not be attempted on a one-NIC remote ECS?
5. What environment fields are required for reproducibility?
