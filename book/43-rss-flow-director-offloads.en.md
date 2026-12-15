# Chapter 43: RSS, Flow Director, and NIC Hardware Offloads

![Figure 43-1](figures/ch43/fig-43-01.en.svg)

*Figure 43-1 (conceptual illustration).*

Hardware offloads can reduce per-packet CPU work, but support depends on NIC, PMD, firmware, driver and DPDK release. Probe capabilities first, then select hardware paths with a tested software fallback.

## 43.1 Data path

~~~mermaid
flowchart TD
 P["Port capability query"] --> C{"Feature supported?"}
 C -->|Yes| H["Configure RSS / flow steering / offload"]
 C -->|No| S["Software classification fallback"]
 H --> V["Validate rules and queue distribution"]
 S --> V
 V --> M["Measure throughput / loss / CPU"]
 M --> R["Record NIC / PMD / firmware / DPDK"]
~~~

## 43.2 RSS

RSS hashes selected packet-header fields and maps flows to RX queues through an indirection table. Check supported hash types, key length, RETA size, symmetric RSS support and queue limits. RSS distributes traffic; it is not full application-layer classification. A flow normally retains queue affinity.

## 43.3 Flow Director and rte_flow

Flow Director is a steering feature available on some NICs. rte_flow is DPDK's generic flow-rule API. Supported patterns, actions, priorities, counters, RSS/drop actions and hardware offload vary by device. API availability does not guarantee a rule executes in hardware.

Check rule creation results and offload flags. Where available, query rule counters and validate hits using captures and queue counters. Hardware rule tables are finite; define quotas and fallback behavior.

## 43.4 Offloads and software fallback

Common offloads include checksum, VLAN strip/insert, TSO/LRO (subject to device and application suitability), RSS and flow classification. Offloads can change mbuf metadata or on-wire representation; parsers must account for hardware processing. Security appliances should be cautious with aggregation features that change packet visibility or boundaries.

## 43.5 Lab and review

Query Ethdev device information, RX/TX offload capabilities, RSS types, queue limits and rte_flow validation. Enable features one at a time. Compare hardware and software classification for throughput, CPU, loss, rule capacity, queue distribution and fallback. Record NIC, firmware, PMD and DPDK versions.

1. How do RSS and Flow Director differ?
2. Does successful rte_flow creation guarantee hardware offload?
3. How can you prove a rule steers traffic to the intended RX queue?
4. How do VLAN strip and checksum offload affect parsing?
5. How should software classification take over when hardware rule capacity is exhausted?
