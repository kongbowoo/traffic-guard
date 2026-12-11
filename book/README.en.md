# Learning DPDK: From Fundamentals to Traffic Analyzer

[简体中文](README.md) | English

This book uses Traffic Analyzer as a running example to teach DPDK architecture, EAL, Hugepages, mempools and mbufs, Ethdev ports and queues, burst I/O, lcores, RSS, NUMA, and performance validation.

> **Implementation boundary:** DPDK APIs and PMD capabilities vary by release. Verify examples against the headers and documentation installed on the target host. This repository currently uses one RX queue and one packet worker; the application explicitly rejects configurations requesting multiple RX queues. The book distinguishes implemented behavior from proposed designs.

## Learning outcomes

You will learn why DPDK uses user-space polling and burst I/O; how to inspect an installation and understand EAL arguments; how mbuf memory and ownership work; how to configure Ethdev ports and queues; how to write a safe receive loop; and how to reason about queue-to-core mapping, RSS, NUMA, and multi-worker architecture.

## Prerequisites

Basic Linux command-line skills, Ethernet/IP/TCP/UDP fundamentals, C pointers and structures, Git, CMake, and GCC. Prior DPDK experience is not required.

## 48-Chapter Course Structure

The complete curriculum is organized into four parts: Fundamentals (01–08), Intermediate (09–18), Advanced (19–30), and Network Security Practicum (31–48). See the [course roadmap](course-roadmap.md).

## Chapters

| Chapter | Topic |
|---|---|
| [1. What is DPDK?](01-what-is-dpdk.md) | Packet path, polling, PMDs, trade-offs |
| [2. Environment and EAL](02-environment-eal.md) | Installation checks, Hugepages, EAL arguments |
| [3. Memory and mbufs](03-memory-mbuf.md) | Mempools, mbuf layout, segments, ownership |
| [4. Ethdev and queues](04-ethdev-queues.md) | Ports, RX/TX queues, descriptors |
| [5. Burst I/O](05-packet-loop.md) | Receive loop, TX ownership, parsing and freeing |
| [6. lcores, RSS, NUMA](06-lcore-rss-numa.md) | Queue/core mapping and scalable design |
| [7. Code walkthrough](07-traffic-analyzer-walkthrough.md) | Mapping concepts to this repository |
| [8. First EAL program](08-eal-first-program.md) | Build and run a minimal DPDK application |
| [9. mbuf practice](09-mbuf-practice.md) | Create a mempool and manage mbufs |
| [10. First RX application](10-first-rx-app.md) | Configure an Ethdev port and poll an RX queue |
| [11. Safe packet parsing](11-packet-parse.md) | Validate Ethernet, IPv4, and UDP boundaries |
| [12. Multi-core design](12-multi-core-design.md) | Evolve from one worker to multiple queues |
| [13. rte_ring](13-rte-ring.md) | Ring queues, concurrency modes, and ownership |
| [14. rte_hash](14-rte-hash.md) | Hash indexing and flow-state lookup |
| [15. rte_timer](15-rte-timer.md) | Timers and periodic maintenance |
| [16. CPU cache and false sharing](16-cache-and-false-sharing.md) | Cache lines, data layout, worker-local counters |
| [17. NUMA memory placement](17-numa-memory-placement.md) | CPU, NIC, mempool, and memory locality |
| [18. RSS and multi-queue design](18-rss-multi-queue-design.md) | RSS, queue mapping, and multi-worker evolution |
| [19. High-performance forwarding](19-packet-forwarding.md) | RX/TX ownership, forwarding path, congestion handling |
| [20. ACL and five-tuple classification](20-acl-five-tuple-classification.md) | Hash, LPM, ACL, and rule lifecycle |
| [21. Data-plane benchmarking](21-dataplane-benchmarking.md) | Mpps, loss, tail latency, reproducible tests |
| [22. SYN rate limiting](22-syn-rate-limiting.md) | Token bucket, worker-local state, rate-limit validation |
| [23. Hierarchical rate limiting](23-hierarchical-rate-limiting.en.md) | Global, service, and source budgets for SYN flood defense |
| [24. IPv6 data plane](24-ipv6-dataplane.en.md) | Extension headers, fragments, parser budgets, safe boundaries |
| [25. Data-plane observability](25-dataplane-observability.en.md) | Queues, drops, resource watermarks, and diagnosis |
| [26. Configuration control plane](26-configuration-control-plane.en.md) | Validation, versioned publication, rollback |
| [27. Rule lifecycle and RCU](27-rule-lifecycle-rcu.en.md) | Immutable rules, QSBR, safe reclamation |
| [28. Flow-state lifecycle](28-flow-state-lifecycle.en.md) | Flow aging, state exhaustion, bounded reclamation |
| [29. Attack detection engine](29-attack-detection-engine.en.md) | Multi-signal correlation, adaptive thresholds, evidence |
| [30. End-to-end defense system](30-end-to-end-defense-system.en.md) | Control/data planes, testing, release gates |
| [31. Security lab environment](31-security-lab-environment.en.md) | Topology, isolation, inventory, safety boundaries |
| [32. VLAN and tunnel parsing](32-vlan-tunnel-parsing.en.md) | VLAN/QinQ, VXLAN/GRE, encapsulation bounds |
| [33. IP fragmentation and evasion](33-fragmentation-evasion.en.md) | IPv4/IPv6 fragments, reassembly budgets |
| [34. SYN flood defense lab](34-syn-flood-defense-lab.en.md) | Initial SYN, hierarchical limits, evidence |
| [35. UDP flood defense](35-udp-flood-defense.en.md) | PPS/BPS, reflection, hierarchical budgets |
| [36. DNS random-subdomain defense](36-dns-random-subdomain-defense.en.md) | QNAME features, n-gram, request-side detection |
| [37. DNS protocol resource protection](37-dns-protocol-resource-protection.en.md) | EDNS, TCP fallback, compression pointers, cache |
| [38. HTTP/2 resource exhaustion](38-http2-resource-exhaustion.en.md) | Rapid Reset, CONTINUATION, visibility limits |
| [39. TLS fingerprinting and PQC handshake identification](39-tls-pqc-fingerprinting.en.md) | JA4, supported groups, advertised vs negotiated evidence |
| [40. Dynamic DDoS policy control](40-dynamic-ddos-policy-control.en.md) | Resource feedback, hysteresis, safe rollback |
| [41. Security evidence and audit](41-security-evidence-audit.en.md) | Evidence chains, time, hash chain, audit |
| [42. Inline, bypass and failover](42-inline-bypass-failover.en.md) | BGP diversion, return-path symmetry, fail-open/closed |
| [43. RSS, Flow Director and hardware offloads](43-rss-flow-director-offloads.en.md) | rte_flow, capability probing, software fallback |
| [44. SR-IOV, Virtio and virtualized data planes](44-sriov-virtio-virtualization.en.md) | PF/VF, IOMMU, virtqueue, vhost |
| [45. Kubernetes and cloud-native integration](45-kubernetes-cloud-native-integration.en.md) | Pod UID, EndpointSlice, watch and policy sync |
| [46. Fuzzing, PCAP and adversarial testing](46-fuzz-pcap-adversarial-testing.en.md) | Harness, sanitizers, corpus and regression |
| [47. SIMD, prefetch and performance tuning](47-simd-prefetch-performance-tuning.en.md) | Vectorization, cache locality, P99 |
| [48. Capstone: auditable DDoS defense prototype](48-capstone-forensic-ddos-prototype.en.md) | Detection plugins, policy control, evidence and acceptance |
| [Example code](examples/README.md) | Standalone C examples |
| [Labs](labs/README.md) | Environment, build, validation, safety |
| [Exercises and answers](exercises.md) | Chapter review |

## Code map

| Concept | Repository path |
|---|---|
| Port and queue configuration | include/dpdk_adapter.h |
| EAL, mempool, Ethdev setup | src/dpdk_adapter.c |
| Burst receive/transmit wrappers | src/dpdk_adapter.c |
| Packet processing and mbuf release | src/app/main.c |
| Concurrency contract | docs/architecture.md |

## Safety

Never bind the only management NIC of a remote ECS instance to vfio-pci or UIO. SSH may be disconnected immediately. Cloud virtual NICs may not be available to a DPDK PMD. Verify instance, NIC, driver, and provider support first; use a recoverable lab host.

## References

- [DPDK documentation](https://doc.dpdk.org/guides/)
- [DPDK API reference](https://doc.dpdk.org/api/)
- [DPDK source](https://github.com/DPDK/dpdk)
- [Project architecture](../docs/architecture.md)
