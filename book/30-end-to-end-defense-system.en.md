# Chapter 30: Building an End-to-End DPDK Network Security System

![Figure 30-1](figures/ch30/fig-30-01.en.svg)

*Figure 30-1 (conceptual illustration).*

This chapter combines packet ingress, parsing, state, detection, policy, observability, rollback and validation into an engineering system. It distinguishes the reference architecture from features already implemented in the repository.

## 30.1 Reference architecture

![Figure 30-1 End-to-end defense system boundaries](figures/ch30/fig-30-01.en.svg)

*Figure 30-1 End-to-end defense system boundaries (conceptual).* 

~~~mermaid
flowchart TB
 subgraph CP["Control Plane"]
 CFG["Config / API"] --> V["Validation + versioning"]
 V --> R["Rule and policy manager"]
 R --> S["Immutable snapshots"]
 end
 subgraph DP["DPDK Data Plane"]
 NIC["NIC / PMD"] --> RX["RX queues + RSS"]
 RX --> W["Worker-local pipeline"]
 W --> P["Bounded parser"]
 P --> F["Flow/source state"]
 F --> D["Detection features"]
 D --> A["Policy decision"]
 A --> TX["TX / forward"]
 A --> DROP["Drop + reason counters"]
 end
 S --> W
 W --> M["Worker-local metrics"]
 M --> E["Exporter / event collector"]
 E --> DASH["Monitoring"]
 R --> AUD["Audit"]
~~~

## 30.2 Fast-path responsibilities

Receive a burst, validate bounds, normalize metadata, perform cheap ACL/rate checks, update worker-local counters, then forward, hand off or drop. Every mbuf must have exactly one owner. Unsent TX mbufs remain application-owned.

Never synchronously access files, databases, logs, DNS or remote APIs in the packet loop. Move rule construction, aggregation, alerts and audit export to control/background workers.

## 30.3 Engineering invariants

- Every RX mbuf is freed exactly once or transferred to a defined owner.
- Every flow/state has one owner or an explicit synchronization protocol.
- Flow tables, event queues and reassembly caches have hard capacity limits.
- Every parser read checks remaining bytes.
- Policies are published as versioned snapshots.
- Old objects are reclaimed only after readers release them.
- Every drop has a reason code and aggregate counter.
- Overload behavior is explicit and bounded.

## 30.4 Failure handling

| Failure | Expected handling |
|---|---|
| Invalid config | Keep last known-good snapshot |
| Worker does not ACK | Stop commit or enter defined degraded mode |
| Flow table full | Bounded admission/eviction |
| Mempool low | Alert, restrict new state, recover resources |
| TX backpressure | Bounded retry; handle unsent mbufs |
| Port down | Alert and topology-specific failover |
| Rule update fails | Keep old version and support rollback |
| Exporter blocks | Bounded buffer; count dropped low-priority events |

## 30.5 Performance budget

Measure RX, parsing, lookup, policy, state update and TX separately. Use A/B tests to quantify each feature's incremental cost. Report Mpps, loss, P99 latency, CPU, mempool low-water mark and long-run stability across frame sizes, flow counts, burst sizes, queues and NUMA placement.

## 30.6 Release gates

Require unit tests, parser fuzzing, sanitizers, concurrency/lifecycle stress, config rollback tests, state-churn and table-full tests, false-positive assessment, target-PMD hardware validation, soak testing and operational runbooks. Hardware tests require a dedicated recoverable host; never bind the only remote ECS management NIC to vfio-pci/UIO.

## 30.7 Implementation roadmap

| Stage | Deliverable | Exit criteria |
|---|---|---|
| A. Reliability | Parser fuzzing, mbuf ownership, counter semantics | Stable CI and boundary tests |
| B. State | Flow ownership, aging wheel, hard limits | Bounded memory under churn |
| C. Policy | Immutable rules, versioning, safe reclaim | No UAF during update/rollback |
| D. Detection | Hierarchical limits, reason codes, false-positive tests | Offline/replay acceptance |
| E. Observability | Metrics, events, dashboard | Diagnosable failures, bounded overhead |
| F. Hardware | PMD, RSS, queues, soak tests | Target hardware acceptance |

The repository currently has a single RX queue/worker constraint. Multi-queue operation, full IPv6 parsing, dynamic rule publication and the complete defense pipeline remain future implementation work until code and tests demonstrate otherwise.

## Capstone

Build an offline SYN-flood defense prototype from PCAP or deterministic packet input. Identify initial SYNs, aggregate by service, implement global/service/source budgets, emit policy-versioned events, and compare legitimate peaks, single-source floods, distributed low-rate traffic and random-source churn. Report detection latency, false positives, state peak, CPU and memory. Only then proceed to a dedicated NIC integration.

## Review questions

1. Draw the control/data-plane boundary and all cross-thread messages.
2. List five mbuf, flow or configuration lifecycle invariants.
3. Define fallbacks for a full flow table, low mempool and TX backpressure.
4. Design an evidence chain from alert to policy version.
5. Define hardware, performance, security and operational release gates.
