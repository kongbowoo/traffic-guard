# Chapter 48: Capstone — An Auditable DDoS Defense Prototype

![Figure 48-1](figures/ch48/fig-48-01.en.svg)

*Figure 48-1 (conceptual illustration).*

This chapter integrates the 48-chapter curriculum into a DPDK traffic-analysis and DDoS-defense prototype. The target is a runnable offline-analysis and controlled-lab workflow. Do not describe features that are not connected to the data plane as production defense capabilities.

## 48.1 Overall architecture

~~~mermaid
flowchart TB
 IN["PCAP / libpcap / DPDK RX"] --> PARSE["Bounded protocol parsers"]
 PARSE --> FEAT["Flow and window features"]
 FEAT --> DET["Detection modules"]
 DET --> DEC["Risk decision / reason codes"]
 DEC --> POL["Versioned policy controller"]
 POL --> DP["Rate-limit / forward / drop adapter"]
 DEC --> EV["Evidence event builder"]
 DP --> CNT["Counters / service metrics"]
 CNT --> POL
 EV --> AUD["Append-only audit / export"]
 CTRL["CLI / REST / config"] --> POL
~~~

## 48.2 Delivery phases and capability boundaries

**Phase A — Runnable foundation.** Reuse the repository's existing libpcap/DPDK capture adapters, protocol parsers, flow statistics and test framework. Implement offline PCAP input, deterministic window aggregation, a common event schema and reproducible reports first.

**Phase B — Detection modules.** Add plugin-style SYN/UDP rate features, DNS random-subdomain request-side features and visible TLS ClientHello metadata. For encrypted HTTP/2, provide connection-level features by default; precise frame detection requires TLS-termination telemetry or controlled decryption.

**Phase C — Policy simulation.** Implement NORMAL/WATCH/MITIGATE/RECOVER/MANUAL states, global/service/source budgets, versioned snapshots, rollback and audit. In offline mode, emit allow/rate-limit/drop decisions without affecting production networks.

**Phase D — Controlled data-plane integration.** In an isolated dual-NIC or virtual topology, implement DPDK worker policy execution, counters, failure handling and performance measurement. Multiqueue, hardware offload, BGP integration and real forwarding require separate acceptance tests.

## 48.3 Suggested common interfaces

A detection plugin consumes normalized packet/flow/window metadata and emits detection_result: module_id, window, service_id, features, risk_level, confidence, reason_codes and visibility_limits. A policy executor consumes an immutable policy_snapshot and emits action, rule_id, policy_version and counter_delta.

A minimum event contains event_id, sensor_id, window, observation_point, sampling/drop state, module_id, feature digest, decision, confidence, action, rule_id, policy_version, model/config version and rollback reference.

## 48.4 Acceptance matrix

| Scenario | Main validation | Metrics |
|---|---|---|
| Normal traffic / peak | Baseline and false positives | false positive, legitimate retention |
| SYN/UDP flood | Hierarchical budgets | detection latency, drop reason |
| DNS random labels | QNAME window features | precision/recall, false positives |
| TLS/PQC | ClientHello advertisement and visible negotiation | parse status, visibility confidence |
| Encrypted HTTP/2 | Connection risk correlated with endpoint metrics | P99, resource correlation |
| Policy failure | Version switch, API outage and rollback | convergence, rollback time |
| Evidence tampering | Hash chain and external anchoring | tamper detection |
| Performance stress | Fixed workload processing capacity | Mpps, loss, cycles/packet, P99 |

## 48.5 Deliverables and release gates

Deliver source code, architecture diagrams, sample configuration, offline PCAP/synthetic corpus generators, unit/integration tests, lab report, threat model, limitations and reproduction commands. Mark each feature as implemented and tested, offline prototype only, planned design or hardware-dependent.

Release gates: Linux build and CTest pass; applicable ASan/UBSan tests pass; PCAP regression corpus passes; false-positive/false-negative and performance reports are complete; policy rollback is verified; documentation links and bilingual content agree. CI software tests cannot substitute for real NIC/PMD performance, hardware offload or production failover validation.

## 48.6 Capstone exercises

1. Diagram the complete path from RX through detection, decision, policy execution and evidence export.
2. Define one common detection-plugin interface for SYN, UDP, DNS and TLS.
3. Use offline PCAPs to implement window features and deterministic detection reports.
4. Implement a versioned policy state machine with last-known-good rollback.
5. Generate traceable events for every decision and test local tamper detection.
6. Write performance and false-positive reports, stating which results have not been validated on a physical NIC.
