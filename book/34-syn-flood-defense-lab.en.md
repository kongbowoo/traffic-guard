# Chapter 34: SYN Flood Detection and Mitigation Lab

![Figure 34-1](figures/ch34/fig-34-01.en.svg)

*Figure 34-1 (conceptual illustration).*

This chapter combines token buckets, hierarchical budgets, detection, evidence and release gates into an offline SYN-flood defense prototype. Use synthetic packets or authorized PCAPs only; do not send attack traffic to public networks.

## 34.1 Pipeline

~~~mermaid
flowchart TD
 I["PCAP / synthetic packets"] --> P["Bounded Ethernet/IP/TCP parser"]
 P --> S{"Initial SYN?"}
 S -->|No| O["Other traffic counters"]
 S -->|Yes| F["Aggregate by service and window"]
 F --> D["SYN rate / new-flow / source diversity"]
 D --> G["Global budget"]
 G --> V["Service/VIP budget"]
 V --> H["Source budget"]
 H --> A["Allow / rate-limit / drop"]
 A --> E["Event: policy version + reason"]
 E --> R["Metrics and evaluation"]
~~~

## 34.2 Initial SYN classification

An initial SYN normally has SYN=1 and ACK=0. SYN+ACK is a handshake response and must not be counted as an initial SYN. Malformed flag combinations, fragments and truncated packets should be classified as parser errors or unsupported, not guessed.

## 34.3 Features and budgets

Aggregate initial SYN PPS, new-flow rate, estimated unique sources, per-VIP concentration, source-table churn, completion proxies (only if observable), RX missed, worker CPU and mempool watermarks. Apply global → service/VIP → source budgets. Production values must come from measured service baselines, not tutorial examples.

## 34.4 Decision, false positives and evidence

Support allow, rate-limit and drop. Add burst allowance, business exceptions, separate enter/exit thresholds, minimum hold time, cooldown and manual rollback. Resource pressure is supporting evidence, not proof of an attack.

An event should include ID, window, service, initial SYN rate, new-flow rate, source diversity, budget state, policy version, rule ID, action, reason, counter deltas and visibility limitations. Avoid storing full payloads by default.

## 34.5 Validation and repository boundary

Test legitimate peaks, single-source bursts, distributed low-rate traffic, random source churn, SYN+ACK and malformed/fragmented TCP. Measure detection latency, precision/recall, false-positive rate, legitimate success, drop reasons, CPU, memory, state peak and recovery time.

The repository has SYN metadata and rate-limit primitives, but these primitives are not yet wired into the DPDK worker's real-time DROP path. Complete offline tests first; hardware integration also requires multi-queue ownership, safe config updates, counters and rollback.

## Review questions

1. Why separate initial SYN and SYN+ACK?
2. Why do distributed low-rate attacks need global and VIP budgets?
3. How can dynamic mitigation reduce false positives?
4. Design an auditable SYN-flood event.
5. What engineering work remains before real DPDK DROP integration?
