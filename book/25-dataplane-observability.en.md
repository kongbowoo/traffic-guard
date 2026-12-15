# Chapter 25: DPDK Data-Plane Observability and Diagnosis

![Figure 25-1](figures/ch25/fig-25-01.en.svg)

*Figure 25-1 (conceptual illustration).*

A useful data plane must explain where packets are lost, not merely report a total packet count. Counters should distinguish NIC reception, application polling, parsing, policy decisions, transmission, and resource failures.

## 25.1 End-to-end counters

| Metric | Meaning |
|---|---|
| offered_packets | Packets the traffic generator attempted to send |
| nic_rx_packets | Packets reported received by NIC/PMD |
| app_rx_packets | Packets returned by the application's RX burst |
| parsed_packets | Packets successfully parsed |
| policy_drop_packets | Packets intentionally rejected by policy |
| parse_error_packets | Malformed or truncated packets |
| tx_accepted_packets | Packets accepted by TX burst |
| tx_unsent_packets | Packets not accepted by TX burst |
| mbuf_alloc_failures | Failed mbuf allocations |

Counters from different layers may have different semantics and reset behavior. Align sampling windows and document the source of each counter before deriving loss.

## 25.2 Worker-local counters

Update worker-local counters on the fast path and aggregate them periodically. Avoid a global lock or synchronous log write for every packet. Define whether counters are monotonic or interval-based, how snapshots are collected, and how worker restarts affect totals.

## 25.3 Queue and resource telemetry

Collect per-queue packets, errors and missed counts where supported by the PMD; worker burst sizes and empty polls; mempool availability and low-water marks; descriptor configuration; lcore CPU and NUMA placement; policy-table occupancy and update failures; and bounded-state eviction rates.

PMDs do not expose identical statistics. Probe capabilities and mark unsupported fields as unavailable; do not report missing data as zero.

## 25.4 Metrics, logs, and events

- **Metrics:** low-cardinality aggregates such as packets/s and drops by reason.
- **Logs:** low-frequency state changes, configuration failures, and summaries.
- **Events:** investigation records with policy version and time window.
- **Packet capture:** only with authorization, sampling, and a defined privacy policy.

Do not use source IPs, five-tuples, or arbitrary domain names as Prometheus labels. Attacker-controlled high-cardinality labels can exhaust the monitoring system.

## 25.5 Diagnosis examples

| Symptom | First checks |
|---|---|
| RX missed rises while CPU is not saturated | RSS skew, queue count, NUMA, RX descriptors |
| Mbuf availability continually falls | Leaks, unsent TX ownership, long-lived references |
| Parse errors suddenly rise | Traffic changes, truncation, parser regression |
| One worker has much higher PPS | RSS key, indirection table, flow distribution |
| Policy drops spike | Policy version, thresholds, false positives |
| TX unsent rises | Egress link, TX queue, congestion and retry budget |

## 25.6 Acceptance tests

Inject normal traffic, malformed packets, policy drops, and TX backpressure in a controlled lab. Verify that each condition increments the correct counter. Record time windows, configuration version, traffic-generator settings, and raw counter snapshots. Include telemetry CPU and memory overhead in performance tests.

## Review questions

1. How do offered, NIC RX, app RX, parsed, and TX accepted differ?
2. Why should drop reasons remain separate?
3. Why are source IPs unsafe as Prometheus labels?
4. What can cause a steadily falling mbuf availability count?
5. How can counters distinguish NIC/queue loss from intentional policy drops?
