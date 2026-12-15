# Chapter 23: Hierarchical Rate Limiting and SYN Flood Defense

![Figure 23-1](figures/ch23/fig-23-01.en.svg)

*Figure 23-1 (conceptual illustration).*

A per-source token bucket is not sufficient against distributed low-rate traffic or source-address churn. A resilient design applies multiple budgets to each initial SYN and rejects the packet if any applicable layer is exhausted.

## 23.1 Budget hierarchy

~~~mermaid
flowchart TD
 P["Parsed initial SYN"] --> G{"Device global budget"}
 G -->|Reject| GD["Drop: global limit"]
 G -->|Pass| V{"Destination/service budget"}
 V -->|Reject| VD["Drop: service limit"]
 V -->|Pass| S{"Source-address budget"}
 S -->|Reject| SD["Drop: source limit"]
 S -->|Pass| A["Continue pipeline"]
~~~

The decision is:

`allow = global_allow AND service_allow AND source_allow`

A common evaluation order is global, service, then source. Fixed-size, low-cost budgets can reject excess traffic before the high-cardinality source table is accessed.

## 23.2 Budget semantics

- **Global budget:** protects device CPU and aggregate packet-processing capacity.
- **Service/VIP budget:** protects a destination service from becoming a hotspot.
- **Source budget:** limits bursts from an individual source.
- **Tenant or protocol budgets:** optional dimensions when policy requires isolation.

Token-bucket capacity controls burst allowance; refill rate controls the long-term average. Both values must be derived from measured legitimate traffic and service capacity.

## 23.3 Multi-worker accounting

If every worker receives an independent 5,000 SYN/s bucket, four workers may collectively allow approximately 20,000 SYN/s. To preserve a 5,000 SYN/s system budget, divide the budget into worker-local quotas or use a low-frequency controller to redistribute quotas. A shared atomic counter may provide a tighter aggregate cap but can cause cache-line contention; benchmark before adopting it.

## 23.4 Source table churn

A fixed-capacity source table bounds memory but does not prevent churn. An attacker can generate many source addresses that collide in the same set and evict legitimate state. Global and service budgets remain effective even when per-source state is being replaced.

Monitor occupancy, replacement rate, new-entry rate, and drops by layer. Do not treat a bounded source table as a complete SYN flood defense.

## 23.5 Audit and observability

Record worker ID, destination/service, decision, reason (global/service/source), policy ID and version, and time window. Use monotonic time for rate calculations and wall-clock time for external audit correlation. Do not synchronously write a log for every packet; update worker-local counters or enqueue bounded events for background export.

## 23.6 Validation scenarios

Test single-source bursts, distributed low-rate sources, a hot VIP among several services, and randomized source-address churn. Record offered/received/processed/dropped PPS, CPU, replacement rate, legitimate-flow success, and P99 latency. Run attack simulations only in an isolated lab.

## Review questions

1. Why can distributed sources bypass a per-source threshold?
2. How does independent per-worker budgeting change the aggregate rate?
3. Why evaluate global and service budgets before the source table?
4. Why is a fixed-size table not sufficient by itself?
5. How can audit events be generated without synchronous per-packet I/O?
