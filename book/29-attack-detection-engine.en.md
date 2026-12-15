# Chapter 29: Network Attack Detection and Multi-Signal Correlation

![Figure 29-1](figures/ch29/fig-29-01.en.svg)

*Figure 29-1 (conceptual illustration).*

A detection engine should combine packet features, flow behavior, service pressure and policy outcomes into an explainable decision. Keep detection signals, attack conclusions and mitigation actions distinct.

## 29.1 Layered architecture

~~~mermaid
flowchart TD
 P["Bounded parser"] --> F["Cheap stateless filters"]
 F --> S["Flow/source/service counters"]
 S --> B["Behavioral features"]
 B --> D["Rules / statistical score"]
 D --> E["Evidence record"]
 E --> A["Mitigation policy"]
 A --> M["Allow / rate-limit / drop / upstream action"]
 M --> O["Counters + event export"]
~~~

Use cheap deterministic checks first. Complex aggregation belongs in worker-local counters or a slower control plane. Do not run unbounded regex, synchronous database queries or remote LLM calls per packet.

## 29.2 Observable features

Aggregate packet/byte rates, new-flow rate, unique-source estimates, SYN-without-ACK ratio, destination concentration, source/port distribution, parse/fragment ratios, worker CPU, RX missed, mempool watermarks and policy drops. Source entropy is affected by NAT, Anycast and sampling and must not be treated as standalone proof.

## 29.3 Detection tiers

1. Protocol and format invariants.
2. Rate thresholds based on service capacity and baseline.
3. Behavioral correlation across SYN ratio, new-flow rate, source diversity and service pressure.
4. Statistical deviations such as EWMA or sliding-window quantiles.
5. External intelligence with source, freshness and confidence.

Emit reason codes and feature snapshots, not only an opaque score. Any scoring model needs documented normalization, missing-value handling, windows, thresholds and model version.

## 29.4 SYN flood mitigation example

Identify initial SYNs, observe global and VIP new-flow rates, track source-table churn and worker pressure, apply global/service budgets, then per-source limits. Use configurable bursts and rollback to reduce false positives. This is a design workflow; the repository does not yet wire a complete detector into the DPDK DROP path.

## 29.5 Stable control loop and evidence

Dynamic thresholds can oscillate. Use slow control-plane updates, bounded adjustment steps, minimum hold times, hysteresis, cooldowns and manual override. CPU pressure alone does not prove a DDoS attack.

Evidence should include event ID, time window, service/protocol, aggregation dimensions, rule/model version, observed features, decision, confidence, mitigation action and counter deltas. Avoid storing all payloads by default.

## 29.6 Validation

Test legitimate peaks, single-source floods, distributed low-rate traffic, random tuple churn, malformed packets and mixed services. Measure detection latency, precision/recall, false-positive rate, legitimate success, mitigation overhead and recovery time.

## Review questions

1. Why is a detection signal not the same as an attack conclusion?
2. Select five SYN-flood features and explain their limitations.
3. Why keep complex statistics out of the packet fast path?
4. How does hysteresis reduce threshold oscillation?
5. Design an evidence record linked to a policy version.
