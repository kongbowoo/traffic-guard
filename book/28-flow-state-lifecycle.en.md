# Chapter 28: Flow-State Lifecycle, Aging, and Resource-Exhaustion Defense

![Figure 28-1](figures/ch28/fig-28-01.en.svg)

*Figure 28-1 (conceptual illustration).*

A flow table must provide fast lookup while bounding memory, controlling expiration work and remaining predictable under adversarial churn.

## 28.1 Flow key and state

A dual-stack key should include address family, protocol, complete source/destination addresses, ports and explicit port-validity metadata. Protocol state differs: TCP, UDP and ICMP must not be forced into an undefined generic connection state.

State may include creation/last-seen monotonic timestamps, packet/byte counters, observed TCP flags (not proof of endpoint state), policy version, timeout class, owner worker and memory accounting.

## 28.2 Lifecycle

~~~mermaid
stateDiagram-v2
 [*] --> New: first packet
 New --> Active: valid activity
 Active --> Active: packet update
 Active --> Expired: idle timeout
 New --> Expired: incomplete timeout
 Active --> Evicted: resource pressure
 Expired --> Reclaimed: safe to free
 Evicted --> Reclaimed: safe to free
 Reclaimed --> [*]
~~~

Expired does not mean immediately reclaimable. Other components may still hold references.

## 28.3 Aging strategies

Use protocol/state-specific timeout classes and monotonic time. Do not create an OS timer for every flow. A timing wheel provides efficient coarse-grained expiration; a hierarchical wheel covers multiple time scales; a min-heap provides precise ordering at higher update cost; full-table scans are simple but can create CPU spikes. DPDK timers are useful for periodic work, but one timer per flow needs careful cost evaluation.

## 28.4 Exhaustion controls

Set hard global and per-worker limits, tenant quotas, separate half-open quotas, flow-creation rate limits, bounded cleanup work per iteration, and explicit admission policy. Validate packets before allocating state. Under random five-tuple churn, use bounded admission and counters rather than unbounded allocation.

Prefer RSS/software flow affinity so one worker owns a flow. Cross-worker migration requires an explicit ownership-transfer protocol.

## 28.5 Validation

Test short/long and one-way flows, reordering, duplicates, half-open TCP, random tuple churn, hash collisions, table-full behavior, clock boundaries and worker shutdown. Verify hard capacity, bounded cleanup cost, explainable eviction reasons and absence of use-after-free/double-free.

## Review questions

1. Why can an expired entry still be unsafe to free?
2. Compare timing wheels and min-heaps.
3. How do you defend against random five-tuple state exhaustion?
4. Why prefer flow affinity and a single owner?
5. Design a table-full admission/eviction policy and explain its false-positive risk.
