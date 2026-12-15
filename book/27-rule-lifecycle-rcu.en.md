# Chapter 27: Rule Lifecycle, Read-Mostly Concurrency, and Safe Reclamation

![Figure 27-1](figures/ch27/fig-27-01.en.svg)

*Figure 27-1 (conceptual illustration).*

Fast rule lookup is only part of an ACL engine. Updates must be deterministic, concurrent readers must never observe partial state, and old rule memory must not be freed while a worker still references it.

## 27.1 Immutable generations

Build a complete candidate rule set, validate capacity and overlaps, publish a new generation, let workers switch at safe points, and reclaim the old generation only after all readers have passed it.

~~~mermaid
flowchart TD
 A["Build candidate"] --> B["Validate rules and defaults"]
 B --> C["Publish immutable generation"]
 C --> D["Workers switch at safe point"]
 D --> E["Readers report quiescent state"]
 E --> F{"Grace period complete?"}
 F -->|No| E
 F -->|Yes| G["Reclaim old generation"]
~~~

An atomic pointer store prevents partial publication but does **not** prove that the old object can be freed. A reader may already hold the old pointer.

## 27.2 Reclamation strategies

Options include double buffering with explicit worker acknowledgements, epochs, reader tracking, RCU/QSBR, or reference counting. Evaluate update frequency, reader blocking behavior, atomic overhead, worker lifecycle and shutdown semantics.

DPDK provides RCU/QSBR-related APIs, whose exact interfaces and availability depend on the target DPDK release. In QSBR designs, readers report quiescent states and writers wait for a grace period before reclaiming retired objects. Define reader IDs, registration/offline behavior, reporting points, timeout policy and shutdown draining. Do not assume an idle polling loop automatically constitutes a valid quiescent state.

## 27.3 Deterministic matching

A rule may combine exact five-tuples, prefixes and ranges, requiring Hash, LPM and ACL structures. Define cross-table priority explicitly: configured priority, a documented specificity rule or rejection of ambiguous overlaps, stable rule ID tie-break, and an explicit no-match action. Never depend on hash iteration order.

## 27.4 Evidence and tests

Associate decisions with policy version, rule ID, action, reason and time window. Test continuous updates under load, paused workers, reader offline states, capacity exhaustion, priority conflicts and rollback. Use sanitizers and concurrency tests to detect use-after-free, double-free and data races. Measure update latency and retired-memory retention separately from packet-path cost.

This chapter describes a design pattern; it does not claim the repository currently integrates DPDK QSBR APIs or a hot-reload ACL engine.

## Review questions

1. Why is it unsafe to free an old rule set immediately after an atomic pointer swap?
2. Who reports a QSBR quiescent state and at which safe point?
3. What happens if a worker never reports quiescence?
4. How should priority work across Hash, LPM and ACL?
5. Design an auditable rule-version event.
