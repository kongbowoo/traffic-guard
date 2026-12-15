# Chapter 26: Configuration Management and the DPDK Control Plane

![Figure 26-1](figures/ch26/fig-26-01.en.svg)

*Figure 26-1 (conceptual illustration).*

A configuration system must do more than parse a file: it must safely publish changes to a running high-speed data plane. The control plane validates and versions configuration; workers consume complete, validated snapshots. Packet processing must never parse files or call management APIs.

## 26.1 Control/data-plane separation

~~~mermaid
flowchart LR
 U["CLI / Config / API"] --> P["Parse + schema validation"]
 P --> V["Semantic validation"]
 V --> C["Versioned immutable snapshot"]
 C --> Q["Bounded update channel"]
 Q --> W1["Worker 0"]
 Q --> W2["Worker 1"]
 Q --> WN["Worker N"]
~~~

Startup configuration (EAL, ports, queues, lcores) is distinct from runtime policy (VIPs, ACLs, rate limits) and observability settings. Port and queue changes may require device reconfiguration and must not be presented as ordinary hot updates.

## 26.2 Transactional publication

1. Bound the input size and parse the candidate.
2. Validate schema and semantics: rates, burst values, VIP uniqueness, rule count and memory limits.
3. Build an immutable snapshot and assign a monotonically increasing policy version.
4. Ask workers to prepare the version.
5. Collect ACK/NACK responses.
6. Commit only when all required workers are ready.
7. Retire the previous snapshot only after all readers have safely left it.
8. On failure, abort the candidate and keep the last known-good version.

~~~mermaid
sequenceDiagram
 participant API as Control Plane
 participant M as Snapshot Manager
 participant W as Workers
 API->>M: Submit candidate
 M->>M: Parse, validate, build vN
 M->>W: Prepare vN
 W-->>M: ACK / NACK
 alt all ACK
  M->>W: Commit vN
  W-->>M: Active vN
  M->>M: Reclaim old version after grace period
 else failure
  M->>W: Abort vN
  M->>M: Keep vN-1 active
 end
~~~

Workers switch at safe points and never block the packet loop waiting for the control plane. Use bounded queues or version notifications.

## 26.3 Failure policy and audit

Invalid updates must not partially modify active state. Expose active/pending version, apply success/failure, worker ACK count, apply latency and rollback count. Audit actor, reason, old/new version, content digest and result; never log secrets.

Use monotonic time for rate calculations and wall-clock time for external audit. Define fail-open/fail-closed behavior for each policy class instead of relying on accidental defaults.

## 26.4 Validation lab

Test valid updates, malformed configuration, capacity overflow, worker NACK, ACK timeout, concurrent submissions and rollback. Acceptance requires workers to reference only complete snapshots, failed updates to leave the active version intact, and old snapshots to be reclaimed only after readers have exited.

## Review questions

1. Why must the control plane not mutate an ACL array currently read by workers?
2. Why separate startup configuration from runtime policy?
3. Design a prepare/commit/abort state machine.
4. What should happen if one worker never ACKs?
5. How can the system prove an old snapshot is safe to free?
