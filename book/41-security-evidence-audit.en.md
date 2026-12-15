# Chapter 41: Security Events, Evidence Chains, and Auditability

![Figure 41-1](figures/ch41/fig-41-01.en.svg)

*Figure 41-1 (conceptual illustration).*

A detection result is useful for investigation only when it is linked to observations, a time window, policy version and mitigation action. This chapter defines a minimal, verifiable and correlatable evidence model.

## 41.1 Evidence pipeline

~~~mermaid
flowchart TD
 O["Packet / flow observations"] --> F["Windowed feature snapshot"]
 F --> D["Detection decision + reason"]
 D --> P["Policy version + rule ID"]
 P --> A["Mitigation action"]
 A --> E["Append-only event"]
 E --> H["Hash / sequence / timestamp"]
 H --> X["Export / audit storage"]
~~~

## 41.2 Event schema

Include event_id, sensor_id, service_id, window start/end, time source and clock offset, protocol/aggregation dimensions, feature summary, sampling/drop visibility, rule_id, policy_version, model version, decision, confidence, action, counter deltas, configuration digest and actor identity.

Do not store every payload by default. Prefer necessary metadata, aggregates and a small number of authorized samples. Define access control, redaction, retention and deletion policies.

## 41.3 Time and integrity

Use a monotonic clock for data-plane rates. Cross-device correlation requires synchronized wall-clock time and recorded NTP/PTP state and estimated offset. A sequence number plus previous-event digest and current-event digest can form a hash chain to detect modification, deletion or reordering.

A hash chain cannot stop an attacker with control of the storage from rewriting the entire chain. Stronger assurance requires periodically anchoring a root digest in independent, controlled audit storage and protecting signing keys.

## 41.4 Evidence quality and limitations

Record observation point (ingress/egress/request-only/response-only), TLS decryption status, sampling, packet loss, asymmetric routing and missing metrics. Label inferred features with confidence and limitations; correlation is not causation.

## 41.5 Lab and review

Test policy updates, alerts, false-positive retractions, clock skew, event loss, reordering and tampering. Verify events link to the original window, rule, policy version, action and rollback. Explain why external anchoring is needed for stronger integrity claims.

1. Why link events to policy_version and rule_id?
2. When should monotonic versus wall-clock time be used?
3. Does a hash chain prove absolute authenticity and non-repudiation?
4. Which visibility limitations should accompany a detection result?
5. Design a minimal SYN-flood event schema.
