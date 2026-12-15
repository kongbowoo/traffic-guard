# Chapter 45: Kubernetes and Cloud-Native Traffic Defense Integration

![Figure 45-1](figures/ch45/fig-45-01.en.svg)

*Figure 45-1 (conceptual illustration).*

Cloud workloads are dynamic: Pods roll, scale and move. A Pod IP is not a stable security identity. A defense system should use Kubernetes object identity and labels, then compile them into data-plane policies.

## 45.1 Control and data planes

~~~mermaid
flowchart TD
 API["Kubernetes API"] --> W["Watch / Informer"]
 W --> N["Normalize Pod / Service / EndpointSlice"]
 N --> P["Policy compiler"]
 P --> V["Versioned policy snapshot"]
 V --> D["DPDK / gateway workers"]
 D --> M["Counters / events"]
 M --> C["Controller feedback"]
 C --> API
~~~

## 45.2 Identity and lifecycle

A Pod UID uniquely identifies a Pod instance; namespace/name can be reused and should not be the only instance key. A Service is a stable service abstraction, while EndpointSlice represents backend endpoints. Preserve namespace, service account, labels, Pod UID, node and IP/port mapping, and define how label changes and termination are handled.

## 45.3 Watch, resync and eventual consistency

Controllers use list/watch or informers to observe changes. Watches can disconnect, resource versions can expire and events can be duplicated. Implement periodic resync, idempotent processing, resourceVersion management and full-snapshot replacement. Never assume exactly-once event delivery or that incremental events alone can reconstruct state.

Publish policies with a generation/version. Data-plane workers switch only to a fully validated immutable snapshot; reclaim the old snapshot after readers have safely exited. The Kubernetes API must never be called in the per-packet fast path.

## 45.4 Pod churn and policy removal

On Pod creation, register identity and a restrictive default policy; add it to service traffic according to readiness and EndpointSlice state. On deletion or IP reuse, remove the old UID binding. Policy keys should combine stable identity with current endpoint mapping to prevent a reused IP inheriting a previous Pod's rules.

For short-lived Pods, avoid one expensive hardware rule per instance. Aggregate by service, namespace or label where appropriate, with quotas, TTLs and a bounded cleanup queue.

## 45.5 RBAC and security

Grant the controller only required get/list/watch permissions. Authorize writes to CRDs or status resources separately. Validate labels, annotations and CRD input against schemas; never convert untrusted metadata directly into arbitrary data-plane rules. If the API is unavailable, retain the last-known-good policy and expose policy staleness.

## 45.6 Lab and review

Use kind, minikube or an isolated cluster. Simulate Deployment scaling, rolling upgrades, Pod IP changes, EndpointSlice updates, watch interruption and reconnection.

Acceptance: no duplicate or leaked rules; IP reuse does not inherit an old Pod UID policy; snapshots switch atomically; RBAC is minimal; measure convergence time from Kubernetes event to data-plane activation.

1. Why is a Pod IP not a durable security identity?
2. What do Pod UID, Service and EndpointSlice represent?
3. How should a controller recover from watch disconnection or expired resourceVersion?
4. Why publish policy snapshots atomically?
5. Design a regression test for Pod deletion followed by IP reuse.
