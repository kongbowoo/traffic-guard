# Chapter 42: Inline Forwarding, Traffic Diversion, and Failover

![Figure 42-1](figures/ch42/fig-42-01.en.svg)

*Figure 42-1 (conceptual illustration).*

Detection and blocking capabilities depend on the actual forwarding topology. Passive mirroring, inline deployment, BGP diversion and request-direction-only observation are not interchangeable.

## 42.1 Deployment modes

~~~mermaid
flowchart TB
 subgraph Inline["Inline"]
 C1["Client"] --> D1["Security appliance"] --> S1["Server"]
 end
 subgraph Mirror["Passive mirror"]
 SW["TAP / SPAN"] -.copy.-> D2["Sensor"]
 SW --> S2["Original path"]
 end
 subgraph Routed["Routed / BGP diversion"]
 U["Upstream"] --> R["Route to protected prefix"]
 R --> D3["Scrubber / DDoS device"]
 D3 --> G["Service gateway"]
 G -.->|defined return route| D3
 end
~~~

- **Inline:** Original packets traverse the appliance, which can forward or drop them. Device failure may affect service.
- **Mirror:** The sensor receives copies and cannot directly drop the original packets; mitigation must be performed by a switch, router or firewall.
- **BGP diversion:** Upstream routing directs a protected prefix to a scrubbing device. Cleaned traffic needs a defined next hop and return path.

## 42.2 Symmetry and state

Stateful inspection depends on seeing both directions or having explicit flow affinity. If request and response traverse different devices/workers, TCP state, counters and policy may diverge. Use symmetric routing, bidirectional RSS/tunnel affinity, state synchronization or stateless policies where appropriate. BGP diversion does not inherently guarantee symmetric return traffic.

## 42.3 Request-only visibility

A request-only DNS sensor can extract QNAME, QTYPE, source/destination and query rate, but cannot directly observe NXDOMAIN responses, resolution success or response amplification. If the device receives original packets after static diversion rather than mirrored copies, it can drop/forward only when it is actually on the forwarding path and controls the next hop.

## 42.4 Failure modes

Define actions for link down, process exit, port reset, TX backpressure, control-plane loss, route withdrawal and state exhaustion. Choose fail-open or fail-closed per service and security requirements. A passive sensor usually requests upstream mitigation; an inline device needs a hardware bypass or external bypass path if supported.

## 42.5 Lab and review

Use an isolated virtual topology or dedicated dual-NIC lab to validate routes, next hops, ARP/ND, MTU, VLAN, TTL/hop limit, return paths and failover. Save bidirectional captures and route snapshots. Never experiment with binding, BGP changes or failover on a remote ECS's only management NIC.

1. Why can't a mirror sensor directly drop original packets?
2. Why doesn't BGP diversion guarantee symmetric return routing?
3. What are the visibility limits of a request-only DNS sensor?
4. How should fail-open and fail-closed be selected?
5. Design a test that proves the return path.
