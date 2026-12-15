# Chapter 35: UDP Flood and Reflection/Amplification Defense

![Figure 35-1](figures/ch35/fig-35-01.en.svg)

*Figure 35-1 (conceptual illustration).*

UDP has no handshake and can be used for high-PPS floods or reflection/amplification. Distinguish direct floods, reflected responses, legitimate bursts and high-volume UDP services.

## Detection path

~~~mermaid
flowchart TD
 P["Bounded Ethernet/IP/UDP parser"] --> V["Validate IP/UDP lengths"]
 V --> F["Aggregate by destination service"]
 F --> R["PPS / BPS / source / port features"]
 R --> C["Capacity and policy correlation"]
 C --> D["Global + service + source budgets"]
 D --> A["Allow / rate-limit / drop"]
 A --> E["Reason-coded evidence"]
~~~

Observe PPS, bandwidth, packet-size distribution, source diversity, destination-port concentration, UDP payload lengths, service distribution, RX missed, CPU and mempool watermarks. No single source reputation or port signal is sufficient.

At the victim, reflected traffic may originate from legitimate reflectors. One-way observation cannot reliably identify the original requester; additional protocol evidence or upstream/reflector telemetry may be required.

Perform cheap stateless validation before allocating flow state. Use global → service/VIP → source budgets. Spoofable source addresses mean per-source limits are not sufficient. If only one direction is visible, do not assume request/response pairing is available.

DNS, QUIC, real-time media and games have legitimate bursts; establish service-specific baselines and rollback controls.

## Lab and review

Replay benign peaks, small-packet PPS floods, large-packet bandwidth floods, distributed low-rate traffic and simulated reflected responses in an isolated lab. Report PPS/BPS, false positives, detection latency, CPU, memory and state peak.

1. Why is bandwidth alone insufficient for UDP flood detection?
2. Why is the original requester hard to identify from victim-side one-way traffic?
3. Why validate statelessly before allocating flow state?
4. Why do DNS, QUIC and media need different baselines?
5. Design global/service/source budgets for a UDP service.
