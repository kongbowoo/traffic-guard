# Chapter 38: HTTP/2 Resource-Exhaustion Detection and Network Defense

![Figure 38-1](figures/ch38/fig-38-01.en.svg)

*Figure 38-1 (conceptual illustration).*

HTTP/2 multiplexes streams over a TCP connection. Frame processing, stream lifecycle and compression state create resource-exhaustion surfaces. Network defense must correlate connection behavior with protocol-termination telemetry.

## Visibility-aware architecture

~~~mermaid
flowchart TD
 N["Network packets"] --> T["TCP stream reconstruction"]
 T --> V{"TLS termination / decryption visibility?"}
 V -->|Yes| H["HTTP/2 frame parser at visible endpoint"]
 V -->|No| C["Encrypted connection features only: rates / sizes / direction / TLS metadata"]
 H --> F["Frame / stream features"]
 C --> F
 F --> R["Reset / continuation / settings patterns, when visible"]
 R --> M["Gateway CPU / memory / latency telemetry"]
 M --> D["Risk decision with visibility confidence"]
 D --> A["Gateway / upstream mitigation"]
~~~

HTTP/2 commonly runs over TLS. Without decryption or telemetry at the TLS termination point, a network sensor cannot directly read encrypted frame types, stream IDs or header blocks. It can only use connection/handshake metadata, rates, packet sizes, directions and server resource metrics, with explicitly lower confidence.

Relevant patterns include rapid stream creation/cancellation (Rapid Reset-style), excessive CONTINUATION frames, abusive SETTINGS updates, HPACK dynamic-table/header decoding pressure, and connection/stream concurrency abuse. Packet-size patterns alone cannot prove a specific encrypted frame attack.

The HTTP/2 termination point should enforce concurrent-stream, header-list, frame/header-block processing, connection-rate and cancellation-rate limits. Correlate network connection metrics with active streams, RST_STREAM rate, CONTINUATION count, HPACK decode time, header bytes, queue depth, CPU and memory.

## Lab and review

Use an isolated local HTTP/2 service. Compare normal multiplexing, rapid cancellation, oversized headers, abnormal frame sequences and connection floods. Report endpoint metrics, network metrics, CPU/memory, success rate, P99 and false positives.

1. Can a non-decrypting sensor directly identify RST_STREAM or CONTINUATION?
2. How does Rapid Reset differ from ordinary request-rate spikes?
3. Why correlate connection metrics with active-stream metrics?
4. Where should HPACK resource limits be enforced?
5. Design an alert that states its encrypted-traffic visibility limitations.
