# Chapter 37: DNS Protocol Security and Resource Protection

![Figure 37-1](figures/ch37/fig-37-01.en.svg)

*Figure 37-1 (conceptual illustration).*

DNS defense must protect parsing, caching, transport and state resources, not just identify malicious names. Handle UDP, TCP, EDNS(0), truncation and TCP fallback explicitly.

## Safe parsing path

~~~mermaid
flowchart TD
 P["UDP/TCP DNS packet"] --> L["Validate IP and transport lengths"]
 L --> D["Validate DNS header and counts"]
 D --> Q["Bounded question/record parsing"]
 Q --> E["EDNS option budget"]
 E --> S["Policy / cache / rate controls"]
 S --> O["Counters and audit"]
~~~

DNS count fields are untrusted input and must not drive unbounded loops. Bound compression-pointer traversal and detect loops. Validate UDP length, TCP's two-byte message length prefix and DNS message length separately. TCP segments may split a DNS message, requiring bounded stream framing/reassembly.

EDNS(0) OPT records carry a UDP payload-size field and options. That advertised size is not the path MTU and does not guarantee the response size. Bound option count and lengths. The TC bit may trigger TCP fallback; a request-only sensor cannot fully observe response truncation and subsequent fallback.

Protect global QPS, per-client/source rate, per-zone rate, TCP concurrent connections, incomplete messages per connection, parser cache and reassembly memory. Random QNAME churn can pressure caches; bound negative caching and eviction.

## Lab and review

Test UDP/TCP DNS, split TCP messages, EDNS options, TC responses, valid/cyclic/out-of-bounds compression pointers, oversized counts and truncated packets.

1. Why are DNS count fields untrusted loop bounds?
2. Why does DNS over TCP need stream framing?
3. Why is EDNS UDP size not the path MTU?
4. What can a request-only sensor observe about TC and TCP fallback?
5. How can random QNAMEs cause cache churn?
