# Chapter 46: Fuzzing, PCAP Replay, and Adversarial Regression Testing

![Figure 46-1](figures/ch46/fig-46-01.en.svg)

*Figure 46-1 (conceptual illustration).*

Network parsers process untrusted input. Unit tests validate known boundaries, fuzzing explores unknown combinations, and PCAP replay checks compatibility against traffic corpora. Together they form a continuous quality loop.

## 46.1 Test loop

~~~mermaid
flowchart TD
 S["Seed corpus / PCAP"] --> M["Mutation / coverage-guided fuzz"]
 M --> P["Parser under test"]
 P --> O["Crash / timeout / sanitizer / invariant"]
 O --> R["Minimize reproducer"]
 R --> T["Regression test"]
 T --> C["CI corpus and coverage"]
 C --> S
~~~

## 46.2 Harness design

Expose parsers as independently callable pure functions: input byte buffer and length, output structured result and explicit status. A harness should not depend on a physical NIC, EAL or global mutable state; each invocation must release its resources independently.

Bound lengths, offsets, counters, compression-pointer traversal, nesting depth, TCP framing and fragment state. Fuzz inputs should include arbitrary bytes, zero length, truncation and oversized fields. The parser must not crash, read/write out of bounds, loop forever or allocate without limits.

## 46.3 Sanitizers and properties

Use AddressSanitizer and UndefinedBehaviorSanitizer where supported; MemorySanitizer can help find uninitialized reads. Add properties: consumed bytes never exceed input length; every offset/length remains in bounds; identical input yields deterministic output; rejected input leaks no resources.

Cover normal IPv4/IPv6, TCP/UDP, DNS compression, VLAN/QinQ, tunnels, fragments and TLS ClientHello. Keep the minimized input, tool version, commit SHA and reproduction command for every crash.

## 46.4 PCAP replay and adversarial corpora

Record capture snaplen, timestamps, direction, packet loss and link type for PCAP replay. Offline replay is not a live NIC performance test; distinguish parser correctness, replay throughput and PMD measurements. Redact sensitive PCAPs and define access and retention policies.

Organize corpora into normal, boundary, malformed, adversarial and regression sets. Every newly discovered bug should become a fixed regression sample.

## 46.5 Lab and review

Build harnesses for DNS, TLS, IPv4/IPv6 and VLAN/tunnel parsers. Run fixed-duration or fixed-iteration fuzz campaigns with timeout, memory limits and sanitizers.

Acceptance includes no sanitizer findings, minimized reproducers for crashes, passing regression corpus and traceable corpus versions. Zero crashes do not prove the parser is vulnerability-free; record coverage and test budget.

1. Why should a parser harness be independent of NIC/EAL?
2. What issues do ASan and UBSan detect?
3. How can parser boundary-safety properties be stated?
4. Why is PCAP replay not equivalent to PMD performance testing?
5. What reproduction metadata should be retained for every fuzz crash?
