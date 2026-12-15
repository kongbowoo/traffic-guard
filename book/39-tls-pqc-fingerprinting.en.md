# Chapter 39: TLS Fingerprinting and Post-Quantum Handshake Identification

![Figure 39-1](figures/ch39/fig-39-01.en.svg)

*Figure 39-1 (conceptual illustration).*

TLS fingerprints help classify client handshake behavior, but a fingerprint is neither authentication nor proof of real client capability. For post-quantum cryptography (PQC), distinguish a client advertising an algorithm group from a handshake actually negotiating and using it.

## 39.1 Visibility architecture

~~~mermaid
flowchart TD
 P["Ethernet / IP / TCP parser"] --> T["TCP stream reassembly"]
 T --> C["TLS ClientHello parser"]
 C --> M["Handshake metadata"]
 M --> F["JA4 / normalized fingerprint"]
 M --> G["Supported groups / key share"]
 G --> N["PQC capability evidence"]
 F --> R["Policy / baseline correlation"]
 N --> R
 ET["TLS endpoint telemetry"] -.-> E["Evidence with visibility confidence"]
 R --> E
~~~

ClientHello can span TCP segments, so bounded stream framing is required before parsing. In TLS 1.3, most handshake messages after ServerHello are encrypted. A passive sensor that sees only ClientHello generally cannot confirm the final negotiated group.

## 39.2 ClientHello and JA4

Extract version hints, SNI when visible, ALPN, cipher suites, extensions, supported groups, signature algorithms and key-share groups. Implement JA4 according to a pinned specification version and handle GREASE, extension ordering and missing fields.

A fingerprint supports clustering and anomaly detection, not unique identity: many clients may share one fingerprint, while proxies, browser upgrades and configuration changes can alter it.

## 39.3 Advertised capability versus negotiated use

Keep three evidence levels separate:
1. **Advertised capability:** ClientHello supported_groups contains a hybrid/PQC-related group.
2. **Negotiation evidence:** visible ServerHello key_share/group indicates the selected group; this requires observing the relevant handshake message.
3. **Endpoint confirmation:** TLS termination or endpoint telemetry confirms the negotiated group and implementation version.

A ClientHello advertisement does not prove that the server accepted or used PQC. Visibility after ServerHello depends on the deployment point, decryption capability and protocol version.

## 39.4 Resource correlation

PQC key exchange may change handshake sizes, CPU cost and memory demand, but the presence of a PQC extension is not an attack indicator by itself. In a controlled lab, measure message sizes, handshake CPU, failure rates, concurrent handshake capacity and server memory, then correlate with connection rates and resource telemetry.

## 39.5 Lab and review

Create controlled classical-group, hybrid-group, GREASE, missing-extension, fragmented-ClientHello, retransmission and failed-handshake samples. Record PCAP, parse status, JA4 version, supported groups, visible negotiation evidence, endpoint telemetry, time window and confidence.

1. Why is JA4 not client authentication?
2. Does a PQC-related supported group prove PQC was used?
3. Which TLS 1.3 handshake messages are normally encrypted after ServerHello?
4. How does TCP segmentation affect ClientHello parsing?
5. Design an audit record separating advertised capability, negotiation evidence and endpoint confirmation.
