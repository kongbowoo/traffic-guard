# Chapter 24: IPv6 Data-Plane Processing and Safe Parsing

![Figure 24-1](figures/ch24/fig-24-01.en.svg)

*Figure 24-1 (conceptual illustration).*

IPv6 support is not achieved by copying an IPv4 parser and widening two address fields. The parser must understand the fixed 40-byte base header, the Next Header chain, extension-header bounds, and fragmentation semantics.

## 24.1 Parsing model

~~~mermaid
flowchart TD
 E["Ethernet"] --> T{"EtherType"}
 T -->|IPv4| V4["IPv4 parser"]
 T -->|IPv6| V6["Validate 40-byte base header"]
 V6 --> P["Validate payload length"]
 P --> N{"Next Header"}
 N -->|Extension header| X["Validate length and advance"]
 X --> N
 N -->|Fragment| F["Validate and classify fragment"]
 N -->|TCP / UDP / ICMPv6| L4["Validate transport header"]
 N -->|Unsupported / malformed| U["Bounded reject or unsupported"]
~~~

The Next Header field identifies the next header in the chain. TCP or UDP is not necessarily located immediately after the IPv6 base header.

## 24.2 Bounds and resource budgets

Before every read, validate the remaining captured bytes. Apply configurable limits for extension-header count, cumulative extension bytes, and parser steps. These are defensive implementation budgets, not IPv6 protocol constants.

Handle at least:
- truncated Ethernet and IPv6 base headers;
- payload length beyond captured bytes;
- extension-header length beyond the remaining payload;
- truncated Fragment headers;
- non-initial fragments;
- unknown Next Header values;
- Payload Length zero and jumbograms.

A jumbogram uses the Jumbo Payload option in a Hop-by-Hop Options header. If the implementation does not support it, return an explicit unsupported status rather than interpreting it as an ordinary empty packet.

## 24.3 Fragmentation

IPv6 routers do not fragment packets; source nodes use the Fragment extension header. A non-initial fragment does not contain the beginning of the transport header and therefore cannot be parsed for TCP/UDP ports.

Keep fragment reassembly separate from the generic parser. If reassembly is implemented, bound the number of contexts, bytes per context, global memory, and timeout. Define behavior for overlaps and incomplete fragments.

## 24.4 Flow keys

A dual-stack flow key must include the address family and preserve the complete source and destination addresses. Never truncate a 128-bit IPv6 address to 32 bits and reuse an IPv4 key. Port-validity and fragment state should be explicit fields.

## 24.5 Repository status

The current repository parser primarily handles Ethernet/IPv4 and does not yet implement a complete IPv6 extension-header chain. This chapter is a design and test specification, not a claim of existing IPv6 support.

## 24.6 Test matrix

Test valid IPv6/TCP and IPv6/UDP, truncated base headers, oversized payload lengths, valid and malformed extension chains, first and non-initial fragments, over-budget chains, and unsupported jumbograms. Run malformed-input tests with AddressSanitizer and UndefinedBehaviorSanitizer.

## Review questions

1. Why can TCP not be assumed to start at a fixed offset after the IPv6 base header?
2. Why must non-initial fragments bypass transport-port parsing?
3. Why should extension-header traversal have count and byte limits?
4. Does Payload Length zero always mean no payload?
5. What fields prevent collisions between IPv4 and IPv6 flow keys?
