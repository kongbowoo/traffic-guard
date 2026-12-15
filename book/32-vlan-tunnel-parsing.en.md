# Chapter 32: VLAN, Tunnels, and Encapsulation Parsing

![Figure 32-1](figures/ch32/fig-32-01.en.svg)

*Figure 32-1 (conceptual illustration).*

Security appliances may receive VLAN, QinQ, VXLAN or GRE encapsulated frames. A parser must validate every layer's length, bound encapsulation depth and distinguish packet bytes from NIC-provided metadata.

## 32.1 Parsing path

~~~mermaid
flowchart TD
 E["Ethernet"] --> V{"VLAN TPID?"}
 V -->|802.1Q / QinQ| VT["Parse bounded VLAN tags"]
 V -->|No| L3["Read EtherType"]
 VT --> L3
 L3 -->|IPv4 / IPv6| IP["Validate L3"]
 L3 -->|Unsupported| U["Unsupported / reject"]
 IP --> T{"Tunnel?"}
 T -->|VXLAN / GRE| O["Validate outer header"]
 O --> I["Parse inner frame within depth budget"]
 T -->|No| L4["Transport parser"]
~~~

## 32.2 VLAN and QinQ

802.1Q TCI carries PCP, DEI and VLAN ID. QinQ may have outer and inner tags. Do not assume only one tag or loop without a maximum. Validate remaining bytes before every read. If NIC VLAN stripping is enabled, the tag may be in mbuf metadata rather than packet bytes; distinguish the two to avoid losing or double-counting tags.

## 32.3 VXLAN and GRE

VXLAN is commonly carried over UDP and contains a VXLAN header followed by an inner Ethernet frame. GRE has optional fields and variable header length. Validate outer IP/UDP lengths or GRE flags, tunnel header length, VNI/key policy and maximum nesting depth. Preserve outer and inner tuples separately.

A UDP destination port is only a hint; validate the actual tunnel header. Support combinations of IPv4/IPv6 outer and inner headers only when explicitly implemented.

## 32.4 Metadata and resource limits

A parsed result may contain encapsulation depth, outer/inner L2/L3/L4 metadata, VLAN stack, tunnel type, VNI/key, parse status and bytes consumed. Bound VLAN tags, tunnel depth, parser bytes and parser steps. Unknown protocols should return an explicit unsupported status.

## Lab and review

Build offline vectors for untagged, VLAN, QinQ, valid/malformed VXLAN, GRE optional fields, truncated inner Ethernet and excessive nesting. Fuzz the parser under ASan/UBSan.

1. Why must multiple VLAN tags be supported or explicitly rejected?
2. How does VLAN stripping affect parsing?
3. Why is a UDP port insufficient to trust VXLAN?
4. When should outer and inner tuples be used?
5. How do parser budgets constrain nested-tunnel CPU use?
