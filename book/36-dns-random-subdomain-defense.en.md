# Chapter 36: DNS Random-Subdomain and Water-Torture Detection

![Figure 36-1](figures/ch36/fig-36-01.en.svg)

*Figure 36-1 (conceptual illustration).*

DNS water-torture attacks generate many changing subdomain queries to force recursive or authoritative DNS infrastructure to perform expensive work. This differs from DGA detection: DGA focuses on domain-generation behavior; water-torture detection focuses on query patterns against DNS infrastructure and their resource impact.

## Request-side pipeline

~~~mermaid
flowchart TD
 Q["DNS request: UDP/TCP 53"] --> P["Bounded DNS parser"]
 P --> N["Normalize QNAME / QTYPE / zone"]
 N --> W["Windowed per-zone features"]
 W --> F["Unique-label ratio / entropy / NXDOMAIN context"]
 F --> R["Correlate rate and service pressure"]
 R --> D["Risk decision"]
 D --> A["Allow / rate-limit / policy action"]
 A --> E["Evidence + policy version"]
~~~

With full QNAME visibility, aggregate query rate, unique-label ratio per zone, label length/character distribution, entropy, source query rate and QTYPE distribution. NXDOMAIN ratio requires response visibility or DNS gateway telemetry; a request-only sensor cannot infer it.

Exact FQDN allowlists are useful for fixed names but can harm dynamic subdomains. A layered design applies explicit zone/FQDN policy, extracts label features, scores character n-gram deviation, correlates with query rate, unique-label ratio and resource feedback, then emits a graded risk decision. Entropy and n-gram scores alone are not proof of an attack.

If a deployment uses allowlist-only blocking, inventory dynamic names, stage the policy and provide emergency rollback.

## Visibility and evidence

Request-only sensors cannot directly measure NXDOMAIN responses, response amplification or final client resolution success. Obtain those signals from DNS gateway logs, response telemetry or server metrics. Distinguish passive observation from an inline/static-routed device that actually controls forwarding.

Test benign dynamic names, random labels, distributed clients, high-rate zones and legitimate CDN/service-discovery traffic. Record window, zone, query features, policy version, action and false-positive samples.

## Review questions

1. How does DNS water-torture differ from DGA detection?
2. Can request-only sensors calculate NXDOMAIN ratio?
3. Why are entropy and n-gram not standalone blocking signals?
4. What risks do exact FQDN allowlists create for dynamic services?
5. Design an evidence chain combining query features, resource feedback and policy version.
