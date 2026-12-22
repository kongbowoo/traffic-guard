# Architecture

## Product direction

TrafficGuard is a modular engine for network traffic detection and defense. The current release
keeps the fast path in C and DPDK/libpcap, while keeping capture, parsing, analysis,
statistics, and presentation behind separate build targets and interfaces.

The design target is incremental evolution rather than an early microservice split:
packet capture and per-packet analysis are latency-sensitive and benefit from
in-process execution; external exporters and control APIs can be added at the edge.

## Runtime data path

```text
NIC / libpcap
    |
    v
Capture adapter (DPDK or libpcap)
    |
    v
Packet parser
    |-- Ethernet / IPv4 validation
    |-- TCP / UDP boundary validation
    |-- DNS / TLS packet-local metadata
    |
    v
Analysis state
    |-- Five-tuple flow table
    |-- Source / destination IP tables
    |-- JA4 fingerprint table
    |
    v
Traffic statistics
    |
    v
Renderer / future exporters
```

## Build-time module boundaries

| Target | Responsibility | Depends on |
|---|---|---|
| `core_lib` | Shared types, hash primitives, token bucket and bounded SYN limiter | C runtime |
| `protocol_lib` | Ethernet, IP, ICMP, DNS and TLS parsing | `core_lib` |
| `analyzer_lib` | Flow, IP, fingerprint and geolocation state | `core_lib` |
| `stats_lib` | Counters and traffic metrics | `core_lib` |
| `display_lib` | Formatting and renderer interface | `stats_lib`, `analyzer_lib` |
| `app_lib` | Capture-independent orchestration and DPDK adapter | Lower-level modules |
| `traffic_analyzer` (binary: `traffic-guard`) | Process entry point and runtime wiring | `app_lib` |

Each implementation source is compiled once into its owning target. The executable
links the application library instead of recompiling every module's source files.

## Ownership and concurrency contract

The current statistics collector is deliberately **single-writer**. The packet
processing worker owns its flow/IP/fingerprint tables and updates them without
locks. The current snapshot contains borrowed pointers into those tables; it is
not an immutable cross-thread snapshot.

The current DPDK runtime therefore accepts one RX queue. Configuring additional
queues while only one worker consumes queue zero would silently drop the intended
parallelism and would make shared-state assumptions unsafe. The application
rejects that configuration rather than implying that multi-queue processing works.

### Safe multi-worker evolution

A future multi-queue implementation should use:

1. RSS or an explicit NIC flow-steering policy to keep each flow on one RX queue.
2. One lcore per RX queue, with a queue-to-lcore ownership table.
3. Worker-local flow/IP/fingerprint tables and counters (no shared writes on the fast path).
4. A periodic aggregator that merges counters and produces immutable, value-based
   snapshots for renderers/exporters.
5. NUMA-aware queue, mempool, and worker placement.
6. Explicit backpressure and bounded memory policies for high-cardinality traffic.

Do not make the current tables concurrently writable by adding locks around each
packet. That would undermine the DPDK fast path and still leave snapshot lifetime
and table eviction semantics undefined.

## Parser safety

The buffer parser validates:
- Ethernet and minimum IPv4 header availability;
- IPv4 version, IHL, and total length against the captured frame;
- TCP data offset against the remaining IPv4 payload;
- UDP length against the remaining IPv4 payload;
- non-initial IPv4 fragments before attempting L4 parsing.

The DPDK adapter uses `rte_pktmbuf_read`, so chained/multi-segment mbufs are handled
instead of assuming the entire packet is contiguous. TLS inspection remains
packet-local: complete ClientHello extraction across TCP segments requires a
separate bounded stream-reassembly component.

## Protocol and analysis extension points

New protocol parsers should be pure functions over bounded byte spans and return
structured metadata. They must not update global statistics directly. The
application pipeline decides which analyzers consume the parsed metadata.

New analyzers should own their state and expose explicit lifecycle, update, snapshot,
and cleanup functions. Any future plugin registry should register parser/analyzer
descriptors at startup; dynamic loading is not required for the first platform
iteration.

## Output evolution

The renderer interface remains outside packet parsing and analysis. The next
exporter interfaces should consume immutable snapshots and support:
- console output for local diagnosis;
- JSON for automation and integration;
- Prometheus metrics for time-series monitoring;
- a read-only HTTP API for dashboards and external orchestration.

## Build modes

- DPDK: enabled automatically when `libdpdk` is found; disable explicitly with
  `-DUSE_DPDK=OFF`.
- libpcap: used when DPDK is disabled or unavailable.
- Tests: CTest; run the same parser/analyzer tests in the non-DPDK CI build.



## SYN rate-limiting primitives

The parser exposes TCP SYN, ACK, and initial-SYN metadata. The core library also
provides a fixed-capacity, worker-local IPv4 source limiter (256 sets × 4 ways).
Each source entry owns a token bucket; idle entries are reinitialized and
same-set collisions replace the least-recently-seen entry.

These are reusable primitives, not yet wired into the DPDK worker's packet-drop
path. A production integration must combine per-source limits with a global
destination/service cap, expose counters, and define a safe runtime configuration.
