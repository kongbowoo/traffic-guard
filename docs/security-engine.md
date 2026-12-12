# Security engine prototype

The security library is independent of capture and runs on caller-supplied completed windows. It does not modify the live packet path.

| Module | Status |
|---|---|
| Detector registry | Implemented, fixed capacity, single owner |
| SYN/UDP | PPS, protocol fraction and minimum sample heuristics |
| DNS | Standalone per-zone approximate unique-name feature |
| Policy | Offline bounded budget simulation |
| TLS/PQC | Planned |
| Evidence and audit | Deterministic JSON event serialization; persistence and integrity planned |
| Capture integration and mitigation | Planned |

Rate thresholds are deployment-specific; a suspicious result is not proof of an attack. Initial SYN counts must exclude SYN-ACK. UDP includes legitimate QUIC and DNS. Window boundaries and service identity are caller responsibilities.

DNS callers must provide bounded canonical relative names from a validated parser and zone matcher. The unkeyed 64-bit hash can collide and is not adversarially robust. A full table returns unknown, not normal; this prototype is unsuitable for direct blocking. Whitelist and n-gram features are not implemented.

Policy steps require valid metrics, suspicious traffic and overload for tightening; healthy windows restore budget. The budget is an offline proposal, not a live policy. API acknowledgement, rollback, manual override and durable audit are future work.

## Build and test

    cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
    cmake --build build
    ctest --test-dir build --output-on-failure

No NIC or live traffic is required for the new tests. Real NIC performance and mitigation remain unverified.

## Audit events

The event serializer records sequence, sensor, service, window, detector, reason, risk, policy version and proposed action. It rejects invalid records and truncated output. Sequence allocation, clock provenance, durable storage, cryptographic integrity and external anchoring remain caller responsibilities or future work. A proposed action is not proof of enforcement.
