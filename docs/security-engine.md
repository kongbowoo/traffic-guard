# Security engine prototype

The security library is independent of capture and runs on caller-supplied completed windows. The window detectors below do not modify the live packet path. The separate protected-object rate limiter in defense.c now runs on the DPDK RX path, together with optional cross-worker TCP session tracking and admission controls; see [defense deployment and roadmap](antiddos-development.md).

| Module | Status |
|---|---|
| Detector registry | Implemented, fixed capacity, single owner |
| SYN/UDP | PPS, protocol fraction and minimum sample heuristics |
| DNS | Standalone per-zone approximate unique-name feature |
| Policy | Offline bounded budget simulation |
| TLS/PQC | Standalone bounded ClientHello feature extraction |
| Evidence and audit | Deterministic JSON event serialization; persistence and integrity planned |
| Capture integration and mitigation | IPv4 object/protocol rate limiting integrated, window-detector enforcement pending |

Rate thresholds are deployment-specific; a suspicious result is not proof of an attack. Initial SYN counts must exclude SYN-ACK. UDP includes legitimate QUIC and DNS. Window boundaries and service identity are caller responsibilities.

DNS callers must provide bounded canonical relative names from a validated parser and zone matcher. The unkeyed 64-bit hash can collide and is not adversarially robust. A full table returns unknown, not normal; this prototype is unsuitable for direct blocking. Whitelist and n-gram features are not implemented.

Policy steps require valid metrics, suspicious traffic and overload for tightening; healthy windows restore budget. The budget is an offline proposal, not a live policy. API acknowledgement, rollback, manual override and durable audit are future work.

## Build and test

    cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
    cmake --build build
    ctest --test-dir build --output-on-failure

No NIC or live traffic is required for the new tests. Real NIC performance and operational mitigation remain unverified; see the DPDK virtual-port regression in CI.

## Audit events

The event serializer records sequence, sensor, service, window, detector, reason, risk, policy version and proposed action. It rejects invalid records and truncated output. Sequence allocation, clock provenance, durable storage, cryptographic integrity and external anchoring remain caller responsibilities or future work. A proposed action is not proof of enforcement.

## TLS visibility

The new parser consumes a complete handshake message, not a TLS record. It recognizes configured hybrid group IDs 0x11eb–0x11ed, supported_versions, key_share presence and ECH extension presence. It does not validate cryptographic keys, group-specific lengths, all TLS semantic constraints or handshake completion. ECH may hide the inner ClientHello. TCP and TLS record reassembly, ServerHello correlation and resource-cost estimation are not implemented. The existing legacy TLS parser remains unchanged and requires separate remediation for offset and length handling.
