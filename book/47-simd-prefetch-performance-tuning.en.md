# Chapter 47: SIMD, Prefetching, and Advanced Performance Tuning

![Figure 47-1](figures/ch47/fig-47-01.en.svg)

*Figure 47-1 (conceptual illustration).*

Optimize only after measuring the bottleneck. SIMD, prefetching and batching may improve throughput, but can also regress due to extra memory traffic, branches and code size.

## 47.1 Optimization loop

~~~mermaid
flowchart TD
 B["Reproducible baseline"] --> P["Profile cycles / cache / branch"]
 P --> I["Identify bottleneck"]
 I --> O["One optimization at a time"]
 O --> T["Correctness + sanitizer tests"]
 T --> M["Benchmark same workload"]
 M --> D{"Improvement without regression?"}
 D -->|Yes| K["Keep and document"]
 D -->|No| R["Revert"]
~~~

## 47.2 SIMD and batching

SIMD processes multiple data elements in parallel. It can help with batch comparisons, bitmap operations, simple field classification and statistics. DPDK exposes CPU feature and vectorization-related facilities, but available instructions depend on compiler target, runtime CPU and build options. Keep a scalar fallback and check CPU support at startup.

Batching amortizes function-call and loop overhead, but oversized batches can increase latency, cache pressure and queueing. Report throughput and P50/P99; do not report peak Mpps alone.

## 47.3 Prefetch and cache locality

Prefetch requests data before it is needed, but the address must be valid and prefetching too early or too aggressively can pollute caches. First improve sequential access, structure layout, cache-line alignment and NUMA locality before adding explicit prefetch.

Check hot structures for false sharing. Worker-local counters aggregated later are often better than multiple cores repeatedly writing the same cache line. Do not inflate structures with alignment without measurement.

## 47.4 Performance metrics

Record cycles/packet, instructions/packet, IPC, L1/L2/LLC misses, branch misses, Mpps, PPS, loss, P99, CPU utilization, memory bandwidth, remote NUMA accesses and mempool watermarks. Fix CPU frequency policy, affinity, NUMA, NIC/PMD, queues, packet size, flow count and compiler options.

## 47.5 Lab and review

Choose a profiled hot path, such as five-tuple hash lookup or packet-header classification. Establish a scalar baseline, then implement a SIMD or prefetch variant. Run identical correctness and performance tests. Keep the optimization only if repeated measurements show stable benefit, no correctness regression and no P99 degradation.

1. Why profile before optimizing?
2. Why does SIMD need a scalar fallback?
3. What can excessive prefetching cause?
4. Why report both Mpps and P99?
5. Design a reproducible optimization comparison.
