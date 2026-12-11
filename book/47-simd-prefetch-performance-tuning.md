# 第 47 章：SIMD、Prefetch 与极限性能调优

性能优化必须先测量瓶颈，再选择数据布局和指令优化。SIMD、预取和批处理可能提升吞吐，也可能因额外内存访问、分支复杂度和代码膨胀而退化。

## 47.1 优化闭环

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

## 47.2 SIMD 与批处理

SIMD 可并行处理多个数据元素，适用于批量比较、位图操作、简单字段分类和统计。DPDK 提供 CPU feature 与向量化相关能力，但实际可用指令集受编译器目标、运行 CPU 和构建选项约束。必须保留标量回退路径，并在启动时确认 CPU 支持。

批处理可摊薄函数调用与循环开销，但 batch 太大可能增加延迟、缓存压力和队列等待。报告吞吐与 P50/P99，不要只报告峰值 Mpps。

## 47.3 Prefetch 与 Cache locality

Prefetch 提前请求可能稍后访问的数据，但地址必须有效，且预取过早/过多会污染 cache。优先改善连续访问、结构体布局、cache-line 对齐和 NUMA 本地性，再考虑显式预取。

检查热点结构是否发生 false sharing；worker-local counters 后续聚合通常比多个核频繁写同一 cache line 更有效。不要为了对齐盲目增加结构体尺寸。

## 47.4 性能指标

至少记录 cycles/packet、instructions/packet、IPC、L1/L2/LLC miss、branch miss、Mpps、PPS、loss、P99、CPU 利用率、内存带宽、NUMA 远端访问和 mempool 水位。固定 CPU 频率策略、CPU affinity、NUMA、NIC/PMD、队列、报文大小、流数与编译参数。

## 47.5 实验与练习

选择一个已 profile 的热点，例如五元组 hash 查找或报文头分类。建立 scalar baseline，再实现 SIMD 或预取变体；同一输入运行正确性测试和性能测试。只有在重复测量中有稳定收益、无正确性回归且 P99 不恶化时才保留优化。

1. 为什么必须先 profile 再优化？
2. SIMD 为什么需要标量 fallback？
3. 过度 prefetch 会造成什么问题？
4. 为什么同时报告 Mpps 和 P99？
5. 设计一个可复现的优化对比实验。
