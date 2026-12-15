# 第 16 章：CPU Cache、Cache Line 与伪共享

本章目标：理解为什么“不同线程写不同变量”仍可能互相拖慢，以及如何用数据布局降低共享缓存行的写竞争。

## 16.1 Cache Line 是什么

CPU 以 cache line 为粒度在核心间维护缓存一致性。常见 x86 服务器的 cache line 为 64 bytes，但程序不应把 64 写成跨所有架构的硬编码真理；应根据目标 CPU 和编译器环境确认。多个核心频繁写入同一 cache line 中的不同变量，会导致缓存行在核心间迁移，这种现象称为 false sharing（伪共享）。

![图 16-1 缓存行隔离](figures/ch16/fig-16-01.zh-CN.svg)

*图 16-1 缓存行隔离（教学示意）*

## 16.2 数据面中的常见诱因

- 每个 worker 更新相邻数组元素；
- 多核频繁写同一个全局 packet counter；
- worker-local 统计结构虽然逻辑独立，但结构体尺寸和数组步长让相邻元素共享缓存行；
- 热路径上频繁更新共享锁、引用计数或全局队列状态。

## 16.3 推荐设计

1. 每个 worker 使用独立的本地计数器和流表分片。
2. 热路径只写本地状态，低频聚合线程读取并汇总。
3. 对高频写入的结构体按目标平台 cache line 对齐，并确保数组步长不会让相邻 worker 的热字段落在同一行。
4. 不要为所有字段盲目 padding；先用 perf、PMU 或基准测试确认问题。
5. 区分 false sharing 与真正共享数据竞争；对齐不能代替同步。

## 16.4 示例

[examples/07-cacheline-counters.c](examples/07-cacheline-counters.c) 演示 cache-line 对齐的 worker-local 计数器布局。示例使用 64-byte 对齐作为常见教学假设；实际部署应按目标 CPU cache line 调整。

## 16.5 性能验证

对比两种布局：
- 紧凑数组：多个 worker 更新相邻计数器；
- 对齐数组：每个 worker 更新独立 cache-line slot。

使用相同线程数、运行时长和更新次数，记录总吞吐、每核 CPU、缓存一致性相关 PMU 指标。多次运行取中位数，不要只看单次结果。

## 练习

1. 解释为什么两个不同变量也会发生 false sharing。
2. 为每个 RX worker 设计本地 packet/byte/drop counters。
3. 说明为什么“加锁”与“cache-line 对齐”解决的是不同问题。

## 工程深入与验证

在假定 64 字节缓存行的平台，两个相邻 uint64_t 计数器可能共享一行。使用 C11 _Alignas(64) 修饰结构体成员，并用 _Static_assert 检查结构体大小为 64 的倍数；动态分配还需满足对齐要求。实验应固定线程亲和性，使用相同的 relaxed 原子更新操作比较紧凑与隔离布局，避免编译器消除循环。对齐不解决真实数据竞争。

验证状态：教学实验尚未执行，性能差异需实测。
