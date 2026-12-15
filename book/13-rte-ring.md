# 第 13 章：使用 rte_ring 构建线程间队列

本章目标：理解 DPDK Ring 的用途、容量语义、生产者/消费者并发模式和对象所有权。

## 13.1 为什么需要 Ring

Ring 是固定大小的 FIFO 指针队列，常用于 worker 之间传递 mbuf 指针、任务描述符或其他对象指针。它本身不复制对象内容；入队成功后，应用应按约定把对象所有权交给消费者。

![图 13-1 环形队列容量与回绕](figures/ch13/fig-13-01.zh-CN.svg)

*图 13-1 环形队列容量与回绕（教学示意）*

## 13.2 并发模式

- SP/SC：单生产者、单消费者，可使用对应优化标志。
- MP/SC：多生产者、单消费者。
- SP/MC：单生产者、多消费者。
- MP/MC：多生产者、多消费者，通用模式通常有更高同步开销。

并发模式必须与实际调用者数量一致。不能因为某个 flag 看起来更快就错误声明单生产者或单消费者。

## 13.3 容量与失败处理

rte_ring_create() 的 size 通常要求为 2 的幂；传统默认模式下可用容量通常是 size - 1。较新版本支持 exact-size 等标志，行为需查对应版本 API。rte_ring_enqueue() 返回非零表示未成功入队；生产者必须保留对象所有权并决定重试、丢弃或回压。

## 13.4 示例

见 [examples/04-ring-basic.c](examples/04-ring-basic.c)。示例使用单线程模拟 producer/consumer，便于先理解队列 API，不代表已验证跨 lcore 并发。

## 13.5 实验

~~~bash
mkdir -p build
cc -O2 -Wall -Wextra -Werror book/examples/04-ring-basic.c \
  $(pkg-config --cflags --libs libdpdk) \
  -o build/ring-basic
sudo ./build/ring-basic -l 0 -n 4
~~~

验收：成功入队的对象能按 FIFO 顺序取出；队列满时入队失败；所有成功入队的对象最终被取出或按明确策略处理。

## 13.6 在流量分析平台中的用途

可以让 RX worker 将 mbuf 指针或轻量任务描述符送入解析队列，再由下游 worker 消费。但引入 Ring 会增加缓存、排队延迟和背压问题。必须定义：
- 入队失败时谁释放 mbuf；
- 消费者是否拥有 mbuf；
- 队列满时是否丢包、限速或回压；
- shutdown 时如何 drain ring 并释放残留对象。

## 练习

1. 将 ring size 调小，制造 enqueue 失败并统计失败数。
2. 解释为什么不能在多生产者场景错误使用 SP 模式。
3. 为 mbuf ring 设计 enqueue/dequeue 的所有权契约。

## 工程深入与验证

默认 size=4 的 ring 容量为 3；第四次单对象入队失败时生产者仍拥有该对象。bulk 与 burst API 的返回语义不同：bulk 通常全有或全无，burst 可以部分成功，应按目标版本文档检查。实验依次入队 A/B/C，验证 D 失败，出队 A 后再入队 D，最后按 B/C/D 顺序取出，验证回绕。停止时先停止生产者，再排空队列。

验证状态：实验方案待执行；未进行真实 DPDK 环境验证。
