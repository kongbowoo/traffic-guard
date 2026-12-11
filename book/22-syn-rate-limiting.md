# 第 22 章：基于 Token Bucket 的 SYN 速率限制

本章将第 19～21 章的数据面基础落到一个可编译、可单元测试的限速原语。实现的是 worker-local Token Bucket，不是完整 SYN Flood 检测器或生产级 DDoS 防护系统。

## 22.1 算法模型

Token Bucket 有三个核心参数：
- capacity：桶容量，也就是允许的瞬时突发量；
- rate_per_sec：每秒补充的 token 数；
- tokens：当前可用 token 数。

每个待限制的 SYN 消耗一个 token。没有 token 时返回限速结果。调用者必须使用单调递增时钟，并明确哪些包参与计数（例如仅 TCP SYN 且 ACK 未置位的初始连接请求）。

~~~mermaid
flowchart TD
  P["Parsed TCP packet"] --> S{"SYN=1 and ACK=0?"}
  S -->|No| PASS["Continue normal pipeline"]
  S -->|Yes| B["Worker-local token bucket"]
  B --> T{"Token available?"}
  T -->|Yes| A["Allow and decrement token"]
  T -->|No| D["Rate-limit / drop and count"]
~~~

## 22.2 本仓库实现

- API：`include/core/token_bucket.h`
- 实现：`src/core/token_bucket.c`
- 单元测试：`tests/test_token_bucket.c`
- 示例：`book/examples/09-token-bucket.c`

核心接口：
- `token_bucket_init()`：初始化桶，初始 token 数等于 capacity。
- `token_bucket_allow()`：按传入时间补充 token，并尝试消耗一个。
- `token_bucket_available()`：更新并读取当前整数 token 数。

时间参数单位是纳秒，必须来自单调时钟。这个模块不自行读取系统时钟，因此可在测试中注入确定时间，也可由 DPDK worker 传入经过验证的单调时间源。

## 22.3 并发与部署约束

当前实现是**非线程安全**的。正确使用方式是每个 worker 拥有独立 bucket，避免在逐包路径上使用全局锁。若需要按源 IP 限速，应由 worker-local shard 管理每个源地址的状态，并明确容量上限、空闲状态回收和哈希碰撞策略。

不能简单为每个任意源 IP 无限创建 bucket，否则攻击者可通过伪造源地址耗尽内存。真实部署还需加入：
- 有界状态表与 idle timeout；
- 全局/目的服务级总量保护；
- 源地址信誉或上游反欺骗信号；
- IPv4/IPv6 统一 key 设计；
- 限速命中、误伤和资源水位指标；
- 白名单、灰度与快速回滚机制。

## 22.4 构建与运行

通过 CMake 构建项目时，token bucket 已纳入 core library，并注册 `test_token_bucket`：

~~~bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
~~~

单独编译示例：

~~~bash
cc -std=c11 -Wall -Wextra -Wpedantic -Iinclude \\
  book/examples/09-token-bucket.c src/core/token_bucket.c \\
  -o build/token-bucket
./build/token-bucket
~~~

预期逻辑结果：同一时刻到达 10 个 SYN，桶容量为 5，因此允许 5 个、限速 5 个；经过 1 秒后可补充 2 个 token。

## 22.5 当前实现边界

这个 token bucket 是确定性限速原语，不会解析 TCP 标志位、不维护源 IP 表、不修改 DPDK packet path，也不直接丢弃报文。将其接入真实 DPDK 数据面前，必须先完成 SYN 识别、worker-local state、时间源校验、规则策略和硬件压测。

## 练习

1. 将 capacity 设为 100、rate 设为 20/s，推导同一时刻 150 个请求的允许量。
2. 解释为什么应使用 CLOCK_MONOTONIC 或等价单调时钟，而不是 wall clock。
3. 说明为什么 worker-local bucket 不需要逐包全局锁，以及如何汇总计数。
4. 为按源 IP 限速设计有界状态表，避免随机源地址造成内存耗尽。
5. 设计一组正常用户突发与 SYN Flood 流量，评估误伤率和检测延迟。


## 22.6 初始 SYN 识别与有界源地址状态表

解析器现在在 `packet_info` 中输出三个 TCP 元数据：
- `tcp_syn`：SYN 标志是否置位；
- `tcp_ack`：ACK 标志是否置位；
- `tcp_initial_syn`：SYN=1 且 ACK=0，作为初始连接请求的候选条件。

SYN-ACK（SYN=1、ACK=1）不会被误认为初始 SYN。非 TCP 报文和非初始 IPv4 分片不会设置这些标志。

新增的 `syn_rate_limiter` 是一个固定内存、worker-local 的 IPv4 源地址限速表：
- 256 个 hash set，每组 4 路，总计 1024 个源地址状态；
- 每个源地址独立持有 Token Bucket；
- 空闲超时后重新初始化；
- set 冲突时替换最近最久未访问的状态；
- 无动态内存分配，内存占用有确定上界。

API：`include/core/syn_rate_limiter.h`；实现：`src/core/syn_rate_limiter.c`。

### 安全边界

有界表只能保证防护设备不会因源地址基数无限增长而无限分配内存，不能单独抵御源地址随机化造成的状态抖动。生产部署还应叠加目的服务级全局 SYN 限额、入口反欺骗、SYN cookie/上游清洗信号，并监控表项替换率。

本轮新增的是解析元数据和可复用的源地址限速组件；尚未把它接入 DPDK worker 的逐包 DROP 路径，也没有声称已在真实网卡上验证性能。真正接入前需要增加明确的运行参数、限速命中计数和可回滚策略。
