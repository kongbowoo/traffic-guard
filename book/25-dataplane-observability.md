# 第 25 章：DPDK 数据面可观测性与运行诊断

高性能数据面不能只报告“收到了多少包”。当流量丢失时，需要能够区分 NIC、RX queue、应用处理、策略丢弃、TX queue 和资源耗尽等不同环节。

## 25.1 建立端到端计数模型

建议至少区分：

| 指标 | 含义 |
|---|---|
| offered_packets | 流量发生器尝试发送的报文数 |
| nic_rx_packets | NIC/PMD 接收计数 |
| app_rx_packets | 应用 RX burst 返回数 |
| parsed_packets | 成功解析数 |
| policy_drop_packets | 策略主动丢弃数 |
| parse_error_packets | 格式错误或截断报文数 |
| tx_accepted_packets | TX burst 接受数 |
| tx_unsent_packets | TX burst 未接受数 |
| mbuf_alloc_failures | mbuf 分配失败数 |

不要把不同来源、不同统计口径的计数器直接相减后就断言是某一层丢包。需要记录采样窗口、计数器重置行为和 PMD 统计语义。

## 25.2 数据面诊断路径

![图 25-1 端到端计数器对账](figures/ch25/fig-25-01.zh-CN.svg)

*图 25-1 端到端计数器对账（教学示意）*

每一段都应有可观测计数。若 NIC RX 明显大于 app RX，检查 RX queue、descriptor、worker 调度和 PMD 统计；若 app RX 大于 parsed，检查 parser error；若 TX accepted 低于待发送量，检查 TX queue 拥塞及未发送 mbuf 的处理。

## 25.3 Worker-local 计数器

在逐包路径使用 worker-local 计数器，避免多个核心频繁写同一个 cache line。按固定周期聚合到管理线程，生成只读快照。计数器更新不应在每个报文上加全局锁，也不应同步输出日志。

计数器需要明确：
- 单调递增还是窗口内重置；
- 64-bit 溢出处理；
- 聚合快照的一致性语义；
- worker 退出和重启时如何处理；
- 多 worker 合计是否可能重复计数。

## 25.4 队列与资源水位

除 packet counters 外，还要采集：
- 每个 RX/TX queue 的 packets、errors、missed（具体字段取决于 PMD）；
- 每个 worker 的循环次数、空轮询次数、burst 分布；
- mempool available/in-use 和低水位；
- RX/TX descriptor 配置；
- lcore CPU 利用率、调度与 NUMA 位置；
- 策略表容量、命中、未命中和更新失败；
- 有界状态表的占用率、淘汰和冲突。

不要假定所有 PMD 都支持相同统计字段；启动时应探测能力，缺失字段标记 unavailable，而不是填 0 伪装为真实测量。

## 25.5 事件与指标分层

- **Metrics**：低基数、可聚合的数值，例如每 worker PPS、drop reason。
- **Logs**：低频状态变化、配置失败、异常摘要。
- **Events**：需要调查的攻击或系统事件，包含 policy version、时间窗口和关联计数。
- **Packet capture**：只在明确授权、受控采样和隐私策略下启用，不应默认保存全部 payload。

不要把源 IP、五元组或任意域名直接作为 Prometheus label，否则攻击者可以通过高基数输入耗尽监控系统内存。

## 25.6 告警与排障示例

| 现象 | 优先检查 |
|---|---|
| RX missed 增长、CPU 未满 | RSS 偏斜、队列数、NUMA、RX descriptor |
| mbuf available 持续下降 | mbuf 泄漏、TX 未发送对象未释放、异常持有 |
| parsed/error 比例突然升高 | 流量变化、截断、解析器回归 |
| 单 worker PPS 远高于其他 worker | RSS key、indirection table、流分布 |
| policy drop 激增 | 策略版本、阈值、误伤和攻击流量 |
| TX unsent 激增 | egress 链路、TX queue、拥塞和重试预算 |

## 25.7 实验与验收

构造正常流量、畸形报文、策略丢弃和 TX 背压场景，验证计数器能否正确归因。每个测试保存开始/结束计数器快照、时间窗口、配置版本和流量发生器参数。

验收要求：
1. 每个 drop reason 独立计数；
2. worker-local 计数可稳定聚合；
3. 高基数报文字段不会直接变成监控标签；
4. PMD 不支持的统计字段明确标记 unavailable；
5. 指标采集不会在逐包路径执行同步 I/O；
6. 指标本身的 CPU 和内存开销纳入基准测试。

## 本章练习

1. offered、NIC RX、app RX、parsed 和 TX accepted 分别代表什么？
2. 为什么不能将所有 drop 合并成一个计数器？
3. 为什么源 IP 不适合作为 Prometheus label？
4. mbuf pool available 持续下降可能意味着什么？
5. 设计一个能定位 RX queue 丢包与应用策略丢弃的诊断流程。

## 第二轮深度审校补充

定义统一窗口 [t0,t1)，并考虑窗口边界的在途报文。推荐保存每级单调累计计数器，再由管理面计算窗口差值；避免多个 worker 独立清零导致快照不一致。硬件计数器可能在设备重置后归零，采集器应检测 counter reset 并标记该窗口无效。

审校状态：已补充设计边界与验证要求；代码集成、硬件验证及全章逐项核对仍待完成。
