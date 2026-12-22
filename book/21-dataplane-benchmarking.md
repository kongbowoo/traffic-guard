# 第 21 章：数据面性能测试与结果分析

本章目标：建立可重复的性能测试方法，避免只报告单次峰值 Mpps。性能结论必须同时描述流量模型、硬件、软件版本、配置和测量边界。

## 21.1 指标体系

| 指标 | 含义 | 采集建议 |
|---|---|---|
| Mpps | 每秒处理百万包 | 区分 offered / received / processed / transmitted |
| Gbps | 比特吞吐 | 明确是否计入 Ethernet overhead |
| Loss % | 丢包比例 | 使用发生器发送数与接收数对账 |
| Latency | 时延 | 报告 P50/P95/P99，说明测量点 |
| CPU | 核心占用 | 按 lcore 观察，而非只看整机平均 |
| Queue stats | 队列统计 | RX missed/errors、TX errors/unsent |
| Mbuf availability | 内存池余量 | 观察低水位与长期趋势 |

## 21.2 测试前固定变量

记录 NIC 型号、固件、PMD、DPDK 版本、内核、BIOS、CPU governor、lcore mask、NUMA node、Hugepages、descriptor 数、mempool/cache、burst size、offload、RSS hash fields 和流量发生器版本。

## 21.3 测试矩阵

- 帧长：64、128、256、512、1024、1518 bytes（按设备 MTU/测试规范调整）。
- 流数：单流、数十流、数百/数千流。
- 方向：单向、双向。
- 负载：逐步增加 offered load，至少覆盖无丢包区、拐点和过载区。
- 运行时间：短测用于定位，长测用于发现内存泄漏和资源耗尽。
- 变化维度：一次只改变一个参数，例如 burst size 或 queue count。

## 21.4 计算口径

吞吐：
\[
Mpps = \frac{packets}{seconds \times 10^6}
\]

丢包率（同一时间窗口、同一流量边界）：
\[
Loss(\%) = \frac{Tx_{offered}-Rx_{received}}{Tx_{offered}} \times 100
\]

若测试工具统计口径不同，必须先对齐计数器定义。不能用应用 processed 数替代线速接收数，也不能把 NIC 硬件丢包遗漏在结果之外。

## 21.5 结果记录模板

| Run | Frame | Flows | Offered Mpps | RX Mpps | Processed Mpps | TX Mpps | Loss % | P99 us | CPU cores |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | | | | | | | | | |
| 2 | | | | | | | | | |
| 3 | | | | | | | | | |

每个配置至少重复三次，报告中位数和波动范围。记录测试期间是否有其他进程、热降频、温度或 IRQ 干扰。

## 21.6 如何判断瓶颈

- RX missed 上升：检查 NIC ring、worker 处理能力、NUMA、CPU 饱和。
- RX 正常但 processed 下降：检查 parser、flow table、锁竞争和 cache miss。
- processed 正常但 TX 下降：检查 TX queue、拥塞、offload 和未发送 mbuf。
- 单 worker 满载而其他核心空闲：检查 RSS 分布、queue mapping 和 worker 绑定。
- 吞吐正常但 P99 恶化：检查批处理积压、调度、共享锁和过长回调。

## 21.7 报告必须包含

硬件与软件环境、拓扑图、配置文件、流量模型、原始计数器、计算公式、重复次数、异常情况、对照组与结论限制。性能结论不能从不同硬件或不同包长的结果直接比较。

## 练习

1. 区分 offered Mpps、RX Mpps、processed Mpps 和 TX Mpps。
2. 解释为什么只报告平均时延会掩盖尾延迟问题。
3. 设计一个 burst size 16/32/64 的对照实验。
4. 当 RX missed 上升而 CPU 未满载时，列出至少三种排查方向。

## 工程深入与验证

![图 21-1 测量边界与计数器](figures/ch21/fig-21-01.zh-CN.svg)

*图 21-1 测量边界与计数器（教学示意）*

假设同一稳定窗口发送 100 万包，接收 99 万包，应用处理 98 万包，最终接收端收到 97 万包。端到端损失为 3%，入口损失为 1%，其余差值需结合在途对象与计数器定义解释。测试前预热，结束后排空队列；报告重复实验的中位数及范围。

验证状态：示例推导与测试设计，尚未执行硬件实验。
