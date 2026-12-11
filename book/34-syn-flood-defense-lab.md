# 第 34 章：SYN Flood 检测与缓解实战

本章把第 22～23 章的 Token Bucket 和多级预算，与第 29～30 章的检测、证据和发布门禁结合，构建离线 SYN Flood 防护原型。实验仅使用合成报文或授权 PCAP，不向公网发送攻击流量。

## 34.1 检测与缓解流水线

~~~mermaid
flowchart TD
 I["PCAP / synthetic packets"] --> P["Bounded Ethernet/IP/TCP parser"]
 P --> S{"Initial SYN?"}
 S -->|No| O["Other traffic counters"]
 S -->|Yes| F["Aggregate by service + time window"]
 F --> D["SYN rate / new-flow / source diversity"]
 D --> G["Global budget"]
 G --> V["Service/VIP budget"]
 V --> H["Source budget"]
 H --> A["Allow / rate-limit / drop"]
 A --> E["Event: rule + policy version + reason"]
 E --> R["Metrics and evaluation report"]
~~~

## 34.2 初始 SYN 识别

对 TCP flags 的解释必须精确：初始 SYN 通常 SYN=1 且 ACK=0；SYN+ACK 是握手响应，不能混为同一类。畸形组合、分片和截断报文应进入 parser error/unsupported 分类，不能强行猜测。

## 34.3 特征与预算

以固定窗口聚合：
- initial_syn_pps；
- new_flow_rate；
- unique_source estimate；
- per-VIP concentration；
- source table churn；
- legitimate completion proxy（若观测条件允许）；
- RX missed、worker CPU、mempool watermarks。

随后应用 global → service/VIP → source 预算。预算数值来自服务基线和容量测试，不使用教材中的示例值作为生产阈值。每个层级独立输出 reason code。

## 34.4 决策与误伤控制

支持 allow、rate-limit、drop 三类动作。加入 burst allowance、可信业务例外、进入/退出不同阈值、最短保持时间、冷却时间和人工回滚。资源压力是辅助信号，不可单独作为攻击结论。

## 34.5 证据结构

建议事件字段：
- event_id、window_start/end；
- dst_service、protocol；
- initial_syn_pps、new_flow_rate、source_diversity；
- global/service/source budget state；
- policy_version、rule_id；
- action、reason_code；
- counter_before/after；
- sample_loss/visibility limitations。

避免记录完整 payload；保存最小必要元数据和聚合证据。

## 34.6 实验矩阵

| 场景 | 目的 |
|---|---|
| 正常业务高峰 | 测误伤 |
| 单源突发 | 验证 source bucket |
| 多源低速聚合 | 验证 global/service budget |
| 随机源地址 churn | 验证状态表上限 |
| SYN+ACK 与非 SYN 流量 | 验证分类准确性 |
| 畸形/截断/分片 TCP | 验证 parser 安全边界 |

报告 detection latency、precision/recall、false-positive rate、legitimate success ratio、drop reason、CPU、内存、状态峰值和恢复时间。

## 34.7 项目集成边界

当前仓库提供 SYN 识别元数据与限速原语，但限速原语尚未接入 DPDK worker 的实时 DROP 路径。本章先完成离线原型和单元测试；进入硬件集成前，必须补齐多队列 owner、配置热更新、计数器和回滚。

## 本章练习

1. 为什么初始 SYN 与 SYN+ACK 必须分开统计？
2. 多源低速攻击为何需要全局和 VIP 预算？
3. 如何降低动态限速的业务误伤？
4. 列出一个可用于事后复盘的 SYN Flood 证据事件。
5. 当前仓库进入真实 DPDK DROP 集成前还缺少哪些工程条件？
