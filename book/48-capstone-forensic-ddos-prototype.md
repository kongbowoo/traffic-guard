# 第 48 章：综合项目——可取证 DDoS 防护原型

本章把 48 章知识整合为一个可逐步验收的 DPDK 网络流量分析与 DDoS 防护原型。目标是完成可运行的离线分析和受控实验闭环；不把尚未接入的数据面功能描述为生产级防护能力。

## 48.1 总体架构

~~~mermaid
flowchart TB
 IN["PCAP / libpcap / DPDK RX"] --> PARSE["Bounded protocol parsers"]
 PARSE --> FEAT["Flow and window features"]
 FEAT --> DET["Detection modules"]
 DET --> DEC["Risk decision / reason codes"]
 DEC --> POL["Versioned policy controller"]
 POL --> DP["Rate-limit / forward / drop adapter"]
 DEC --> EV["Evidence event builder"]
 DP --> CNT["Counters / service metrics"]
 CNT --> POL
 EV --> AUD["Append-only audit / export"]
 CTRL["CLI / REST / config"] --> POL
~~~

## 48.2 功能边界与实施分期

**阶段 A：可运行基础。** 复用仓库现有 libpcap/DPDK 采集适配、协议解析、流统计和测试框架。先实现离线 PCAP 输入、确定性窗口聚合、统一事件 schema 和可复现报告。

**阶段 B：检测模块。** 以插件式接口实现 SYN/UDP 速率特征、DNS 随机子域名请求侧特征、TLS ClientHello 可见元数据。HTTP/2 加密流量默认只提供连接级特征；精确 frame 检测需要 TLS 终止点遥测或受控解密。

**阶段 C：策略仿真。** 建立 NORMAL/WATCH/MITIGATE/RECOVER/MANUAL 状态机、global/service/source 预算、版本化快照、回滚与审计。离线环境先输出 allow/rate-limit/drop 决策，不直接影响生产网络。

**阶段 D：受控数据面集成。** 在隔离双网卡或虚拟拓扑中实现 DPDK worker 的策略执行、计数器、故障处理和性能测量。多队列、硬件卸载、BGP 联动与真实转发均需独立验收。

## 48.3 统一接口建议

检测插件输入为规范化 packet/flow/window metadata，输出 detection_result：module_id、window、service_id、features、risk_level、confidence、reason_codes 和 visibility_limits。策略执行输入为不可变 policy_snapshot，输出 action、rule_id、policy_version 和 counter_delta。

事件最少包含 event_id、sensor_id、window、observation_point、sampling/drop state、module_id、features digest、decision、confidence、action、rule_id、policy_version、model/config version 和 rollback reference。

## 48.4 验收矩阵

| 场景 | 核心验证 | 关键指标 |
|---|---|---|
| 正常流量/业务高峰 | 基线与误报 | false positive、业务保留率 |
| SYN/UDP 洪泛 | 多级预算与分类 | detection latency、drop reason |
| DNS 随机标签 | QNAME 窗口特征 | precision/recall、误报 |
| TLS/PQC | ClientHello 声明与可见协商 | parse status、visibility confidence |
| HTTP/2 加密流量 | 连接级风险与端点指标关联 | P99、资源相关性 |
| 策略异常 | 版本切换、API 故障与回滚 | convergence、rollback time |
| 证据篡改 | hash chain 与外部锚定 | tamper detection |
| 性能压力 | 固定负载下的处理能力 | Mpps、loss、cycles/packet、P99 |

## 48.5 交付物与发布门禁

交付源代码、架构图、配置样例、离线 PCAP/合成数据生成器、单元与集成测试、实验报告、威胁模型、限制说明和复现命令。每项功能标记：已实现并测试、仅离线原型、设计规划或依赖硬件验证。

发布前要求：Linux 构建与 CTest 通过；ASan/UBSan 适用测试通过；PCAP 回归集通过；误报/漏报与性能报告齐全；策略回滚可验证；文档链接和中英文内容一致。真实 NIC/PMD 性能、硬件卸载与生产 failover 不能用 CI 软件测试代替。

## 48.6 最终项目练习

1. 绘制从 RX 到检测、决策、策略执行和证据导出的完整数据流。
2. 选择 SYN、UDP、DNS、TLS 四类模块，定义统一检测插件接口。
3. 用离线 PCAP 实现窗口特征和确定性检测报告。
4. 实现带版本号的策略状态机和 last-known-good 回滚。
5. 为每次决策生成可追溯事件，并测试局部篡改检测。
6. 编写性能与误报评估报告，明确哪些结果尚未在真实 NIC 上验证。
