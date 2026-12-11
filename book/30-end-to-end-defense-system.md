# 第 30 章：构建完整 DPDK 网络安全防护系统

本章将前 1～29 章串联成一套工程系统：从流量接入、解析、状态跟踪、检测、策略执行，到可观测、回滚和验证。重点是模块边界、故障模式和验收，不把教学设计误写成当前项目已经具备的生产能力。

## 30.1 参考总体架构

~~~mermaid
flowchart TB
 subgraph CP["Control Plane"]
 CFG["Config / API"] --> VALID["Validation + Versioning"]
 VALID --> RULE["Rule & Policy Manager"]
 RULE --> SNAP["Immutable snapshots"]
 end
 subgraph DP["DPDK Data Plane"]
 NIC["NIC / PMD"] --> RX["RX queues + RSS"]
 RX --> W["Worker-local pipeline"]
 W --> PARSE["Bounded parser"]
 PARSE --> FLOW["Flow / source state"]
 FLOW --> DET["Detection features"]
 DET --> POL["Policy decision"]
 POL --> TX["TX / forward"]
 POL --> DROP["Drop + reason counters"]
 end
 SNAP --> W
 W --> MET["Worker-local metrics"]
 MET --> EXP["Exporter / Event collector"]
 RULE --> AUD["Audit log"]
 EXP --> DASH["Monitoring / Dashboard"]
~~~

## 30.2 快速路径职责

快速路径应保持可预测：
1. 接收 burst；
2. 验证报文长度与协议边界；
3. 归一化元数据；
4. 执行低成本 ACL/限速；
5. 更新 worker-local 计数；
6. 转发、交付分析模块或丢弃；
7. 对所有 mbuf 明确处理所有权。

不要在快路径同步访问配置文件、数据库、日志磁盘、DNS 或远程 API。复杂规则构建、统计聚合、告警和审计放在控制面或后台线程。

## 30.3 关键工程不变量

- 每个 RX mbuf 必须恰好释放一次或转移给明确所有者；
- TX burst 未接受的 mbuf 仍由应用负责；
- 每个 flow/state 有唯一 owner 或明确同步协议；
- 状态表、事件队列和重组缓存都有硬容量上限；
- parser 每次访问前检查剩余字节数；
- 配置与规则以版本化快照发布；
- 旧规则/状态只有在读者退出引用后才回收；
- 每个 DROP 都有 reason code 和可聚合计数；
- 过载时采取明确的 admission/fallback 策略。

## 30.4 故障模式与恢复

| 故障 | 设计处理 |
|---|---|
| 配置校验失败 | 保留最后有效版本，记录失败原因 |
| 单 worker 未 ACK | 暂停提交或进入定义好的降级流程 |
| flow table 满 | 执行有界 admission/eviction，不无限分配 |
| mempool 水位过低 | 计数告警、限制新状态和恢复资源 |
| TX queue 背压 | 有界重试，释放未发送 mbuf 或按策略排队 |
| PMD/port down | 控制面告警，按产品拓扑执行 failover |
| 规则更新失败 | 保留旧版本并可回滚 |
| 监控导出阻塞 | 有界缓冲、丢弃低优先级事件并计数 |

## 30.5 性能预算

将每包成本拆为 RX、parse、lookup、policy、state update、TX。对每个阶段测 cycles/packet 或吞吐差值；用 A/B 测试判断功能增量的开销。测试不同帧长、流数、burst、队列数和 NUMA 放置。除了峰值 Mpps，还必须报告 loss、P99 latency、CPU、mempool 低水位和长时间稳定性。

## 30.6 安全验证与发布门禁

发布前至少完成：
- 单元测试和边界输入 fuzz；
- ASan/UBSan（适用构建）；
- 并发与生命周期压力测试；
- 配置更新、失败和回滚测试；
- 高基数状态 churn 和表满测试；
- 正常业务误伤率测试；
- DPDK 目标 PMD 的硬件验证；
- 长时间 soak test；
- 运行手册、升级/回滚手册和已知限制。

硬件测试必须使用专用可恢复环境。远程 ECS 唯一管理网卡不得直接绑定给 vfio-pci/UIO。

## 30.7 从 Traffic Analyzer 当前状态出发的实施路线

建议按以下阶段迭代，而不是一次性把所有能力塞入 packet loop：

| 阶段 | 交付 | 退出条件 |
|---|---|---|
| A. 基础可靠性 | parser fuzz、mbuf ownership、计数器语义 | CI 稳定，边界测试通过 |
| B. 状态管理 | flow owner、timeout wheel、硬容量 | churn 下内存有界 |
| C. 策略引擎 | immutable rules、version、safe reclaim | 更新/回滚无 UAF |
| D. 检测与缓解 | 分层限速、reason code、误伤评估 | 离线/回放测试达标 |
| E. 可观测性 | metrics、events、dashboard | 故障可定位、低开销 |
| F. 硬件验收 | PMD、RSS、多队列、soak | 目标设备性能和稳定性达标 |

当前仓库仍有单 RX queue/worker 等实现约束。教材中的多队列、完整 IPv6、动态规则发布和端到端防护流程属于后续设计路线，必须在相应代码与测试落地后才能标记为已实现。

## 30.8 最终项目验收清单

- 功能：解析、分类、状态、策略、转发/丢弃行为符合规格；
- 安全：畸形报文、状态耗尽、配置异常、并发更新均有防护；
- 性能：给出目标硬件上的可复现吞吐、丢包、P99 和 CPU 数据；
- 可运维：版本、计数器、事件、告警、升级和回滚齐全；
- 可取证：事件可关联时间窗口、规则版本、原因和计数器；
- 可恢复：端口故障、配置失败、worker 异常有明确处置流程。

## 本章综合项目

实现一个离线可测试的 SYN Flood 防护原型：
1. 从 PCAP 或确定性报文生成器输入流量；
2. 识别初始 SYN 并按服务聚合；
3. 实现 global/service/source 多级预算；
4. 生成带 policy version 和 reason code 的事件；
5. 比较正常高峰、单源洪泛、多源低速和随机源 churn；
6. 输出检测延迟、误伤率、状态表峰值、CPU 和内存；
7. 提供策略回滚及完整测试报告。

完成离线验收后，再进入专用 NIC 的 DPDK worker 集成；不得直接在生产管理网卡上验证。

## 本章练习

1. 画出控制面与数据面的部署边界，并标出所有跨线程消息。
2. 选择五个必须保持的 mbuf/flow/config 生命周期不变量。
3. 为 flow table 满、mempool 低水位和 TX 背压分别设计 fallback。
4. 设计从检测事件追溯到 policy version 的证据链。
5. 给出将原型升级为生产系统所需的硬件、性能、安全和运维验收门禁。
