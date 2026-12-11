# 第 29 章：网络攻击检测引擎与多信号关联

检测引擎的目标不是堆叠更多阈值，而是将报文特征、流状态、资源压力和策略结果组合成可解释、可验证的判定。高阶设计必须区分“检测信号”“攻击判断”和“防护动作”。

## 29.1 分层检测架构

~~~mermaid
flowchart TD
 P["Packet parsing / normalization"] --> F["Cheap stateless filters"]
 F --> S["Flow / source / service counters"]
 S --> B["Behavioral features"]
 B --> D["Detection rules / score"]
 D --> E["Evidence record"]
 E --> A["Mitigation policy"]
 A --> M["Allow / rate-limit / drop / challenge upstream"]
 M --> O["Counters + event export"]
~~~

快速路径先执行确定性、低成本检查；复杂聚合和模型计算放在 worker-local 累计或低频控制面中。不能在每包路径运行无界正则、同步数据库查询或远程 LLM 调用。

## 29.2 可观测特征

按不同时间窗口聚合：
- packet rate / byte rate；
- 新建 flow rate、unique source estimate；
- SYN without ACK 比例；
- destination/VIP 热点分布；
- 源地址熵、端口分布；
- parse error / fragment ratio；
- worker CPU、RX missed、mempool watermarks；
- policy drop 和 flow admission failure。

注意区分观测值和推断值。例如源地址熵受 NAT、Anycast 和采样影响，不能单独作为攻击证据。

## 29.3 检测模型分级

1. **硬约束**：格式错误、协议不允许的边界、明确黑名单。
2. **速率规则**：按服务容量和历史基线设阈值。
3. **行为关联**：SYN 比例、新流速率、来源多样性、服务压力共同判断。
4. **统计异常**：EWMA、分位数或滑动窗口偏离。
5. **外部情报**：作为辅助信号，需有来源、时效和置信度。

建议输出 reason code 和 feature snapshot，而不是只有一个 opaque score。若采用评分模型，必须定义各特征归一化、缺失值、窗口、阈值和版本。

## 29.4 SYN Flood 示例决策

可以把第 22～23 章限速原语作为 mitigation layer：
- 先识别初始 SYN；
- 观察全局和 VIP 新建连接速率；
- 检查源地址状态表 churn 和 worker 资源压力；
- 超过全局/服务预算时执行限速；
- 对单源异常再叠加 per-source bucket；
- 对正常突发使用可配置 burst、可信业务策略和快速回滚。

这是一种设计流程，不代表当前仓库已将检测引擎接入 DPDK 实时 DROP 路径。

## 29.5 控制环与稳定性

动态阈值容易出现振荡。采用慢速控制面更新阈值，限制每次调整幅度和最短保持时间；为进入/退出攻击状态设置不同门限（hysteresis）；保留人工 override 和冷却时间。资源压力指标应作为辅助反馈，不能仅凭 CPU 升高就断定遭受 DDoS。

## 29.6 证据记录

每个告警至少记录：
- event_id、时间窗口和 sensor/worker；
- 目标服务、协议和聚合维度；
- 触发规则/模型版本；
- 观测指标及其采样口径；
- 判定结果、置信等级和 mitigation action；
- 前后计数器及策略版本；
- 是否存在采样、丢失或观测盲区。

不要默认保存所有 payload。事件应优先保留最小必要元数据和聚合证据，并遵循数据保留与访问控制。

## 29.7 验证方法

建立正常基线与攻击场景矩阵：合法活动高峰、单源洪泛、多源低速、随机五元组 churn、畸形报文、混合业务。测量 detection latency、precision/recall、false positive rate、业务成功率、mitigation overhead 和恢复时间。每次实验固定流量发生器、包长、流数、时间窗和策略版本。

## 本章练习

1. 为什么检测信号不能直接等同于攻击结论？
2. 选择五个 SYN Flood 特征并说明各自局限。
3. 为什么复杂统计和远程模型不应进入逐包快路径？
4. 如何用 hysteresis 防止动态阈值振荡？
5. 设计一个能够从告警追溯到策略版本和原始计数窗口的证据结构。
