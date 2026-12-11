# 第 41 章：安全事件、证据链与可取证设计

检测结果只有与原始观测、时间窗口、策略版本和处置动作关联，才便于复盘与审计。本章设计一套最小化、可校验、可关联的证据模型。

## 41.1 证据流水线

~~~mermaid
flowchart TD
 O["Packet / flow observations"] --> F["Windowed feature snapshot"]
 F --> D["Detection decision + reason"]
 D --> P["Policy version + rule ID"]
 P --> A["Mitigation action"]
 A --> E["Append-only event"]
 E --> H["Hash / sequence / timestamp"]
 H --> X["Export / audit storage"]
~~~

## 41.2 事件结构

建议包含 event_id、sensor_id、service_id、时间窗口起止、时间源与时钟偏差、协议/聚合维度、特征摘要、采样率/丢包可见性、rule_id、policy_version、模型版本、decision、confidence、action、计数器变更、配置摘要和操作者身份。

不要默认保存所有完整 payload。优先保存必要元数据、聚合计数和少量经授权的样本，并制定访问控制、脱敏、保留期限和删除策略。

## 41.3 时间与完整性

数据面速率计算使用 monotonic clock；跨设备关联需要同步 wall clock，并记录 NTP/PTP 状态和估计偏差。事件可采用单调 sequence number、前一事件摘要和当前事件摘要形成 hash chain，便于检测删除/重排/修改。

Hash chain 不能阻止拥有存储控制权的攻击者重写整个链。更强保证需要将周期性根摘要外部锚定到独立、受控的审计存储，并保护签名密钥。

## 41.4 证据质量与局限

证据必须说明观察点（入口/出口/请求方向/响应方向）、是否 TLS 解密、是否采样、丢包情况、是否存在非对称路由，以及指标缺失。推断性特征应标记 confidence 和 limitation，不能把相关性写成因果关系。

## 41.5 实验与验收

构造策略更新、攻击告警、误报撤销、时钟偏差、事件丢失、重排和篡改场景。验证事件能关联到原始窗口、rule_id、policy_version、动作和回滚；篡改检测能识别链中修改，但应说明外部锚定的必要性。

## 本章练习

1. 为什么事件必须关联 policy_version 和 rule_id？
2. monotonic clock 与 wall clock 分别适合什么场景？
3. Hash chain 能证明日志绝对真实且不可抵赖吗？
4. 哪些观察局限必须随检测结果一起保存？
5. 设计一个最小 SYN Flood 事件 schema。
