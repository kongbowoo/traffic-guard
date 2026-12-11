# 第 26 章：DPDK 配置中心与控制面设计

本章从“配置文件能被读取”提升到“运行中的高速数据面能安全地接受配置变化”。控制面负责校验、版本化和发布配置；数据面只消费已经验证、不可变或受控更新的配置快照。**不要让每个报文都访问配置解析器、文件系统或管理 API。**

## 26.1 数据面与控制面分离

~~~mermaid
flowchart LR
 U["CLI / Config file / API"] --> P["Parse + schema validation"]
 P --> V["Semantic validation"]
 V --> C["Config version + immutable snapshot"]
 C --> Q["Bounded update channel"]
 Q --> W1["Worker 0 local config"]
 Q --> W2["Worker 1 local config"]
 Q --> WN["Worker N local config"]
 W1 --> D["Packet fast path"]
 W2 --> D
 WN --> D
~~~

控制面处理低频、复杂且允许分配内存的任务；数据面处理高频、必须有界且延迟可预测的任务。控制面不应直接修改 worker 正在读取的对象。

## 26.2 配置分层

建议将配置拆为：

| 层级 | 示例 | 更新频率 |
|---|---|---|
| 启动配置 | EAL 参数、端口、队列、lcore | 通常重启生效 |
| 数据面策略 | VIP、ACL、限速阈值 | 可热更新 |
| 观测配置 | 采样率、导出周期、日志等级 | 可热更新 |
| 安全边界 | 状态表上限、最大报文解析预算 | 保守更新，需严格校验 |

不要把无法安全热更新的 Ethdev 端口/队列配置伪装成普通动态配置。改变队列数量、descriptor 或 PMD offload 往往需要停止/重配设备，应定义独立维护流程。

## 26.3 配置发布事务

建议流程：
1. 读取候选配置，限制文件/API 输入大小；
2. 语法解析并执行 schema 校验；
3. 做语义校验：速率非负、burst 合法、VIP 不冲突、规则数不超过容量；
4. 生成不可变快照并分配单调递增版本；
5. 预检查所有 worker 是否能接受该版本；
6. 发布更新通知；
7. worker 在安全点切换本地引用；
8. 汇总 ACK；超时则停止推进并触发回滚/降级；
9. 确认所有 worker 不再引用旧快照后再回收。

~~~mermaid
sequenceDiagram
 participant API as Control Plane
 participant M as Snapshot Manager
 participant W as Workers
 API->>M: Submit candidate
 M->>M: Parse + validate + build vN
 M->>W: Prepare vN
 W-->>M: ACK / NACK
 alt all workers ACK
  M->>W: Commit vN
  W-->>M: Active version vN
  M->>M: Retire old version after grace period
 else validation or ACK failure
  M->>W: Abort vN
  M->>M: Keep vN-1 active
 end
~~~

不要让 worker 在逐包路径等待控制面 ACK。更新应通过有界消息队列或原子版本指针通知，并在 worker 主循环的安全点完成切换。

## 26.4 配置结构与版本

建议每个快照包含：
- schema_version：配置格式版本；
- policy_version：运行策略版本；
- created_at：外部审计时间；
- content_hash：规范化配置内容摘要；
- limits：各类资源上限；
- rules：不可变规则集合；
- source：配置来源及操作者身份（由控制面填充）。

运行时计时必须使用单调时钟；审计时间使用 wall clock。不能用系统时间戳代替配置版本。

## 26.5 故障策略与安全默认值

配置更新失败时，默认保留最后一个已知有效版本，而不是加载半份配置。启动时若配置无效，应按产品安全策略拒绝启动或进入明确的安全降级模式；不能静默忽略错误字段后继续运行。

对限速类策略要明确 fail-open / fail-closed 的边界：管理 API 暂时不可用时，通常继续使用已加载策略；内存耗尽导致无法建立新状态时，应由全局保护层和显式 fallback 决定，而不是无条件放行或阻断所有流量。

## 26.6 可观测与审计

至少暴露 active_policy_version、pending_policy_version、config_apply_success/failure、worker_ack_count、config_apply_latency、rollback_count。审计记录包含操作者、变更原因、旧/新版本、内容摘要、审批关联和结果。不要记录密钥或完整敏感配置。

## 26.7 实验

使用无网卡模式模拟：
- 合法配置更新；
- 语法错误、未知字段、超容量规则；
- worker NACK；
- worker ACK 超时；
- 更新过程中连续提交两个版本；
- 回滚到上一个有效版本。

验收：任何时刻 worker 只引用完整有效快照；更新失败不破坏当前策略；旧快照仅在所有 worker 安全退出引用后释放；配置更新不触发逐包锁。

## 本章练习

1. 为什么不能由控制面线程直接修改 worker 正在读取的 ACL 数组？
2. 启动配置与运行策略配置为什么需要分层？
3. 设计 prepare/commit/abort 三阶段配置发布状态机。
4. 若一个 worker 长时间没有 ACK，系统应如何处理？
5. 如何证明旧配置快照已经可以安全释放？
