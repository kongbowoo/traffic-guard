# 第 40 章：DDoS 动态策略优化与稳定控制

静态阈值难以同时适应业务高峰、攻击突发和服务容量变化。本章设计一个由流量、丢包和资源反馈驱动的策略控制器。控制器应运行在管理/控制面，不能在每个数据包上调用远程 API。

## 40.1 闭环架构

~~~mermaid
flowchart LR
 M["Data-plane metrics"] --> W["Window aggregation"]
 S["Service CPU / memory"] --> W
 W --> D["Detection and capacity model"]
 D --> P["Policy optimizer"]
 P --> G["Guardrails / hysteresis"]
 G --> A["Policy API"]
 A --> V["Versioned policy publish"]
 V --> DP["DPDK workers"]
 DP --> M
~~~

输入包括目标 IP 入/出流量、策略实时丢包统计、RX missed、worker CPU、mempool 水位，以及可获得的 API Gateway/服务端 CPU、内存和业务成功率。每个指标都必须定义采样窗口、来源、延迟和缺失值处理。

## 40.2 控制目标与约束

目标不是简单最大化丢包，而是在业务成功率和服务资源安全约束下，压制攻击负载并尽量减少合法流量损失。控制变量可以是 global/service/source token budget、连接速率、挑战/清洗等级或上游牵引策略。

设置硬约束：策略上下限、每次调整最大步长、最短保持时间、冷却时间、API 调用频率、紧急回滚阈值和人工 override。策略 API 失败时保持 last-known-good policy。

## 40.3 控制算法示例

使用滑动窗口计算流量与资源变化，先由检测层输出风险等级，再由控制器按有限状态机调整策略：

- NORMAL：基线范围内，不改变策略；
- WATCH：多个信号偏离，缩短观测周期但不立即强阻断；
- MITIGATE：达到服务容量/风险条件，按小步长收紧预算；
- RECOVER：指标持续恢复后缓慢放宽；
- MANUAL：人工接管，自动控制暂停。

采用进入/退出双阈值（hysteresis）避免阈值附近振荡。不要仅因丢包升高就提高阻断强度：丢包也可能来自链路拥塞、RX ring、CPU 或 egress 背压。

## 40.4 可解释决策

每次变更记录输入指标快照、窗口、基线版本、触发条件、旧/新策略、调整步长、API 响应、操作者/自动控制器身份和回滚状态。控制器输出“为什么调整”，而不是只有一个策略值。

## 40.5 实验与验收

离线回放正常高峰、突发攻击、慢速分布式攻击、链路拥塞、服务 CPU 飙升和指标缺失。比较固定阈值与动态控制器的合法成功率、攻击抑制率、误伤率、收敛时间、策略变更次数和回滚次数。

## 本章练习

1. 为什么策略优化不应直接在逐包路径调用 API？
2. 丢包升高为何不一定代表攻击增强？
3. hysteresis、cooldown 和最大步长分别解决什么问题？
4. API 更新失败时如何保证策略一致性？
5. 设计 NORMAL/WATCH/MITIGATE/RECOVER 状态机的转移条件。
