# 第 27 章：规则生命周期、无锁读路径与安全回收

ACL 规则的难点不仅是匹配速度，还包括更新期间读写并发、旧版本回收、优先级确定性和策略可取证性。本章介绍不可变规则快照、双缓冲/RCU 思路与 DPDK QSBR 的适用边界。

## 27.1 规则对象的生命周期

规则通常包含 rule_id、version、priority、match fields、action、validity 和 counters。规则更新应生成新版本，而不是在数据面原地改写正在被读取的对象。

~~~mermaid
flowchart TD
 A["Build candidate rule set"] --> B["Validate overlaps / capacity / defaults"]
 B --> C["Publish new immutable generation"]
 C --> D["Workers switch at safe point"]
 D --> E["Workers report quiescent state"]
 E --> F{"All readers passed old generation?"}
 F -->|No| E
 F -->|Yes| G["Reclaim retired generation"]
~~~

## 27.2 原子指针不等于安全回收

用 atomic pointer 发布新规则集合，可以避免读者看到部分写入，但**不能单独证明旧内存可释放**。某个 worker 可能已经读取旧指针，尚未完成访问。必须另有生命周期协议，例如：
- 双缓冲且确认所有 worker 已切换；
- epoch/generation + reader tracking；
- RCU/QSBR grace period；
- 引用计数（需评估逐包原子操作开销）。

选择前应考虑 worker 是否长期轮询、是否存在阻塞操作、是否能可靠报告 quiescent state，以及规则更新频率。

## 27.3 DPDK QSBR 概念

DPDK 提供 RCU/QSBR 相关 API（具体接口、头文件和可用性依赖 DPDK 版本）。QSBR 适合读多写少场景：reader 在安全点报告 quiescent state；writer 发布新对象后等待 grace period，确认所有相关 reader 已经过旧版本，再释放旧对象。

必须明确：
- 每个 reader 的唯一 ID；
- reader 注册、注销和离线状态；
- quiescent state 报告频率；
- grace period 超时处置；
- writer 不能在快路径等待；
- 进程退出时如何 drain readers。

不能把“worker 暂时没有处理包”自动等同于 QSBR quiescent state；必须按所用 API 的语义正确报告。

## 27.4 规则匹配与优先级

若规则包含精确五元组、前缀和端口范围，可能需要组合 Hash、LPM、ACL。必须定义跨规则集的一致优先级，例如：
1. 显式 priority；
2. 同优先级按更具体匹配优先，或要求配置拒绝歧义；
3. 最终 tie-break 使用稳定 rule_id；
4. 无匹配时执行显式 default action。

不能依赖 Hash 遍历顺序或插入顺序决定安全动作。

## 27.5 版本化证据

每个决策应能关联 policy_version、rule_id、action、reason 和计数窗口。规则变更审计需保留旧/新规则摘要、操作者、审批、发布时间、worker ACK 结果和回滚记录。不要在逐包路径同步生成详细审计日志；用计数器和有界事件采样实现。

## 27.6 压力与故障测试

测试持续更新规则、读者高负载、单个 worker 暂停、QSBR reader 离线、规则表容量耗尽、优先级冲突和回滚。用 ASan/UBSan 检查生命周期错误；用并发测试验证没有 use-after-free、double-free 或数据竞争。对更新延迟、旧版本滞留内存和快路径开销分别测量。

## 27.7 项目实现边界

本章介绍设计模式，不代表当前 Traffic Analyzer 已接入 rte_rcu_qsbr 或具备热更新规则引擎。实际集成前，应先定义 worker 生命周期、停止/重启语义和 DPDK 最低版本，再实现独立模块与测试。

## 本章练习

1. 为什么 atomic store 新规则指针后不能立即 free 旧规则？
2. QSBR 的 quiescent state 应由谁、在什么安全点报告？
3. 长时间不报告 quiescent state 的 worker 会造成什么问题？
4. 如何定义跨 Hash、LPM、ACL 的确定性规则优先级？
5. 设计一个能够回溯历史策略版本的审计事件。
