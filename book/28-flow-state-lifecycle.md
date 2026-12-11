# 第 28 章：流表生命周期、超时回收与状态耗尽防护

流表是状态型分析和防护的基础，也是攻击者容易利用的资源入口。高速 flow table 不仅要快速查找，还必须限制状态数量、控制超时回收成本，并在异常流量下保持可预测行为。

## 28.1 Flow key 与状态模型

双栈 flow key 至少包含 address_family、protocol、src/dst address、src/dst port（端口无效时须显式标记）。TCP、UDP、ICMP 等协议的状态语义不同，不能用一个未经定义的“连接状态”覆盖所有协议。

状态对象建议包含：
- key 和创建/最后活动的单调时间；
- packet/byte counters；
- TCP 观察状态（仅代表观测到的报文，不等于端点真实状态）；
- policy/rule version；
- timeout class；
- generation / owner worker；
- memory accounting。

## 28.2 状态生命周期

~~~mermaid
stateDiagram-v2
 [*] --> New: first packet
 New --> Active: valid activity
 Active --> Active: packet update
 Active --> Expired: idle timeout
 New --> Expired: incomplete / timeout
 Active --> Evicted: resource pressure policy
 Expired --> Reclaimed: safe to free
 Evicted --> Reclaimed: safe to free
 Reclaimed --> [*]
~~~

Expired 不代表可立即 free。若其他模块仍持有指针，必须经过引用生命周期或 worker 安全点回收。

## 28.3 超时设计

不同协议和状态采用不同 timeout class，例如 TCP established、TCP half-open、UDP pseudo-flow、ICMP query。超时使用单调时钟，wall clock 仅用于日志。不要为每条 flow 创建独立操作系统 timer。

常见实现：
- timing wheel：适合大量近似时间粒度的超时；
- 分层 wheel：覆盖短/长不同时间范围；
- min-heap：精确但每次更新成本较高；
- 周期扫描：简单但 O(N) 扫描会产生突发 CPU 开销；
- rte_timer：适合低频任务调度，不应为海量 flow 各创建一个 timer 而不评估开销。

## 28.4 防止状态耗尽

必须设置：
- 全局最大 flow 数和内存预算；
- 每 worker / 每租户上限；
- half-open / incomplete 状态单独配额；
- 创建速率上限；
- 空闲回收预算（每轮最多处理 M 个）；
- 哈希冲突与分配失败计数；
- 过载时明确的 admission policy。

攻击者可能通过大量随机五元组制造状态 churn。可采用先做无状态校验、再做 admission、最后分配状态的顺序；对可疑流量使用轻量统计或采样，避免所有报文都触发昂贵状态创建。

## 28.5 Worker ownership 与跨核流

优先让同一 flow 固定到一个 worker（RSS 或软件 hash）。避免多个 worker 无锁地修改同一 flow object。若必须迁移状态，应定义显式 owner transfer 协议，包含版本、冻结、转移、确认和超时恢复。

## 28.6 回收安全

可以按 worker-local table 在 owner worker 中回收，或使用安全的跨线程回收机制。不能从管理线程直接 free 仍被数据面引用的对象。对 hash delete、timer callback、异步 exporter 等模块，逐一列出谁拥有指针、谁负责释放。

## 28.7 测试矩阵

测试正常短流、长流、单向流、乱序、重复报文、TCP half-open、随机五元组 churn、哈希冲突、表满、时钟边界和 worker shutdown。验证：
- 状态数量不超过硬上限；
- 回收工作每轮有预算；
- 资源压力下快路径仍可前进；
- 不发生 use-after-free / double-free；
- counters 和 eviction reason 可解释；
- 过载策略不会无意中清空所有合法长连接。

## 本章练习

1. 为什么 expired entry 不一定可以立即释放？
2. timing wheel 与 min-heap 的性能和精度取舍是什么？
3. 如何防止随机五元组攻击造成 flow table 内存耗尽？
4. 为什么优先采用 flow affinity 和单 worker owner？
5. 设计一个表满时的 admission/eviction 策略并说明误伤风险。
