# 第 20 章：ACL 与五元组高速分类

本章目标：理解如何在高速数据面中将五元组映射到规则动作，并区分简单精确匹配、哈希查找与范围 ACL 的适用场景。

## 20.1 分类输入与规则动作

典型五元组包括源 IPv4 / IPv6 地址、目的 IPv4 / IPv6 地址、L4 协议、源端口和目的端口。动作可以是 allow、drop、count、redirect 或 rate-limit。真实产品还需要规则优先级、租户/接口范围、超时、审计和配置版本。

~~~mermaid
flowchart LR
  PKT["Parsed packet"] --> KEY["Normalize 5-tuple"]
  KEY --> ACL["Rule classifier"]
  ACL --> ACT{"Matched action"}
  ACT -->|allow| PASS["Continue analysis / forward"]
  ACT -->|drop| DROP["Drop and count"]
  ACT -->|rate-limit| LIMIT["Token bucket"]
  ACT -->|no match| DEFAULT["Explicit default policy"]
~~~

## 20.2 选择数据结构

| 规则类型 | 适合结构 | 注意事项 |
|---|---|---|
| 精确五元组匹配 | Hash | key 必须规范化；碰撞与并发需处理 |
| IP 前缀最长匹配 | LPM | 适合路由/前缀策略 |
| 地址、端口范围组合 | ACL | 规则字段、优先级与分类器构建成本 |
| 单一热点计数 | Worker-local counters | 低频聚合，避免共享写热点 |

DPDK rte_acl 可对多字段规则进行分类，但字段布局、分类结果和 SIMD 后端受 DPDK 版本与构建配置影响。不要把 ACL 规则匹配与 Linux netfilter 或 NIC hardware flow steering 混为一谈。

## 20.3 规则生命周期

建议将控制面与数据面分离：
1. 控制线程校验规则格式、地址族、协议和端口范围。
2. 构建新规则集或分类器实例。
3. 对规则数、内存和构建耗时设置上限。
4. 在安全同步点发布新版本。
5. worker 在明确的生命周期协议下切换版本。
6. 等待旧版本不再被 worker 引用后再释放。

禁止在每个 packet 上加全局配置锁。规则更新应低频发生，数据面查找应保持只读或 worker-local。

## 20.4 默认动作与可取证性

- 必须明确 no-match 默认动作，不能把未命中隐式等同于 allow 或 drop。
- 每条规则应有稳定 rule_id、版本、创建来源和生效时间。
- 记录命中包数/字节数、动作计数和规则版本。
- 采样记录必要的五元组与时间戳，避免对所有包同步写日志。
- 规则更新前后保存配置快照，确保策略变更可追溯。

## 20.5 与 Traffic Analyzer 的结合

当前项目已有五元组流分析能力，可将分类结果作为分析元数据或统计维度，但在把 ACL 引入主路径前，应先确认 parser 输出的地址字节序、端口字节序、IPv4/IPv6 表示和分片处理语义。分析器的流表不应被直接当成访问控制规则库。

## 20.6 验证矩阵

- 精确命中、未命中、重叠范围、边界端口；
- TCP、UDP、ICMP 与未知 L4；
- IPv4、IPv6、分片与 malformed packet；
- 规则数量从小规模到目标上限的吞吐变化；
- 规则更新期间的正确性与内存安全；
- 多 worker 下规则版本一致性；
- default allow / default deny 的独立测试。

## 练习

1. 哪些规则适合 Hash，哪些适合 ACL？
2. 为什么 ACL 规则更新不应在每包路径上构建？
3. 设计包含 rule_id、version、action、hit_packets 的审计记录。
4. 说明 no-match 默认动作对安全策略的影响。
