# 第 45 章：Kubernetes 与云原生流量防护联动

云原生工作负载具有动态性：Pod 会滚动更新、扩缩容和迁移，Pod IP 不是稳定的安全身份。防护系统应优先使用 Kubernetes 对象身份和标签，再将其映射为数据面可执行的策略。

## 45.1 控制面与数据面

![图 45-1 Kubernetes 身份到数据面策略](figures/ch45/fig-45-01.zh-CN.svg)

*图 45-1 Kubernetes 身份到数据面策略（教学示意）*

## 45.2 资源身份与生命周期

Pod UID 是 Pod 实例的唯一标识；namespace/name 可复用，不能单独作为实例身份。Service 是稳定的服务抽象，EndpointSlice 表示后端 endpoint 集合。应同时保留 namespace、service account、labels、Pod UID、节点和 IP/端口映射，并明确标签变更与终止事件的处理策略。

## 45.3 Watch、重同步与最终一致性

控制器通过 list/watch 或 informer 获得对象变化。Watch 可能断开、资源版本过期或事件重复，因此需要周期性重同步、幂等处理、resourceVersion 管理和全量快照替换。不能假设每个事件恰好到达一次，也不能仅靠事件增量恢复状态。

策略发布应带 generation/version。数据面只切换到完整校验后的不可变快照；旧快照在 worker 安全退出读取后再回收。Kubernetes API 不应位于逐包 fast path。

## 45.4 Pod churn 与策略撤销

Pod 创建时先登记身份和受限默认策略，再根据 readiness/EndpointSlice 纳入服务流量；Pod 删除或 IP 复用时撤销旧 UID 绑定。策略 key 应包含稳定身份与当前 endpoint 映射，防止 IP 复用导致旧规则误套用新 Pod。

对短生命周期 Pod，避免每个实例都创建昂贵的独立硬件规则；可按 service/namespace/label 聚合，并设置配额、TTL 和回收队列。

## 45.5 RBAC 与安全

控制器只申请必要的 get/list/watch 权限；若要写入 CRD 或状态资源，单独授权。对标签、注解和 CRD 输入做 schema 校验，避免把不可信元数据直接变成任意数据面规则。API 不可用时保持 last-known-good policy，并标记策略陈旧度。

## 45.6 实验与练习

使用 kind/minikube 或隔离集群，模拟 Deployment 扩缩容、滚动升级、Pod IP 变化、EndpointSlice 更新、watch 中断和重连。验收：无重复/泄漏策略、IP 复用不会继承旧 Pod UID 规则、快照原子切换、RBAC 最小化，并测量从 Kubernetes 事件到数据面生效的收敛时间。

1. 为什么 Pod IP 不能作为长期安全身份？
2. Pod UID、Service 和 EndpointSlice 分别代表什么？
3. Watch 断连或 resourceVersion 过期时如何恢复？
4. 为什么策略快照应原子发布？
5. 设计一个处理 Pod 删除与 IP 复用的回归测试。

## 第二轮深度审校补充

EndpointSlice 的 endpoint 可包含 ready/serving/terminating 等条件，控制器不应只看地址列表。Watch 断线时用 list/watch 重同步并处理 resourceVersion；事件处理必须幂等。策略撤销与 Pod IP 复用应通过 UID 关联，且为数据面同步延迟设置最大陈旧时间和告警。

审校状态：已补充关键实现边界；尚未执行对应硬件/集群验证。
