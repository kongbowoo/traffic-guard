# 第 36 章：DNS 随机子域名与水刑攻击检测

DNS 随机子域名攻击（常称 DNS water-torture）通过大量变化的子域名查询，迫使权威 DNS 对同一注册域/区域执行大量递归或权威查询，消耗解析资源。它与 DGA 检测不是同一问题：DGA 关注域名生成行为，水刑检测关注针对 DNS 基础设施的查询模式与资源影响。

## 36.1 请求侧检测架构

~~~mermaid
flowchart TD
 Q["DNS request: UDP/TCP 53"] --> P["Bounded DNS parser"]
 P --> N["Normalize QNAME / QTYPE / zone"]
 N --> W["Windowed per-zone features"]
 W --> F["Unique-label ratio / entropy / NXDOMAIN context"]
 F --> R["Correlate query rate and service pressure"]
 R --> D["Risk decision + confidence"]
 D --> A["Allow / rate-limit / policy action"]
 A --> E["Evidence: window, zone, features, policy version"]
~~~

## 36.2 请求侧可观测特征

在完整 Query Name 可见的条件下，可按候选 zone 聚合：
- QNAME 总量与每秒速率；
- 同一 zone 下 unique leftmost label 数量及比例；
- label 长度分布、字符分布和熵；
- 同一客户端/来源的查询速率；
- QTYPE 分布；
- 可见时结合响应侧 NXDOMAIN 比例（仅请求方向设备不能凭空获得该指标）；
- 目标 DNS 服务 CPU、队列和丢包等资源反馈（若可接入）。

熵或 n-gram 异常只能作为信号，不能单独判定攻击。CDN、遥测、动态业务子域名也可能具有高基数。

## 36.3 精确 FQDN 白名单与 N-gram

白名单适合固定业务域名，但“未命中即阻断”会对动态子域名、第三方服务和业务发布造成误伤。更稳妥的分层方案是：
1. 精确 FQDN/zone policy 先做明确允许或拒绝；
2. 对未命中域名提取 label 特征；
3. 使用字符 n-gram/马尔可夫模型评估与已知合法分布的偏离；
4. 与 query rate、unique-label ratio、zone 集中度和资源反馈关联；
5. 输出分级风险，再执行观察、限速或阻断；
6. 对策略命中保存规则版本和特征摘要。

若业务明确选择 allowlist-only，应在部署前完成域名资产盘点、动态域名登记和灰度验证，并提供紧急回滚。

## 36.4 旁路/请求方向的观测边界

只有请求方向报文时，设备可直接计算请求侧 QNAME 和速率特征，但不能直接计算真实 NXDOMAIN 响应比例、响应字节放大或客户端最终解析成功率。若需要这些指标，必须从 DNS 网关日志、响应方向遥测或服务端指标补充，不能从请求包推断。

若设备通过静态引流串联收到原始请求而非镜像包，是否能阻断取决于部署转发拓扑和数据面实际控制能力；不能把“旁路观察”自动等同于“具备丢包权限”。

## 36.5 实验与取证

准备正常动态子域名、随机标签、多客户端分布式查询、同 zone 高速查询和合法 CDN/服务发现数据集。记录 query rate、unique-label ratio、label entropy/n-gram score、zone、时间窗口、策略版本、动作和误报样本。训练/阈值调优与测试集必须分离。

## 本章练习

1. DNS 水刑与 DGA 检测目标有何区别？
2. 请求方向-only 设备能否计算 NXDOMAIN 比例？为什么？
3. 为什么 n-gram/熵不能独立作为阻断依据？
4. 精确 FQDN 白名单对动态业务有什么风险？
5. 设计一条包含请求特征、资源反馈和策略版本的证据链。
