# 攻击类型专项防御研发总纲

状态：设计基线，未验收的能力不得标记为已实现。沿用 develop → main → CI → ECS；默认观察模式。

## 防御范围
专项防御仅面向 L3 及以上协议和应用资源耗尽，不纳入 ARP Flood、MAC Flood、VLAN 等二层专项攻击。保留 Ethernet/VLAN 解析、协议识别与二层透传等基础能力，不改变正常 ARP 转发。IPv6 和 ICMPv6 保留在后续专项研发计划中。

## 架构
防护对象（IPv4/网段、协议、端口、优先级）→ 策略模板 → 攻击类型 → 检测器 → 防御方法。检测器与方法多对多关联；每个实例独立参数、稳定 ID、版本和计数。检测、告警、执行分离。共享 C 判决引擎供 DPDK/AF_PACKET 使用，应用层网关独立执行。

## 攻击分类与目标方法
| 类别 | 攻击类型 | 目标防御方法 |
|---|---|---|
| TCP | SYN Flood | SYN 专项限速、源限速、Cookie、Proxy、源认证 |
| TCP | SYN-ACK、ACK、RST、FIN、PSH-ACK Flood | 标志分类、会话合法性、专项限速 |
| TCP | Connection Flood、Slow Connection、重传异常、Flag 异常 | 新建/并发限制、超时、状态检查 |
| UDP | UDP Flood、Random Port、Session Flood | PPS/BPS、端口白名单、会话资源限制 |
| UDP | DNS/NTP/SSDP/CLDAP/Memcached/SNMP Reflection | 请求响应关联、协议校验、限速 |
| IP | Fragment Flood、Teardrop、Ping of Death | 分片限速、长度和重叠检查 |
| IP | ICMP Flood、Protocol Flood、Spoofing | 类型过滤、限速、可信源校验 |
| IP | IPv6 Flood、扩展头异常 | IPv6 对象匹配、扩展头检查 |
| DNS | Query/Response Flood、Amplification | QPS、域名限速、请求响应关联 |
| DNS | Random Subdomain、NXDOMAIN、ANY、TCP Flood、Malformed | FQDN 白名单、N-gram、响应比例、类型过滤、消息限速、结构校验 |
| HTTP | GET/POST Flood、Slowloris、Slow POST | 请求/URL 限速、请求体限制、超时、客户端验证 |
| TLS | HTTPS Flood、Handshake Flood、后量子 TLS 资源耗尽 | 握手限速、状态及指纹分析、成本感知 |
| HTTP/2 | Rapid Reset、CONTINUATION、HPACK 资源耗尽 | Stream、Header Block、解码资源限制 |
| QUIC | Initial/Handshake/Connection/Session Flood、Reflection、迁移异常 | 握手限速、地址验证、CID 关联、连接状态 |
| Agent/API | Request Flood、Token Exhaustion、Tool Call Flood、MCP Loop、递归、并发耗尽 | 路径/身份限速、预算、拓扑检测、深度及并发限制 |

## 路线图
- P3：类型/检测器/方法注册、多对多映射、对象级配置、执行顺序、三级统计、Web、热更新、双数据面验收。
- P4：TCP 专项；P5：UDP/IP/ICMP（含 IPv6/ICMPv6）；P6：DNS；P7：HTTP/TLS/HTTP2；P8：QUIC；P9：Agent/API；P10：性能可靠性。
  - P5.1：UDP/IPv4/ICMP 无状态专项；P5.2：UDP 有状态关联与会话准入；P5.3：IPv4 分片重叠检测；P5.4：IPv6/ICMPv6 专项。

## 执行约束
已有 ACL、限速、TCP 会话控制、协议丢弃属于基础能力，不等于专项已完成。动态基线默认仅告警。旁路只能观察，直路才能丢弃；主动代理和地址验证须有协议端点能力。加密 HTTP/2 精确检测需要 TLS 终止或端点遥测。非对称路由下不能默认阻断无关联响应。保持现有 ECS 网络接入及数据不变。

## 验收
每类攻击记录稳定 ID、定义、可观测指标、方法参数及单位、适用部署、误拦截风险、状态。每种方法验证正常报文放行、异常判决、观察/执行差异、计数、非法配置拒绝、热更新与回滚、资源上限。隔离环境测试双数据面；真实硬件吞吐和长稳单独验收。未通过 CI 不合并发布。

## P3 首批运行能力与限制

- 注册表：当前 63 个稳定攻击 ID；25 种设计方法；只允许已明确映射到本地 C 判决器的组合保存、发布。固定阈值和结构检查为可执行检测器。
- 对象及模板：专项规则带攻击、方法、检测器 ID；限速规则另有范围与整数阈值。保存时拒绝与通用规则或其他专项规则产生的重复原生匹配键；模板合并保留已有同键参数。协议端口对象必须兼容专项观察特征，片段/异常报文使用地址级对象。
- 执行顺序：静态 ACL → 临时封禁 → 确定性协议丢弃 → 限速 → TCP 会话；白名单不跳过后续检查。限速共享 C 执行引擎，匹配特征不等于确认攻击；DNS 查询限速按报文而不是完整查询统计，TLS 仅 ClientHello 起始特征。
- 版本：发布文件注释携带专项归属，原生加载器忽略元数据但严格校验规则；回滚创建新版本。对象形状、TCP 会话变更仍需重启。数据面在 RX 边界切换，统计按代际隔离。
- 统计：TGR1 每窗口仅输出非零计数（空有效窗口仍有头）；多核同代快照聚合，观察/执行分别统计。攻击、方法、规则三级数值是规则匹配/判决次数，不是去重报文数或确认攻击数；无样本显示未知，采集缺口不填零。SQLite/PostgreSQL 保存短窗口，保留约一小时，每次报告读取最近 15 分钟。无真实数据面流量时不展示模拟运行命中。
- 专项算法仍按 P4–P10 实现；特别是 DNS 随机子域名、HTTP/2、QUIC CID、AI Agent 资源预算等不宣称可用。

## P4.1 TCP 专项：独立标志分类与连接准入

| 攻击类型 | 已实现的方法及原生执行键 | 边界 |
|---|---|---|
| SYN Flood | SYN PPS、源 IP PPS、`tcp_half_open` | 半连接限制不是源认证，也不是 SYN Cookie/Proxy |
| SYN-ACK Flood | `syn_ack` PPS、源 IP PPS | 报文特征，不确认攻击 |
| ACK Flood | 保留原 `ack` PPS，新增 `tcp_ack_only` PPS | 纯 ACK 无载荷；正常 ACK 也计数 |
| RST / FIN / PSH-ACK Flood | `tcp_rst` / `tcp_fin` / `tcp_psh_ack` PPS、源 IP PPS | 合法控制报文与业务数据也可命中 |
| Connection Flood | `tcp_new` CPS、`tcp_concurrent` | 仅对入站的新会话候选执行准入 |
| Slow Connection | 并发连接限制 | 不识别 Slowloris、HTTP 请求速率或应用层进度 |

- 选择器位图扩展为 64 位，原 32 个选择器 ID 保持不变。独立 RST、FIN、PSH-ACK、纯 ACK 互斥分类，旧 ACK、FIN/RST 组合仍支持。旧攻击证据格式保留，纯 ACK 证据使用新精确特征。
- 半连接与新建、总并发阈值相互独立，在对象、目的 IP、源 IP 三个维度共享跨核状态。SYN 重传不重复准入；握手完成或进入关闭状态释放半连接计数，超时回收亦释放。状态表上限仍为 32768，超过容量或锁竞争必须报告资源不足，不等同攻击。双向握手缺失会影响宽松和严格模式的半连接统计；禁止默认启用直路阻断。
- 原生配置增加 `tcp_half_open <object> <object|dst|src> <connections>`；可由基础 TCP 配置或专项方法生成，同一对象/范围的重复原生键拒绝。TCP 会话配置/阈值变化需重启数据面，纯报文限速仍支持兼容热更新。
- TGR1 增加 `s <object-index> <tcp_new|tcp_concurrent|tcp_half_open> <scope> <matched> <exceeded> <miss>`。matched 为已执行准入检查的候选次数，exceeded 为配额超限，miss 为已知新建候选的状态资源不足（如配额槽、对象锁或流槽不足）；无法识别候选/重传的流锁竞争仍仅计入全局状态不足。报表按发布版本、模式和原生键隔离；多种规则计数不可相加为唯一连接数。
- DPDK 和 AF_PACKET 共用连接准入/统计实现。观察模式只记录判决，直路执行模式才阻断。生产真实吞吐、长期稳定性及非对称路由需独立验证。
- P4.2 见下文；应用层慢连接精确识别仍留待应用层专项。

## P4.2 TCP 高级专项（受限直路主动代理）

| 专项方法 | 原生配置 | 实现边界 |
|---|---|---|
| 源地址可达性认证 / SYN Cookie / SYN Proxy | `tcp_proxy <object>` | 三种界面入口为同一机制，不应重复配置。Cookie 使用启动时随机 128 位密钥、SipHash 与轮换时段；验证客户端 ACK 之前不分配会话、不会向后端转发 SYN。验证可达性不是证明源 IP 身份。 |
| 严格会话合法性检查 | `tcp_session_check <object>` | 复用严格 TCP 状态机并独立统计；能识别孤立 ACK、非法握手等，不是完整窗口验证或 TCP 重组。已有严格模式不需再次开启才有效。 |
| 客户端无数据进展超时 | `tcp_slow <object> <seconds>` | 仅入向已建连接、收到后续报文时判定，无进展阈值小于 idle；不区分 HTTP Slowloris、空闲业务等。 |
| 重传限速 | `tcp_retransmit <object> <pps>` | 每连接固定秒窗口，识别已有状态的握手重传、相邻相同客户端数据段；未认证 SYN 无状态，不算会话重传。 |

- 同一 C 会话引擎供 AF_PACKET 与 DPDK 使用。客户端验证后生成后端 SYN；有限退避重试，后端 SYN/ACK 校验后独立完成握手，双向转换服务器序列号及客户端 ACK；控制报文重算 IPv4/TCP 校验和，失败不发送原始代理报文。DPDK 对反向控制报文采用每 TX lane 有界队列，由对应 TX 所有者发送。旁路/monitor 不生成报文、不改写或阻断。
- 代理要求严格模式、IPv4 /32 TCP 单服务端口、SYN 超时至少 5 秒；无 VLAN、IPv4 options、无 TCP 分片（地址范围内可识别的 TCP 分片拒绝）。双向链路需对称可见，网络侧校验和应已完成；不支持任意 TCP 选项透传、TFO、MD5/AO、IPv6。握手不协商窗口扩展、时间戳、SACK，默认 IPv4 MSS 536。跨核处理有界、队列满可能丢包，不是完整 TCP 代理栈。
- 配置变化需要重启数据面；管理发布不自动切换 monitor/enforce，不自动启动直路模式。切换前在隔离环境先验证正常业务、容量、故障旁路及回滚；目前不宣称生产无损切换、硬件线速或长时间压测结果。
- TGR1 增加 `a <object-index> <tcp_proxy|tcp_slow|tcp_retransmit|tcp_session_check> <matched> <exceeded> <miss>`，按发布代际与观察/执行模式区分。代理匹配包含挑战、认证及会话处理，并非独立攻击数；CLI TCP_PROXY 另报 challenge/authenticated。无真实观察方向/采样时不能将零理解为防护已验证。
- 测试：C 共享状态机与校验和单测；隔离 Linux veth 双向普通 TCP 应用回显（观察及主动代理）；DPDK net_pcap 检查合法 SYN 仅向客户端回发挑战、校验和正确、非法校验和不发挑战；Web 原生配置校验、重复机制拒绝与代际统计映射。

## P5.1 UDP / IPv4 / ICMP 无状态专项

| 专项 | 原生选择器 | 方法与边界 |
|---|---|---|
| IPv4 分片结构异常 | `ip_frag_invalid` | 非末片载荷非 8 字节对齐、空分片、分片标示的结束位置加最小 IPv4 头超过 65535 字节；可限速或显式协议丢弃。合法分片不命中，不做分片重组或重叠检测。 |
| ICMP Echo Request / Reply Flood | `icmp_echo_request` / `icmp_echo_reply` | 各自报文/带宽限速，匹配完整 IPv4 ICMP Echo 头且 Code=0；分片与不可见头不猜测。ICMP 差错报文（包括 PMTU 所需报文）不计入这两类。正常 Echo 也可能命中。 |
| UDP NTP / SSDP / CLDAP / Memcached / SNMP Reflection | `udp_ntp_src` / `udp_ssdp_src` / `udp_cldap_src` / `udp_memcached_src` / `udp_snmp_src` | 仅对合法 UDP 长度、可见 UDP 头中的对应源端口进行报文速率限制；不是确认为反射攻击，不解析应用消息，不关联请求/应答，不声称能够识别源伪造。正常业务响应可能命中，先观察并按服务配置阈值。 |

- 新选择器追加到既有 64 位分类位图，不重排已有 ID。分片异常与 Echo 方法仅可用于地址级对象；UDP 源端口方法可用于地址级或 UDP 端口对象。原生加载器、Web 普通策略及专项编译器拒绝不兼容对象；已有配置和基础分类保留。
- AF_PACKET 和 DPDK 共用判决；规则仍按对象、目的地址、源地址及工作核分配预算，丢弃必须显式配置。旁路/monitor 仅观察，只有直路 enforce 执行，发布不修改现有网卡、策略或模式。
- TGR1 遥测仍按发布版本、模式和规则汇报匹配/超限/资源不足，扩大有界行数以容纳新丢弃选择器。命中计数不等于确认或去重攻击数。
- GoogleTest 验证分片长度边界、合法分片、Echo 分类、不可见/异常头、五类 UDP 源端口正反方向和规则判决；Web 回归验证配置导出、类型约束及统计。P5.2 仍待实现有界请求应答关联、UDP 会话/随机端口准入；P5 后续仍需分片重叠状态检测、IPv6/ICMPv6 专项，DNS 深度解析归 P6。真实硬件吞吐与长稳不在本次验收范围。

### UDP 响应关联（P5.2a）

在双向可见环境中，可通过 `UDP 反射攻击 → 请求响应关联` 配置未关联响应限速。支持完整 IPv4 UDP 的 DNS（事务 ID）、NTP、CLDAP、Memcached、SNMP 单播服务；SSDP 仅保留源端口限速。默认不启用，启停关联需重启数据面。15 秒预热和请求窗口，容量/锁竞争不足时 state_miss，独立策略继续执行。未关联不是反射攻击的充分证据，禁止在仅单向可见链路直接执行此策略。一般 UDP 会话配额及随机目的端口防御仍待实现。
