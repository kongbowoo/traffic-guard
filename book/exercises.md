# 习题与参考答案

建议先独立作答，再查看提示。

## 第 1 章

1. **为什么轮询？** worker 主动检查 RX queue，避免逐包中断和频繁唤醒开销，适合持续高负载；代价是空闲时也可能占用 CPU。
2. **PMD、RX queue、mbuf？** PMD 实现设备收发；RX queue 是设备接收队列；mbuf 描述报文数据和元数据。
3. **为什么不是绝对零拷贝？** 协议重组、报文修改、跨 NUMA 或跨设备转发仍可能发生复制和数据搬运。
4. **低速率应用是否一定需要 DPDK？** 不一定，应先测量瓶颈。

## 第 2 章

1. **EAL 做什么？** 解析启动参数并初始化 lcore、内存、设备和平台环境。
2. **参数如何区分？** 本项目使用 -- 分隔，前面交给 EAL，后面由应用解析。
3. **EAL 成功是否代表网卡可收包？** 不代表，还需验证设备枚举、PMD、权限、队列 setup 和 port start。

## 第 3 章

1. **data_len 与 pkt_len？** data_len 是当前 segment 有效数据长度；pkt_len 是整个 packet 长度。
2. **为什么链式 mbuf 不能当连续 buffer？** packet 可能跨多个独立 segment。
3. **mbuf 何时释放？** 处理完成后释放或明确转移所有权，不能重复释放或释放后继续访问。

## 第 4 章

1. **port 与 queue？** port 是逻辑设备，queue 是其收发工作队列。
2. **为什么先 configure、再 setup、最后 start？** 先定义设备能力与队列数量，再配置队列资源，最后启动设备。
3. **自动选首个 port 的风险？** 可能选错网卡或管理网卡，导致流量路径错误或远程失联。

## 第 5 章

1. **RX mbuf 如何处理？** 应用接管后恰好释放一次，或转交给明确所有者。
2. **TX 未发送部分由谁负责？** TX burst 未接受的 mbuf 仍由应用重试或释放。
3. **burst size 如何选？** 用可重复实验比较吞吐、CPU、丢包和延迟。

## 第 6 章

1. **RSS 如何帮助并行？** 按报文头 hash 分配 RX queue，使不同流分布到不同 worker。
2. **worker-local state 的价值？** 避免逐包共享写入与锁竞争，再由聚合线程合并结果。
3. **NUMA 远端访问问题？** 可能增加延迟和互连流量。

## 第 7 章

1. **当前支持几个 RX queue？** 每口可设 N 条。受设备队列能力、可用 worker 和 NUMA 布局约束。直路需要 2N 个 worker，另留一个主核。
2. **为什么不能简单放开 queue 数？** 需要 worker-local 状态、流亲和、聚合和安全快照。
3. **snapshot 是否线程安全？** 当前含指向分析表项的借用指针，不能当作跨线程不可变快照。


## 第 8 章：第一个 EAL 程序

1. **EAL 初始化前可以调用 Ethdev API 吗？** 不可以。应先完成 EAL 初始化，再使用依赖 DPDK 环境的设备和内存 API。
2. **EAL 初始化成功证明什么？** 证明 EAL 环境初始化成功，不代表设备可见、port 配置成功或真实网卡收包成功。

## 第 9 章：mbuf 实战

1. **为什么先释放 mbuf 再释放 pool？** mbuf 对象来自 pool；pool 释放前必须确保所有对象均已归还，不能存在仍被使用的 mbuf。
2. **append 返回 NULL 怎么办？** 当前 segment 尾部空间不足，不能继续写入；应检查容量、分配额外 segment 或调整设计。

## 第 10 章：第一个收包程序

1. **RX burst 返回的每个 mbuf 都要处理吗？** 是。无论解析成功或失败，都必须释放或明确转移所有权。
2. **为什么 port 0 不能视为固定网卡？** port ID 是运行时枚举结果，设备顺序和可用设备可能变化。
3. **编译成功是否等于收包验证通过？** 不等于。需要真实 PMD、设备和测试流量验证 RX 计数及错误指标。

## 第 11 章：安全解析

1. **为什么要先检查 packet length？** 防止依据不可信协议字段越界读取。
2. **非首片 IPv4 fragment 为什么不能直接解析 UDP header？** 非首片 payload 从 IP 分片偏移处开始，不包含 UDP header 起始部分。
3. **rte_pktmbuf_read 返回的指针能否长期保存？** 不应默认可以。它可能指向 mbuf 数据区或调用者提供的临时 buffer，必须遵守对应生命周期。

## 第 12 章：多核设计

1. **为什么一条 RX queue 通常由一个 worker 独占？** 简化队列所有权并避免多个 worker 竞争消费同一队列。
2. **为什么 worker-local table 比共享表加锁更适合快速路径？** 降低逐包锁竞争和共享 cache line 写入，再由低频聚合线程合并结果。
3. **当前项目开放多队列前最关键的工作是什么？** 实现 worker-local collector、流亲和、聚合和值快照，并完成并发和压力测试。


## 第 13 章：rte_ring

1. **Ring 入队的是对象副本吗？** 不是。常见 API 传递的是指针，实际对象由应用管理。
2. **入队失败时生产者是否仍拥有对象？** 是。未成功入队时，生产者必须处理对象，例如重试、释放或丢弃。
3. **SP 标志可以用于多个生产者吗？** 不可以。并发模式声明必须与真实生产者/消费者数量一致。

## 第 14 章：rte_hash

1. **删除 key 会自动释放 value 吗？** 不会。关联数据指针所指对象的生命周期由应用管理。
2. **为什么不能直接 hash 未初始化的 struct？** padding 字节可能包含不确定值，导致相同逻辑 key 的字节表示不同。
3. **rte_hash 是否天然支持任意并发读写？** 不能这样假定，需按目标 DPDK 版本配置并发选项或采用分片/worker-local 设计。

## 第 15 章：rte_timer

1. **谁执行到期 timer callback？** 在调用 rte_timer_manage() 的 lcore 上由 timer 管理机制执行。
2. **回调为什么应短小？** 回调占用当前 lcore 执行时间，阻塞或长任务会影响数据面轮询和其他 timer。
3. **如何做大规模 flow timeout 清理？** 回调仅发出轻量通知，由主循环按预算分批清理。


## 第 16 章：CPU Cache 与伪共享

1. **为什么不同变量也会发生伪共享？** 因为缓存一致性通常以 cache line 为单位；不同变量若位于同一行，多核写入仍会导致该行在核心间迁移。
2. **padding 能解决数据竞争吗？** 不能。padding 只能减少特定布局下的 false sharing，真正共享数据仍需同步。
3. **为什么不能默认所有 CPU 都是 64-byte cache line？** cache line 大小属于目标架构特性，部署前应检查硬件。

## 第 17 章：NUMA

1. **为什么 NIC、worker 和 mempool 尽量同 NUMA？** 减少远端内存访问与跨 socket 互连流量。
2. **rte_socket_id() 返回什么？** 当前执行 lcore 所属 socket；必须在目标 lcore 上下文中理解其结果。
3. **设备 NUMA node 为 -1 怎么办？** 视为未知，不应强行映射到 node 0；结合平台拓扑和测量决定策略。

## 第 18 章：RSS 与多队列

1. **RSS 如何分配流？** 对支持的报文头字段计算 hash，再由 indirection table 映射到 RX queue。
2. **为什么单一大流无法验证多队列扩展性？** 同一流通常保持 flow affinity，可能只落到一个队列；需要多种五元组生成多流。
3. **开启 RSS 后应用就具备多核处理了吗？** 没有。还需要配置多个 RX queue、启动多个 worker、分离状态、聚合统计和安全退出。


## 第 19 章：DPDK 高性能转发

1. **TX burst 未接受的 mbuf 由谁负责？** 仍由应用负责，必须重试或释放；已接受的 mbuf 所有权已转给 PMD。
2. **为什么不能无限重试 TX？** 可能阻塞 RX worker，导致 RX ring 积压并触发丢包。
3. **L2 bridge 与 L3 forwarding 有何区别？** L2 通常按二层转发并处理 MAC/VLAN；L3 还需路由查找、TTL/hop limit 和相应 checksum 更新。
4. **为什么当前 TrafficGuard 不能直接视为转发器？** 当前目标是采集和分析，缺少转发拓扑、TX 路径、拥塞和故障处理。

## 第 20 章：ACL 与五元组分类

1. **精确五元组和范围规则分别适合什么结构？** 精确匹配通常适合 Hash；多字段范围组合可考虑 ACL；IP 前缀路由适合 LPM。
2. **为什么规则更新不应在每包路径执行？** 构建规则集成本高，且可能引入锁竞争和不可预测延迟。
3. **为什么要记录 rule_id 和 version？** 便于将命中统计、策略变更和事件证据关联到具体规则版本。
4. **no-match 默认动作为什么必须明确？** 它决定未命中流量的安全边界，隐式默认值可能造成策略绕过或误阻断。

## 第 21 章：数据面性能测试

1. **offered、RX、processed、TX Mpps 有何区别？** 分别表示发生器发送、NIC 接收、应用完成处理和成功发送的包速率。
2. **为什么报告 P99？** 平均值可能掩盖少量严重排队或调度抖动，尾延迟反映高分位用户体验。
3. **为什么一次只改变一个参数？** 减少变量混杂，便于归因参数变化对性能的影响。
4. **RX missed 上升但 CPU 未满载，可能原因？** RSS 队列偏斜、NUMA 远端访问、队列/descriptor 配置、worker 绑定或突发流量。


## 第 22 章：SYN 速率限制

1. **capacity=100、rate=20/s，同一时刻到达 150 个请求时允许多少？** 初始桶满时最多允许 100 个，另外 50 个被限速；后续按 20 token/s 补充。
2. **为什么使用单调时钟？** wall clock 可能因 NTP 或人工校时向前/向后跳变，导致补充速率异常；限速依赖稳定经过时间。
3. **worker-local bucket 的优势是什么？** 每个 worker 独立更新状态，避免逐包共享锁；代价是需要考虑多个 worker 的总限额与汇总。
4. **为什么不能为每个来源 IP 无限创建 bucket？** 攻击者可伪造大量源地址，造成状态表内存耗尽；需要有界容量、回收和全局保护。
5. **如何降低误伤？** 以 SYN-only 为输入，按目的服务设基线，结合正常突发测试、白名单、分级限速和可回滚策略。


## 第 23 章：多级限速与 SYN Flood 防护

1. **为什么 per-source 不够？** 多个来源可各自低于阈值但聚合超过服务容量；源地址还可能被轮换或伪造。
2. **4 个 worker 各配置 5,000 SYN/s 是否仍为 5,000？** 若预算独立，聚合额度可能达到 20,000/s。应分配 worker 子额度或低频统一调节。
3. **限速顺序如何选择？** 通常先全局、再服务、最后源地址；先以固定状态、低成本层级拦截超额流量，避免先访问高基数状态表。
4. **表满时为什么还需要全局预算？** 有界表可控制内存，但随机源地址会导致状态替换；全局预算仍可限制总处理量。
5. **如何避免逐包 I/O？** 快速路径更新 worker-local 计数或有界事件队列，由后台批量写日志和导出。

## 第 24 章：IPv6 数据面与安全解析

1. **为什么不能固定偏移读取 TCP？** IPv6 扩展头可位于基本头与传输层之间，Next Header 链决定后续头部。
2. **非首片为什么不能解析端口？** 非首片不包含传输层头起始部分。
3. **为什么设置扩展头预算？** 防止异常长扩展头链导致 CPU 消耗和解析资源失控。
4. **Payload Length 为 0 是否无 payload？** 不一定，IPv6 jumbogram 使用 Hop-by-Hop Jumbo Payload option 表示超大 payload；不支持时应显式标记 unsupported。
5. **如何设计双栈 flow key？** key 必须包含地址族及完整 128-bit IPv6 地址，不能截断到 32 bit。

## 第 25 章：DPDK 数据面可观测性

1. **各计数器含义？** offered 是发生器发送意图，NIC RX 是设备接收，app RX 是应用取到，parsed 是解析成功，TX accepted 是 PMD 接受发送。
2. **为什么区分 drop reason？** 便于定位解析错误、策略阻断、资源不足和队列拥塞，避免错误归因。
3. **为什么源 IP 不适合做 Prometheus label？** 高基数会让时间序列数量随攻击者输入增长，消耗监控系统内存和 CPU。
4. **mbuf available 持续下降意味着什么？** 可能存在 mbuf 泄漏、TX 未发送对象未释放或对象被长时间持有。
5. **如何定位 RX 与策略丢弃？** 对齐时间窗口，比较 NIC RX、app RX、parsed、policy drop、TX accepted，并结合每队列 missed/error 计数。


## 第 26 章：配置中心与控制面

1. **为什么控制面不能原地修改 ACL 数组？** worker 可能同时读取，导致数据竞争或看到部分更新；应发布完整不可变快照。
2. **启动配置与运行策略为何分层？** EAL/端口/队列变更通常涉及设备重配；VIP/ACL/阈值等策略可采用独立热更新流程。
3. **prepare/commit/abort 如何工作？** 候选快照先校验并 prepare，所有必需 worker ACK 后 commit；失败则 abort 并保留旧版本。
4. **worker 不 ACK 怎么办？** 超时后不提交，保持旧版本，告警并定位 worker；不可让部分 worker 静默切换。
5. **如何证明旧快照可释放？** 所有 reader 已切换并经过 grace period，或明确完成引用/epoch/QSBR 生命周期确认。

## 第 27 章：规则生命周期与安全回收

1. **原子指针交换后为什么不能立即 free？** 读者可能已经取得旧指针但尚未完成访问。
2. **QSBR quiescent state 由谁报告？** 注册的 reader/worker 在符合 API 语义的安全点报告。
3. **worker 不报告会怎样？** grace period 无法完成，旧规则对象持续滞留；应监控 reader 状态并定义超时处置。
4. **跨 Hash/LPM/ACL 如何排序？** 使用显式 priority、明确的 specificity/冲突策略、稳定 rule_id tie-break 和显式 default action。
5. **如何审计版本？** 记录 rule_id、policy_version、内容摘要、操作者、审批、发布时间、ACK 与回滚结果。

## 第 28 章：流表生命周期

1. **expired 为什么不等于可 free？** 异步模块或其他 worker 可能仍持有对象引用。
2. **timing wheel 与 heap 的取舍？** wheel 适合高规模、粒度化的高效过期；heap 提供更精确排序但更新成本更高。
3. **如何防随机五元组耗尽状态？** 硬容量、创建速率限制、无状态预检、分层配额和有界 admission/eviction。
4. **为什么单 worker owner？** 避免多核同时修改同一 flow，减少锁和 cache-line 争用。
5. **表满策略如何设计？** 对新状态实施 admission control，按明确优先级淘汰过期/低价值状态，并测量合法流误伤。

## 第 29 章：攻击检测引擎

1. **信号为何不等于攻击结论？** 单一指标可能受 NAT、业务高峰、Anycast、采样和硬件瓶颈影响。
2. **五种 SYN Flood 特征及局限？** SYN 比例、new-flow rate、来源多样性、VIP 集中度、资源压力；每项都可能被合法流量或部署拓扑影响。
3. **复杂统计为何不进快路径？** 计算成本和延迟不可预测，会阻塞轮询并放大攻击效果。
4. **hysteresis 有什么作用？** 进入和退出使用不同门限，减少阈值附近频繁启停。
5. **证据如何关联策略？** event 记录窗口、聚合维度、feature snapshot、rule/model version、decision、reason 和 counter delta。

## 第 30 章：完整 DPDK 防护系统

1. **控制面与数据面如何隔离？** 控制面做校验、规则构建、审计；数据面只读快照并执行有界操作。
2. **列举五个生命周期不变量。** mbuf 单一所有权、flow 单一 owner、状态有硬上限、旧规则安全回收、配置完整版本切换。
3. **flow table/mempool/TX 背压如何降级？** 有界 admission、减少新状态、限制重试并处理 unsent mbuf，且全部计数告警。
4. **如何构建证据链？** event_id 关联时间窗口、feature snapshot、policy_version、rule_id、action 和计数器。
5. **生产发布门禁有哪些？** fuzz/sanitizer、并发与回滚、误伤测试、目标 PMD 硬件测试、soak、性能报告和运维回滚手册。


## 第 31 章：网络安全数据面实验环境

1. **为什么管理面和测试数据面隔离？** 防止实验流量、驱动切换或队列异常导致远程管理失联。
2. **如何确认驱动与 NUMA？** 结合 lspci、ethtool -i、DPDK devbind 状态及 sysfs/numactl 核实。
3. **离线回放与 PMD 验证差异？** 离线验证 parser/analysis；PMD 验证真实 NIC、驱动、队列、DMA 和收发行为。
4. **单网卡 ECS 应避免什么？** 不将唯一管理网卡绑定给 vfio-pci/UIO，不在无带外恢复条件下改动网络驱动。
5. **可复现字段？** commit、OS/kernel、DPDK、NIC/PMD、CPU/NUMA、队列、Hugepage、流量参数和原始计数器。

## 第 32 章：VLAN、隧道与封装解析

1. **为什么不能假设只有一个 VLAN？** QinQ 可包含多层标签，解析器需要显式深度预算。
2. **VLAN stripping 如何影响解析？** 标签可能从 packet bytes 移到 mbuf metadata，需合并两种来源并防止重复统计。
3. **UDP 端口为何不能证明 VXLAN？** 端口仅是提示，仍需验证 VXLAN header、长度和标志。
4. **outer/inner tuple 用途？** 外层用于隧道端点与传输路径策略，内层用于租户/业务流识别。
5. **如何限制嵌套封装成本？** 限制最大标签数、隧道深度、解析字节数和步骤数。

## 第 33 章：IP 分片与规避

1. **非首片为何无法可靠提取 L4 端口？** 非首片不包含传输层头起始位置。
2. **重叠分片风险？** 中间设备和终端可能采用不同重组解释，造成检测与端点处理不一致。
3. **重组资源上限？** context 数、每 context 字节/片数、总内存、超时、清理预算及 overlap 策略。
4. **不重组如何表达边界？** 标记 fragmented/inspection-incomplete，不声称完成应用层检查。
5. **重组后为何重新验证？** 重组数据必须重新满足 IP/L4 长度和偏移约束，不能信任单片元数据。

## 第 34 章：SYN Flood 检测与缓解

1. **初始 SYN 与 SYN+ACK 区别？** 初始 SYN 通常 SYN=1、ACK=0；SYN+ACK 是响应包。
2. **多源低速为何需要 global/VIP budget？** 单源速率都可能低于阈值，但聚合速率仍超过服务能力。
3. **如何降低动态限速误伤？** 业务基线、burst、进入/退出双阈值、冷却时间、白名单和回滚。
4. **审计事件包含什么？** 时间窗、服务、特征、policy version、rule_id、动作、reason 和计数器差值。
5. **接入实时 DROP 前还缺什么？** 多队列 owner、配置安全更新、计数器、失败回滚、误伤测试和硬件验证。


## 第 35 章：UDP Flood 与反射放大防护

1. **为什么带宽阈值不够？** 小包可形成高 PPS 而带宽不高；大包也可能带来带宽压力但 PPS 较低。
2. **目标侧为何难识别反射请求源？** 目标侧看到的通常是反射器发来的响应，原始请求者信息不在该方向报文中。
3. **为何先无状态检查？** 避免无效报文或高基数随机流量触发昂贵状态分配。
4. **为什么业务基线不同？** DNS、QUIC、媒体和游戏的包长、速率、突发和会话模式不同。
5. **三层预算如何协同？** global 保护设备总处理能力，service/VIP 保护单个服务，source 限制单源突发。

## 第 36 章：DNS 随机子域名与水刑攻击

1. **水刑与 DGA 区别？** 前者关注 DNS 基础设施被大量变化子域名查询消耗，后者关注域名生成算法与恶意域名识别。
2. **请求侧能否算 NXDOMAIN？** 不能，需响应方向或 DNS 网关日志。
3. **为何熵/n-gram 不能单独阻断？** 合法动态域名、CDN 和服务发现也可能高熵或高基数。
4. **精确白名单风险？** 动态子域名与新发布业务可能未登记，造成误阻断。
5. **证据链字段？** QNAME/zone 聚合、窗口、query rate、label features、资源反馈、policy version 和动作。

## 第 37 章：DNS 协议资源保护

1. **count 字段为何不可信？** 由远端输入控制，可能诱导无界循环或越界访问。
2. **DNS TCP 为何需要 framing？** TCP 是字节流，DNS 消息以两字节长度前缀界定，且可能跨 segment。
3. **EDNS size 与 MTU 区别？** 它是 DNS 声明的 UDP payload 接收能力，不等于链路路径 MTU。
4. **请求侧对 TC 可见性？** TC 是响应标志，请求方向设备无法直接观察响应截断。
5. **缓存 churn 如何防？** 设容量、TTL、负缓存策略和淘汰预算，避免随机 QNAME 无限占据缓存。

## 第 38 章：HTTP/2 资源耗尽防护

1. **未解密能否识别 frame？** 不能直接读取 TLS 加密后的 HTTP/2 frame。
2. **Rapid Reset 与普通高请求率区别？** 关键在于 stream 创建与快速取消的生命周期行为，而不仅是请求总数。
3. **为何关联 active-stream？** 网络连接速率不能反映协议终止点内部 stream 状态和处理成本。
4. **HPACK 限制在哪里实施？** HTTP/2/TLS 终止点或具备解密能力的代理。
5. **告警如何表达盲区？** 标注 TLS 加密状态、可见元数据、推断特征和置信度。


## 第 39 章：TLS 指纹与后量子握手识别

1. **JA4 为什么不是身份认证？** 多个客户端可能共享指纹，代理和版本变化也会改变指纹；它是分类特征而非密码学身份。
2. **supported_groups 出现 PQC 组能证明使用了吗？** 不能，只能证明 ClientHello 声明支持；还需协商证据或端点确认。
3. **TLS 1.3 ServerHello 后哪些消息通常加密？** EncryptedExtensions、Certificate、CertificateVerify、Finished 等后续握手消息通常受握手密钥保护。
4. **TCP 分段影响？** ClientHello 可能跨 segment，必须进行有界 TCP stream 重组后解析。
5. **证据如何分级？** 分别记录客户端声明、可见 ServerHello 协商信息、TLS 终止点端点遥测确认。

## 第 40 章：DDoS 动态策略优化

1. **为什么不在逐包路径调用 API？** 网络 I/O 和远程调用延迟不可预测，会阻塞 fast path 并放大攻击影响。
2. **丢包增加为何不一定是攻击？** 也可能由链路拥塞、RX ring、CPU 饱和或 egress 背压引起。
3. **hysteresis/cooldown/最大步长？** 减少门限振荡、频繁变更和单次过度收紧。
4. **API 失败如何保持一致？** 保留 last-known-good policy，记录失败并重试或人工处理，不做半更新。
5. **状态机转移？** 依据多信号持续窗口进入 WATCH/MITIGATE；恢复需持续低于退出阈值，MANUAL 暂停自动控制。

## 第 41 章：安全事件与可取证设计

1. **为何关联 policy_version/rule_id？** 将检测结论与当时生效的策略、规则及处置结果对应。
2. **monotonic 与 wall clock？** 单调时钟用于速率/时长；wall clock 用于跨设备时间关联和审计。
3. **Hash chain 是否绝对不可抵赖？** 否，控制存储者可重写整条链；需独立外部锚定和密钥保护。
4. **哪些可见性限制要记录？** 观察方向、TLS 解密、采样率、丢包、非对称路由和缺失指标。
5. **SYN 事件 schema？** event_id、window、service、特征、visibility、rule_id、policy_version、decision、action、reason 和 counter delta。

## 第 42 章：串联、旁路与故障切换

1. **Mirror 为什么不能直接 DROP？** 它拿到的是副本，不在原始报文转发路径。
2. **BGP 为何不保证回程对称？** 回程路由由独立路由决策决定，可能绕过清洗设备。
3. **请求方向 DNS 盲区？** 无法直接观测 NXDOMAIN、响应放大和最终解析成功。
4. **fail-open/closed 如何选？** 按业务可用性、风险等级、设备位置和监管要求制定服务级策略。
5. **如何验证回程？** 双向抓包、路由/邻居表快照、下一跳核对和故障注入。

## 第 43 章：RSS、Flow Director 与硬件卸载

1. **RSS 与 Flow Director 区别？** RSS 按 hash 将流分配到队列；Flow Director/flow steering 按规则匹配并导向队列或动作。
2. **rte_flow 创建成功代表硬件卸载吗？** 不一定，需核实 PMD 支持、validate/create 结果和实际 offload 状态。
3. **如何验证队列导向？** 观察每队列计数、规则计数器、抓包和多流 hash 分布。
4. **VLAN/checksum offload 影响？** 标签可能进入 mbuf metadata；checksum 状态可能由硬件标记，解析器要正确使用元数据。
5. **硬件表满如何回退？** 保留软件分类规则，按优先级迁移或拒绝新增硬件规则，并记录回退原因与性能影响。
6. **将 TCP 443 定向改为两队列 RSS？** 保持 TCP 目的端口的 pattern 不变，将 QUEUE 动作改为 RSS，配置 rte_flow_action_rss 的 types、queue={0,1}、queue_num=2，以及 PMD 接受的 func、level 和 key 参数。调用 validate 验证完整规则组合，再调用 create。
7. **为何不能依赖创建顺序？** 同组同优先级的重叠规则匹配顺序不确定。使用设备支持的不同 priority（数值越小优先级越高）或采用互斥 pattern，并实际验证命中及默认路径。


## 第 44 章：SR-IOV、Virtio 与虚拟化数据面

1. **PF 与 VF 有何区别？** PF 管理设备并创建 VF；VF 向 VM/容器暴露受限的设备功能。
2. **IOMMU 解决什么问题？** 限制设备 DMA 可访问的内存范围，提供设备直通隔离。
3. **Virtio 与 vhost 的位置？** virtio-net 通常是 guest 侧前端；vhost-net/vhost-user 是 host/backend 侧实现。
4. **SR-IOV 为何影响迁移和可观测性？** 流量绕过部分 host 软件路径，设备状态和硬件资源可能难以迁移/观测。
5. **测试报告指标？** 吞吐、PPS、P99、CPU、cycles/packet、NUMA、队列和故障恢复时间。

## 第 45 章：Kubernetes 与云原生联动

1. **Pod IP 为何不是长期身份？** Pod 重建可能换 IP，旧 IP 也可能被新 Pod 复用。
2. **Pod UID/Service/EndpointSlice？** UID 标识 Pod 实例；Service 是稳定服务抽象；EndpointSlice 描述后端 endpoint 集合。
3. **Watch 断连如何恢复？** 重新 list/watch、处理 resourceVersion 过期、幂等事件并定期全量 resync。
4. **为何原子发布策略快照？** 避免 worker 看到新旧规则混合或半更新状态。
5. **IP 复用测试？** 删除旧 UID、复用相同 IP 创建新 UID，确认旧策略不继承且旧状态被回收。

## 第 46 章：Fuzz、PCAP 与对抗测试

1. **Harness 为何独立于 NIC/EAL？** 提高确定性、可重复性和执行速度，便于 sanitizer 与 coverage 工具工作。
2. **ASan/UBSan 检查什么？** ASan 检查越界/释放后使用等内存错误；UBSan 检查多类未定义行为。
3. **解析器边界属性？** consumed <= input length；所有 offset/length 均在输入边界内；资源和循环次数有上限。
4. **PCAP replay 与 PMD 性能区别？** 离线回放验证解析/分析路径，不代表真实 NIC DMA、队列和驱动性能。
5. **Crash 复现信息？** 最小输入、commit SHA、工具与编译参数、sanitizer 输出、重现命令和语料版本。

## 第 47 章：SIMD、Prefetch 与性能调优

1. **为何先 profile？** 确认真实热点，避免优化非瓶颈或引入额外复杂度。
2. **SIMD 为何需要标量回退？** 运行 CPU/构建目标可能不支持目标指令集。
3. **过度 prefetch 的问题？** 污染 cache、增加内存带宽压力并挤出有用数据。
4. **为何同时报告 Mpps/P99？** 吞吐提升可能以排队延迟和尾延迟恶化为代价。
5. **可复现实验？** 固定 CPU/NUMA/NIC/PMD/编译参数、流量与包长，多次运行并报告分布。

## 第 48 章：综合项目——可取证 DDoS 防护原型

1. **完整数据流？** RX → bounded parser → flow/window features → detection → policy decision → action adapter → counters/events。
2. **统一插件接口？** 输入标准化 metadata，输出 module、window、features、risk、confidence、reason 和 visibility limits。
3. **离线 PCAP 如何验收？** 固定语料、确定窗口、重复运行结果一致，并报告误报/漏报。
4. **策略回滚如何实现？** 不可变版本快照、last-known-good 指针、原子切换和可审计 rollback reference。
5. **证据如何测试？** 关联窗口、rule_id、policy_version、动作，篡改事件验证 hash chain 告警。
6. **如何声明硬件边界？** 将 CI/离线测试结果与真实 NIC/PMD 性能、硬件卸载和 failover 验证分开报告。
