# DPDK 实验手册

实验按风险从低到高排列。先完成不需要网卡绑定的实验，再考虑专用测试网卡。每次实验记录环境和原始结果。

## 环境记录表

| 项目 | 记录 |
|---|---|
| OS / Kernel | |
| DPDK version | |
| GCC / Clang | |
| CPU / NUMA topology | |
| NIC model / PCI BDF | |
| PMD / driver | |
| Hugepage size/count | |
| RX/TX descriptor count | |
| Mbuf pool size/cache | |
| Burst size | |

## Lab 1：环境盘点（无设备变更）

~~~bash
uname -a
lscpu
lscpu -e
numactl --hardware 2>/dev/null || true
lspci -nn
ip -br link
pkg-config --modversion libdpdk
pkg-config --cflags --libs libdpdk
grep -E 'HugePages|Hugepagesize' /proc/meminfo
~~~

验收：记录系统、DPDK、CPU/NUMA、NIC、驱动和 Hugepage 状态。命令失败时记录原因，不要猜测设备支持情况。

## Lab 2：构建 libpcap 路径

~~~bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
~~~

验收：构建成功且 CTest 通过。此实验验证 libpcap 路径，不是 DPDK PMD。

## Lab 3：DPDK 开发依赖检查（不绑定设备）

~~~bash
pkg-config --modversion libdpdk
pkg-config --cflags libdpdk
pkg-config --libs libdpdk
~~~

验收：记录版本与编译/链接参数。若开发包未安装，先完成安装。

## Lab 4：DPDK 模式构建（不启动设备）

在已安装 DPDK 开发包的专用 Linux 环境中：

~~~bash
cmake -S . -B build-dpdk -DUSE_DPDK=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-dpdk --parallel
~~~

验收：CMake 输出确认 DPDK enabled，编译成功。该实验不代表 PMD 初始化或真实网卡收发已验证。

## Lab 5：运行 EAL 与 mbuf 示例（不绑定网卡）

在 book 目录执行：

~~~bash
mkdir -p build
cc -O2 -Wall -Wextra examples/01-eal-hello.c $(pkg-config --cflags --libs libdpdk) -o build/eal-hello
cc -O2 -Wall -Wextra examples/02-mbuf-pool.c $(pkg-config --cflags --libs libdpdk) -o build/mbuf-pool
sudo ./build/eal-hello -l 0 -n 4
sudo ./build/mbuf-pool -l 0 -n 4
~~~

验收：EAL 程序打印 lcore 信息；mbuf 程序打印 payload 与 packet length。该实验不要求网卡绑定。

## Lab 6：专用实验网卡收发（高风险）

只有在具备带外管理/控制台、专用非管理网卡、可恢复系统和明确驱动支持时才进行。先阅读官方 Linux Getting Started Guide 和目标 PMD 文档。

**禁止在远程 ECS 唯一管理网卡上执行 dpdk-devbind.py -b vfio-pci。** 绑定可能立即中断 SSH。不要把设备绑定命令作为通用步骤复制执行；必须根据具体实例和网卡支持情况制定回滚方案。

验收指标：RX/TX packet count、imissed、ierrors、应用处理包数、CPU、mbuf pool 可用量和丢包率。保存流量生成方式、参数和测试持续时间。

## 实验报告模板

1. 实验目的与假设；
2. 主机、DPDK、NIC、PMD 环境；
3. 完整命令和配置；
4. 原始指标与时间窗口；
5. 是否达到验收标准；
6. 失败现象、原因分析和下一步改进。

## 参考资料

- [DPDK Linux Getting Started Guide](https://doc.dpdk.org/guides/linux_gsg/)
- [DPDK Poll Mode Driver Guide](https://doc.dpdk.org/guides/prog_guide/poll_mode_drv.html)
- [DPDK Ethdev API](https://doc.dpdk.org/api/)


## Lab 7：Ring、Hash 与 Timer（无网卡）

在仓库根目录编译并运行：

~~~bash
cc -O2 -Wall -Wextra book/examples/04-ring-basic.c $(pkg-config --cflags --libs libdpdk) -o build-book/ring-basic
cc -O2 -Wall -Wextra book/examples/05-hash-basic.c $(pkg-config --cflags --libs libdpdk) -o build-book/hash-basic
cc -O2 -Wall -Wextra book/examples/06-timer-basic.c $(pkg-config --cflags --libs libdpdk) -o build-book/timer-basic
sudo ./build-book/ring-basic -l 0 -n 4
sudo ./build-book/hash-basic -l 0 -n 4
sudo ./build-book/timer-basic -l 0 -n 4
~~~

验收：
- Ring：按 FIFO 顺序输出 10、20、30、40。
- Hash：输出 key 42 对应的 value 2026。
- Timer：约一秒后输出 timer fired 信息。

这些实验不要求绑定网卡。若 API 在安装的 DPDK 版本中有差异，以该版本头文件和官方 API 文档为准。


## Lab 8：Cache Line 布局实验（无 DPDK / 无网卡）

编译并运行：

~~~bash
cc -std=c11 -O2 -Wall -Wextra book/examples/07-cacheline-counters.c -o build-book/cacheline-counters
./build-book/cacheline-counters
~~~

验收：输出 4 个 worker 的 packet/byte/drop 计数。此示例验证结构体布局和编译，不是多线程性能基准。进阶实验需分别实现紧凑布局和 cache-line 对齐布局，使用 pthread 或 DPDK lcore 并发更新，固定线程亲和性并重复测量。

## Lab 9：NUMA 分配检查（无网卡）

~~~bash
lscpu
numactl -H
cc -O2 -Wall -Wextra book/examples/08-numa-allocation.c $(pkg-config --cflags --libs libdpdk) -o build-book/numa-allocation
sudo ./build-book/numa-allocation -l 0 -n 4
~~~

验收：记录程序输出的 lcore 与 socket ID，并与 lscpu / numactl 的拓扑信息核对。此程序只验证 rte_malloc_socket 分配 API，不代表网卡队列、mempool 和 worker 已全部位于同一 NUMA 节点。

## Lab 10：RSS 与多队列设计验收（设计/设备能力检查）

在不改变当前应用配置的前提下，先收集设备能力：

- port ID、设备名称和 PMD；
- max_rx_queues；
- flow_type_rss_offloads；
- NIC 所属 NUMA node；
- 可用 lcore 与 socket 映射。

再设计 2 queue / 2 worker 的映射表。不要在生产或远程 ECS 管理网卡上直接开启多队列实验。实际多队列验证必须在专用网卡和可恢复测试环境中进行，并记录每队列计数、worker CPU、RSS hash 分布、丢包和 P99 延迟。


## Lab 11：DPDK RX → TX 转发设计（专用测试设备）

本实验先做设计审查，再在两张专用测试 NIC 或已验证的回环环境实施。**不得在远程 ECS 的管理网卡上执行设备绑定或转发测试。**

实验前检查：
1. 确认 ingress / egress port、PMD、NUMA node、链路状态与 MTU。
2. 确认 RX/TX queue 与 worker 映射，检查设备 offload 能力。
3. 为每个分支画出 mbuf owner 状态：RX 应用持有、TX accepted 后 PMD 持有、TX unsent 仍由应用持有。
4. 先使用低速小流量验证转发方向、MAC/VLAN 和 checksum。
5. 逐级增加负载，记录 RX/TX、TX unsent、drop、pool availability、Mpps 和 P99。

验收：每个 RX mbuf 都恰好释放一次或转移给 PMD；TX unsent 不丢失所有权；长时间运行无 pool 持续下降；管理面不受影响。

## Lab 12：五元组 ACL 规则设计（离线）

准备规则集合，至少覆盖精确五元组、IP 前缀、端口范围、重叠规则、未命中和默认动作。对每条规则定义 rule_id、version、priority、action 和有效时间。

验收：
- 精确 Hash、LPM 和范围 ACL 的适用边界说明清楚；
- no-match 默认动作显式配置；
- 规则变更可回滚，旧版本不会在 worker 仍引用时释放；
- 命中统计可按 rule_id 和 version 聚合；
- IPv4/IPv6、分片、malformed packet 和边界端口均有测试用例。

## Lab 13：数据面基准测试计划

选定一套固定环境，按以下维度建立测试矩阵：
- 帧长：64 / 128 / 512 / 1518 bytes；
- 流数：1 / 64 / 1024；
- burst：16 / 32 / 64；
- offered load：逐级增加，直到观察到丢包拐点；
- 每组至少重复 3 次。

每次记录 offered、RX、processed、TX Mpps，loss、P50/P99 latency、每 lcore CPU、RX missed、TX errors 和 mbuf pool 低水位。

验收：结果能由原始计数器和公式复算；不同实验只改变一个主变量；报告明确说明硬件、驱动、DPDK 版本和流量发生器。不得将不同包长或不同硬件的峰值直接比较。


## Lab 14：Token Bucket 限速原语（无网卡）

~~~bash
cc -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude \\
  book/examples/09-token-bucket.c src/core/token_bucket.c \\
  -o build-book/token-bucket
./build-book/token-bucket
~~~

预期输出语义：
- 同一时刻模拟 10 个 SYN，允许 5 个、限速 5 个；
- 经过 1 秒后，桶中补充 2 个 token。

再执行完整项目测试：

~~~bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
~~~

验收：`test_token_bucket` 覆盖初始突发、按速率补充、分数 token 累积、时钟回退、容量上限和非法参数。该实验只验证限速原语，不解析真实 TCP SYN，也不代表已接入 DPDK 收包路径。


## Lab 15：多级限速策略推演（无网卡）

设计 global、destination/service、source 三层预算。用表格模拟以下输入：单源突发、多源聚合、热点 VIP、随机源地址 churn。

验收：
- 明确每层 capacity/rate 和策略优先级；
- 计算多 worker 独立额度的聚合上限；
- 说明源状态表被 churn 时全局/服务预算如何继续保护；
- 记录各层 allow/drop reason；
- 不对生产网络发送攻击流量。

## Lab 16：IPv6 解析器测试设计（离线）

构造 IPv6 基本头、TCP/UDP、Hop-by-Hop、Routing、Destination Options、Fragment、截断和超预算扩展头链的测试向量。

验收：
- 每次读取前验证剩余长度；
- 非首片不解析 L4 端口；
- 未支持 jumbogram 明确返回 unsupported；
- flow key 保留完整 128-bit 地址及 address family；
- 畸形输入在 AddressSanitizer/UndefinedBehaviorSanitizer 下无越界访问。

## Lab 17：数据面可观测性验收（无网卡）

为 NIC RX、app RX、parsed、policy drop、parse error、TX accepted、TX unsent 和 mbuf allocation failure 定义计数器及采集周期。

验收：
- 各 drop reason 可独立统计；
- worker-local 计数可聚合；
- 不将高基数 IP/五元组作为 metrics label；
- PMD 不支持的字段显示 unavailable；
- 监控开销纳入性能测试。


## Lab 18：配置快照事务与回滚（无网卡）

实现或用测试桩模拟 candidate → validate → prepare → commit/abort 流程。

验收：
- schema 和语义校验分别覆盖；
- worker ACK/NACK、超时和连续版本提交可测试；
- 失败更新不会改变 active version；
- 旧快照仅在所有 reader 安全退出后回收；
- 配置变更记录操作者、版本、摘要和结果。

## Lab 19：规则更新与 QSBR 生命周期（设计/测试桩）

使用多个 reader 模拟持续查找，writer 周期发布新规则 generation；延迟一个 reader 的 quiescent-state 报告，观察旧 generation 是否被错误释放。

验收：
- 原子发布与内存回收明确分离；
- grace period 未结束时旧规则仍有效；
- reader 离线/退出有明确处理；
- ASan 下无 use-after-free；
- 不把当前仓库描述为已集成 QSBR。

## Lab 20：Flow Aging 与状态耗尽（离线）

构造短流、长流、half-open、随机五元组 churn 和表满场景。比较周期扫描与 timing wheel 的 CPU、回收延迟和每轮回收预算。

验收：
- flow 数量及内存不超过硬上限；
- 每轮回收工作量有预算；
- 单 worker owner 或跨 worker 同步协议明确；
- expired 与 reclaimed 状态分离；
- 过载行为和 eviction reason 可观测。

## Lab 21：多信号检测与误伤评估（PCAP/离线）

构造正常高峰、单源洪泛、多源低速、随机源 churn、畸形包和混合 VIP 流量。使用固定时间窗口计算 SYN 比例、新流速率、来源多样性、服务压力和资源水位。

验收：
- 每个特征有定义、采样窗口和已知局限；
- 检测输出 reason code 与 feature snapshot；
- 报告 detection latency、precision/recall、false-positive rate；
- 动态阈值有 hysteresis、冷却和人工回滚；
- 不调用远程模型处理逐包流量。

## Lab 22：端到端离线 SYN 防护原型

使用 PCAP 或确定性流量生成器，完成初始 SYN 识别、global/service/source 多级预算、reason code、policy version 事件输出和统计报告。

验收：
- 覆盖正常高峰、单源、多源低速和随机源地址 churn；
- 状态内存有硬上限；
- 事件可关联到策略版本与时间窗口；
- 记录检测延迟、误伤率、CPU、内存和状态峰值；
- 只有离线验收通过后才进入专用 NIC 的 DPDK 集成。


## Lab 23：隔离网络与离线 PCAP 验证

优先使用 L0/L1：单元测试和 PCAP 离线回放。记录 commit、DPDK、NIC/PMD、CPU/NUMA 和原始计数器。

验收：管理面与测试面边界清楚；离线验证不依赖物理 NIC；PCAP 敏感信息有访问与保留策略；远程 ECS 唯一管理 NIC 不做 vfio-pci/UIO 绑定。

## Lab 24：VLAN/QinQ/VXLAN/GRE 解析测试

构造无标签、单 VLAN、QinQ、VXLAN、GRE、截断和嵌套超预算报文。

验收：每次读取前做长度检查；VLAN stripping metadata 与报文字节不重复计数；外层/内层 tuple 分离；隧道深度与 parser steps 有硬上限。

## Lab 25：分片与有界重组测试

构造 IPv4/IPv6 首片、非首片、乱序、重复、缺失、重叠和超时样本。

验收：非首片不读取 L4 端口；重组 context、内存、片数和 timeout 有上限；重组后重新校验长度；资源耗尽有可观测的 admission/eviction reason。

## Lab 26：离线 SYN Flood 检测与缓解

使用授权 PCAP 或确定性合成报文，覆盖正常高峰、单源突发、多源低速、随机源地址 churn、SYN+ACK 和畸形分片。

验收：初始 SYN 分类正确；global/service/source 预算分别记录 reason；输出 policy version 证据；报告 detection latency、误伤率、状态峰值、CPU 和内存。


## Lab 27：UDP Flood 分类与分层限速（离线）

构造小包高 PPS、大包高 BPS、分布式低速、合法 DNS/QUIC 高峰和模拟反射响应数据。

验收：PPS/BPS 分别统计；区分单向观测的身份盲区；global/service/source 预算独立计数；记录误伤率、检测延迟和资源水位。

## Lab 28：DNS 随机子域名检测（请求侧/离线）

准备合法动态域名、随机标签、多源分布式查询、同 zone 高速查询数据。按 zone/window 计算 QNAME 量、unique-label ratio、label 长度/熵/n-gram 特征。

验收：请求侧特征与响应侧 NXDOMAIN 指标明确分开；动态域名误报纳入测试；输出 policy version 和 reason code；训练/阈值调优集与验收集分离。

## Lab 29：DNS 解析器健壮性（离线）

构造 UDP/TCP DNS、分段 TCP 消息、EDNS options、TC response、压缩指针循环/越界、超大 count 和截断消息。

验收：所有字段访问有边界检查；指针跳转和解析步骤有上限；TCP framing 有界；缓存与未完成消息有硬容量和 timeout。

## Lab 30：HTTP/2 可见性与资源关联（隔离服务）

在本地 TLS 终止服务上产生正常多路复用、快速取消、超长 header 和连接洪泛场景；同时采集网络侧连接指标与服务端 active streams、RST_STREAM、HPACK、CPU/memory 指标。

验收：明确 TLS 未解密时不能直接识别加密 frame；告警关联时间窗口与终止点资源指标；报告 P99、业务成功率和误报率。


## Lab 31：TLS ClientHello / JA4 / PQC 可见性（离线）

准备传统密钥组、混合/PQC 相关组、GREASE、缺失扩展、TCP 分段 ClientHello 和握手失败样本。

验收：先做有界 TCP stream framing；JA4 记录规范版本；区分 supported_groups 声明、ServerHello 可见协商证据和端点确认；标注 TLS 1.3 加密握手消息造成的观测限制。

## Lab 32：动态 DDoS 策略控制器（离线仿真）

输入正常高峰、攻击突发、分布式低速、链路拥塞、CPU 压力和缺失指标时间序列，运行 NORMAL/WATCH/MITIGATE/RECOVER/MANUAL 状态机。

验收：策略变化有最大步长、hysteresis、cooldown 和上下限；API 故障保持 last-known-good；输出每次决策原因；报告误伤、收敛时间、变更次数和回滚次数。

## Lab 33：证据链完整性与审计

生成连续事件，包含 policy version、rule ID、窗口、观测点、可见性限制和动作。模拟事件丢失、重排、字段篡改和时钟偏差。

验收：hash chain 能发现局部修改/重排；明确它不能防止整链重写；演示独立外部锚定；敏感 payload 不默认入库。

## Lab 34：转发拓扑与回程路径验证（隔离环境）

在虚拟网络或专用双 NIC 测试环境搭建 inline、mirror 和 routed/BGP diversion 三种拓扑，保存双向 PCAP 与路由快照。

验收：证明镜像口没有原始报文丢弃权；验证请求/响应实际路径；注入 link down、进程退出和路由撤销；不得在远程 ECS 唯一管理网卡实施。

## Lab 35：RSS / Flow Director / rte_flow 能力探测

查询目标设备的 RX/TX queue limits、RSS hash types、RETA、offload capabilities 和 rte_flow validate 结果。先用软件分类建立基线，再逐项启用硬件能力。

验收：记录 NIC、firmware、PMD、DPDK 版本；验证规则是否实际 offload、队列命中和计数器；硬件不支持或表满时软件回退正确；对比吞吐、CPU、丢包与规则容量。


## Lab 36：SR-IOV / Virtio 数据路径比较

在可恢复的虚拟化实验环境中盘点 PF/VF、IOMMU group、NUMA、Virtio feature negotiation、vhost backend 和队列数。分别测量 Virtio 与 SR-IOV 的吞吐、P99、CPU、NUMA 和故障恢复。

验收：记录 host/guest 驱动和固件；验证 DMA/IOMMU 隔离；说明 live migration 与可观测性限制；不在唯一管理 NIC 上做 VFIO 绑定。

## Lab 37：Kubernetes Pod 生命周期与策略同步

使用 kind/minikube 或隔离集群，执行 Pod scale、rolling update、删除重建、IP 复用、EndpointSlice 变化和 watch 断连。

验收：以 Pod UID 区分实例；list/watch 重同步幂等；策略快照原子切换；Pod 删除后旧策略撤销；记录事件到数据面生效的收敛时间与陈旧策略时长。

## Lab 38：协议解析器 Fuzz 与 PCAP 回归

为 DNS、TLS、IPv4/IPv6 和 VLAN/tunnel parser 构建纯函数 harness。使用 sanitizer 和 coverage-guided fuzz，加入截断、越界、循环指针、深层封装和超大计数字段。

验收：crash 有最小化复现样本；固定回归语料通过；无 sanitizer 报告；记录 fuzz 时间预算、覆盖率和 commit SHA；敏感 PCAP 受控访问。

## Lab 39：SIMD / Prefetch 性能对照

选择经 profiling 确认的分类或 hash 热点，建立 scalar baseline，再逐项加入 SIMD、批处理或 prefetch。

验收：保留标量 fallback；固定 CPU affinity、频率、NUMA、报文大小和流数；报告 cycles/packet、Mpps、loss、P99、cache/branch miss；重复测量后才接受优化。

## Lab 40：可取证 DDoS 综合原型验收

使用固定 PCAP/合成语料，运行 SYN、UDP、DNS、TLS 检测模块和策略状态机；注入 API 故障、策略回滚、事件丢失与篡改。

验收：检测结果可重复；每次动作可关联 rule_id/policy_version/window；误报、漏报、检测延迟、P99、CPU、内存和回滚时间有报告；真实 NIC/PMD 功能单独标注硬件验收状态。
