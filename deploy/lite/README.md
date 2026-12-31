# TrafficGuard Lite 部署配置

Lite 是 TrafficGuard 的同源部署形态，不是软件分支或功能阉割版。复用同一 C 数据面、Python 管理服务、规则、事件、认证和存储接口。初始验证选 libpcap + SQLite + systemd；无新数据库服务，不申请 HugePages，不绑定网卡。后续可切换 DPDK / TimescaleDB，不改变 Web 业务接口；跨数据库迁移需单独实施，不自动同步。

## 2 核 / 2 GB Linux 首次部署

先核对 Python 3.10+、SQLite 3.35+、systemd、磁盘余量和 8765 端口。管理员仅安装缺失的依赖：`build-essential cmake pkg-config libpcap-dev python3-venv curl iproute2`。不运行全系统升级。在受信任的已通过 CI 的源码提交上，以普通用户执行：

```bash
bash deploy/lite/build.sh
sudo bash deploy/lite/install.sh lo
```

首次安装会提示设置独立管理员密码。默认推荐 loopback，验证服务和节点遥测；只有明确批准后改为适当的流量接口。采集无混杂模式、不修改路由、不拦截报文，单独 CAP_NET_RAW。管理端口仅回环；通过管理员 SSH 端口转发访问，不开放公网端口。既有 ecs-ops 只读强制命令账户不允许端口转发或任意部署命令。

服务复用 /opt/traffic-guard、/var/lib/traffic-guard 与原 systemd 管理单元，Lite 仅附加资源限制和 libpcap 采集单元（四服务内存上限合计 736 MiB、CPU 配额合计约 1.05 核；不是实测占用）。初次安装脚本检测冲突并拒绝覆盖已有安装；安装失败留下状态以便人工诊断，不删除数据。

## 验证边界

- 节点级 libpcap 流量报表、用户管理、防护对象配置/模板、事件页面和策略配置接口可验证。
- 默认 libpcap Lite 仅节点级采集、不执行实际防护规则；显式 AF_PACKET 已接入基础 TG5 对象遥测，攻击源细粒度证据仍依赖 DPDK 数据面。显式 AF_PACKET 实验后端可复用共享防护引擎（见下文），直路生产部署另行硬件验收。
- 使用 systemctl is-active 与 journalctl 核对四服务；用管理账号从 SSH 隧道登录检验报表，检查实际 SQLite 采样和资源占用。
- 独立服务升级/回滚需要备份数据库、停止本项目服务、验证构建产物和迁移兼容性。首次安装脚本不承担已有实例升级。

## P0：AF_PACKET 实验数据面（不改变默认部署）

Linux 非 DPDK 构建增加显式 `--af-packet` 后端；默认 systemd 仍使用
libpcap 旁路观察，原部署命令和资源限制不变。AF_PACKET 模式下两个收发
方向共用一个 worker、同一个策略预算和 TCP 会话表，复用 DPDK 的
`tg_def_classify` / `tg_policy_inspect`，支持 IPv4 对象 ACL、TCP 会话及
新建限速、UDP PPS/Kbps、DNS query/reply 分类与短报文/部分畸形报文丢弃。
monitor 仅记录策略建议，enforce 才执行丢弃；非 IPv4、无法分类报文沿用
DPDK 的透传语义。限速状态耗尽沿用共享引擎的 fail-open 规则。

仅在有两个独立 veth 的测试命名空间中验证。禁止使用 ECS 的管理网卡，
不要将两端口加入系统网桥或配置 IP 路由；必须关闭 TX checksum、GSO、
TSO、GRO 及 VLAN tag stripping 等影响帧一致性的 offload。程序申请
socket 级混杂成员关系，关闭时释放；不配置网络或提供硬件 bypass。
截断、被剥离 VLAN 或未完成校验和的帧拒绝转发，并计入 rejected。
当前实现使用非阻塞 poll、固定大小缓冲区、每方向有界批次，避免空闲忙轮询；
拥塞时发送失败计入 tx_errors，不做无界重试。默认 1 个 worker，不代表线速。

隔离 CI 验证（需要 root、iproute2、ethtool；测试自行创建和清理命名空间）：

```bash
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
sudo python3 tests/lite_netns_smoke.py ./build/traffic-guard
```

实验入口：`--af-packet -i PORT_A --mode inline --peer PORT_B
--defense-policy PATH --defense-mode monitor|enforce --headless`。
inline 必须提供两个不同 Ethernet 接口；enforce 必须显式指定策略。
节点级采集仍复用原统计通道；日志输出 LITE_FRAME 和 LITE_DEFENSE
累计计数。P2 接入与 DPDK 相同的策略发布协议、已接受快照、运行期临时名单及
基础 TG5 对象遥测（包数、字节、命中、实际丢包、分类命中和状态缺失）。显式配置
`TG_DEFENSE_LIVE_FILE`、`TG_OBJECT_SOCKET` 和可选 `TG_BLOCKLIST_FILE`，文件及
Unix socket 必须允许相应服务账户访问。单核在 RX burst 边界校验并切换，失败保留旧版本；
对象地址、协议端口、优先级、顺序、TCP 会话结构修改需计划重启。日志和在线状态均区分
未生效与已确认。攻击源证据扩展未接入 Lite，不生成虚假特征数据。适配具体
网卡、VLAN/offload、MTU、故障旁路、长稳和性能验证后才考虑生产直路。
默认 ECS libpcap 观察部署不会自动切换成直路。
