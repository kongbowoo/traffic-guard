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
- 对象级 TG5 遥测、攻击源识别和实际防护规则执行目前依赖 DPDK 数据面，在 libpcap Lite 不应宣称已经生效；可用隔离测试验证其软件逻辑，直路部署另行硬件验收。
- 使用 systemctl is-active 与 journalctl 核对四服务；用管理账号从 SSH 隧道登录检验报表，检查实际 SQLite 采样和资源占用。
- 独立服务升级/回滚需要备份数据库、停止本项目服务、验证构建产物和迁移兼容性。首次安装脚本不承担已有实例升级。
