# TrafficGuard 单节点管理与监测

管理 Web、控制服务、统计服务、报文采集分别运行。管理服务仅监听本机回环地址。可以通过 SSH 本地端口转发访问。节点告警用于监测。防护对象可单独配置限速与 TCP 会话策略并导出为 DPDK 配置文件。

## 首次安装

在仓库根目录使用普通用户执行以下命令。需要 Linux、Python 3.10+、SQLite 3.35+、CMake、C 编译器和 libpcap 开发包。DPDK 主机可另选 USE_DPDK=ON。

```sh
cmake -S . -B build -DUSE_DPDK=OFF -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

控制和采集服务默认加载 build/libtg_policy.so。自定义构建目录时用 TG_POLICY_LIB 指向该库的绝对路径。

## 选择存储

**SQLite 轻量模式**默认使用 ~/.traffic-guard/console.db。沿用旧版数据时，先停止旧服务并备份完整数据目录，再执行 init。存量启用规则不得超过 16 条。

**PostgreSQL + TimescaleDB 模式**需要独立数据库。集成测试覆盖 PostgreSQL 16 和 TimescaleDB 2.17.2。数据库管理员在目标库预先执行 `CREATE EXTENSION IF NOT EXISTS timescaledb`。应用账号需有独立 schema 的建表权限和自己的表的管理权限。建议用权限为 0600 的 PostgreSQL 连接服务文件和密码文件管理凭据。

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r web/requirements.txt
export TG_DATABASE_URL='service=trafficguard'
export TG_HOME="$HOME/.traffic-guard-pg"
```

切换后端时使用不同的私有目录。两个后端不会自动同步用户、规则、历史数据或待写队列。每台节点使用独立的库与目录。不要直接写入 samples，应用批量事务同时维护各级汇总。

## 启动与验收

三个服务使用同一个普通用户、Python 环境、TG_HOME 和数据库配置。初始化时设置 admin 密码，长度为 12～128 位。升级期间停掉其余服务后再运行 init。

```sh
python3 web/server.py init
```

在三个终端分别运行下列命令。可先启动控制服务，确认生成 policy.json 后启动统计服务和管理 Web。

```sh
python3 web/server.py control
python3 web/server.py collector
python3 web/server.py web
```

访问 [管理控制台](http://127.0.0.1:8765)，在节点告警页核对已保存版本和最近加载版本。统计服务启动时打印套接字路径。另开终端执行以下命令，替换实际镜像接口名和目录。

```sh
sudo env TG_METRICS_SOCKET="${TG_HOME:-$HOME/.traffic-guard}/metrics.sock" ./build/traffic-guard -i eth0
```

DPDK 采用相同的环境变量和原有 EAL 参数。每个套接字连接一个采集进程。首个快照建立基线。未配置 TG_METRICS_SOCKET 时关闭上报。

1. 创建只读用户，验证其只能查看报表、导出数据和查看策略。修改账号会注销该用户所有会话。会话最长有效 8 小时。
2. 添加总包速率为 1 pps 的临时策略。等版本一致后，在有正常流量的接口检查告警。停掉控制服务，确认旧策略仍在工作。测试完毕后重启控制服务并删除临时策略。
3. 修改刷新间隔或保留天数。SQLite 下天数控制采样和告警，TimescaleDB 下只控制告警。缩短天数会立即删除过期记录。
4. 在流量报表核对带宽、协议分布、峰值及 CSV。表内时间为 Unix 秒，采样按结束时间计入统计桶。曲线均值采用总字节数乘 8 再除以有效采样秒数。未采样的时间段留空，最近 5 秒无样本时隐藏当前速率。安静的接口也可能出现此状态。

## 防护对象与策略模板

升级时先停止旧服务，备份数据目录和数据库，用原服务用户和原数据库配置执行 `python3 web/server.py init`。初始化会创建独立的防护配置表，保留已有账号、节点告警、对象和模板。管理员可编辑、删除和导出，只读用户可查看。

1. 打开 **防护对象 → 对象配置**，新建对象，例如“电商 Web 集群”，填写 `192.0.2.0/24`。单个 IPv4 地址自动按 /32 保存。网段重叠时仅最长前缀匹配，子网不自动继承父网策略。
2. 通过 **添加策略** 组合多条限速规则。例如给整个对象设置 TCP SYN 包速率上限，再单独限制每个源 IP 的 UDP 带宽。可启用 TCP 会话管理，配置超时、新建连接速率和并发上限。各连接限制留空表示不额外设置该项上限。使用严格模式前确认双向握手可见。
3. **另存为模板** 时勾选要复用的限速规则以及可选的整组 TCP 设置。模板有独立名称，不带原对象的名称和地址。保存模板不会顺带保存对象的草稿。也可以在 **策略模板** 页直接创建、修改模板，或用模板新建对象。
4. 在另一对象中选择模板并点击 **应用模板**。合并时按流量类型、范围、单位去重，保留对象已有阈值。双方都启用会话管理时，保留本地模式和超时，仅补充空缺的连接限制。替换会先请求确认，再覆盖全部策略。可以依次合并多个模板，最后点击 **保存对象**。应用时复制策略，此后编辑或删除模板不改变已有对象。
5. 点击 **导出配置**，填写实际 RX 工作核总数，预览并下载全部已保存对象。镜像模式填队列数，双向直路填两口队列数之和。导出会校验限速能否分摊到各工作核。将文件交给 DPDK 进程，在启动参数中指定 `--defense-policy 文件路径 --defense-mode monitor`。先观察命中，再按[数据面说明](../docs/antiddos-development.md)评估直路执行。

保存上限为 32 个对象、合计 128 条限速规则及 64 个模板。配置版本独立于节点告警，发生并发编辑冲突时会阻止覆盖。请先保留草稿内容，再刷新核对。控制台不自动部署或热更新，显示的是管理端版本。

## 进程间协议和故障处理

- 节点告警页在一个事务中更新告警规则与目标版本。控制服务每秒读取一致快照，用 C 模块校验成功后原子替换 policy.json。统计服务在窗口边界加载新版本，失败时沿用旧版本。首次启动没有有效快照时仅记录流量。最近加载版本不代表进程仍在线。
- 采集端用非阻塞 Unix 数据报发送结束秒、起始秒、报文数、字节数、TCP 数和 UDP 数。统计服务调用 C 模块后将样本和告警一起写入本地 pending.db。服务关闭、套接字满、本地磁盘不可用或时钟跳变可能造成缺样。
- 本地队列最多保存 86,400 个窗口，满后淘汰最旧记录。数据库恢复后按每批最多 120 条补写。按结束秒去重，每批原始记录、汇总和告警一起提交，再清理对应队列项。去重依赖原始记录仍在保留期内。停机迁移前应先排空队列。
- 统计服务每小时按整块清除过期时序数据，实际保留时间可能多出一个分区周期。大于一秒的采样窗口整体归入结束时刻所属的桶。查询以最后一个已结束的时间桶为截止点，当前速率另读最新原始记录。

| 查询范围 | 来源 | 粒度 | 目标保留 |
|---|---|---|---|
| 15 分钟 | samples | 1 秒 | 1 天 |
| 1 小时 | m10s | 10 秒 | 7 天 |
| 24 小时 | m1 | 1 分钟 | 90 天 |
| 7 天 | m5 | 5 分钟 | 180 天 |
| 30 天 | h1 | 1 小时 | 1095 天 |
| 365 天 | d1 | 1 天 | 3650 天 |

## 测试

在独立测试环境运行，切勿使用生产库。默认测试走临时 SQLite。GitHub Actions 还会建立独立 TimescaleDB 实例，运行同一组接口、存储和跨进程测试。

```sh
env -u TG_DATABASE_URL TG_PROCESS_TEST=1 python3 -m unittest discover -s web
```

性能验收步骤见[基准说明](../bench/README.md)。当前尚未验证多机、长时间断电恢复、硬件线速或生产高可用。

## 独立服务托管

[systemd 模板](../deploy/traffic-guard@.service)用于三个非特权进程，采集网卡的进程独立管理。模板假定项目、构建产物和虚拟环境位于 /opt/traffic-guard，运行用户和组均为 trafficguard，私有目录为 /var/lib/traffic-guard。代码与库由管理员持有，服务用户只需读取和执行权限。服务启动前创建 0700 的私有目录，使用相同用户、目录和环境运行 init。可选的 /etc/traffic-guard/service.env 用于配置连接服务名与 PGSERVICEFILE、PGPASSFILE 的绝对路径，凭据文件应在受保护的家目录之外并限制读取权限。安装模板后分别启用 traffic-guard@control、traffic-guard@collector、traffic-guard@web。单个进程异常退出时独立重启，60 秒内连续启动超过 5 次需要排查日志。模板尚未在真实设备上部署验收。
