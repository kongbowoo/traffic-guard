# DPDK 多队列与双向直路验证

先在隔离实验网验证。直路默认做二层透传，可显式启用[对象和协议限速](antiddos-development.md)，尚未接入硬件旁路或故障切换。进程退出、掉电和端口故障都可能中断业务。不要绑定 SSH 或管理网络所在的网卡。

## 构建与无硬件验证

准备 CMake、pkg-config、libdpdk 开发包和 net_pcap PMD。配置输出必须显示 DPDK enabled 为 ON。

```bash
pkg-config --modversion libdpdk
cmake -S . -B build -DUSE_DPDK=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 2
ctest --test-dir build --output-on-failure
python3 tests/dpdk_smoke.py ./build/traffic-guard
```

脚本使用预分流 PCAP 队列，检查双向逐帧一致、镜像无发送、计数和退出回收。虚拟端口测试无法验证物理 RSS、跨 NUMA 成本或线速。

## 核与端口

每口 N 条队列。镜像需要 N 个工作 lcore，直路需要 2N 个，两种模式均另留一个主 lcore。A 的 RX q 只写 B 的 TX q，B 的 RX q 只写 A 的 TX q。两个方向由不同工作核处理，RSS 不保证对称，不能直接共享会话状态。

先用 lscpu -e=CPU,CORE,SOCKET,NODE 和 PCI 设备的 sysfs numa_node 核对拓扑。示例假设 CPU 0 至 4 位于同一节点且物理核互异，两个数据口已准备好 PMD 驱动和本地大页。根据机器替换 CPU 和 PCI 地址。

```bash
# 两队列镜像
sudo ./build/traffic-guard -l 0-2 -a 0000:01:00.0 -- --port 0000:01:00.0 --queues 2

# 每口两队列双向直路
sudo ./build/traffic-guard -l 0-4 -a 0000:01:00.0 -a 0000:01:00.1 -- \
  --mode inline --port 0000:01:00.0 --peer 0000:01:00.1 --queues 2 --ring-size 512
```

默认要求入口端口与 worker 的 EAL NUMA 节点一致，按端口节点配置队列和内存池。节点未知或本地核不足时拒绝启动。实验可用 --allow-remote 放宽约束。程序不检测 SMT 兄弟核，跨节点端口仍可能产生远端 TX 访问。多队列默认使用设备支持的 RSS 类型，仅预分流实验使用 --fixed-queues。直路要求两口不同、MTU 相同、混杂模式可用。先验证标准 MTU。

## 验收

1. 检查启动日志中每个 RX 端口和队列只出现一次，核编号互异，核与入口节点匹配。
2. 双向同时发送带方向与序号的流量，核对对端字节、顺序和缺口。分别比较每口 1、2、4 队列，记录每队列包数、吞吐、P99 延迟、硬件丢包和内存池耗尽次数。
3. 多队列和直路汇总全部收到的帧与字节，TCP/UDP 仅统计解析成功的相应协议。单队列镜像沿用详细分析表。解析失败的帧仍参与直路转发。
4. 停止发流后用 SIGTERM 退出。直路每队列应满足 rx = tx + unsent + policy_drop（无策略时 policy_drop 为 0）。tx 表示驱动接受的数量，需以对端实收确认交付。未发送尾部立即释放，不重试。镜像应满足 tx = unsent = 0。
