# 第 7 章：走读 Traffic Analyzer 的 DPDK 实现

本章以当前 main 分支代码为基准。代码更新后，应同步核对本章内容。

## 7.1 编译入口

CMake 根据 USE_DPDK 和 pkg-config 检测结果决定是否启用 DPDK。DPDK 模式将 src/dpdk_adapter.c 编入 app library；禁用 DPDK 时走 libpcap 路径。

建议阅读：CMakeLists.txt、include/dpdk_adapter.h、src/dpdk_adapter.c、src/app/main.c、docs/architecture.md。

## 7.2 运行时上下文

dpdk_context 保存 port ID、port name、mbuf pool、RX/TX queue 数量和初始化状态。dpdk_port_config 保存端口初始化输入，例如 queue 数量、ring size 和 mbuf 数量。

将配置输入与运行时上下文分开，有利于集中校验和管理资源生命周期。

## 7.3 初始化流程

dpdk_init() 当前主要执行：

1. 校验 context/config；
2. 按名称查找 port，未匹配时尝试选择首个可用 port；
3. 创建 packet mbuf pool；
4. 调用 rte_eth_dev_configure()；
5. 设置 RX queues；
6. 设置 TX queues；
7. 调用 rte_eth_dev_start()；
8. 开启 promiscuous mode 并标记初始化完成。

阅读时评估：名称未匹配时自动回退首个 port 是否符合产品预期；设备能力是否查询充分；所有 API 返回值是否处理；失败路径是否释放已创建资源。

## 7.4 数据面循环

DPDK 模式下 packet_processor()：

1. 准备 burst 指针数组；
2. 循环调用 dpdk_rx_burst()；
3. 对每个 mbuf 调用 packet_parse_mbuf()；
4. 将有效解析结果交给 stats collector；
5. 释放当前 mbuf；
6. 定期生成 snapshot 并刷新 renderer。

报文解析和统计处理在 mbuf 释放前完成。不能在释放后继续引用 mbuf 数据区。

## 7.5 当前实现限制

- 单 RX queue / 单 packet worker；
- collector 分析表遵循单写者约束；
- snapshot 中表项指针是借用指针，不是跨线程不可变快照；
- TLS 解析是 packet-local，跨 TCP segment 的 ClientHello 重组尚未实现；
- 普通 CI 构建不等于真实 PMD 与物理网卡硬件验证。

## 7.6 代码阅读任务

1. 找出 rte_pktmbuf_pool_create() 的参数来源。
2. 标出 configure、RX/TX queue setup、port start 的顺序。
3. 追踪每个 RX mbuf 的释放路径。
4. 解释应用为什么拒绝多队列配置。
5. 设计 worker-local collector 接口草图，但先不要修改生产代码。

## 工程深入与验证

![图 7-1 采集与分析模块边界](figures/ch07/fig-07-01.zh-CN.svg)

*图 7-1 采集与分析模块边界（教学示意）*

代码走读时建立资源所有权清单：adapter 管理端口与池，packet processor 管理收到的 mbuf，解析器只在有效生命周期内读取数据，collector 保存长期统计所需的独立数据。renderer 不应在跨线程场景读取已失效的借用指针。

实验：在仓库执行 git rev-parse HEAD 记录版本，分别以 USE_DPDK=OFF 和具备 DPDK 开发包的环境配置构建。检查 CMake 输出确认是否实际启用 DPDK；自动回退到 libpcap 不算 DPDK 构建通过。记录 CTest 输出与未验证项。

验证状态：本节实验为待执行的教学方案，未声称完成真实网卡测试。
