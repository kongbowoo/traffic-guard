# 第 2 章：环境准备与 EAL

## 2.1 先盘点硬件和软件

~~~bash
uname -a
lscpu
lscpu -e
lspci -nn
ip -br link
cat /etc/os-release
grep -i huge /proc/meminfo
findmnt -t hugetlbfs
~~~

记录内核、CPU 拓扑、NUMA 节点、网卡型号/PCI BDF、驱动和 Hugepage 状态。没有可用 PMD 或设备权限时，仍可学习 EAL 和代码结构，但不能声称完成了真实网卡收发验证。

## 2.2 安装并核验 DPDK

优先使用发行版软件包或 DPDK 官方安装指南。安装后检查：

~~~bash
pkg-config --modversion libdpdk
pkg-config --cflags libdpdk
pkg-config --libs libdpdk
~~~

若 pkg-config 找不到 libdpdk，说明开发包未正确安装或搜索路径未配置。不要复制头文件来绕过依赖检查。

参考：[DPDK Getting Started Guide](https://doc.dpdk.org/guides/linux_gsg/).

## 2.3 EAL 的职责

EAL（Environment Abstraction Layer）为 DPDK 应用准备运行环境，涉及 EAL 参数解析、lcore 初始化、内存和 Hugepage 资源、总线/设备/驱动框架以及 CPU、内存和日志等平台抽象。

典型顺序是：调用 rte_eal_init()，创建 mempool，配置 Ethdev 端口和队列，启动设备，最后进入数据面循环。EAL 初始化成功不等于网卡已经可用。

## 2.4 EAL 参数与应用参数

本项目用 -- 分隔 EAL 参数和应用参数：

~~~bash
sudo ./build/traffic_analyzer -l 2-3 -n 4 -- \
  --port 0000:01:00.0 --queues 1 --ring-size 512
~~~

-l、-n 是 EAL 参数示例；--port、--queues、--ring-size 是项目参数。实际 EAL 选项以当前 DPDK 版本的 --help 为准。当前应用拒绝 queues 大于 1；PCI 地址也必须是机器真实存在且受支持的设备。

## 2.5 Hugepages

Hugepages 是预留的大页内存资源。DPDK 常用它支持大块、可预测且适合设备 DMA 映射的内存分配。是否需要、需要多少以及页面大小，取决于 DPDK 版本、设备、内存模式和部署需求。

检查：

~~~bash
grep -E 'HugePages|Hugepagesize' /proc/meminfo
~~~

不要把固定 Hugepage 数量直接复制到生产机。应结合 NIC、队列、mbuf 数量、data room、cache 和其他对象估算，并在实验机验证。

## 2.6 云 ECS 的特别注意

云主机的虚拟网卡未必能作为 PCI 设备交给 VFIO/DPDK PMD。**不要把远程 ECS 唯一管理网卡绑定到 vfio-pci 或 UIO**，这可能立即中断 SSH。先确认实例规格、网卡类型、驱动和云厂商 DPDK 支持。

## 本章练习

1. 记录 OS、内核、CPU/NUMA、NIC 和驱动。
2. 记录 pkg-config --modversion libdpdk 的结果。
3. 区分 EAL 参数与本项目应用参数。
4. 在代码中定位 rte_eal_init()。

EAL 初始化成功不等于设备初始化成功；设备枚举、PMD、权限、队列配置和端口启动都必须单独验证。
