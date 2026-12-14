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

## 2.7 EAL 初始化的资源模型

![图 2-1 EAL 初始化资源模型](figures/ch02/fig-02-01.zh-CN.svg)

*图 2-1 EAL 初始化资源模型。资源依赖示意，不代表内部函数的严格调用顺序。*

EAL 将操作系统资源组织为数据面可使用的环境。lcore 是 DPDK 的逻辑执行单元，不必与物理核心一一对应；CPU affinity 决定线程允许在哪些逻辑 CPU 上运行。NUMA 节点则决定内存访问距离。初始化时应同时检查 CPU 允许集合和设备所在节点。

DMA 使用设备可见的 IOVA，不能简单把用户态虚拟地址当作设备地址。IOMMU 可提供地址转换与隔离；具体映射方式取决于驱动和 IOVA 模式。大页有助于减少 CPU TLB 压力，但不保证所有设备映射都使用同样大小的页。

## 2.8 无网卡 EAL 实验

保存为 eal_probe.c。使用目标版本的 DPDK 开发包编译：

~~~c
#include <stdio.h>
#include <rte_eal.h>
#include <rte_lcore.h>
int main(int argc, char **argv)
{
    if (rte_eal_init(argc, argv) < 0) return 1;
    printf("main lcore=%u, enabled=%u\n",
           rte_get_main_lcore(), rte_lcore_count());
    return rte_eal_cleanup() < 0 ? 1 : 0;
}
~~~

~~~bash
cc eal_probe.c -o eal_probe $(pkg-config --cflags --libs libdpdk)
# 将 2 替换为当前进程允许使用的 CPU
./eal_probe -l 2 --no-pci --no-huge --no-shconf
~~~

预期 enabled=1；该实验仅验证 EAL 与 lcore 初始化，不验证 DMA 或真实网卡。命令及 API 适用性须在安装版本核验。

| 现象 | 排查方向 |
|---|---|
| libdpdk 找不到 | 开发包与 pkg-config 路径 |
| lcore 不可用 | CPU affinity、容器 cpuset |
| 大页不足 | 页大小、NUMA 节点与预留量 |
| 无可用端口 | PMD、设备绑定、权限与设备支持 |

参考：[EAL 参数](https://doc.dpdk.org/guides/linux_gsg/linux_eal_parameters.html)、[EAL API](https://doc.dpdk.org/api/rte__eal_8h.html)。

## 本章练习

1. 记录 OS、内核、CPU/NUMA、NIC 和驱动。
2. 记录 pkg-config --modversion libdpdk 的结果。
3. 区分 EAL 参数与本项目应用参数。
4. 在代码中定位 rte_eal_init()。

EAL 初始化成功不等于设备初始化成功；设备枚举、PMD、权限、队列配置和端口启动都必须单独验证。
