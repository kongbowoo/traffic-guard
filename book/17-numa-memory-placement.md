# 第 17 章：NUMA 内存放置与队列亲和性

本章目标：理解多 socket 服务器的 NUMA 拓扑，掌握 lcore、网卡、mempool 和 worker 的本地性原则。

## 17.1 NUMA 基本概念

NUMA 系统把 CPU 核心和内存划分为多个节点。一个核心访问本地节点内存通常比访问远端节点内存延迟更低、带宽竞争更少。实际差异取决于平台拓扑、BIOS、内存控制器和负载，必须测量。

![图 17-1 双节点内存访问](figures/ch17/fig-17-01.zh-CN.svg)

*图 17-1 双节点内存访问（教学示意）*

## 17.2 放置原则

- 先用 lscpu、numactl -H 和 lspci -vv 检查 CPU、NUMA 和 PCIe 设备拓扑。
- 查询网卡所在 NUMA node，再将主要 RX worker 绑定到同一节点的 lcore。
- 在对应 socket 上创建 mempool；队列 descriptor 和应用状态也尽量保持本地。
- 多节点系统可为每个 NIC/worker group 建立本地 mempool。
- 如果跨 NUMA 转发是不可避免的，评估批量传递、复制与远端访问的成本。

## 17.3 关键 API 与命令

- rte_eth_dev_socket_id(port_id)：查询设备关联 socket（返回值可能表示未知）。
- rte_socket_id()：获取当前执行 lcore 的 socket。
- rte_pktmbuf_pool_create(..., socket_id)：在指定 socket 创建 packet mbuf pool。
- rte_malloc_socket()：在指定 socket 分配内存。
- numactl -H：查看 NUMA 节点和内存容量。
- `/sys/bus/pci/devices/<BDF>/numa_node`：查看 PCI 设备 NUMA node；-1 表示未知或不适用。

## 17.4 示例

[examples/08-numa-allocation.c](examples/08-numa-allocation.c) 在当前 lcore 所属 socket 分配一块对齐内存并释放。它演示内存放置 API，不会绑定网卡，也不证明整条数据路径都 NUMA-local。

## 17.5 常见误区

- socket_id 为 -1 时不能直接当作有效 NUMA 节点；应按平台和 API 约定处理。
- EAL 的 -l 指定 CPU lcore，不是简单的“第几个物理核”；先检查 lcore 映射。
- 仅把 mempool 放在本地节点还不够，worker、队列、流表和聚合路径也要一起考虑。
- --socket-mem 是 EAL 内存预算参数，不等同于自动把所有对象放到正确节点。

## 练习

1. 在目标主机记录 NIC BDF、NUMA node、worker lcore 和 mempool socket。
2. 设计双路服务器上两个 NIC 的 worker/mempool 放置方案。
3. 说明为何 rte_socket_id() 必须在目标 lcore 上下文中调用才有意义。

## 工程深入与验证

NUMA 优化不是简单地指定 socket 参数。记录设备节点、线程实际 CPU、池创建节点和流表分配节点。对比本地与远端内存的随机访问延迟时，工作集应超过末级缓存，固定访问序列并预热；同时记录页放置和 CPU 迁移。虚拟机可能隐藏物理拓扑，不能据虚拟节点直接推断硬件距离。

验证状态：教学实验尚未执行，性能差异需实测。
