# 第 4 章：Ethdev、端口与收发队列

## 4.1 Ethdev 抽象

DPDK Ethdev API 为网卡和以太网设备提供统一接口。典型初始化顺序：

1. EAL 初始化；
2. 枚举可用 port；
3. 查询设备能力和约束；
4. 配置 port；
5. 设置 RX/TX queue；
6. 启动 port；
7. 运行数据面；
8. 停止 port 并释放资源。

能力由 PMD 和硬件决定。队列数、descriptor 数、offload、RSS、MTU 等都应查询设备信息并检查 API 返回值。

## 4.2 Port、Queue 和 Descriptor Ring

- **Port**：DPDK 看到的逻辑设备编号 port_id，不一定等于 Linux 接口名。
- **RX queue**：接收报文的队列。
- **TX queue**：发送报文的队列。
- **Descriptor ring**：驱动和硬件协调缓冲区使用状态的环形描述符队列；它不是应用的 burst 指针数组。

一个 port 可配置多个队列。多个队列可以分配给不同 lcore，但应用必须保证队列所有权和共享状态设计正确。

## 4.3 典型 API 顺序

以下为概念性示例，省略错误处理；真实代码必须检查每个返回值，并按成功初始化的资源回滚。

~~~c
rte_eth_dev_configure(port_id, nb_rxq, nb_txq, &port_conf);

for (uint16_t q = 0; q < nb_rxq; q++) {
    rte_eth_rx_queue_setup(port_id, q, rx_desc,
                           socket_id, &rx_conf, mbuf_pool);
}

for (uint16_t q = 0; q < nb_txq; q++) {
    rte_eth_tx_queue_setup(port_id, q, tx_desc,
                           socket_id, &tx_conf);
}

rte_eth_dev_start(port_id);
~~~

## 4.4 为什么顺序重要

rte_eth_dev_configure() 告诉 PMD 应用需要多少队列及设备功能；queue setup 为具体队列提供 descriptor 数量、NUMA socket 和 mbuf pool 等参数；完成队列配置后才能启动设备。

某些 PMD 对 descriptor 数量、对齐和 offload 有额外限制。使用 rte_eth_dev_info_get() 查询能力，并根据设备返回值调整。

## 4.5 Port ID 与设备名称

Port ID 是运行时枚举得到的编号；PCI BDF、设备名称和 port ID 是不同标识。不要假定目标设备永远是 port 0，也不要假定名称不匹配时自动选第一个 port 一定安全。生产程序应明确显示实际选中的设备。

## 4.6 本项目代码

src/dpdk_adapter.c 中 dpdk_init() 校验配置、查找 port、创建 mbuf pool、配置 port、设置 RX/TX queues 并启动设备。dpdk_cleanup() 停止已启动端口并释放 mempool。

include/dpdk_adapter.h 中 dpdk_context 保存 port、pool、queue 数量和初始化状态；dpdk_port_config 表示初始化输入。

## 本章练习

1. 区分 port、RX/TX queue 和 descriptor ring。
2. 为什么先 configure，再 setup queues，最后 start？
3. 标记项目初始化失败时的资源清理路径。
4. 自动回退到第一个可用 port 有什么风险？

## 工程深入与验证

![图 4-1 描述符环与缓冲区](figures/ch04/fig-04-01.zh-CN.svg)

*图 4-1 描述符环与缓冲区（教学示意）*

描述符是设备与驱动共享的控制记录，通常包含设备可见的缓冲区地址和状态。RX 描述符完成后，PMD 获取报文并补充可用缓冲区；具体所有权位和门铃寄存器由硬件定义。应用不应直接修改描述符。若队列有 1024 个描述符、平均每包使用一个描述符，10G 最小帧理论上约 68.8 微秒即可消耗 1024 个接收位置；这只是未补充缓冲区时的数量级估算，并非实际丢包时限。

实验：查询 rte_eth_dev_info_get 返回的 rx_desc_lim、tx_desc_lim、max_rx_queues 与 max_tx_queues；调用 rte_eth_dev_adjust_nb_rx_tx_desc 后记录实际描述符数。任何负返回值都应终止后续配置并清理已取得的资源。参考 [Ethdev API](https://doc.dpdk.org/api/rte__ethdev_8h.html)。

验证状态：本节实验为待执行的教学方案，未声称完成真实网卡测试。
