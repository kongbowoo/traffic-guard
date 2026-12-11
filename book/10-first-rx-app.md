# 第 10 章：编写第一个 DPDK 收包程序

本章把 EAL、mempool、Ethdev、RX queue 和 burst loop 串起来，完成最小收包程序。它需要一块可由当前 DPDK PMD 驱动的专用实验网卡，风险高于前两章。

## 10.1 初始化顺序

~~~mermaid
flowchart TD
  A["EAL init"] --> B["枚举可用 port"]
  B --> C["创建 mbuf pool"]
  C --> D["rte_eth_dev_configure"]
  D --> E["rte_eth_rx_queue_setup"]
  E --> F["rte_eth_dev_start"]
  F --> G["RX burst loop"]
  G --> H["解析/统计"]
  H --> I["释放每个 mbuf"]
  I --> G
  G --> J["停止 port"]
  J --> K["释放 pool / EAL cleanup"]
~~~

## 10.2 示例

完整代码：[examples/03-rx-only.c](examples/03-rx-only.c)。

该程序使用 port ID 0 作为教学默认值，配置一个 RX queue，并统计收到的 packet/byte 数量。实际运行前必须确认 port 0 就是专用实验网卡；不能假定端口编号固定。

## 10.3 收包循环

~~~c
struct rte_mbuf *pkts[32];
uint16_t n = rte_eth_rx_burst(port_id, 0, pkts, 32);

for (uint16_t i = 0; i < n; i++) {
    uint32_t len = rte_pktmbuf_pkt_len(pkts[i]);
    packet_count++;
    byte_count += len;
    rte_pktmbuf_free(pkts[i]);
}
~~~

RX burst 返回的每个 mbuf 都必须在本轮处理完成后释放，或明确转移所有权。不能只释放解析成功的报文；解析失败的报文也需要释放。

## 10.4 编译与运行

~~~bash
cc -O2 -Wall -Wextra examples/03-rx-only.c \\
  $(pkg-config --cflags --libs libdpdk) \\
  -o build/rx-only

sudo ./build/rx-only -l 2 -n 4
~~~

本例默认 port 0、queue 0。发送测试流量前，确认端口配置、驱动绑定、IOMMU、Hugepages、测试拓扑和回滚通道均已准备。

## 10.5 安全要求

**禁止在远程 ECS 唯一管理网卡上执行设备绑定。** 绑定 vfio-pci/UIO 可能让 SSH 立即断开。不要在生产网卡上首次运行本实验。优先使用专用实验机、独立测试网卡和带外管理。

## 10.6 验收指标

- port configure、RX queue setup 和 port start 均成功；
- 发送测试流量后 RX packet counter 增长；
- 收到的 mbuf 均被释放；
- 退出时停止 port 并释放 pool；
- 记录 NIC、PMD、DPDK 版本、包长、pps、运行时长及 missed/error 计数。

本实验验证真实设备收包；仅仅编译成功不算通过。
