# 第 18 章：RSS、多 RX Queue 与多 Worker 负载均衡

本章目标：理解 RSS 如何把流量分配到多个 RX queue，验证每条队列与 worker 的对应关系。

## 18.1 RSS 的工作方式

RSS 通常根据报文头字段计算 hash，再通过 indirection table 将流映射到 RX queue。对于支持的协议和配置，相同流通常会稳定落到同一队列，从而保持 flow affinity。实际 hash 字段、算法、key 和队列映射由 NIC、PMD 和配置共同决定。

![图 18-1 RSS 重定向表](figures/ch18/fig-18-01.zh-CN.svg)

*图 18-1 RSS 重定向表（教学示意）*

## 18.2 配置前必须确认

1. rte_eth_dev_info_get() 返回的 max_rx_queues 和 RSS capability。
2. PMD 支持的 flow_type_rss_offloads，不能假定所有 NIC 支持相同 hash fields。
3. 目标 RSS hash flags 是否被设备支持。
4. 队列数、worker lcore 数量和 NUMA 节点布局是否匹配。
5. 是否需要读取 RSS hash metadata，以便排查流分布和 affinity。

## 18.3 Ethdev 配置概念

常见配置路径是：
- 在 rte_eth_conf.rx_adv_conf.rss_conf 中设置 RSS hash fields / key；
- 配置多个 RX queue；
- 对每个 queue 调用 rte_eth_rx_queue_setup()；
- 启动 port；
- 每个 worker 独占一个 queue，持续执行 rte_eth_rx_burst()。

字段、默认值和可用 API 会随 DPDK 版本及 PMD 变化。先检查设备能力和本机头文件，不要照抄其他网卡的 RSS flags。


### DPDK 21.11 LTS 实例：创建端口级 RSS

下面以四个 RX 队列、一个 TX 队列为例（队列编号从 0 开始）。调用之前应完成 EAL 初始化，并创建 NUMA 本地、容量足够的 mbuf pool。下面是可集成到第 10 章收包程序中的初始化函数，不是完整的独立应用；应由调用者处理初始化失败时的端口关闭和资源释放。

~~~c
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_memory.h>

int init_port_rss(uint16_t port_id, struct rte_mempool *pool)
{
    struct rte_eth_dev_info info = {0};
    struct rte_eth_conf conf = {0};
    uint16_t nb_rxd = 1024, nb_txd = 1024;
    const uint16_t n_rxq = 4, n_txq = 1;
    const uint64_t requested = RTE_ETH_RSS_IP |
                               RTE_ETH_RSS_TCP |
                               RTE_ETH_RSS_UDP;
    int ret, socket;

    ret = rte_eth_dev_info_get(port_id, &info);
    if (ret < 0)
        return ret;
    if (info.max_rx_queues < n_rxq || info.max_tx_queues < n_txq)
        return -ENOTSUP;

    conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
    conf.rx_adv_conf.rss_conf.rss_hf =
        requested & info.flow_type_rss_offloads;
    if (conf.rx_adv_conf.rss_conf.rss_hf == 0)
        return -ENOTSUP;
    /* NULL：请求驱动选择默认密钥。 */
    conf.rx_adv_conf.rss_conf.rss_key = NULL;

    ret = rte_eth_dev_configure(port_id, n_rxq, n_txq, &conf);
    if (ret < 0)
        return ret;

    ret = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &nb_rxd, &nb_txd);
    if (ret < 0)
        return ret;

    socket = rte_eth_dev_socket_id(port_id);
    if (socket < 0)
        socket = SOCKET_ID_ANY;

    for (uint16_t q = 0; q < n_rxq; ++q) {
        struct rte_eth_rxconf rxconf = info.default_rxconf;
        rxconf.offloads = conf.rxmode.offloads;
        ret = rte_eth_rx_queue_setup(port_id, q, nb_rxd,
                                     socket, &rxconf, pool);
        if (ret < 0)
            return ret;
    }

    struct rte_eth_txconf txconf = info.default_txconf;
    txconf.offloads = conf.txmode.offloads;
    ret = rte_eth_tx_queue_setup(port_id, 0, nb_txd, socket, &txconf);
    if (ret < 0)
        return ret;

    return rte_eth_dev_start(port_id);
}
~~~

初始化顺序：能力查询 → 配置 RSS 和队列数量 → 调整 descriptor 数量 → 创建 RX/TX 队列 → 启动端口 → 由 worker 轮询队列。示例采用能力交集而非强制开启所有协议的 RSS：如果应用要求 IPv4/TCP 五元组分流，还必须明确检查 `RTE_ETH_RSS_NONFRAG_IPV4_TCP` 是否保留，而不是仅检查交集非零。

RSS（Receive Side Scaling，接收侧扩展）的典型硬件路径是：报文头字段 → RSS hash（常见 Toeplitz）→ RETA（Redirection Table，重定向表）→ RX queue → 绑定的 worker。不能用简单的 hash % queue 数代替对真实 RETA 的检查。端口启动后可用 `rte_eth_dev_rss_hash_conf_get()` 查询 RSS 配置、用 `rte_eth_dev_rss_reta_query()` 查询 RETA（按设备的 reta_size 分配表并设置查询 mask）。如需重新映射，则在 PMD 支持时调用 `rte_eth_dev_rss_reta_update()`，且要考虑既有流迁移。mbuf 的 `hash.rss` 只有在 `ol_flags` 包含 `RTE_MBUF_F_RX_RSS_HASH` 时才可作为有效 RSS 元数据读取。

普通端口级 RSS 不是唯一配置方式：DPDK 21.11 还支持在 `rte_flow_create()` 中使用 `RTE_FLOW_ACTION_TYPE_RSS`，仅对命中规则的流量进行多队列哈希分流。与单队列 `QUEUE` 动作的区别、两者的创建和删除示例见[第 43 章](43-rss-flow-director-offloads.md)。

**验证方法**：确认配置的 4 个队列均有 worker 轮询；先重复输入同一五元组的普通 TCP 报文，检查队列亲和；再输入多组不同源 IP/端口的普通流，读取每队列的收包计数并计算偏斜程度。不要求四队列严格等分，单一大流也不能证明扩展性。只有一个 TX 队列时，不应由多个 worker 无锁并发发送，除非 PMD 支持并启用了相应能力或由应用串行化；本例仅演示 RX 配置。

版本参考：[DPDK 21.11 Ethdev API](https://doc.dpdk.org/api-21.11/rte__ethdev_8h.html)。代码已按 21.11 API 编写，尚未在该版本 SDK 或真实网卡上编译、运行。

## 18.4 当前 TrafficGuard 的边界

当前适配器取网卡支持的 RSS 类型与 IP、TCP、UDP 请求集合的交集。多队列无可用交集时拒绝启动，实验室预分流设备可显式指定 --fixed-queues。

## 18.5 推荐演进步骤

1. **能力探测**：启动时输出 port、PMD、最大队列数、RSS capability、NUMA node。
2. **静态队列映射**：配置 2 个 RX queue，绑定 2 个 worker；先用固定映射。
3. **Worker-local state**：每个 worker 使用独立 flow/IP/fingerprint 状态，避免逐包共享锁。
4. **聚合器**：低频汇总 worker counters，导出值拷贝 snapshot。
5. **流亲和验证**：相同五元组重复发送，确认不会在 worker 间来回迁移。
6. **负载均衡验证**：使用多源、多目的流，记录每队列 packet count 和偏斜程度。
7. **过载与退出**：验证队列满、worker 异常、信号退出和资源回收。

## 18.6 验收指标

- 每个 RX queue 的 packet/byte/error/missed 计数；
- 每个 worker 的 CPU 利用率与处理量；
- RSS hash distribution 和 queue skew；
- 同一流的 worker affinity；
- mbuf pool 可用量；
- 吞吐、丢包率、P50/P99 延迟；
- 单队列与多队列在相同硬件、流量模型和运行时长下的对比。

不要只用单一大流证明 RSS 扩展性：单流通常只命中一个 RSS bucket/queue。应使用足够多的不同五元组生成多流负载。

## 练习

1. 解释为什么开启 RSS 不代表应用已经多核处理。
2. 设计 4 个 RX queue 与 4 个 worker 的队列映射表。
3. 设计验证 RSS flow affinity 的测试流量。
4. 为当前 TrafficGuard 列出启用多队列前必须修改的模块。

## 工程深入与验证

假设四个 RETA 项映射为 0、1、0、1，且哈希均匀，则两队列预期各承担约一半流量；但流大小不均匀时，均匀哈希不代表均匀 PPS。用最大队列 PPS 除以平均队列 PPS 衡量偏斜（均值为零时不计算）。修改 RETA 可能迁移既有流，需同步处理状态迁移或在维护窗口重建状态。实验记录实际 RETA、hash flags、每队列计数和流亲和性。

验证状态：教学实验尚未执行，性能差异需实测。
