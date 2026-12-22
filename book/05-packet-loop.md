# 第 5 章：Burst 收包与报文生命周期

## 5.1 为什么使用 Burst API

逐包调用有固定开销。Burst API 一次从 RX queue 取回多个 mbuf，再在用户态循环处理。批量大小影响吞吐、缓存局部性和排队时延，不存在适用于所有负载的固定最佳值。

## 5.2 教学收包循环

以下代码省略初始化和错误处理，用于说明基本所有权关系：

~~~c
#define BURST_SIZE 32
struct rte_mbuf *pkts[BURST_SIZE];

while (running) {
    uint16_t n = rte_eth_rx_burst(port_id, queue_id,
                                  pkts, BURST_SIZE);
    for (uint16_t i = 0; i < n; i++) {
        struct rte_mbuf *m = pkts[i];
        /* Parse/process while this worker owns the mbuf. */
        rte_pktmbuf_free(m);
    }
}
~~~

n 为 0 表示本轮没有收到报文。忙轮询可降低等待时延，但会持续占用 CPU；可根据吞吐、时延和功耗目标选择轮询策略。

## 5.3 RX 与 TX 所有权

RX burst 返回的 mbuf 由应用接管，处理后必须释放或转交给另一个明确所有者。

TX burst 的语义不同：成功发送的 mbuf 所有权交给 PMD/驱动；未成功发送的剩余 mbuf 仍由应用负责重试或释放。

~~~c
uint16_t sent = rte_eth_tx_burst(port_id, queue_id,
                                 pkts, nb_pkts);
for (uint16_t i = sent; i < nb_pkts; i++) {
    /* Not accepted by TX: the application still owns these mbufs. */
    rte_pktmbuf_free(pkts[i]);
}
~~~

真实发送路径还需考虑重试策略、TX queue 使用约束和关闭阶段清理。

## 5.4 报文解析边界

访问报文头之前必须验证 buffer/segment 范围、IPv4 IHL 和 total length、TCP data offset、UDP length、IPv4 分片状态，以及链式 mbuf 的跨段读取需求。不能只相信报文内长度字段。

## 5.5 性能实验

建议对 16、32、64 等 burst size 做可重复测试（先确认设备/API 支持范围），记录：

- RX packets/s、Mpps；
- RX missed、RX errors；
- 应用实际处理包数；
- CPU 利用率；
- 平均和尾部处理延迟；
- mbuf pool 可用量。

不要只看峰值吞吐。对 DDoS 检测而言，丢包率、检测延迟和资源稳定性同样重要。

## 本章练习

1. 让每个 RX mbuf 恰好释放一次。
2. TX burst 返回值小于输入数量时，剩余 mbuf 由谁负责？
3. 在项目中定位 dpdk_rx_burst() 和 dpdk_pkt_free()。
4. 设计不同 burst size 的性能记录表。

## 工程深入与验证

![图 5-1 TX 部分接受与所有权](figures/ch05/fig-05-01.zh-CN.svg)

*图 5-1 TX 部分接受与所有权（教学示意）*

假设 RX 返回四个对象，TX burst 返回 2，则前两个对象已交给 PMD，后两个仍由应用持有。接受发送不等于已在物理链路发送成功。重试必须有界，否则拥塞可能阻塞整个 worker；释放未接受对象时应增加独立的应用丢弃计数。

实验：使用模拟 TX 函数分别返回 0、2、4，记录每个对象的所有权和释放次数。验收条件为所有对象恰好转移或释放一次，不能重复释放。比较立即释放和有限重试的延迟及丢包语义。

验证状态：本节实验为待执行的教学方案，未声称完成真实网卡测试。
