# 第 43 章：RSS、Flow Director 与网卡硬件卸载

硬件卸载可减少 CPU 逐包处理，但能力高度依赖 NIC、PMD、固件、驱动和 DPDK 版本。必须先探测能力，再选择硬件路径，并保留可验证的软件回退。

## 43.1 数据路径

![图 43-1 硬件能力探测与软件回退](figures/ch43/fig-43-01.zh-CN.svg)

*图 43-1 硬件能力探测与软件回退（教学示意）*

## 43.2 RSS

RSS 对选定报文头字段计算 hash，并通过 indirection table 将流映射到 RX queue。检查支持的 hash 类型、key 长度、reta 大小、对称 RSS 能力和设备队列上限。RSS 主要实现分流，不等于完整应用层分类；相同流通常保持队列亲和。

## 43.3 Flow Director 与 rte_flow

Flow Director 是部分网卡提供的流量分类/队列导向能力；rte_flow 是 DPDK 的通用流规则接口抽象。具体 pattern、action、优先级、计数器、RSS queue action、drop action 和硬件 offload 支持均需查询目标设备能力。不能因为 API 存在就假设规则一定在硬件执行。

规则创建应检查返回值；必要时通过受支持的 COUNT 动作查询规则计数，并用受控输入、抓包和队列计数验证命中。不能用某个 mbuf 标志单独证明规则完整硬件卸载，也没有跨 PMD 通用的 Flow Director 硬件表查询方式。硬件规则表容量有限，需要容量限制、规则生命周期和失败回退策略。

### 三种分流方式对比（DPDK 21.11 LTS）

| 维度 | 端口级 RSS | Flow Director 风格规则 | Flow RSS |
|---|---|---|---|
| 创建接口 | `rte_eth_dev_configure()` | `rte_flow_create()` | `rte_flow_create()` |
| 分流依据 | 报文字段的哈希值 | pattern 匹配 | pattern 匹配后再计算哈希 |
| 动作 | RSS 配置与 RETA 映射 | `RTE_FLOW_ACTION_TYPE_QUEUE` | `RTE_FLOW_ACTION_TYPE_RSS` |
| 目标 | 多个 RX 队列 | 一个指定 RX 队列 | 指定的多个 RX 队列 |
| 典型用途 | 通用多核负载分散 | 特定业务定向、分类处理 | 特定业务独立多核分流 |
| 规则生命周期 | 端口配置、RSS key / RETA 更新 | validate → create → destroy | validate → create → destroy |

RSS 是哈希分流机制；Flow Director 是部分 NIC（如部分 Intel 网卡）的硬件流量分类能力；`rte_flow` 则是 DPDK 的通用规则 API，三者并不是同一层次的概念。QUEUE 动作体现了 Flow Director 风格的队列定向，但不能由此断定 PMD 使用的是 Intel 专用 Flow Director 表，也可能使用其他硬件分类机制。第 18 章的[端口级 RSS 代码](18-rss-multi-queue-design.md)给出了四队列初始化过程。本节继续使用已配置、启动且包含 Queue 0～3 的端口，分别演示两种流规则。

### 实例一：Flow Director 风格的 QUEUE 规则

目标：匹配 Ethernet / IPv4 / TCP 目的端口 443，送到 Queue 3；源 IP、目的 IP 和源端口不作限制。该规则仅识别端口，不保证报文真实承载 HTTPS 或 TLS。

~~~c
#include <stdint.h>
#include <stdio.h>
#include <rte_ethdev.h>
#include <rte_flow.h>
#include <rte_byteorder.h>

struct rte_flow *create_tcp443_queue(uint16_t port_id)
{
    struct rte_flow_attr attr = { .ingress = 1 };
    struct rte_flow_error error = {0};
    struct rte_flow_item_tcp spec = {0}, mask = {0};

    spec.hdr.dst_port = rte_cpu_to_be_16(443);
    mask.hdr.dst_port = rte_cpu_to_be_16(0xffff);

    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4 },
        { .type = RTE_FLOW_ITEM_TYPE_TCP,
          .spec = &spec, .mask = &mask },
        { .type = RTE_FLOW_ITEM_TYPE_END }
    };

    struct rte_flow_action_queue queue = { .index = 3 };
    struct rte_flow_action actions[] = {
        { .type = RTE_FLOW_ACTION_TYPE_QUEUE, .conf = &queue },
        { .type = RTE_FLOW_ACTION_TYPE_END }
    };

    if (rte_flow_validate(port_id, &attr, pattern, actions, &error) < 0) {
        fprintf(stderr, "QUEUE validate: %s\n",
                error.message ? error.message : "unknown");
        return NULL;
    }

    struct rte_flow *flow =
        rte_flow_create(port_id, &attr, pattern, actions, &error);
    if (flow == NULL)
        fprintf(stderr, "QUEUE create: %s\n",
                error.message ? error.message : "unknown");
    return flow;
}
~~~

`attr.ingress = 1` 选择入方向；TCP spec 和 mask 只匹配目的端口，且按网络字节序填写。pattern 和 actions 必须以各自的 END 项结束。mask 为全 1 的位必须与 spec 一致，为 0 的位不参与匹配。目标 Queue 3 必须已经存在，且有 worker 轮询。

### 实例二：使用 rte_flow_create 创建多队列 RSS

目标：匹配 Ethernet / IPv4 / TCP 报文，依据 IPv4 TCP 哈希类型进行分流，候选队列为 0、1、2、3。不同于端口级 RSS，本规则只作用于匹配的流量；不同于 QUEUE 动作，它不会把匹配流量全部固定导向一个队列。

~~~c
#include <stdint.h>
#include <stdio.h>
#include <rte_ethdev.h>
#include <rte_flow.h>

struct rte_flow *create_tcp_rss(uint16_t port_id)
{
    struct rte_eth_dev_info info = {0};
    const uint64_t type = RTE_ETH_RSS_NONFRAG_IPV4_TCP;
    if (rte_eth_dev_info_get(port_id, &info) < 0 ||
        !(info.flow_type_rss_offloads & type)) {
        fprintf(stderr, "IPv4/TCP RSS type not supported\n");
        return NULL;
    }

    struct rte_flow_attr attr = { .ingress = 1 };
    struct rte_flow_error error = {0};
    struct rte_flow_item pattern[] = {
        { .type = RTE_FLOW_ITEM_TYPE_ETH },
        { .type = RTE_FLOW_ITEM_TYPE_IPV4 },
        { .type = RTE_FLOW_ITEM_TYPE_TCP },
        { .type = RTE_FLOW_ITEM_TYPE_END }
    };

    uint16_t queues[] = {0, 1, 2, 3};
    struct rte_flow_action_rss rss = {
        .func = RTE_ETH_HASH_FUNCTION_DEFAULT,
        .level = 0,
        .types = type,
        .key_len = 0,
        .key = NULL,
        .queue_num = sizeof(queues) / sizeof(queues[0]),
        .queue = queues
    };
    struct rte_flow_action actions[] = {
        { .type = RTE_FLOW_ACTION_TYPE_RSS, .conf = &rss },
        { .type = RTE_FLOW_ACTION_TYPE_END }
    };

    if (rte_flow_validate(port_id, &attr, pattern, actions, &error) < 0) {
        fprintf(stderr, "RSS validate: %s\n",
                error.message ? error.message : "unknown");
        return NULL;
    }

    struct rte_flow *flow =
        rte_flow_create(port_id, &attr, pattern, actions, &error);
    if (flow == NULL)
        fprintf(stderr, "RSS create: %s\n",
                error.message ? error.message : "unknown");
    return flow;
}
~~~

| `rte_flow_action_rss` 字段 | 含义 |
|---|---|
| func | 哈希算法；DEFAULT 请求 PMD 的默认算法 |
| level | 封装层级；0 请求 PMD 默认行为，不必然等于最外层或最内层 |
| types | 哈希报文类型；本例明确请求非分片 IPv4/TCP |
| key / key_len | 自定义哈希密钥和长度；本例不显式提供，能否接受由 PMD 验证 |
| queue / queue_num | 参与分流的队列编号数组及其元素数 |

特别注意：Flow RSS 的 `types = 0` 与端口级 RSS 的语义不同，它请求 PMD 尽力选择合适的设置，而不是禁用 RSS。不同 PMD 对 key、hash type、队列数和队列组合的要求可能不同，例如需要提供特定长度的 key 或连续编号的队列。不能仅凭 ethdev 的 RSS capability 推断整个 pattern/action 组合可用。

### 规则删除与组合使用

控制面应保存成功创建的 flow 句柄，在端口释放前调用：

~~~c
int destroy_rx_rule(uint16_t port_id, struct rte_flow **flow)
{
    struct rte_flow_error error = {0};

    if (flow == NULL || *flow == NULL)
        return 0;

    int ret = rte_flow_destroy(port_id, *flow, &error);
    if (ret < 0) {
        fprintf(stderr, "Flow destroy: %s\n",
                error.message ? error.message : "unknown");
        return ret;
    }
    *flow = NULL;
    return 0;
}
~~~

两个示例应优先分别运行，先销毁旧规则再创建下一条。因为 TCP 443 是 IPv4/TCP 的子集，两规则同时创建且同 group、同 priority 时存在重叠，处理顺序不确定。若 PMD 支持多个优先级，可让精确 QUEUE 规则的 priority 为 0、通用 RSS 规则为 1（数值小者优先）；创建顺序不能代替优先级。还要验证未匹配流量的实际默认行为，尤其勿假定启用 isolated mode 后仍有普通 RSS 回退。

若目标是 Queue 3 专门处理特定业务，Flow RSS 的候选队列还应排除 Queue 3（例如选择 Queue 0～1），并保证普通端口 RSS 的 RETA 不再将其他流量导向 Queue 3；能否实现取决于网卡。单独将目标流量定向到 Queue 3 并不自动实现队列独占。

## 43.4 Offload 与软件回退

常见卸载包括 checksum、VLAN strip/insert、TSO/LRO（具体适用性取决于设备和应用）、RSS、流分类。卸载会改变 mbuf metadata 或线上报文表现，解析器必须知道哪些字段由硬件处理。安全设备应谨慎启用可能改变报文边界/可见性的聚合功能。

## 43.5 实验

使用已独立准备的 DPDK 21.11 专用测试网卡，先按第 18 章创建 4 个 RX 队列，并为每个队列启用轮询。以下是验收计划，不是已取得的实验数据。

| 阶段 | 输入 | 预期（以实际设备支持为前提） |
|---|---|---|
| A：端口级 RSS | 多个不同五元组的 IPv4 TCP/UDP 流 | 按配置和 RETA 分散；同一流通常保持亲和 |
| B：QUEUE | 多组 IPv4 TCP dst=443 普通报文 | 均进入 Queue 3 |
| B：对照 | IPv4 TCP dst=80、UDP 等非匹配流 | 不命中该规则；实际走向取决于默认配置 |
| C：Flow RSS | 多组 IPv4 TCP 流 | 在规则指定队列集合内分散；重复同一流通常在同一队列 |
| D：删除 | 销毁规则后重复 B/C 的流量 | 不再受到已删除规则的约束；检查默认分流恢复情况 |

每阶段先清零应用层 per-queue packet counter 或记录差值；可在轮询 `rte_eth_rx_burst()` 时按 queue ID 累计，必要时配合 `rte_eth_stats_get()`、设备支持的 xstats、RSS 元数据和可选 COUNT 动作。对照流也可能因端口 RSS 落入 Queue 3，不能由此断定 QUEUE 规则误匹配。须逐流记录实际队列、检查重复与漏包、验证规则删除前后变化，并记录 PMD 的错误消息。若出现 ENOTSUP/EINVAL、队列非法、规则资源不足等错误，应优先检查能力和配置，不在生产口反复试错。

如使用上述 C 函数，复制到第 10 章的独立实验程序中，使用目标版本 SDK；例如将函数保存为 `rss_flow_rules.c` 后可分别编译为对象文件，供已有 EAL/端口初始化程序链接：

~~~bash
pkg-config --modversion libdpdk   # 确认使用 21.11.x
cc -std=gnu11 -O2 -Wall -Wextra $(pkg-config --cflags libdpdk) -c rss_flow_rules.c
~~~

此处为版本化 API 教学函数；未提供额外 main，未在 DPDK 21.11 SDK 上实际编译，也未在真实网卡上运行。不要将示例的队列导向效果视为 TrafficGuard 当前已实现的生产功能。

先查询 ethdev device info、RX/TX offload capabilities、RSS types、queue limits 和 rte_flow validate 结果；再逐项启用功能。对比硬件分类与软件分类的吞吐、CPU、丢包、规则容量、队列分布和失败回退。记录 NIC、firmware、PMD、DPDK 版本与配置。

## 版本参考

- [DPDK 21.11 Generic flow API](https://doc.dpdk.org/guides-21.11/prog_guide/rte_flow.html)：规则的 pattern、action、优先级及生命周期。
- [DPDK 21.11 rte_flow_action_rss](https://doc.dpdk.org/api-21.11/structrte__flow__action__rss.html)：RSS action 字段与语义。
- [DPDK 21.11 Ethdev API](https://doc.dpdk.org/api-21.11/rte__ethdev_8h.html)：端口、队列和 RSS 能力接口。

## 本章练习

1. RSS 与 Flow Director 的职责有什么不同？
2. rte_flow 创建成功是否必然表示硬件 offload 成功？
3. 如何验证流规则实际命中指定 RX queue？
4. VLAN strip/checksum offload 会如何影响 parser？
5. 硬件规则表耗尽时如何安全回退到软件分类？
6. 将 TCP 443 单队列规则改为在 Queue 0、1 上 RSS 分流，哪些结构体字段需要修改？为什么还必须调用 validate？
7. 两条相互重叠的 QUEUE 和 RSS 规则同时存在时，为什么不能依赖创建顺序？

## 第二轮深度审校补充

rte_flow_validate 成功表示规则通过设备/PMD 验证，不等同于规则已经创建或所有动作均由硬件执行。创建后需检查返回值、query/计数器能力和实际队列分布；对部分 offload 或 fallback 需按 API 返回语义处理。记录是否发生软件回退，不能把软件执行结果标成硬件卸载。

审校状态：已补充关键实现边界；尚未执行对应硬件/集群验证。
