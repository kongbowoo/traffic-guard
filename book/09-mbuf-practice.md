# 第 9 章：实战操作 mempool 与 mbuf

本章目标：创建 mbuf pool，申请 mbuf，写入一段模拟报文，再释放对象。实验不需要真实网卡。

## 9.1 对象生命周期

![图 9-1 对象池与所有权循环](figures/ch09/fig-09-01.zh-CN.svg)

*图 9-1 对象池与所有权循环（教学示意）*

## 9.2 示例代码

完整示例：[examples/02-mbuf-pool.c](examples/02-mbuf-pool.c)。

核心步骤：

1. 初始化 EAL；
2. 创建 packet mbuf pool；
3. 分配 mbuf；
4. 检查 tailroom；
5. 通过 append API 预留数据空间；
6. 写入测试数据并读取；
7. 释放 mbuf；
8. 释放 mempool 并清理 EAL。

## 9.3 关键 API

| API | 用途 |
|---|---|
| rte_pktmbuf_pool_create | 创建 packet mbuf 对象池 |
| rte_pktmbuf_alloc | 从 pool 分配一个 mbuf |
| rte_pktmbuf_append | 在尾部增加数据长度并返回写入地址 |
| rte_pktmbuf_mtod | 获取当前 segment 数据地址 |
| rte_pktmbuf_free | 释放 mbuf（包含其 segment 链） |
| rte_mempool_free | 释放对象池 |

## 9.4 重要边界

- pool 创建成功不代表后续分配永远成功，必须检查 NULL。
- append 返回 NULL 表示当前 segment 空间不足。
- 修改 mbuf 数据时，必须同步维护长度元数据；优先使用 DPDK 提供的 mbuf 操作 API。
- 多段 packet 的长度与当前 segment 的 data_len 不同。
- mbuf 释放后不得再访问它或其数据指针。

## 9.5 编译与运行

~~~bash
mkdir -p build
cc -O2 -Wall -Wextra -Werror book/examples/02-mbuf-pool.c \
  $(pkg-config --cflags --libs libdpdk) \
  -o build/mbuf-pool

sudo ./build/mbuf-pool -l 0 -n 4
~~~

验收：程序打印写入的数据与长度，正常释放对象和 pool，不需要网卡设备。

## 练习

1. 将测试数据改为自定义字符串，并正确设置长度。
2. 将 pool 对象数量调小，观察分配失败处理。
3. 解释为什么必须先 free mbuf，再 free mempool。

## 工程深入与验证

对象池耗尽不一定意味着泄漏：缓存、RX 描述符和在途对象都可能持有对象。关闭时先停止生产者并回收所有引用，再释放池。实验中禁用 per-lcore cache，分配直至 NULL，记录成功次数，再逐个释放并验证可用量恢复。append 操作针对最后一段，失败不应改变长度。

验证状态：实验方案待执行；未进行真实 DPDK 环境验证。
