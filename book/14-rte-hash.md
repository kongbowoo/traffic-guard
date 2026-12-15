# 第 14 章：使用 rte_hash 管理流状态

本章目标：使用 DPDK Hash Library 建立 key-value 索引，理解 key、数据指针、容量和并发限制。

## 14.1 在流量分析中的位置

流分析通常需要将五元组映射到流状态。Hash 提供快速查找入口，但它不是完整的 flow table：超时、生命周期、统计合并、碰撞策略和内存回收仍由应用负责。

![图 14-1 哈希索引与对象生命周期](figures/ch14/fig-14-01.zh-CN.svg)

*图 14-1 哈希索引与对象生命周期（教学示意）*

## 14.2 示例

见 [examples/05-hash-basic.c](examples/05-hash-basic.c)。示例使用整数 key 和静态 value，仅演示创建、插入、查找和删除，不代表生产级五元组表。

## 14.3 关键 API

| API | 用途 |
|---|---|
| rte_hash_create | 创建 hash table |
| rte_hash_add_key_data | 添加 key 与关联数据指针 |
| rte_hash_lookup_data | 查找 key 并取回数据指针 |
| rte_hash_del_key | 删除 key |
| rte_hash_free | 释放 hash table |

Hash key 必须有稳定、确定的字节布局。五元组 key 应显式处理字节序、padding 和方向归一化；不要直接对含未初始化 padding 的 C struct 做 hash。

## 14.4 并发与生命周期

- 默认不要假定 rte_hash 可被任意并发读写。
- 多线程访问时，按目标 DPDK 版本文档配置 multi-writer/read-write concurrency 支持，或采用分片/worker-local hash。
- value 指针指向的对象由应用管理；删除 key 不会自动释放应用对象。
- 对象回收必须确保没有其他线程仍持有该指针。

## 14.5 编译与运行

~~~bash
mkdir -p build
cc -O2 -Wall -Wextra -Werror book/examples/05-hash-basic.c \
  $(pkg-config --cflags --libs libdpdk) \
  -o build/hash-basic
sudo ./build/hash-basic -l 0 -n 4
~~~

## 练习

1. 修改示例，插入多个 key 并验证查找结果。
2. 删除 key 后再次查找，确认不存在。
3. 设计五元组 key，说明如何处理 padding、字节序和双向流。

## 工程深入与验证

五元组 IPv4 key 可明确编码为 13 字节：源/目的 IPv4 各 4 字节、源/目的端口各 2 字节、协议 1 字节。使用网络字节序或统一序列化约定；双向归一化必须同时交换地址和端口。哈希签名相同不代表 key 相同。插入失败时回收新分配对象，删除时先解除索引，再按读者生命周期回收。实验：插入相同 key 两次，验证更新语义；填满表后验证失败路径及对象数量。

验证状态：教学实验尚未执行，性能差异需实测。
