# DPDK 入门示例代码

本目录提供独立教学示例，按学习顺序排列：

| 文件 | 内容 | 是否需要网卡 |
|---|---|---|
| [01-eal-hello.c](01-eal-hello.c) | 初始化与清理 EAL | 否 |
| [02-mbuf-pool.c](02-mbuf-pool.c) | 创建 pool、分配/释放 mbuf | 否 |
| [03-rx-only.c](03-rx-only.c) | 配置 port 并轮询 RX queue | 是 |
| [04-ring-basic.c](04-ring-basic.c) | Ring FIFO 入队与出队 | 否 |
| [05-hash-basic.c](05-hash-basic.c) | Hash key/value 插入、查找和删除 | 否 |
| [06-timer-basic.c](06-timer-basic.c) | 单次 timer 与 timer_manage | 否 |
| [07-cacheline-counters.c](07-cacheline-counters.c) | worker-local 对齐计数器布局 | 否 |
| [08-numa-allocation.c](08-numa-allocation.c) | 在当前 lcore socket 分配内存 | 否 |\n| [09-token-bucket.c](09-token-bucket.c) | 确定性 Token Bucket SYN 限速示例 | 否 |

## 编译

在仓库根目录执行：

~~~bash
mkdir -p build-book
cc -O2 -Wall -Wextra book/examples/01-eal-hello.c \
  $(pkg-config --cflags --libs libdpdk) -o build-book/eal-hello
cc -O2 -Wall -Wextra book/examples/02-mbuf-pool.c \
  $(pkg-config --cflags --libs libdpdk) -o build-book/mbuf-pool
cc -O2 -Wall -Wextra book/examples/03-rx-only.c \
  $(pkg-config --cflags --libs libdpdk) -o build-book/rx-only
~~~

编译参数来自当前系统安装的 DPDK pkg-config 元数据。若目标发行版推荐 Meson/Ninja 或其他构建方式，应遵循该版本官方指南。

## 运行

除 RX 示例外，其余示例均不需要绑定网卡：

~~~bash
sudo ./build-book/eal-hello -l 0 -n 4
sudo ./build-book/mbuf-pool -l 0 -n 4
sudo ./build-book/ring-basic -l 0 -n 4
sudo ./build-book/hash-basic -l 0 -n 4
sudo ./build-book/timer-basic -l 0 -n 4
./build-book/cacheline-counters
sudo ./build-book/numa-allocation -l 0 -n 4
~~~

第三个示例默认使用 DPDK port 0 和 RX queue 0：

~~~bash
sudo ./build-book/rx-only -l 2 -n 4
~~~

运行前必须确认 port 0 是专用测试网卡，并已按目标 PMD 要求准备好设备、权限、IOMMU 和 Hugepages。**不得绑定远程 ECS 唯一管理网卡**。本示例尚未在本次文档提交中进行目标硬件编译或收包验收；请将编译结果和硬件测试结果分别记录。
