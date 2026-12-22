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
| [08-numa-allocation.c](08-numa-allocation.c) | 在当前 lcore socket 分配内存 | 否 |
| [09-token-bucket.c](09-token-bucket.c) | 确定性 Token Bucket SYN 限速示例 | 否 |

## 编译

在仓库根目录执行。示例 01～06 和 08 是 DPDK 程序，要求已安装 DPDK 开发包；示例 07 和 09 可独立编译：

~~~bash
mkdir -p build-book
DPDK_CFLAGS="$(pkg-config --cflags libdpdk)"
DPDK_LIBS="$(pkg-config --libs libdpdk)"
cc -O2 -Wall -Wextra book/examples/01-eal-hello.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/eal-hello
cc -O2 -Wall -Wextra book/examples/02-mbuf-pool.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/mbuf-pool
cc -O2 -Wall -Wextra book/examples/03-rx-only.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/rx-only
cc -O2 -Wall -Wextra book/examples/04-ring-basic.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/ring-basic
cc -O2 -Wall -Wextra book/examples/05-hash-basic.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/hash-basic
cc -O2 -Wall -Wextra book/examples/06-timer-basic.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/timer-basic
cc -std=c11 -O2 -Wall -Wextra book/examples/07-cacheline-counters.c -o build-book/cacheline-counters
cc -O2 -Wall -Wextra book/examples/08-numa-allocation.c $DPDK_CFLAGS $DPDK_LIBS -o build-book/numa-allocation
cc -std=c11 -O2 -Wall -Wextra -Iinclude book/examples/09-token-bucket.c src/core/token_bucket.c -o build-book/token-bucket
~~~

Token Bucket 示例不依赖 DPDK，可单独编译。项目 CMake 构建也会编译该模块并运行其单元测试。

## 运行

不需要网卡的示例：

~~~bash
sudo ./build-book/eal-hello -l 0 -n 4
sudo ./build-book/mbuf-pool -l 0 -n 4
sudo ./build-book/ring-basic -l 0 -n 4
sudo ./build-book/hash-basic -l 0 -n 4
sudo ./build-book/timer-basic -l 0 -n 4
./build-book/cacheline-counters
sudo ./build-book/numa-allocation -l 0 -n 4
./build-book/token-bucket
~~~

第三个示例默认使用 DPDK port 0 和 RX queue 0：

~~~bash
sudo ./build-book/rx-only -l 2 -n 4
~~~

运行前必须确认 port 0 是专用测试网卡，并已按目标 PMD 要求准备好设备、权限、IOMMU 和 Hugepages。**不得绑定远程 ECS 唯一管理网卡**。DPDK RX 示例仍需在目标硬件单独编译和收包验收。

## Token Bucket 示例预期

同一时刻输入 10 个模拟 SYN，桶容量为 5，初始允许 5 个、限速 5 个；经过 1 秒后按 2 token/s 补充，剩余 token 数应为 2。该程序演示算法行为，不发送真实网络报文。
