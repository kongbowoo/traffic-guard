# 第 8 章：编写第一个 DPDK 程序

本章目标：从一个最小 EAL 程序开始，理解 DPDK 应用的启动、参数分界和退出过程。

## 8.1 程序执行顺序

~~~mermaid
flowchart TD
  A["main(argc, argv)"] --> B["rte_eal_init()"]
  B --> C{"初始化成功？"}
  C -- 否 --> X["输出错误并退出"]
  C -- 是 --> D["应用初始化"]
  D --> E["数据面任务"]
  E --> F["释放应用资源"]
  F --> G["rte_eal_cleanup()"]
~~~

EAL 初始化应在使用 DPDK 的 lcore、内存、设备 API 之前完成。EAL 返回值表示它消费了多少命令行参数；如果应用还需要自行解析参数，必须正确处理 EAL 已消费的参数和 -- 分隔符。具体参数处理方式请遵循当前 DPDK 版本文档。

## 8.2 最小程序

代码位于 [examples/01-eal-hello.c](examples/01-eal-hello.c)。

~~~c
#include <stdio.h>
#include <rte_eal.h>
#include <rte_lcore.h>

int main(int argc, char **argv)
{
    int ret = rte_eal_init(argc, argv);
    if (ret < 0) {
        rte_exit(EXIT_FAILURE, "EAL initialization failed\\n");
    }

    printf("EAL initialized; main lcore=%u, enabled lcores=%u\\n",
           rte_get_main_lcore(), rte_lcore_count());

    ret = rte_eal_cleanup();
    if (ret != 0) {
        fprintf(stderr, "EAL cleanup returned %d\\n", ret);
        return 1;
    }
    return 0;
}
~~~

这是一个独立教学程序，不依赖 Traffic Analyzer 的内部模块。它只验证 EAL 初始化与清理，不验证网卡或 PMD。

## 8.3 编译

~~~bash
cc -O2 -Wall -Wextra examples/01-eal-hello.c \\
  $(pkg-config --cflags --libs libdpdk) \\
  -o build/eal-hello
~~~

使用安装环境所提供的 pkg-config 元数据。某些发行版的 DPDK 链接参数和构建方式可能不同。

## 8.4 运行与验收

~~~bash
sudo ./build/eal-hello -l 0 -n 4
~~~

验收标准：

- 程序能正常启动并打印主 lcore 与启用 lcore 数量；
- EAL 初始化失败时能输出错误并退出；
- 程序正常退出；
- 不要求绑定网卡，也不代表已完成网卡收发测试。

## 8.5 常见问题

| 现象 | 排查方向 |
|---|---|
| 找不到 libdpdk | 检查开发包与 pkg-config 路径 |
| EAL 无法初始化内存 | 检查 Hugepages、权限和内存参数 |
| lcore 参数错误 | 核对 CPU 编号与 EAL 参数格式 |
| 设备不可见 | 检查 PMD、驱动、设备权限和平台支持 |

## 练习

1. 修改程序，打印每个启用 lcore 的 ID（参考当前版本 lcore 遍历 API）。
2. 分别使用不同 lcore 参数启动，比较输出。
3. 解释 EAL 初始化成功与 Ethdev 端口启动成功之间的区别。
