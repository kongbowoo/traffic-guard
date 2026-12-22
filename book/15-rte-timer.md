# 第 15 章：使用 rte_timer 实现周期性维护

本章目标：理解 DPDK timer subsystem、timer_manage 调度模型和回调约束。

## 15.1 为什么数据面需要 Timer

流量分析通常需要定期刷新统计、清理过期 flow、输出快照和检测闲置状态。Timer 可将维护任务挂接到 lcore 的 timer 管理循环，但回调运行在调用 rte_timer_manage() 的上下文中，不应执行长时间阻塞操作。

![图 15-1 定时器到期与实际调度](figures/ch15/fig-15-01.zh-CN.svg)

*图 15-1 定时器到期与实际调度（教学示意）*

## 15.2 示例

见 [examples/06-timer-basic.c](examples/06-timer-basic.c)。示例注册一个单次 timer，主循环调用 rte_timer_manage()，回调只设置标志位；主循环观察到标志后退出。

## 15.3 关键概念

- rte_timer_subsystem_init() 初始化 timer 子系统。
- rte_timer_init() 初始化 timer 对象。
- rte_timer_reset() 设置到期周期、单次/周期模式、执行 lcore 和回调。
- rte_timer_manage() 检查并执行当前 lcore 上到期的 timer。
- rte_timer_subsystem_finalize() 在所有 timer 停止且不再使用后清理子系统。

## 15.4 回调设计原则

回调尽量短小、非阻塞，不执行磁盘 I/O、复杂日志、长时间锁等待或大规模表遍历。可在回调中设置原子标志或向队列投递轻量事件，再由主循环执行有预算限制的维护工作。

## 15.5 编译与运行

~~~bash
mkdir -p build
cc -O2 -Wall -Wextra -Werror book/examples/06-timer-basic.c \
  $(pkg-config --cflags --libs libdpdk) \
  -o build/timer-basic
sudo ./build/timer-basic -l 0 -n 4
~~~

## 练习

1. 将单次 timer 改为周期 timer，并统计触发次数。
2. 解释为什么不能在 timer callback 中执行阻塞 I/O。
3. 为 flow timeout 清理设计“回调置位、主循环分批清理”的方案。

## 工程深入与验证

定时器到期不意味着回调立即执行。若 manage 调用间隔为 100 微秒，理想无阻塞条件下额外等待约为 0～100 微秒；实际还受调度、其他回调和处理批次影响。使用同一时钟域记录计划到期和实际执行时刻，统计 P50/P99 延迟。回调仅置位，主循环每次最多清理固定数量的流；停止时确保回调不再引用已释放状态。

验证状态：教学实验尚未执行，性能差异需实测。
