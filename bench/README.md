# 性能测试与模块扩展

按[安装说明](../web/README.md)完成 Release 构建后，从仓库根目录运行。

```sh
./build/bench_parser
./build/bench_window
env -u TG_DATABASE_URL python3 bench/report.py
```

所有结果均为逐行 JSON。请记录提交、编译器、CPU、频率策略、内存、磁盘和数据库版本。同机重复至少五轮再决定回归阈值。共享 CI 的耗时只作为参考，正确性检查失败会使任务失败。

| 程序 | 样本 | 可解释范围 |
|---|---|---|
| bench_parser | 64、512、1514 字节的内存缓冲区各 100 万次 | IPv4/TCP 解析耗时，不含收发、流表或多核竞争 |
| bench_window | 1、4、16 条规则各 50 万个窗口 | 校验匹配结果和容量限制，统计每个窗口的 C 调用耗时 |
| report.py | 默认 604800 个秒级样本，每批 120 条 | 写入总耗时、预热一次后 20 次查询的 P50 和 P95，含结果解码，不含浏览器和 HTTP |

TimescaleDB 使用全新空库，预先启用扩展。设置 TG_DATABASE_URL 与 TG_TEST_DB=isolated 后运行 report.py。脚本会建表并写入数据。每次使用独立的测试库，禁止将集成测试指向真实业务库。TG_BENCH_ROWS 可以指定样本数。两后端使用同一组计数，程序逐项核对查询返回的包数总和。

## 增加检测模块

1. 在 include/security 和 src/security 定义配置及 ta_evaluate 回调。以只读 ta_window 为输入，不跨窗口持有报文指针。
2. 通过 ta_register 注册唯一 ID。当前 ta_engine 最多 16 项，配置对象生命周期必须覆盖所有调用，单写者持有引擎。回调失败时丢弃本轮结果。
3. 参考 threshold.c 的 tg_compile、tg_match 和 tg_release，先构建完整候选策略，再替换活跃版本。新增指标时同步更新 web/policy.py、页面选项和测试，保持字段顺序及单位一致。
4. 增加无流量、阈值边界、非法窗口、过载、重复注册与故障回退用例。比较固定输入下的模块耗时。

当前控制台接入总包速率、带宽、TCP 和 UDP 包速率。SYN、DNS、TLS 等独立模块的状态见[检测引擎说明](../docs/security-engine.md)。

## 首轮结果

[GitHub Actions 运行记录](https://github.com/kongbowoo/traffic-guard/actions/runs/50996406869)使用 604,800 条均匀的秒级样本。两组在不同的共享运行器中执行。表中数值为查询 P95，单位为毫秒。

| 范围 | SQLite 原始记录 | TimescaleDB | TimescaleDB 来源粒度 |
|---|---:|---:|---|
| 15 分钟 | 0.68 | 2.25 | 1 秒 |
| 1 小时 | 1.99 | 2.09 | 10 秒 |
| 24 小时 | 46.99 | 2.36 | 1 分钟 |
| 7 天 | 334.38 | 2.45 | 5 分钟 |

SQLite 用 1.11 秒写入原始数据，TimescaleDB 用 43.55 秒写入原始记录并同步维护五级汇总。结果反映两套存储实现的读写取舍，无法单独归因于数据库引擎。生产验收还需测量并发读写、真实规则命中率、日志增长、端到端延迟和恢复期间积压。
