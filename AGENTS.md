# TrafficGuard 开发约定

## 防御范围（长期约束）

- 仅针对网络层（L3）及以上协议与业务资源耗尽攻击；不研发、注册或展示 ARP 及其他二层专项攻击防御（如 MAC Flood、VLAN 攻击）。
- 保留 Ethernet/EtherType、VLAN/QinQ 解析、非 IP 流量统计及 AF_PACKET/DPDK 二层透明转发等基础能力，避免影响正常邻居发现和业务连通性；这些能力不属于专项攻击防御。IPv6/ICMPv6 属于网络层，继续按计划研发。

## TDD（适用于全部后续开发）

- 新增或变更 C/C++ 功能、修复缺陷、重构时，采用 GoogleTest：先编写测试，观察因预期行为尚未实现而失败（Red），再最小实现并观察通过（Green），最后在全量测试通过的基础上重构（Refactor）。
- 新增 C/C++ 单元测试放在 `tests/gtest/`，使用 `TEST`、`TEST_F` 或参数化测试，真实 C 生产代码仍保持 C11；仅测试目标使用 C++17。C 头文件按需使用 `extern "C"`。增加测试源文件必须注册到 `tg_gtest` 目标。
- 不得以编译错误、缺少依赖、错误配置或故意修改断言充当功能测试的 Red。已有功能迁移采用行为刻画测试，不伪造 Red。记录真实失败及通过结果。
- 正常、异常、边界、资源耗尽、观察/执行模式等用例应与功能风险匹配；对数据面使用可控时钟、有限的离线报文和隔离网络，不依赖公网。
- 从 GitHub CI 确认 AF_PACKET 与 DPDK 两个 native job 都实际运行 GoogleTest（`-L gtest --no-tests=error`）及完整 CTest。保留已有 Unity/C 测试、Python Web 回归、浏览器、隔离 veth、DPDK net_pcap 和数据库验证；逐步等价迁移旧 C 用例，未经验证不删除。
- 不因测试框架而增加数据面生产依赖、ECS Lite 运行内存或自动更改网卡、防护模式、现有策略。
- 在 `develop` 完成测试，全部 CI 通过后合入 `main`；沿用 ECS 受控发布机制，不强制推送、不绕过失败 CI。未真实验证的能力不得标为通过。

详细命令和示例见 [TDD 与 GoogleTest 开发规范](docs/development/tdd-gtest.md)。
