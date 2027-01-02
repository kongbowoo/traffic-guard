# TrafficGuard TDD 与 GoogleTest 开发规范

## 目标

后续 C/C++ 数据面开发统一采用 GoogleTest，遵循 Red → Green → Refactor。
生产引擎保持 C11、现有 API/ABI 和双数据面架构。C++17 只用于测试。
现有 Unity 和其他测试框架暂不删除；逐步迁移时必须保留原用例的有效覆盖。

## 开发环境

Ubuntu 24.04 / Debian 系：

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake libpcap-dev libgtest-dev
cmake -S . -B build-tdd -DUSE_DPDK=OFF -DBUILD_TESTING=ON -DTG_ENABLE_GTEST=ON
cmake --build build-tdd --parallel 2
ctest --test-dir build-tdd -L gtest --no-tests=error --output-on-failure
ctest --test-dir build-tdd --output-on-failure
```

DPDK 路径需安装 `libdpdk-dev dpdk-dev`，用独立目录：

```bash
cmake -S . -B build-tdd-dpdk -DUSE_DPDK=ON -DBUILD_TESTING=ON -DTG_ENABLE_GTEST=ON
cmake --build build-tdd-dpdk --parallel 2
ctest --test-dir build-tdd-dpdk -L gtest --no-tests=error --output-on-failure
ctest --test-dir build-tdd-dpdk --output-on-failure
python3 tests/dpdk_smoke.py ./build-tdd-dpdk/traffic-guard
```

使用系统包提供的 GoogleTest CMake 配置，不在构建过程中临时下载依赖。
缺少 GoogleTest 且明确开启时，CMake 配置失败，不能悄悄跳过。
普通 C-only 构建默认 `TG_ENABLE_GTEST=OFF`，因此现有低资源 ECS Lite
发布脚本无需安装 C++ 测试框架，发布仍由已通过 GoogleTest 的 main CI 约束。
`BUILD_TESTING=OFF` 时不要启用该选项。

## 具体步骤

1. **Red**：根据需求先写最小行为测试；例如 UDP 会话专项的反向响应是否命中已存在请求。执行相应 GoogleTest，用预期断言失败证明测试确实覆盖待实现行为，而非构建/环境失败。
2. **Green**：最小化修改生产代码，执行原测试并通过；不为测试而暴露私有内部状态。
3. **Refactor**：改进模块划分与命名、消除重复，执行相关单测和全量 CTest。必要时补充隔离网络、并发及性能验证。
4. **Review/Release**：记录 Red/Green 结果、回归测试及限制；提交 develop，全部 CI 通过后合 main，使用统一 ECS 部署与健康检查。不要提交故意失败的版本到主线。

### 测试组织

- `tests/gtest/test_token_bucket.cpp`：限速令牌消耗、分数补充、拒绝不扣减及非法配置。
- `tests/gtest/test_frame_pipeline.cpp`：观察模式不改写、丢弃优先、消费不重复转发、改写失败不泄漏原包、截断报文及反向端口。此处为已有真实行为的刻画回归，不宣称生产逻辑在本次按 TDD 新实现。
- 新增模块建立独立文件，在根 CMakeLists 的 `tg_gtest` 中注册；用 `ctest -R 'gtest.TokenBucket'` 等表达式聚焦测试。
- 使用真实 C 函数；必要时仅替换外部 I/O 边界。输入由手工核验或已知样本提供，期望值不能由被测代码自己计算。
- Web Python 使用既有 unittest；浏览器保留 Playwright。GoogleTest 不替代 AF_PACKET 双向 veth、DPDK net_pcap、数据库和压力测试。

## 未来防御专项最低验收维度

| 维度 | 典型用例 |
|---|---|
| 功能 | 合法报文放行、符合已配置规则的报文命中、准确统计 |
| 安全 | 截断和畸形报文、边界长度、非法状态、伪造协议字段 |
| 可靠性 | 状态表上限、超时、重传、错误路径、并发行为及资源回收 |
| 部署 | Monitor 不主动发包或丢弃；Enforce 精确执行；两数据面一致 |
| 策略 | 原生解析、重复规则拒绝、版本及回滚、命中统计 |
| 性能 | 有界内存；在隔离环境可复现的基准；不以单元测试通过代替吞吐或长期稳定性结果 |

下一阶段 P5 开发开始按上述流程执行。生产代码不得先于对应的失败用例完成。
