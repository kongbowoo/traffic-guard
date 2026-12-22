# 教材代码与 SVG 自动化审计

> 历史记录。双语阶段的数量与检查结果仅适用于当时的提交。当前教材只维护 48 章中文正文和 49 幅中文 SVG，检查规则见 [编写规范](../editorial-standard.md)。
本记录描述本轮实际修改、自动化门禁覆盖范围和尚未获得的验证结果。**创建工作流不等于工作流已经通过**；只有 GitHub Actions 的成功运行记录才能将相应门禁标记为通过。

## 审计范围

- `book/examples/*.c`：9 个独立教学示例；
- Token Bucket 与有界 SYN 源地址限速器的核心实现和单元测试；
- `book/figures/**/*.svg`：全书中英文 SVG；
- 教材 Markdown 的本地链接、插图引用及 fenced code block；
- GitHub Actions 编译与质量检查工作流。

## 已修订的代码问题

| 文件/范围 | 发现 | 修订 |
|---|---|---|
| `book/examples/01–08` | C 字符串换行符出现双重转义，运行时可能输出字面量 `\\n` | 改为标准换行转义 `\n` |
| `book/examples/02-mbuf-pool.c` | 对象池容量为 1023，教学示例不必要地使用非 2 的幂值 | 调整为 1024 |
| `src/core/syn_rate_limiter.c` | 初始化没有提前验证 per-source rate 是否能被 Token Bucket 接受 | 初始化阶段用临时 bucket 校验完整参数 |
| `tests/test_syn_rate_limiter.c` | 缺少超出 4-way set 后的冲突替换回归测试 | 增加 5 个同 set 地址的确定性淘汰测试，并覆盖非法速率配置 |

## C 示例的静态与编译门禁

新增 `scripts/book_quality_check.py`，检查：
- C 示例是否出现双重转义换行和 NUL 字节；
- Markdown 中 C 代码块是否存在双重转义换行；
- shell 代码块是否使用错误的双反斜杠续行；
- fenced code block 是否成对闭合；
- 教材 Markdown 本地链接是否指向存在的文件。

新增 `.github/workflows/book-quality.yml`：
- 在 Ubuntu 24.04 安装 DPDK 开发包；
- 编译 7 个 DPDK 示例（包含 RX-only 示例的编译检查）；
- 使用严格警告选项编译 2 个不依赖 DPDK 的示例；
- 运行 cache-line 和 Token Bucket 示例，并校验 Token Bucket 预期输出。

硬件依赖边界：RX-only 示例只做 CI 编译，不在 GitHub runner 上尝试绑定或访问真实 NIC。目标 PMD、RX 收包、硬件卸载、NUMA 和性能结果仍需专用设备验收。

## SVG 自动化门禁

当前仓库树检查到 **98 个 SVG 文件、48 个章节目录**，每章均有中英文主图文件（`fig-NN-01.zh-CN.svg` 与 `fig-NN-01.en.svg`）。

自动化检查覆盖：
- XML 可解析性与 SVG 命名空间；
- `viewBox` 的四值结构和正尺寸；
- 非空 `title` 与可见文字；
- 重复 ID、空文本；
- 禁止 script、foreignObject、嵌入对象和事件处理器属性；
- 禁止外部/嵌入式资源引用；
- 每章中英文主图是否齐全；
- 每个中英文现存章节 Markdown 是否引用对应主图；
- 安装 `librsvg2-bin` 后逐文件执行真实 SVG 栅格渲染，检查渲染错误。

另补齐了第 30 章中英文 SVG，并为第 23～48 章英文正文增加对应英文主图引用。

自动化渲染不能替代人工视觉审稿：文字是否溢出、箭头是否遮挡、图形语义是否准确、中文字体在目标阅读器中的表现，仍需查看渲染图逐项确认。

## 首轮 CI 实测结果（提交 851caa1）

GitHub Actions 首轮运行已经提供真实执行证据：

- DPDK 示例编译 job：**成功**。7 个 DPDK 示例编译通过，2 个独立示例在严格警告选项下编译通过；cache-line 与 Token Bucket 示例运行成功，预期输出匹配。
- SVG 检查：98 个 SVG 均通过 XML 解析，48 章的 96 个中英文主图文件均被发现；librsvg 对全部文件执行渲染时未报告渲染错误。
- Markdown 检查：83 个 Markdown 文件完成扫描。质量脚本发现 5 份文档共 7 处 shell 命令续行符双重转义，已逐项修正，等待最新提交重新运行质量门禁。

首轮运行链接：[DPDK book quality run #49458605585](https://github.com/kongbowoo/traffic-guard/actions/runs/49458605585)。该次质量 job 的最终结论是失败（原因仅为上述 7 处文档 shell 续行问题）；不能将其表述为整套质量门禁通过。

## 最新提交的 CI 验收结果

提交 `9e3a21e91a368417da570a3281906860c273f9d3` 对应的 GitHub Actions 已全部完成：

- [DPDK book quality #49459112716](https://github.com/kongbowoo/traffic-guard/actions/runs/49459112716)：**success**。Markdown 链接、83 份 Markdown 代码块、98 个 SVG 的 XML/安全检查及 librsvg 渲染全部通过；7 个 DPDK 示例编译、2 个独立示例严格编译及硬件无关 smoke test 通过。
- [build-and-test #49459112626](https://github.com/kongbowoo/traffic-guard/actions/runs/49459112626)：**success**。Linux 非 DPDK 构建与 CTest、9 个教材 C 示例编译与 smoke test、教材 SVG/链接审计三个 job 全部通过。

因此，本轮 C 编译、项目构建/单元测试、Markdown 链接与 SVG 自动化门禁均有成功的 CI 记录。真实 NIC/PMD、硬件卸载、SR-IOV、生产回程和 failover 仍不在 GitHub runner 验收范围内。

## 工作流与结果状态

- [DPDK book quality workflow](../../.github/workflows/book-quality.yml)
- [GitHub Actions runs](https://github.com/kongbowoo/traffic-guard/actions)
- [教材 PR #2](https://github.com/kongbowoo/traffic-guard/pull/2)

当前审计记录不预先宣称 CI 通过。应以最新分支提交对应的 `DPDK book quality` 和 `build-and-test` 工作流结论为准。

## 尚未覆盖的人工/硬件审计

1. 对全部示例逐个核对目标 DPDK 版本 API 语义、PMD 约束和运行退出路径；
2. 对所有教材内嵌 C 片段进行可编译性分类（完整程序、片段、伪代码），避免将片段误当独立程序；
3. 人工检查 98 幅 SVG 的文字排版、视觉层级、箭头连接、双语含义与章节正文一致性；
4. 在专用 NIC 上验证 RX-only 收包、队列配置、关闭路径和 PMD 兼容性；
5. 对 Token Bucket / SYN limiter 执行 ASan/UBSan、边界和压力测试；
6. 真实设备的 Mpps、P99、丢包、NUMA 和长时间稳定性测试。

## 结论

本轮已修正可明确定位的代码问题，建立可持续运行的 C/SVG 自动化门禁，并补齐全书中英文主图引用。**构建、单元测试和 SVG 渲染的最终通过状态，须等待并检查 GitHub Actions 运行结果；真实 NIC 验证不属于云端 CI 能证明的范围。**
