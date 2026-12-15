# 第 46 章：Fuzz、PCAP 回放与对抗性回归测试

网络解析器面对不可信输入。单元测试验证已知边界，Fuzzing 探索未知输入组合，PCAP 回放验证真实流量语料的兼容性。三者应组成持续集成的质量闭环。

## 46.1 测试闭环

![图 46-1 模糊测试与回归闭环](figures/ch46/fig-46-01.zh-CN.svg)

*图 46-1 模糊测试与回归闭环（教学示意）*

## 46.2 Harness 设计

将协议解析器拆成可独立调用的纯函数：输入 byte buffer 与长度，输出结构化结果和明确状态码。Harness 不依赖真实网卡、EAL 或全局可变状态；每次调用都能独立释放资源。

对长度、偏移、计数器、压缩指针、嵌套深度、TCP framing 和分片状态设置硬上限。Fuzz 输入必须允许任意字节、零长度、截断和极大字段；解析器不能崩溃、越界、死循环或无限分配。

## 46.3 Sanitizer 与属性测试

在适用平台启用 AddressSanitizer、UndefinedBehaviorSanitizer；可用 MemorySanitizer 检查未初始化读取。加入属性：解析消耗字节不超过输入长度；任何 offset/length 均在边界内；相同输入产生确定结果；拒绝输入不泄漏资源。

覆盖正常 IPv4/IPv6、TCP/UDP、DNS compression、VLAN/QinQ、隧道、分片和 TLS ClientHello。保留每个 crash 的最小化输入、工具版本、commit SHA 和重现命令。

## 46.4 PCAP 回放与对抗语料

PCAP 回放应记录 capture snaplen、时间戳、方向、丢包和链路类型。离线 replay 不是实时网卡性能测试；要区分解析正确性、回放吞吐和 PMD 实测。对敏感 PCAP 做脱敏、访问控制和保留期限管理。

语料按正常、边界、畸形、对抗和回归分类。新增漏洞样本必须固定成 regression test，避免修复后复发。

## 46.5 实验与验收

为 DNS、TLS、IPv4/IPv6、VLAN/隧道解析器建立 harness；执行固定时间/次数的 fuzz campaign；注入超时、内存上限和 sanitizer。验收包括零 sanitizer 报告、所有崩溃均有最小复现样本、回归集通过、语料版本可追踪。零崩溃不等于无漏洞，需记录覆盖率与测试预算。

1. 为什么 parser harness 应脱离真实 NIC/EAL？
2. ASan 与 UBSan 分别擅长发现什么问题？
3. 如何定义解析器的边界安全属性？
4. PCAP 回放为什么不等同于 PMD 性能测试？
5. 每个 fuzz crash 应保存哪些复现信息？

## 第二轮深度审校补充

Fuzz harness 应对输入长度设定合理上限，避免测试框架本身因超大输入耗尽内存。ASan/UBSan 应在独立构建配置启用；DPDK 及第三方库未必都适合与所有 sanitizer 组合。记录 fuzz engine、seed、运行时长、覆盖率、crash artifact 和最小化样本，零 crash 不能证明无漏洞。

审校状态：已补充质量门禁与验证边界；真实执行结果待记录。
