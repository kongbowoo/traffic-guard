# 第 39 章：TLS 指纹与后量子握手识别

TLS 指纹可帮助对客户端握手行为进行分类，但指纹不是身份认证，也不能单独证明客户端真实能力。后量子密码（PQC）握手识别尤其需要区分“客户端声明支持某个算法组”与“握手实际协商并使用该算法”。

## 39.1 可观测性架构

~~~mermaid
flowchart TD
 P["Ethernet / IP / TCP parser"] --> T["TCP stream reassembly"]
 T --> C["TLS ClientHello parser"]
 C --> M["Handshake metadata"]
 M --> F["JA4 / normalized fingerprint"]
 M --> G["Supported groups / key share"]
 G --> N["PQC capability evidence"]
 F --> R["Policy / baseline correlation"]
 N --> R
 R --> E["Evidence with visibility confidence"]
~~~

TLS ClientHello 可能跨多个 TCP segment，解析前必须先完成有界 TCP stream framing。若流量使用 TLS 1.3，ServerHello 之后的大部分握手消息会被加密；仅观察 ClientHello 通常不足以确认最终协商结果。

## 39.2 ClientHello 与 JA4

提取版本提示、SNI（若未加密）、ALPN、cipher suites、extensions、supported groups、signature algorithms、key share group 等字段。JA4 是对 ClientHello 特征进行规范化的指纹方案；实现应遵循对应规范版本，记录算法版本，并处理 GREASE、扩展顺序和缺失字段。

指纹适合做聚类、异常发现和策略辅助，不应作为唯一身份凭据：同一客户端版本可能共享指纹，代理、浏览器升级和配置变化也会改变指纹。

## 39.3 PQC 能力与实际协商

应分开保存三类证据：
1. **声明能力：** ClientHello 的 supported_groups 等字段中出现某个混合/后量子相关组。
2. **协商证据：** 可见的 ServerHello key_share/group 表明双方选择了该组；这通常要求观察握手对应消息。
3. **端点确认：** TLS 终止点或客户端/服务端遥测确认实际密码套件/组和实现版本。

仅有 ClientHello 声明不能证明服务端接受或实际使用了 PQC。TLS 1.3 中 ServerHello 之后的握手消息受加密保护，网络传感器的可见性取决于部署点、解密能力和协议版本。

## 39.4 资源消耗与风险关联

PQC 密钥交换可能改变握手消息尺寸、CPU 成本和内存需求，但不能简单推断“出现 PQC 扩展即为攻击”。应在受控环境测量不同组的 ClientHello/ServerHello 大小、握手 CPU、失败率、并发握手能力和服务端内存，再将连接速率、握手失败、包长分布与服务端资源反馈关联。

## 39.5 实验与取证

使用可控 TLS 客户端/服务端构造传统组、混合组、GREASE、缺失扩展、分段 ClientHello、重传和握手失败样本。记录 pcap、解析状态、JA4 版本、supported_groups、可见协商证据、端点遥测、时间窗口和置信度。

## 本章练习

1. 为什么 JA4 不能作为客户端身份认证？
2. ClientHello 中出现 PQC 相关 supported group 能证明实际使用 PQC 吗？
3. TLS 1.3 哪些握手信息在 ServerHello 后通常不可被被动传感器直接读取？
4. TCP 分段对 ClientHello 解析有什么影响？
5. 设计一条区分“声明能力、协商证据、端点确认”的审计记录。
