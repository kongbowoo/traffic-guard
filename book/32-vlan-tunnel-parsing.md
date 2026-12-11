# 第 32 章：VLAN、隧道与封装报文解析

安全设备常见的输入不止普通 Ethernet/IP 报文，还可能包含 VLAN、QinQ、VXLAN、GRE 等封装。解析器必须明确每一层的长度边界、最大封装深度和元数据来源。

## 32.1 封装解析路径

~~~mermaid
flowchart TD
 E["Ethernet header"] --> V{"VLAN TPID?"}
 V -->|802.1Q / QinQ| VT["Parse bounded VLAN tags"]
 V -->|No| L3["Read EtherType"]
 VT --> L3
 L3 -->|IPv4 / IPv6| IP["Validate L3 header"]
 L3 -->|Unsupported| U["Unsupported / reject"]
 IP --> T{"Tunnel protocol?"}
 T -->|VXLAN / GRE| O["Validate outer header"]
 O --> I["Parse inner Ethernet/IP with depth budget"]
 T -->|No| L4["Transport parser"]
~~~

## 32.2 VLAN 与 QinQ

802.1Q 标签包含 TPID/TCI；TCI 中含 PCP、DEI 和 VLAN ID。QinQ 可能出现外层与内层标签。不要假设 VLAN tag 永远只有一个，也不要在解析器中无上限循环。

建议定义 MAX_VLAN_TAGS，并在每次读取前检查剩余长度。标签超出实现预算时返回明确状态（例如 unsupported_depth），不要越界或静默错位。硬件 VLAN stripping 可能将标签从报文字节中移除并放入 mbuf metadata；必须区分“线上报文内容”和“NIC 已剥离后的元数据”，并确认 PMD 配置。

## 32.3 VXLAN 与 GRE

VXLAN 通常通过 UDP 承载，外层 IP/UDP 头之后是 VXLAN header 和内层 Ethernet frame。GRE 是可变长度封装，存在可选字段。解析时需要：
- 验证外层 IP 长度、UDP 长度或 GRE flags；
- 验证 VXLAN/GRE header 长度；
- 检查 VNI/Key 等字段是否符合策略；
- 限制最大隧道嵌套层数；
- 将 outer tuple 与 inner tuple 分开保存；
- 明确是否支持 IPv4/IPv6 外层和内层组合。

不能仅凭 UDP 端口断定负载一定是合法 VXLAN。端口是提示，头部标志与长度校验才是解析依据。

## 32.4 元数据模型

建议解析结果包含 encapsulation_depth、outer_l2/l3/l4、inner_l2/l3/l4、vlan_stack、tunnel_type、vni/key、parse_status 和 bytes_consumed。每层记录偏移和长度，避免下游模块重复猜测偏移。

## 32.5 资源与安全边界

设置最大 VLAN 标签数、最大隧道深度、最大解析字节数和最大 parser steps。未知 EtherType/Next Protocol 应可安全返回 unsupported。隧道内外层策略应明确：例如先验证外层端点，再解析内层业务；不可将内层源地址当作可信身份。

## 32.6 本章实验

构造未打标签、单 VLAN、QinQ、合法 VXLAN、畸形 VXLAN、GRE 可选字段、截断内层 Ethernet、嵌套封装超预算等离线报文。对 parser 做 fuzz 测试并使用 ASan/UBSan。

## 本章练习

1. 为什么解析器不能假设只有一个 VLAN tag？
2. VLAN stripping 后如何避免重复识别或丢失 VLAN 信息？
3. 为什么不能仅凭 UDP 目的端口就信任 VXLAN？
4. outer tuple 与 inner tuple 分别适合哪些安全策略？
5. 如何限制隧道嵌套导致的 CPU 消耗？
