# 第 35 章：UDP Flood 与反射放大防护

UDP 无连接、无握手，容易被用于高 PPS 洪泛，也常作为反射放大攻击的承载协议。防护设计应区分直接洪泛、反射流量、业务突发和合法高并发 UDP 服务。

## 35.1 检测路径

~~~mermaid
flowchart TD
 P["Bounded Ethernet/IP/UDP parser"] --> V["Validate IP/UDP lengths"]
 V --> F["Aggregate by destination service"]
 F --> R["PPS / BPS / source / port features"]
 R --> C["Capacity and policy correlation"]
 C --> D["Global + service + source budgets"]
 D --> A["Allow / rate-limit / drop"]
 A --> E["Reason-coded counters and evidence"]
~~~

## 35.2 关键特征

同时观察 PPS、带宽、包长分布、源地址多样性、目的端口集中度、UDP payload 长度、目的服务分布、NIC RX missed、CPU 和 mempool 水位。单独使用源地址信誉或端口号容易误判。

反射放大流量通常表现为响应流量集中到受害者，源地址可能是合法反射器。仅靠目标侧单向报文不能可靠还原请求者身份；需要结合协议特征、上游遥测或反射器侧证据。

## 35.3 无状态优先与限速

在分配 flow state 前先做长度、协议和静态策略检查。对明确不需要状态的 UDP 服务，优先采用固定容量计数器和服务级预算。对需要会话状态的业务，设置硬容量、超时和创建速率限制。

采用 global → service/VIP → source 多级预算。源地址可能被伪造，不能把 per-source 限速作为唯一保护。若设备只看到单方向流量，不应假设能够验证 UDP 请求/响应配对。

## 35.4 误伤与例外

DNS、QUIC、实时音视频和游戏流量都可能出现合法突发。按服务建立基线，结合包长、速率、时段和业务容量设定策略。限速阈值需通过业务峰值回放确定，并提供灰度、冷却和回滚。

## 35.5 实验

离线构造小包高 PPS、大包高带宽、多源低速、单源突发、合法 DNS/QUIC 高峰和模拟反射响应流量。报告 PPS/BPS、drop reason、误伤率、检测延迟、CPU、内存和状态峰值。

## 本章练习

1. 为什么 UDP Flood 不能只用带宽阈值检测？
2. 目标侧单向观测为什么难以识别反射攻击的真实请求源？
3. 为什么应先执行无状态检查再分配 flow state？
4. DNS/QUIC/实时音视频为什么需要不同基线？
5. 设计一个包含 global/service/source 三层预算的 UDP 防护策略。
