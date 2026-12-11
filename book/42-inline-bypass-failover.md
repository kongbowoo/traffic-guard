# 第 42 章：串联转发、旁路引流与故障切换

网络安全设备的检测能力与阻断能力取决于真实转发拓扑。镜像旁路、串联 inline、BGP 静态引流和请求方向观测不能混为一谈。

## 42.1 三种部署模式

~~~mermaid
flowchart TB
 subgraph Inline["Inline"]
 C1["Client"] --> D1["Security appliance"] --> S1["Server"]
 end
 subgraph Mirror["Passive mirror"]
 SW["TAP / SPAN"] -.copy.-> D2["Sensor"]
 SW --> S2["Original path"]
 end
 subgraph Routed["Routed / BGP diversion"]
 U["Upstream"] --> R["Route to protected prefix"]
 R --> D3["Scrubber / DDoS device"]
 D3 --> G["Service gateway"]
 end
~~~

- **Inline：** 原始报文经过设备，具备真实转发/丢弃控制权；设备故障可能影响业务。
- **Mirror：** 设备只收镜像副本，不能直接阻断原始报文，需联动交换机/路由器/防火墙执行处置。
- **BGP 引流：** 上游把目标前缀路由到清洗设备，设备需明确清洗后转发路径、下一跳和回程。

## 42.2 对称性与状态

有状态检测依赖双向流量或明确的流亲和。若请求和响应经过不同设备/worker，TCP 状态、计数和策略可能不一致。可通过路由对称、双向 RSS/隧道标识、状态同步或无状态策略降低风险。不能假设 BGP 引流天然保证回程对称。

## 42.3 请求方向-only 的边界

仅观察 DNS 请求时可提取 QNAME、QTYPE、源/目的和请求速率，但无法直接获得 NXDOMAIN 响应、解析成功率或响应放大。若设备收到的是静态引流后的原始请求而非镜像副本，只有当它位于实际转发路径且控制下一跳时才具备丢弃/转发权限。

## 42.4 故障模式

定义 link down、设备进程退出、端口 reset、TX ring backpressure、控制面失联、路由撤销和状态表耗尽的动作。Fail-open 与 fail-closed 应按业务/安全等级选择，不能统一假定。旁路观察设备通常通过上游联动处置；inline 设备需设计硬件 bypass 或外部旁路路径（若设备支持）。

## 42.5 实验与验收

在隔离虚拟拓扑或专用双网卡环境验证路由、下一跳、ARP/ND、MTU、VLAN、TTL/hop limit、回程路径和故障切换。保存双向抓包与路由表快照。不要在远程 ECS 唯一管理网卡上做绑定、BGP 改路由或故障切换实验。

## 本章练习

1. Mirror sensor 为什么不能直接 DROP 原始报文？
2. BGP 引流为什么不保证回程对称？
3. 请求方向-only DNS 设备有哪些观测盲区？
4. fail-open 与 fail-closed 应如何按业务选择？
5. 设计一套能验证回程路径的实验方法。
