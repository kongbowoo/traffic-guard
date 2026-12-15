# 第 38 章：HTTP/2 资源耗尽攻击检测与网络侧防护

HTTP/2 将多个 stream 复用到单条 TCP 连接，协议层的状态管理和控制帧处理会带来资源消耗面。网络侧防护应区分连接速率、stream 生命周期、帧处理行为与服务端资源反馈。

## 38.1 检测架构与可见性

![图 38-1 HTTP/2 加密可见性边界](figures/ch38/fig-38-01.zh-CN.svg)

*图 38-1 HTTP/2 加密可见性边界（教学示意）*

HTTP/2 通常运行在 TLS 之上。若没有 TLS 解密或终止点遥测，网络设备无法直接读取加密后的 HTTP/2 frame 类型、stream ID 或 header block。此时只能使用连接/握手元数据、流量速率、包长、方向和服务端资源指标作间接判断，并明确置信度限制。

## 38.2 重点资源消耗模式

- **Rapid Reset 类行为：** 大量创建并快速取消 stream，消耗连接/stream 管理和请求调度资源。
- **CONTINUATION 异常：** header block 延续帧过多或处理不当，消耗解析与缓冲资源。
- **SETTINGS 控制面滥用：** 高频设置更新可增加连接状态处理开销。
- **HPACK 压缩状态压力：** 动态表与 header 解码带来内存和 CPU 成本。
- **连接/并发滥用：** 大量连接、stream 和未完成请求挤占资源。

这些行为的具体可见性依赖 TLS 终止位置和协议栈实现。不要把加密流量中的包长变化直接当成某一种帧攻击的确定证据。

## 38.3 网络侧与网关侧协同

网络侧可测量新建连接速率、连接持续时间、双向字节/包速率、TLS 握手失败、客户端分布和目标集中度。API Gateway/HTTP2 终止点应提供 active streams、RST_STREAM 速率、CONTINUATION 数量、HPACK decode time、header bytes、queue depth、CPU、memory 和请求取消率。

将网络窗口与网关资源窗口按时间同步，输出相关性而不是只给单一告警分数。

## 38.4 防护策略

优先在 HTTP/2 终止点设置 max concurrent streams、header list size、header block/frame 处理预算、连接速率和请求取消速率限制。网络设备可对异常连接速率和资源压力实施分级限速或上游联动，但不能在不可见加密 frame 的情况下声称精确识别 CONTINUATION/HPACK 攻击。

## 38.5 实验与验收

使用本地隔离 HTTP/2 测试服务和受控流量回放。对比正常长连接、多 stream 业务、快速取消、超长 header、异常 frame 序列和连接洪泛。记录协议终止点指标、网络连接指标、CPU/memory、请求成功率、P99 和误报率。测试环境不得连接未授权目标。

## 本章练习

1. TLS 未解密时，网络设备能否直接识别 RST_STREAM/CONTINUATION？ 
2. Rapid Reset 与普通高请求速率有什么不同？
3. 为什么需要把网络连接指标与网关 active-stream 指标关联？
4. HPACK 资源保护应在哪个协议终止点实施？
5. 设计一个能够说明加密可见性限制的 HTTP/2 告警事件。

## 第二轮深度审校补充

未解密 TLS 1.2/1.3 流量时，不能从网络包直接读取 HTTP/2 frame type、stream ID、RST_STREAM 或 CONTINUATION。若 TLS 在网关终止，应优先使用网关原生 frame/stream 指标；若传感器位于终止点之后，应明确其是否接收明文。检测报告应将直接观测和推断特征分栏。

审校状态：已补充协议可见性与验证边界；尚未执行目标设备/服务端实验。
