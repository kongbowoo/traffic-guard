# 第 44 章：SR-IOV、Virtio 与虚拟化数据面

本章比较两种常见虚拟化网络路径：SR-IOV 通过 NIC Virtual Function（VF）提供接近硬件的 I/O；Virtio 通过标准化 virtqueue 在 guest 与 host/vhost 之间交换描述符和数据。两者都不是“启用后必然更快”，实际能力取决于 hypervisor、NIC、IOMMU、驱动、PMD 和云平台策略。

## 44.1 数据路径

~~~mermaid
flowchart TB
 subgraph SR["SR-IOV"]
 G1["Guest application"] --> VF["VF driver / VF PMD"]
 VF --> NIC["NIC hardware"]
 NIC --> PF["PF / switch / uplink"]
 end
 subgraph VIRT["Virtio"]
 G2["Guest application"] --> VD["virtio-net"]
 VD --> Q["virtqueue"]
 Q --> VH["vhost-user / vhost-net"]
 VH --> HN["Host NIC / bridge"]
 end
~~~

## 44.2 SR-IOV 的 PF/VF 与隔离

Physical Function（PF）负责管理设备与创建 VF；VF 提供受限的设备功能给虚拟机或容器。VF 可能拥有独立队列和硬件资源，但队列数、RSS、流规则、速率限制、MAC/VLAN 过滤及统计能力受设备和固件约束。

IOMMU 将 DMA 访问限制在分配给设备的地址空间。设备直通涉及 DMA、重置、隔离组和宿主机管理风险；不要为了性能随意关闭 IOMMU。VF 直通后，宿主机可能无法同时对同一 VF 使用普通网络栈。

## 44.3 Virtio 与 vhost

Virtio-net 通过 virtqueue 描述符环交换 buffer。传统路径可能经过 host kernel；vhost-net 或 vhost-user 可将数据路径移到内核或用户态后端。零拷贝、mergeable buffers、多队列和 packed ring 等优化是否可用取决于双方协商与实现。

在 DPDK 场景中，virtio PMD、vhost PMD 和 vhost-user socket 的角色不同：一个面向 guest virtio 设备，一个可作为 host 侧后端。必须明确谁创建 socket、谁连接、队列如何配对及进程退出后的清理行为。

## 44.4 性能与安全取舍

比较吞吐、PPS、P99、CPU cycles/packet、内存带宽、NUMA 远端访问、队列数、迁移能力和故障恢复时间。SR-IOV 常减少 host 软件路径，但可能限制 live migration 和可观测性；Virtio 灵活、易集成，但需要控制 host/guest 队列与调度开销。

## 44.5 实验与安全边界

先在可恢复的虚拟化实验环境检查 PF/VF、IOMMU group、NUMA node、驱动和队列能力。远程 ECS 的唯一管理网卡不可直接绑定给 vfio-pci；云平台未明确支持 VF 直通时，不要假设 guest 能控制物理 NIC。

## 本章练习

1. PF 与 VF 的职责有什么不同？
2. IOMMU 在设备直通中解决什么安全问题？
3. Virtio 与 vhost 分别处于数据路径的哪一侧？
4. 为什么 SR-IOV 可能影响 live migration 和可观测性？
5. 设计一份同时比较吞吐、P99、CPU、NUMA 和恢复时间的测试报告。
