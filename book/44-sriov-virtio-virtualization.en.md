# Chapter 44: SR-IOV, Virtio, and Virtualized Data Planes

![Figure 44-1](figures/ch44/fig-44-01.en.svg)

*Figure 44-1 (conceptual illustration).*

This chapter compares two common virtualized networking paths. SR-IOV exposes NIC Virtual Functions (VFs) for near-hardware I/O; Virtio exchanges descriptors and buffers through virtqueues between a guest and a host/vhost backend. Neither is automatically faster in every environment. Support depends on the hypervisor, NIC, IOMMU, driver, PMD and cloud policy.

## 44.1 Data paths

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

## 44.2 PF/VF and isolation

The Physical Function (PF) manages the device and creates VFs. A VF exposes a restricted device function to a VM or container. Queue count, RSS, flow rules, rate limits, MAC/VLAN filtering and statistics vary by NIC and firmware.

The IOMMU constrains DMA to assigned address spaces. Device assignment also involves DMA isolation, reset behavior, IOMMU groups and host-management risk. Do not disable the IOMMU merely to pursue performance. After VF passthrough, the host may no longer use the same VF through its ordinary network stack.

## 44.3 Virtio and vhost

Virtio-net exchanges buffer descriptors through virtqueues. A traditional path may traverse the host kernel; vhost-net or vhost-user can move the backend into the kernel or a user-space process. Zero-copy, mergeable buffers, multiqueue and packed rings depend on negotiated features and implementation.

In DPDK, the virtio PMD and vhost PMD have different roles: one acts as a guest-side virtio device driver, while the other can provide the host-side backend. Define socket ownership, connection direction, queue pairing and cleanup on process exit.

## 44.4 Performance and security trade-offs

Compare throughput, PPS, P99, CPU cycles/packet, memory bandwidth, remote NUMA access, queue count, migration capability, observability and recovery time. SR-IOV can reduce host software overhead but may constrain live migration and visibility. Virtio is flexible and integrates well with virtual networks but requires careful host/guest queue and scheduling configuration.

## 44.5 Lab and safety

In a recoverable virtualization lab, inspect PF/VF inventory, IOMMU groups, NUMA nodes, drivers and queue capabilities. Never bind the only management NIC of a remote ECS to vfio-pci. Do not assume a cloud guest can control a physical NIC unless the provider explicitly supports VF passthrough.

## Review questions

1. How do PF and VF responsibilities differ?
2. What security problem does the IOMMU address in device assignment?
3. Where do Virtio and vhost sit in the data path?
4. Why can SR-IOV affect live migration and observability?
5. Design a benchmark comparing throughput, P99, CPU, NUMA and recovery time.
