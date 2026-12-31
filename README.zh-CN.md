# Apeiron

[English](README.md) · **简体中文**

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路，追求高吞吐、低延迟。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)。

## 核心设计

- **Smart Brutal：** 丢包并不等于拥塞。Apeiron 在 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal) 的基础上引入自动探速，根据实际交付速率估算可用带宽，动态补偿丢包与冗余开销，并分时段记录历史带宽峰值，作为后续探速的先验估计，缩短冷启动时间，适应不同时段的带宽变化。
- **重传 FEC**

  在高 RTT、高丢包率的链路上，少量连续丢包即可造成严重的队首阻塞。例如，在独立随机丢包率为 10% 的链路上，一个数据段首次发送及连续三次重传均失败的概率为万分之一。在 200 Mbps 的持续传输中，这种小概率事件平均不到一秒就会发生一次，而一个未恢复的数据段就可能阻塞整条连接数秒。

  相比对全量数据实施 FEC，Apeiron 仅对重传数据施加 FEC，根据估计丢包率计算冗余量，默认以 99.99% 的单次重传恢复成功率为目标，以较低的冗余开销降低尾延迟。

## 项目背景

Homelab玩家，多台 vps 瞎折腾。tailscale有时会因为UDP限流而不稳定。easytier有时会因为tcp单流队首阻塞而不稳定。rathole反代一个js文件下了半分钟，大概也是因为tcp拥堵。hysteria2 虽然很强但并不是内网穿透和组网的工具，并且也会受udp限流的影响。

因此尝试基于 TCP 实验一个高性能用户态隧道工具。

本项目代码 100% 由 AI 完成，大部分为 Dot 长程自主开发。

流量伪装、协议混淆及规避网络审查不属于本项目的设计目标。

**Apeiron（ἄπειρον）**：古希腊哲学概念，意为万物的本原，通常译为无定者、无限者或无界者。也是我在梦中最常用的时空穿梭方式——退回世界的本源，再凭意念显现于任意时空。

## 兼容性

通信双方均须使用 Apeiron，不兼容标准 TCP 对端。纯 Rust 标准 TCP 兼容性研究见[实验分支](https://github.com/zmhawk/apeiron/tree/experiments/rust-tcp-compat)。

## 性能测试

Apeiron 使用默认配置，对照组采用相同大小的收发缓冲区。每种链路条件测试两轮，取实收吞吐平均值，数据逐字节校验。[测试方法](tools/benchmark/README.md)。

### 裸协议固定速率：Apeiron 与 TCP Brutal

双方目标实收速率均为 1,000 Mbps。链路带宽上限 2 Gbps，300 ms RTT，MTU 1500；2 vCPU i3-8100，同样的发送 128 MiB / 接收 256 MiB 名义缓冲区。10 秒预热 + 30 秒测量。

![固定速率实收吞吐对照](docs/benchmarks/fec-send-cohort/fixed-rate-goodput.svg)

| 链路条件                       | Apeiron (Mbps) | TCP Brutal (Mbps) |
| ------------------------------ | ----------: | ----------------: |
| 无丢包、无抖动、无乱序                         |       994.9 |             985.4 |
| 10% 丢包                       |       969.1 |             801.6 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 |       758.9 |             379.3 |

[测试配置与逐轮数据](docs/benchmarks/fec-send-cohort/README.md)。

### 裸协议与 TCP/H2 隧道自动探速：Apeiron 与 Linux BBR

链路带宽上限 1 Gbps，300 ms RTT，MTU 1500；2 vCPU i3-8100，发送 128 MiB / 接收 256 MiB 名义缓冲区一致。Apeiron 使用默认自动探速，TCP/H2 隧道启用 TLS 1.3 双向认证；60 秒预热 + 60 秒测量。

![分层自动探速实收吞吐对照](docs/benchmarks/layered-auto/auto-rate-goodput.svg)

| 链路条件                       | 裸 Linux BBR (Mbps) | 裸 Apeiron (Mbps) | TCP+TLS (Mbps) | H2+mTLS (Mbps) |
| ------------------------------ | ------------------: | -------------: | -------------: | -------------: |
| 无丢包、无抖动、无乱序                         |               884.3 |          961.8 |          960.1 |          960.3 |
| 10% 丢包                       |               653.0 |          799.2 |          704.4 |          684.0 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 |               318.9 |          596.6 |          555.2 |          532.8 |

[测试配置与逐轮数据](docs/benchmarks/layered-auto/README.md)。

## 使用

[完整文档](docs/README.zh-CN.md)

- [Rust 库接入与配置](CONFIGURATION.md)
- [Apeiron Tunnel 示例](examples/TUNNELS.md)：TCP 与 HTTP/2 CONNECT 隧道，支持透明虚拟 IP 的 TCP/UDP 访问，默认使用 TLS 1.3 混合后量子密钥交换与 ML-DSA-87 双向公钥认证。
- [Apeiron Web UI](examples/tunnel/webui/README.md)：集中管理节点与 TCP/UDP 端口 ACL。
- [实验工具与复测](tools/rust-tcp-sender/README.zh-CN.md)

## 形式化验证

使用 Verus 对关键协议算法进行形式化验证。见 [验证范围与复现方式](verification/README.zh-CN.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
