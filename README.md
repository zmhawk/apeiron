# Apeiron

**一个用 Rust 编写的高性能用户态 TCP 协议栈，面向双端受控的隧道、组网与端口转发，尤其适合高 RTT、丢包和带宽波动明显的链路，追求高吞吐、低延迟。**

基于 [smoltcp](https://github.com/smoltcp-rs/smoltcp)，目标是提高有效吞吐，减少有序交付的长停顿。

## 核心设计

- **Smart Brutal：** 参考 [TCP Brutal](https://github.com/HyNetworks/tcp-brutal)，默认通过 ACK/SACK 探测有效吞吐，也支持固定有效实收速率。两种模式均根据实际发送成本换算 IP 层发包预算，涵盖新数据、重传、冗余和协议头。
- **重传 FEC：** 仅保护正常重传数据，争取在第一次重传补齐缺口。

## 项目背景

Homelab玩家，多台 vps 瞎折腾。tailscale有时会因为UDP限流而不稳定。easytier有时会因为tcp单流队首阻塞而不稳定。rathole反代一个js文件下了半分钟，大概也是因为tcp拥堵。hysteria2 虽然很强但并不是内网穿透和组网的工具，并且也会受udp限流的影响。

因此尝试基于 TCP 实验一个高性能用户态隧道工具。

本项目代码 100% 由 AI 完成，大部分为 Dot 长程自主开发。

流量伪装、协议混淆及规避网络审查不属于本项目的设计目标。

**Apeiron（ἄπειρον）**：古希腊哲学概念，意为万物的本原，通常译为无定者、无限者或无界者。也是我在梦中最常用的时空穿梭方式——退回世界的本源，再凭意念显现于任意时空。

## 兼容性

当前 TCP 数据面仅支持 **Apeiron ↔ Apeiron** 双端受控连接，不兼容标准 TCP 对端。纯 Rust 标准 TCP 兼容性研究见[实验分支](https://github.com/zmhawk/apeiron/tree/experiments/rust-tcp-compat)。

## 性能测试

Apeiron 使用生产默认调优，对照采用相同缓冲区容量。每个工况两轮，取实收吞吐均值，数据逐字节校验。[测试方法](tools/benchmark/README.md)。

### 裸协议固定速率：Apeiron 与 TCP Brutal

双方有效实收目标均为 1,000 Mbps。2 Gbps 正向瓶颈，300 ms RTT，MTU 1500；2 vCPU i3-8100，同样的发送 128 MiB / 接收 256 MiB 名义缓冲区。10 秒预热 + 30 秒测量。

![固定速率实收吞吐对照](docs/benchmarks/fec-send-cohort/fixed-rate-goodput.svg)

| 链路条件                       | Apeiron (Mbps) | TCP Brutal (Mbps) |
| ------------------------------ | ----------: | ----------------: |
| 无损伤                         |       994.9 |             985.4 |
| 10% 丢包                       |       969.1 |             801.6 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 |       758.9 |             379.3 |

[测试配置与逐轮数据](docs/benchmarks/fec-send-cohort/README.md)。

### 裸协议与 TCP/H2 隧道自动探速：Apeiron 与 Linux BBR

1 Gbps 正向瓶颈，300 ms RTT，MTU 1500；2 vCPU i3-8100，发送 128 MiB / 接收 256 MiB 名义缓冲区一致。Apeiron 使用默认自动探速，TCP/H2 隧道启用 TLS 1.3 双向认证；60 秒预热 + 60 秒测量。

![分层自动探速实收吞吐对照](docs/benchmarks/layered-auto/auto-rate-goodput.svg)

| 链路条件                       | 裸 Linux BBR (Mbps) | 裸 Apeiron (Mbps) | TCP+TLS (Mbps) | H2+mTLS (Mbps) |
| ------------------------------ | ------------------: | -------------: | -------------: | -------------: |
| 无损伤                         |               884.3 |          961.8 |          960.1 |          960.3 |
| 10% 丢包                       |               653.0 |          799.2 |          704.4 |          684.0 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 |               318.9 |          596.6 |          555.2 |          532.8 |

[测试配置与逐轮数据](docs/benchmarks/layered-auto/README.md)。

### EasyTier 自动探速：Apeiron 与 Linux BBR

同一 EasyTier 构建与安全模式，仅切换外层传输，内层 TCP 使用 BBR。1 Gbps 正向瓶颈，300 ms RTT，MTU 1500（虚拟网卡 MTU 1352）；2 vCPU i3-8100，发送 128 MiB / 接收 256 MiB 名义缓冲区一致。60 秒预热 + 60 秒测量。

![EasyTier 自动探速实收吞吐对照](docs/benchmarks/easytier-inner-bbr/auto-rate-goodput.svg)

| 链路条件                       | Apeiron (Mbps) | Linux BBR (Mbps) |
| ------------------------------ | ----------: | ---------------: |
| 无损伤                         |       768.5 |            689.5 |
| 10% 丢包                       |       298.7 |              3.2 |
| 10% 丢包 + 5 ms 抖动 + 1% 乱序 |       234.1 |              1.2 |

[测试配置与逐轮数据](docs/benchmarks/easytier-inner-bbr/README.md)。

## 使用

- [Rust 库接入与配置](CONFIGURATION.md)
- [Apeiron Tunnel 示例](examples/TUNNELS.md)：TCP 与 HTTP/2 CONNECT 隧道，支持透明虚拟 IP 的 TCP/UDP 访问，默认使用 TLS 1.3 混合后量子密钥交换与双向公钥认证。
- [Apeiron Web UI](examples/tunnel/webui/README.md)：集中管理节点与 TCP/UDP 端口 ACL。
- [EasyTier 组网示例](examples/easytier/README.md)。
- [实验工具与复测](tools/rust-tcp-sender/README.md)

## 形式化验证

使用 Verus 验证关键数据面算法在生产 Rust 代码中的性质。见 [验证范围与复现方式](verification/README.md)。

[原始 smoltcp README](README.smoltcp.md) · [0BSD 许可证](LICENSE-0BSD.txt)
