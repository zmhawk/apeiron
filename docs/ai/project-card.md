# Apeiron 项目卡

- 项目：Apeiron；仓库 [zmhawk/apeiron](https://github.com/zmhawk/apeiron)，0BSD，基于 smoltcp。
- 主体：Rust 用户态 TCP；Cargo 包名仍为 `smoltcp`；`qtcp_tunnel` 是示例二进制。
- 目标：双端受控的隧道、组网、端口转发；高 RTT、随机丢包与带宽变化下的有效吞吐和尾延迟。
- 非目标：标准 TCP 对端兼容（单独实验）、流量伪装、混淆、规避网络审查。
- 默认：Smart Brutal 自动探速、传统 SACK + 重传 FEC、纯内存数据路径；Linux Native GSO 按能力使用。
- Tunnel：Linux / macOS，amd64 / arm64；TCP 与 H2 CONNECT；H2 支持虚拟 IP、TCP/UDP 端口 ACL 与反向 TCP。
- 身份：TLS 1.3，SecP384r1MLKEM1024，ML-DSA-87 RPK，SHA-512 公钥指纹。
- Web UI：Go + SQLite + Vue 3，节点主动注册/轮询签名配置；中央面板不传输业务数据。

## 入口

- [公开 README（中文）](../../README.zh-CN.md) / [English](../../README.md)、[库配置](../../CONFIGURATION.md)、[Tunnel 使用](../../examples/TUNNELS.md)、[透明访问](../../examples/TRANSPARENT.md)。
- [架构](architecture.md)、[运行手册](runbook.md)、[交接](handoff.md)、[耐久陷阱](gotchas.md)、[图](diagrams/README.md)。
- [性能测试方法](../../tools/benchmark/README.md)、[Verus 证明范围](../../verification/README.md)。
- 本目录记录项目自身设计和验证；实际部署、凭据、节点地址与生产版本另由运维项目维护。
