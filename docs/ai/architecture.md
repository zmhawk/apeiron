# Apeiron 架构导航

源码基线：`1b39e482`；配置和行为以代码、测试及正式使用文档为准。

## 协议核心

- `src/socket/tcp.rs`：TCP 状态、发送/接收、ACK/SACK、重传、窗口与 FEC 系统的集成入口。
- `src/socket/lab_brutal_auto.rs`、`lab_brutal.rs`、`lab_delivery.rs`、`brutal_history.rs`：自动探速、固定有效速率、交付采样和路径历史。实际有效交付速率与线上发送速率不同。
- `src/socket/lab_mature.rs`、`rack_queue.rs`：发送记录、时间型判丢与恢复；乱序不等于丢包。
- `src/socket/fec_carrier.rs`、`crates/repair-fec/`：重传数据的冗余编码及传输与恢复。FEC 不是全量原始数据保护，不替代正常重传。
- `src/storage/`：收发缓存与生命周期；主线内存默认；SSD 缓存研究见 [实验说明](../experiments/ssd-cache.md)。
- `src/iface/interface/tcp_isn.rs`：加密安全初始序列号；`src/verified/` 为实际生产函数的可验证部分，非独立模拟模型。

## 收发设备与系统接入

- Linux：`src/phy/linux_tcp_device.rs`、`linux_rx_offload.rs`、`linux_link_route.rs`，设备与路由、GRO/GSO 能力探测。
- macOS：`examples/tunnel/macos_device.rs`、`src/phy/sys/bpf.rs`；BPF 捕获/注入，无 Linux Native GSO；PF 提供透明接入。
- 设备 I/O、用户态 TCP、业务 socket 生命周期是不同层，不能用增加 TCP 窗口来解释所有设备队列丢包。

## Tunnel 数据面

- `examples/qtcp_tunnel.rs` 是唯一示例入口；`examples/tunnel/config.rs`、`tuning.rs` 解析 TOML、调优及连接组。
- `qtcp_stream.rs` 将用户态 TCP 连接接入异步字节流；`tls_config.rs`、`tls_rpk.rs` 提供 TLS 1.3 与公钥验证。
- TCP 隧道与 H2 隧道属于同一示例。H2 在 Apeiron 有序字节流上运行；多路 stream 共享长连接，底层队首阻塞仍可能影响所有流。
- `http2.rs`、`permissions.rs`、`services.rs`、`reverse.rs`：CONNECT、权限、业务与反向 TCP。授权反向 TCP 可复用节点主动建立的 H2；反向 UDP 不作此承诺。
- `transparent.rs`、`transparent_pf.rs`、`firewall.rs`：Linux TPROXY / macOS PF 将虚拟 IP 与原目标端口转成业务流，并由远端发起对应回环端口连接。
- `udp_h2.rs`：数据报边界保留的 UDP over H2，TCP/UDP ACL 分离；不是无序、不可靠 UDP 传输。
- 默认 `max_connections=8` 是底层连接数；接收端 `max_h2_streams=1024` 是每监听组共享的并行 TCP 流名额，含反向待命流，UDP 独立，不是速率限制。
- TLS admission 之前使用受限预认证资源；已授权连接才获得正式槽位及业务资源。身份认证不能替代端口 ACL。

## 控制面

- `examples/tunnel/enrollment.rs`：节点主动注册、签名配置验证、版本检查、缓存和热重载入口。
- `examples/tunnel/webui/`：Go 单二进制内嵌 Vue，SQLite catalog；`enrollment.go`、`managed.go`、`transparent.go` 管理节点、公钥、选定地址、配置与 ACL。
- 节点本地生成身份；中央配置签名身份与节点身份分离，TLS/签名策略见 [Tunnel 使用](../../examples/TUNNELS.md)。
- 无状态注册挑战、待审批来源与全局上限（8 / 128）、未配置待审批 24h 回收；管理员批准按节点 ID 与指纹绑定。
- 控制中心与本地 TOML 模式互斥；离线使用最后已验证配置。控制面不承载业务数据，也不提供远程 Shell。

## 验证入口

- [基准测试](../../tools/benchmark/README.md)：实际二进制、隔离链路、实收及全数据校验。
- [形式化验证](../../verification/README.md)：已证明的属性及不在证明范围内的真实 I/O、协议组合与性能。
- [发布工作流](../../.github/workflows/qtcp-tunnel-release.yml)：四种平台构建及打包；main push 成功构建不等于发布或已部署。
- [架构图](diagrams/README.md)；[运行手册](runbook.md)。
