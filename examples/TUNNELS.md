# Apeiron Tunnel

[English](TUNNELS.en.md) · **简体中文**

基于 Apeiron 用户态 TCP 协议栈的可靠隧道。透明 TCP/UDP 访问使用 HTTP/2 CONNECT 多路复用，通过虚拟 IP 和目标原始端口直接访问远端服务，按节点公钥及端口授权。

支持 Linux 和 macOS（amd64 / arm64），可从 [GitHub Releases](https://github.com/zmhawk/apeiron/releases) 下载 `qtcp_tunnel`，也可自行构建：

```sh
cargo build --release --example qtcp_tunnel --features phy-linux-tcp,repair-fec
```

## 集中管理

启动 [Apeiron Web UI](tunnel/webui/README.md)，从面板复制节点注册命令，在各节点执行：

```sh
sudo ./qtcp_tunnel --controller 'https://controller.example.com:19092#SHA512:...'
```

节点主动注册，每 15 秒同步心跳与配置版本，配置变更时拉取并热重载。对于仅主动连接的节点，授权的反向 TCP 访问复用其发起的 H2 连接；UDP 访问需要目标节点可监听。在面板选择节点通信地址、配置来源节点、目标节点及 TCP/UDP 端口 ACL。面板统一分配虚拟 IP、管理密钥与配置。

使用私有 CA 时附加 `--ca ca.pem`。配置变更自动同步，控制中心离线时使用已验证的本地缓存。

## 快速开始

不使用控制中心时，可直接使用本地 TOML：[server.toml](tunnel/configs/server.toml) 和 [client.toml](tunnel/configs/client.toml)。

1. 两端分别生成身份：`qtcp_tunnel keygen qtcp.key`，交换公钥指纹。
2. 生成一个 FEC 密钥：`openssl rand -hex 32`，填入两端模板的 `[defaults].fec_key`。填写服务端实际 IP、双方公钥指纹及允许访问的 TCP/UDP 端口。
3. 分别启动：

```sh
sudo ./qtcp_tunnel -c server.toml
sudo ./qtcp_tunnel -c client.toml
```

4. 在客户端直接访问：`ssh user@10.250.0.2`，或 `https://10.250.0.2`。

虚拟 IP 选择不冲突的私有 IPv4 或 ULA IPv6；目标端将获授权的数据转发至本机回环地址对应端口。UDP 的虚拟 IP 地址族决定远端使用 IPv4 或 IPv6 回环地址。一个 TOML 可以同时包含监听入口和多个主动连接的对端。

本地配置与控制中心模式互斥。无参数时读取当前目录的 `qtcp.toml`。

## 公钥指纹与客户端权限

TLS 1.3 固定使用 SecP384r1MLKEM1024 混合后量子密钥交换，采用 ML-DSA-87 Raw Public Key 双向认证。首次启动自动生成或复用配置文件同目录的 ML-DSA-87 私钥 `qtcp.key`；使用 `qtcp_tunnel fingerprint qtcp.key` 查看 SHA-512 公钥指纹（DER SPKI 的无填充 Base64 摘要）。

| 配置项 | 含义 |
| --- | --- |
| `[listen]` | 本机接受隧道连接的入口；省略则不接受连接 |
| `listen.protocol` / `port` | 透明访问使用 `h2`；网络监听端口 |
| `listen.transparent` | `true`，启用透明 TCP 端口路由 |
| `[clients.NAME]` | 来访节点的公钥指纹与允许访问的 TCP/UDP 端口 |
| `clients.NAME.fingerprint` / `ports` | 公钥指纹与 TCP 端口 ACL；空列表不授予权限 |
| `clients.NAME.udp_ports` | UDP 端口 ACL，与 TCP 独立 |
| `[peers.NAME]` | 主动连接的远端 |
| `peer` / `port` / `protocol` | 远端真实 IP、隧道端口、协议 |
| `virtual_ip` | 本机用于访问该远端的虚拟 IP |
| `peers.NAME.udp_ports` | 本机接入该虚拟 IP 的 UDP 端口 |
| `peers.NAME.tls.server_fingerprint` | 远端公钥指纹 |
| `tls.key` | 可选身份私钥路径，默认 `qtcp.key` |
| `local_ip` / `interface` | 可选本机地址与网卡；主动端按路由识别，监听端默认 IPv4 + IPv6 |
| `max_connections` | 底层 TCP 连接数，默认 8 |
| `max_h2_streams` | H2 接收端每监听组同时工作的 TCP 流上限（IPv4/IPv6 和所有 H2 会话共享），默认 1024；包含反向待命流，不限制传输速率，UDP 独立计算 |

Linux 通过 nftables TPROXY 实现虚拟 IP 接入；macOS 通过 PF 实现。容器网桥接入见 [透明访问](TRANSPARENT.md)。

## UDP over H2

按 UDP 源地址和目标端口独立建立 CONNECT 流，以两字节长度封装数据报，保持报文边界。多个 UDP 关联与 TCP 流共享 H2 会话；UDP 会受到可靠、有序传输的队首阻塞影响。

## 调优

省略调优字段即使用库默认值。公共调优放在 `[defaults]`，指定入口或对端的覆盖值放在 `[listen.tuning]` 或 `[peers.NAME.tuning]`。

| 调优字段 | 默认值与含义 |
| --- | --- |
| `rate_mbps` | `"auto"` 自动探速；正整数为固定有效实收目标 Mbps |
| `cold_start_mbps` | 40，无路径历史时的起步速率 |
| `window_gain` | 2.0，拥塞窗口 BDP 倍率 |
| `receive_mib` / `send_mib` | 256 / 256，每连接 TCP 收发缓存 MiB |
| `h2_receive_mib` | 跟随 TCP 接收缓存 |
| `controlled_span_mib` | 自动计算逻辑发送跨度 |
| `fec_enabled` | true，重传 FEC |
| `fec_key` | 32 字节密钥，以 64 位十六进制表示；本地配置时两端一致 |
| `fec_success_probability` | 0.9999，用于计算重传 FEC 冗余 |
| `timeout_secs` | 60，TCP 超时秒数，0 不超时 |
| `native_gso` | true，Linux 自动使用 Native GSO，按硬件及路径能力选择发送方式 |

独立的 TCP 隧道及固定服务转发仍可使用；协议隔离验证、专用传输命名空间等见 [隧道实验](TUNNELS-LAB.md) 和 [路由部署](TUNNELS-ROUTER.md)。
