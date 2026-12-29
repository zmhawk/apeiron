# 透明 TCP 访问

每个远端使用一个虚拟地址，连接时保留服务的原始端口。Linux 通过 TPROXY 在内核终结 TCP，macOS 通过 PF 重定向在内核终结 TCP，再将业务字节流通过 qtcp H2 CONNECT 发送。远端根据认证身份的 TCP 端口 ACL 连接本机服务。

本地 TOML 配置片段如下。两端的 `[defaults]` 均需设置同一个 `fec_key`，并交换实际公钥指纹，参见 [隧道快速开始](TUNNELS.md#快速开始)。

客户端：

```toml
[peers.rn]
protocol = "h2"
peer = "192.0.2.2"
port = 41000
virtual_ip = "10.250.0.2"

[peers.rn.tls]
server_fingerprint = "SHA256:..."
```

服务器：

```toml
[listen]
protocol = "h2"
port = 41000
transparent = true

[clients.mac]
fingerprint = "SHA256:..."
ports = [22, 443]
```

无需定义服务，客户端直接运行 `ssh user@10.250.0.2`。授权端口依次连接远端的 IPv4、IPv6 回环地址。

虚拟 IP 使用不冲突的私有 IPv4 或 ULA IPv6；仅接管本机对该地址的 TCP 请求。Linux 使用 nftables 和 iproute2；macOS 使用 PF 和精确主机路由。

Linux 可通过本机环境变量 `APEIRON_INGRESS_INTERFACES=br-xxx,br-yyy` 允许指定容器网桥接入虚拟地址。网桥内的客户端共享该节点的 ACL；未配置时只处理宿主机的连接。

隔离验证：

```sh
cargo build --release --features repair-fec --example qtcp_tunnel
sudo python3 tools/benchmark/test_transparent_l4.py target/release/examples/qtcp_tunnel
```

## 集中管理

本地配置与控制中心模式互斥：

```sh
sudo qtcp_tunnel -c qtcp.toml
sudo qtcp_tunnel --controller 'https://controller.example.com#SHA256:...'
```

启动 [Apeiron Web UI](tunnel/webui/README.md)，从控制中心的注册命令复制完整 URL（片段为控制中心签名公钥指纹）。私有 CA 可附加 `--ca ca.pem`。首次启动生成本地 `qtcp.key`，管理员批准后按公钥身份拉取配置；带入站的节点可通过 `--address IP --port 41000` 登记入口，也可在面板填写。在面板选择实际使用的 IP；同时选择 IPv4 和 IPv6 时优先 IPv4。

配置中心按 ACL 生成 H2 对端及端口权限。节点验证 HTTPS、控制中心签名、请求挑战及自身身份后，原子保存 `qtcp.key.controller-cache`；配置变化后重新启动本机连接组。控制中心离线时继续使用已验证缓存；恢复连接后同步 ACL，包括撤销。身份私钥与缓存均不覆盖本地 TOML。

隔离集成测试（Linux）：

```sh
sudo python3 tools/benchmark/test_managed_transparent.py target/release/examples/qtcp_tunnel examples/tunnel/webui/apeiron-webui
```
