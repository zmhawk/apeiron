# 透明 TCP/UDP 访问

[English](TRANSPARENT.en.md) · **简体中文**

每个远端使用一个虚拟 IP，连接时保留服务的原始端口。Linux 通过 TPROXY、macOS 通过 PF 在本机终结 TCP，再将业务字节流通过 Apeiron H2 CONNECT 发送；远端以节点公钥与 TCP/UDP 端口 ACL 授权，连接本机 IPv4 或 IPv6 回环地址。

UDP 使用独立 H2 CONNECT 流传送数据报。通过两端的 `udp_ports` 授权指定端口，TCP 权限与 UDP 权限互不继承。

配置方式：[集中控制中心或本地 TOML](TUNNELS.md)。完整本地模板：[server.toml](tunnel/configs/server.toml)、[client.toml](tunnel/configs/client.toml)。

## 容器网桥

Linux 可通过本机环境变量 `APEIRON_INGRESS_INTERFACES=br-xxx,br-yyy` 允许指定容器网桥接入虚拟 IP。网桥内的客户端共享该节点的 ACL；默认仅接入宿主机。

## 集中管理

节点使用 HTTPS 控制中心 URL（片段为控制中心签名公钥指纹）启动，批准后按节点公钥身份自动拉取配置。可通过 `--address IP --port 41000` 上报入口，也可在面板填写；在面板选择实际使用的通信地址。

节点验证配置签名并原子保存 `qtcp.key.controller-cache`，配置变化后重新启动本机连接组。控制中心离线时使用已验证缓存，恢复后同步新 ACL。

参见 [Apeiron Web UI](tunnel/webui/README.md)。
