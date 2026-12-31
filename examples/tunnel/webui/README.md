# Apeiron Web UI

[English](README.en.md) · **简体中文**

集中管理 Apeiron Tunnel 节点、虚拟 IP 与 TCP/UDP 端口 ACL。Go 1.27、SQLite、Vue 3，前端内嵌于单一二进制。

## 构建

在本目录执行：

```sh
(cd web && npm ci && npm run build)
go test ./...
go build -trimpath -o apeiron-webui .
```

## 启动

```sh
./apeiron-webui --listen 100.64.0.10:19092 --db catalog.db \
  --tls-cert cert.pem --tls-key key.pem
```

将监听地址替换为控制中心的 Tailscale 地址，证书须匹配该地址；如使用域名，另指定 `--public-host 域名:端口`。管理操作仅允许控制中心本机。节点注册证明和控制中心配置签名均采用 ML-DSA-87；控制中心签名密钥和 FEC 密钥保存在 SQLite 数据库中，应妥善备份。

## 使用

1. 打开控制中心面板，复制节点注册命令，在每个节点启动 Tunnel。使用私有 CA 时附加 `--ca ca.pem`。
2. 批准节点，选择其用于隧道连接的地址。未批准的自动注册每个来源最多 8 个、总计 128 个；未配置的待审批记录 24 小时后自动回收，已批准节点的轮询不占用待审批配额。
3. 创建 ACL，多选来源节点、目标节点及允许访问的 TCP/UDP 端口，并可添加备注标记用途。
4. 在来源节点直接使用目标节点虚拟 IP 和端口，例如 `ssh user@10.250.0.2`。

详见 [透明 TCP 与集中管理](../../TRANSPARENT.md)。
