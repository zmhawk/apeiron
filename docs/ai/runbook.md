# 开发、测试与发布手册

## 构建与入口

从源码根目录执行（具体 toolchain 与 features 以当前 CI 为准）：

    cargo build --release --example qtcp_tunnel --features phy-linux-tcp,repair-fec

`target/release/examples/qtcp_tunnel` 为 Tunnel。源码 Cargo 包名和二进制仍有 smoltcp / qtcp 历史命名；不据此判断仓库是否更名。
[配置与参数](../../examples/TUNNELS.md)；[本地配置模板](../../examples/tunnel/configs/client.toml)。
首次运行生成或复用本地身份；不要将私钥或配置缓存加入 Git。

## 常规验证

    RUST_MIN_STACK=33554432 cargo test --lib --features phy-linux-tcp,repair-fec
    RUST_MIN_STACK=33554432 cargo test --example qtcp_tunnel --features phy-linux-tcp,repair-fec -- --test-threads=2

按改动增加真实 Linux 网络隔离验收、macOS 原生测试及正式 CI；单元测试不能证明真实链路的转发与性能。
[测试入口](../../tools/benchmark/README.md)；[隔离隧道](../../examples/TUNNELS-LAB.md)。

## Web UI

    cd examples/tunnel/webui
    (cd web && npm ci && npm run build)
    go test -race ./...
    go build -trimpath -o apeiron-webui .

[控制面操作](../../examples/tunnel/webui/README.md)。前端静态资源嵌入 Go 二进制，先构建前端。
涉及身份或 ACL，验证注册/批准/拒绝、版本变化/离线缓存、撤销、旧 UI 请求兼容行为。

## 性能回归

[完整命令、指标、对照与基准](../../tools/benchmark/README.md)，现有正式数据位于 [docs/benchmarks](../benchmarks)。
Linux 隔离测试需要命名空间、配套工具和已授权的必要权限；不要对生产网卡或全局路由做实验整形。
新旧源码分别构建，核对二进制 SHA256 与 commit 绑定，避免共享 target 复用旧产物。
同拓扑、CPU 数、时长、种子、MTU、实际缓存及卸载设置配对，必须逐字节校验。另报 CPU、峰值内存、最长停顿与真实丢包。短测只作回归，不冒充正式基准。

## Verus

    VERUS=/path/to/verus ./verification/check.sh

[工具链与证明范围](../../verification/README.md)。正常 Rust 构建不依赖证明运行时；工具链由验证脚本和 CI 定义。

## 发布与现场部署

[CI 工作流](../../.github/workflows/qtcp-tunnel-release.yml) 构建 Linux/macOS amd64/arm64；代码 push、构建通过、tag/发布和实际节点部署是不同状态。
先检查准确的提交及 artifacts，再按目标平台做验收；仅在用户批准生产范围后更新节点及控制中心。
现场部署的真实版本、配置、服务与回滚备份在运维项目维护，不复制到公开源码仓库。
