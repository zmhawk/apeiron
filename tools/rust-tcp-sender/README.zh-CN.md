# Rust TCP Linux 实验发送端

[English / full lab reference](README.md) · **简体中文**

此工具是 smoltcp 集成分支的可选实验程序，直接依赖当前 checkout，而不是 vendored 源码或 registry 包。使用 Linux AF_PACKET、scatter/gather 提交与 ring 等实验开关；普通库构建不会自动编译它，也不会自动开启实验策略。

独立的 Rust TCP 研究项目保存测试框架、历史 patch、性能 trace 与已冻结的 Linux 对照，本目录不重复记录。此工具仅用于隔离的 Linux 实验，不是生产应用或达到内核 TCP 吞吐的承诺。下文为中文使用导览，完整的历史实验臂、指标和开关说明见[英文实验参考原文](README.md)。

## 构建

Linux 原生构建：

```sh
cargo build --locked --release --manifest-path tools/rust-tcp-sender/Cargo.toml
```

Mac 跨编译流程要求 Python 3、Zig、cargo-zigbuild 及 musl Rust target：

```sh
bash tools/rust-tcp-sender/build.sh /absolute/path/to/sender
```

脚本复用 Cargo 配置的 target 目录下的 `qtcp-sender` 子目录，并对共享缓存与最终输出复制串行化。

## 当前复测入口

正式主线测试优先采用[统一性能基准](../benchmark/README.md)，对照必须在相同设备、核数、拓扑、种子、测量窗和缓存条件下运行，且所有接收字节均需校验。旧的 sender-only 实验和以下固定速率工具只在研究其特定变量时使用，不能与正式吞吐结果混用。

- [Linux 实验发送端配置](lab-configuration.md)
- [重传副本配置](retransmission-config.md)
- [Rust 库接入与配置](../../CONFIGURATION.md)

```sh
sudo env MODES='linux-bbr qtcp-dual-fixed' \
  bash tools/rust-tcp-sender/brutal-lab/compare.sh /path/to/smoltcp-cost /path/outside/repo/results
```

`qtcp-dual` 为自动探速；`qtcp-dual-fixed` 为固定有效实收目标。旧实验的 `SMOL_BRUTAL_MBPS` 是 IP 层线上发送预算，不等同于当前产品的有效实收目标。不要将 Brutal、BBR 和单独 pacing 同时开启。内核 TCP Brutal 对照要求事先加载其模块，脚本不负责安装或加载。

## 历史实验索引

- [单连接 TCP Brutal 实验](README.md#experimental-tcp-brutal-per-connection)：固定速率、RACK、RTO、队首恢复与丢包诊断。
- [设备档位](README.md#device-profiles-isolated-tests)：独立缓冲区、窗口、CPU 探测及合批诊断。
- [受控接收端不可撤销确认原型](README.md#controlled-receiver-irrevocable-receipt-prototype)及[受控接收端实收验收](README.md#controlled-receiver-goodput-gate)。
- [第二次重传独立丢包副本实验](README.md#second-retransmission-iid-copy-experiment-controlled-pc-only)、[突发丢包间隔对照](README.md#burst-loss-spacing-sweep-controlled-pc-only)。
- [迟到队首恢复](README.md#recover-a-late-arriving-head-experimental)、[一份与五份额外副本](README.md#one-extra-copy-versus-five)、[第二次起逐段副本](README.md#copy-each-segment-on-every-ordinary-retry-from-the-second)、[在线反馈估计](README.md#online-copy-loss-feedback-experimental)。
- [TCP Brutal 实验摘要与历史结果](brutal-lab/README.md)。

这些实验记录可能描述当时主线的历史默认值。Apeiron 当前正式隧道默认使用传统 SACK、重传 FEC 与 Smart Brutal，详见 [Tunnel 使用](../../examples/TUNNELS.md)。
