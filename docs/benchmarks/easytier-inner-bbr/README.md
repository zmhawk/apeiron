# EasyTier 自动探速对照

- 源码：`abd1cf49d7c582ab560a24957ca87e9b0c7aaab3`；两种传输使用同一 EasyTier 二进制（SHA256 `4285c721859d0e98872024b87896f3c65300ecb32979d618f7bddcc6d85459bf`）。
- Linux 7.3.10，i3-8100，2 vCPU，双 veth，正向瓶颈 1 Gbps、RTT 300 ms、MTU 1500，逐包施加损伤。
- EasyTier 安全模式与加密、虚拟网卡 MTU 1352、内层单流 TCP BBR；外层分别使用默认 qtcp Smart Brutal 和 Linux BBR。名义发送/接收缓冲区 128/256 MiB，Linux 双倍计账。
- 每轮预热 60 秒、测量 60 秒，种子 9271/9272。每种条件取两轮算术均值；12 轮合计逐字节核验 57,946,474,028 bytes。
- qtcp 六轮与原生 BBR 无损两轮完整排空；原生 BBR 丢包四轮核验到测量截止为止的全部已交付字节（包含未满的块），不计入排空流量。无损与丢包的测量窗口一致。

`qtcp.json` 和 `bbr.json` 含逐轮实收、交付间隔、内层实际 BBR 采样、缓冲区与设备计数、原始记录 SHA256。诊断运行器可由源码版本中的 `tools/benchmark/tunnel.py` 和依次应用的三个补丁重建：`diagnostic-runner.patch`、`bbr-full-runner.patch`、`bbr-prefix-runner.patch`。后两个补丁分别开放 BBR 测试入口、修正以太网帧长度核验，以及测量截止后的精确字节核验。

```sh
python3 tools/benchmark/compare.py docs/benchmarks/easytier-inner-bbr/qtcp.json docs/benchmarks/easytier-inner-bbr/bbr.json --svg docs/benchmarks/easytier-inner-bbr/auto-rate-goodput.svg
```
