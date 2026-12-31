# 分层自动探速对照

[English](README.en.md) · **简体中文**

2 vCPU Intel Core i3-8100，Linux 7.3.10，1.85 GiB RAM；双 veth，1 Gbps 正向瓶颈、300 ms RTT、MTU 1500，逐包施加正向损伤。发送 128 MiB / 接收 256 MiB 名义缓冲区，各端实际核验；Linux 按双倍计账匹配。qtcp 使用生产默认 Smart Brutal、Native GSO 自动选择与纯内存缓存；TCP/H2 隧道使用 TLS 1.3 双向公钥认证，计入转发和加密开销。

每个工况种子 9271/9272，60 秒预热 + 60 秒测量，两轮均值；24 轮完整数据逐字节校验，虚拟网卡与 packet socket 无额外丢包、内核无 TCP 内存压力。

- [裸 Linux BBR](bbr.json)
- [裸 qtcp](qtcp.json)
- [qtcp TCP+TLS](tcp.json)
- [qtcp H2+mTLS](h2.json)

[测试与汇总命令](../../../tools/benchmark/README.md#裸-linux-bbr-与-qtcp-分层自动探速对照)
