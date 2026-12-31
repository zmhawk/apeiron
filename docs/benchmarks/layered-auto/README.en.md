# Layered automatic probing comparison

**English** · [简体中文](README.md)

2 vCPU Intel Core i3-8100, Linux 7.3.10, 1.85 GiB RAM; two veth pairs, 1 Gbps forward bottleneck, 300 ms RTT, MTU 1500; per-packet forward impairment. Nominal send 128 MiB / receive 256 MiB verified on each endpoint, with matching Linux doubled accounting. qtcp uses production-default Smart Brutal, automatic Native GSO selection, and memory-only buffering. TCP/H2 tunnels use mutually authenticated TLS 1.3 and include forwarding and encryption overhead.

Seeds 9271/9272 per condition, 60 s warm-up + 60 s measurement, mean of two runs. All 24 runs passed complete byte-for-byte validation, no extra virtual NIC or packet socket drops, and no kernel TCP memory pressure.

- [Raw Linux BBR](bbr.json)
- [Raw qtcp](qtcp.json)
- [qtcp TCP+TLS](tcp.json)
- [qtcp H2+mTLS](h2.json)

[Test and aggregation commands](../../../tools/benchmark/README.en.md#layered-automatic-probing-comparison-raw-linux-bbr-and-qtcp)
