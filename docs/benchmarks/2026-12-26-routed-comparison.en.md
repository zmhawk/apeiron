# Ordinary IP routing comparison

**English** · [简体中文](2026-12-26-routed-comparison.md)

This record predates default Native GSO and uses the two-veth topology. It cannot be paired directly with three-veth, per-packet impairment after segmentation.

## Benchmarks

See [unified benchmark and regression entry point](../../tools/benchmark/README.en.md). By default it uses the actual H2 + mutually authenticated TLS 1.3 tunnel, directly inheriting production tuning.

### Default tunnel benchmark

Actual H2 + mutually authenticated TLS 1.3 tunnel, production-default tuning, fixed goodput target 1,000 Mbps; 2 vCPU i3-8100, two veth pairs and per-packet netem, RTT 300 ms, forward bottleneck 2 Gbps, MTU 1500. Two runs per condition, 10 s warm-up + 30 s measurement, seeds 9271 / 9272; all received data verified byte for byte. Host TCP memory thresholds 256 / 512 / 768 MiB.

| Link condition | Goodput (Mbps) | P99.9 (ms) | Sender CPU s/GiB | Receiver CPU s/GiB |
| --- | ---: | ---: | ---: | ---: |
| Clean | 996.8 | 65.8 | 6.1 | 3.5 |
| 10% loss | 739.4 | 101.0 | 8.8 | 6.2 |
| 10% loss + 5 ms jitter + 1% reordering | 634.2 | 112.8 | 10.5 | 8.4 |

Zero local qtcp packet-socket receive queue drops in all six runs. [Per-run data and configuration](2026-12-26-tunnel-defaults.json).

### Raw protocol comparison

| Test parameter | Setting |
| --- | --- |
| Host | 2 vCPU, Intel Core i3-8100 @ 3.60 GHz, 1.85 GiB RAM, Linux 7.3.10 |
| Topology | Two veth pairs / per-packet netem, RTT 300 ms, MTU 1500, forward-only impairment |
| Test | Single connection, no TLS, 10 s warm-up + 30 s measurement, seeds 9271 / 9272, all received data verified byte for byte |
| Buffers | qtcp production-default send 128 MiB / receive 256 MiB per endpoint; Linux same nominal size (doubled accounting 256 / 512 MiB), TCP memory thresholds 256 / 512 / 768 MiB |
| qtcp | Default tuning, Native GSO not enabled; Linux TCP Brutal v2.0.2 / BBR |

Charts show arithmetic means of two runs. P99.9 is the application delivery interval per 64 KiB within the measurement window, including boundary stalls.

#### Gigabit fixed rate: qtcp vs TCP Brutal

Forward bottleneck 2 Gbps; both use a fixed goodput target of 1,000 Mbps.

![Fixed-rate goodput comparison](fixed-rate-goodput.en.svg)

| Link condition | qtcp goodput (Mbps) | TCP Brutal goodput (Mbps) | qtcp P99.9 (ms) | TCP Brutal P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Clean | 996.9 | 985.4 | 47.9 | 4.0 |
| 10% loss | 823.5 | 801.6 | 129.2 | 225.5 |
| 10% loss + 5 ms jitter + 1% reordering | 707.3 | 379.3 | 110.1 | 552.9 |

#### Automatic probing: qtcp vs Linux BBR

Forward bottleneck 1,000 Mbps; both probe available bandwidth automatically.

![Automatic probing goodput comparison](auto-rate-goodput.en.svg)

| Link condition | qtcp Smart Brutal goodput (Mbps) | Linux BBR goodput (Mbps) | qtcp Smart Brutal P99.9 (ms) | Linux BBR P99.9 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Clean | 770.0 | 872.0 | 13.2 | 5.8 |
| 10% loss | 567.8 | 658.1 | 236.9 | 300.0 |
| 10% loss + 5 ms jitter + 1% reordering | 509.8 | 324.3 | 143.8 | 502.7 |

All 24 runs passed timing and byte validation, with 78.60 GiB checked in total. No kernel TCP memory pressure or local qtcp packet-socket receive queue drops.

[Fixed qtcp](2026-12-26-qtcp-fixed.json) · [TCP Brutal](2026-12-26-tcp-brutal-fixed.json) · [Auto qtcp](2026-12-26-qtcp-auto.json) · [Linux BBR](2026-12-26-linux-bbr-auto.json)
