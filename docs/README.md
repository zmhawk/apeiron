# Apeiron documentation

**English** · [简体中文](README.zh-CN.md)

## Using Apeiron

- [Project overview](../README.md)
- [Rust library integration and configuration](../CONFIGURATION.en.md)
- [Tunnel setup and tuning](../examples/TUNNELS.en.md)
- [Transparent TCP/UDP access](../examples/TRANSPARENT.en.md)
- [Central management Web UI](../examples/tunnel/webui/README.en.md)

## Testing and evidence

- [Reproducible benchmarks](../tools/benchmark/README.en.md)
- [Fixed-rate raw protocol comparison](benchmarks/fec-send-cohort/README.en.md)
- [Layered automatic probing comparison](benchmarks/layered-auto/README.en.md)
- [Native GSO verification record](benchmarks/native-gso-default/README.en.md)
- [Historical ordinary-routing comparison](benchmarks/2026-12-26-routed-comparison.en.md)
- [Formal verification and exact proof ledger](../verification/README.md)

## Experimental tools

- [Isolated tunnel lab](../examples/TUNNELS-LAB.en.md)
- [Routing and firewall lab](../examples/TUNNELS-ROUTER.en.md)
- [Linux experimental sender](../tools/rust-tcp-sender/README.md) and [configuration](../tools/rust-tcp-sender/lab-configuration.en.md)
- [Retransmission copy configuration](../tools/rust-tcp-sender/retransmission-config.en.md)
- [SSD tiered-storage experiment (historical record)](experiments/ssd-cache.md)
- [Earlier TCP Brutal lab record (Chinese original)](../tools/rust-tcp-sender/brutal-lab/README.md)

User-facing guides have separate Chinese and English editions. Raw benchmark JSON, historical experimental records, and detailed proof evidence are shared rather than duplicated; the Chinese guide to the proof ledger and experimental sender links to the full technical records. Historical experiments do not determine current product defaults.
