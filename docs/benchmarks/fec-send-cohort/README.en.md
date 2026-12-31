# Fixed-rate raw protocol comparison

**English** · [简体中文](README.md)

2 vCPU Intel Core i3-8100, Linux 7.3.10, 1.85 GiB RAM; two veth pairs with per-packet netem; RTT 300 ms, MTU 1500, 2 Gbps forward bottleneck. Default qtcp and TCP Brutal v2.0.2 both target 1,000 Mbps goodput, nominal send 128 MiB / receive 256 MiB. Seeds 9271/9272 per condition, 10 s warm-up + 30 s measurement; all data verified byte for byte. Qdisc impairment is forward-only; repair FEC is estimated automatically from the actual link.

- [Fixed-rate qtcp](fixed.json) (merged from [clean and loss](qtcp-cohort-fixed-clean-loss26.json) and [harsh link](qtcp-cohort-harsh26.json) runs with identical source and binary)
- [Fixed-rate TCP Brutal reference](../2026-12-26-tcp-brutal-fixed.json)
- [Raw qtcp auto-probing diagnostic](qtcp-cohort-auto26.json)

Ordinary GSO/TSO is disabled on both endpoints, GRO cap 64; actual qtcp Native GSO aggregation counts are nonzero. Actual forward impairment is roughly 10%, with zero extra virtual-NIC drops. The second harsh-condition qtcp seed had 10944 local packet-socket receive queue drops, counted as actual protocol receive behavior rather than excluded.

## Audit of reused historical kernel reference

The independent TCP Brutal reference comes from source commit `69718f6ddc1f90f8e55a83c46c443b85e7a89cbb`, reference SHA256 `38348880d11edcd33f3c5e07c41f520d6d3b21f1a4feaf7ac350081f6f4b4c23`. The old runner source SHA256 was `16f707418f72ac788967d5d61c8e277f337befbe1720b071604c3a5ef95135bd`, and the actual runner used this time was `24683e5e84e88d67875326180705a23dfc0a28e082f6905e20e84a5f33ee7d0a`. The audited differences were a final acknowledgment echo after timing and snapshot completion, actual GSO counter validation, command default topology, and JSON fingerprint fields. Both actually ran with explicitly specified two-veth topology; topology construction, impairment parameters, kernel buffers, measurement window, data, and validation algorithms were unchanged. The comparison script rechecked memory pressure, nominal buffers, actual windows, virtual-NIC statistics, topology, and offloads for all six reference runs. The original reference file is unmodified; no fingerprint has been fabricated. See the [layered comparison](../layered-auto/README.en.md) for automatic probing.
