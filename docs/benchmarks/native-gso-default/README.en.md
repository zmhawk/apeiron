# Native GSO default-path verification record

**English** · [简体中文](README.md)

Source commit `0d45e427`, 2 vCPU i3-8100, RTT 300 ms, MTU 1500, three veth pairs and per-packet netem after segmentation. Actual production-default tuning; two runs, 10 s warm-up and 30 s measurement each. Fixed goodput target 1,000 Mbps on a 2 Gbps bottleneck; automatic probing on a 1,000 Mbps bottleneck.

| Mode | Clean | 10% loss | 10% loss + 5 ms jitter + 1% reordering |
| --- | ---: | ---: | ---: |
| Raw qtcp fixed (Mbps) | 994.2 | 809.9 | 610.8 |
| Raw qtcp auto (Mbps) | 964.2 | 727.5 | 531.2 |
| H2 + TLS fixed (Mbps) | 992.8 | 636.9 | 584.0 |

All 18 runs passed byte-for-byte validation and actually sent Native GSO aggregates, with zero qtcp packet-socket receive queue drops. JSON `settings.native_gso=false` means the manual MAC experimental override was not enabled, not that automatic Native GSO was unused; check actual `runs[].native_gso_trains`.

**Environment limitation:** Some simulated veth directions experienced more than 0.1% extra loss (up to about 2.05%), so this matrix is not a formal fair-comparison result. The GRO 64B diagnostic changed only an intermediate simulated interface, did not improve goodput, and produced receive-queue drops; it was not adopted. Existing ordinary-routing two-veth comparisons are retained and not mixed with this matrix.

Raw data: [raw fixed](bare-fixed.json) · [raw automatic](bare-auto.json) · [H2 fixed](h2-fixed.json) · [simulated interface GRO diagnostic](h2-gro-cap-diag.json).
