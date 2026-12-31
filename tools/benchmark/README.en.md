# Reproducible performance benchmarks

**English** · [简体中文](README.md)

The Linux runner uses the actual `qtcp_tunnel` entry point. H2 + mutually authenticated TLS 1.3, memory buffers, Smart Brutal, retransmission FEC, and other settings inherit production defaults. A fixed goodput target of 1000 Mbps is a test variable, not the production default. Existing QTCP environment variables are cleared apart from diagnostic counters; Native GSO uses the real product default without extra parameters. The JSON field `native_gso` is a historical manual-MAC experimental override flag; actual native aggregation is recorded by `runs[].native_gso_trains`.

Requires Linux root, iproute2 (ip/tc/ss), ethtool, Python 3.11+, and kernel network namespaces. Tests run in isolated network and mount namespaces without changing host routes, NICs, or firewalls. Dependency installation and kernel-module loading are left to the operator.

```bash
cargo build --release --features repair-fec --example qtcp_tunnel --example qtcp_stream_bench
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --output /tmp/qtcp-default.json
```

By default, each run warms up for 10 seconds after the first effective payload and measures for 30 seconds, with two seeds × three conditions, 300 ms RTT, MTU 1500, and a 2 Gbps forward bottleneck. A separate STOP/END/ACK handshake marks the measurement end, after which all received data (including partial blocks at the boundary) is drained and verified. Only bytes received within the measurement window count; forced termination is not success. Per-run JSON includes goodput, P99.9, longest delivery stall, CPU seconds/GiB, peak memory, actual wire packet counts/loss, and GSO counters, rather than just averages. Use `--warmup-seconds 1 --measure-seconds 3 --cases harsh --seeds 9271` for a short regression, or `--size-mib 64` for the older fixed-size validation mode; do not mix short tests with formal sustained-throughput scores.

The standard topology uses two veth pairs, with ordinary GSO/TSO disabled on the sending interface for software segmentation and per-packet netem on the next hop. qtcp uses actual product-default Native GSO selection without an additional GSO flag. Check actual per-packet loss and average packet size. Three veth pairs are diagnostic only, not directly comparable to two-veth scores. Use `--rate auto` for automatic probing and `--protocol tcp` for TCP+TLS tunnels.

Regression tests reuse precisely the same entry point, with JSON from the same environment, settings, cases and seeds as the baseline. By default any individual run losing more than 10% goodput returns a nonzero status. Different topologies, backends, offload settings, or machines cannot directly serve as regression baselines.

```bash
sudo python3 tools/benchmark/tunnel.py \
  --binary target/release/examples/qtcp_tunnel --reference /tmp/qtcp-default.json \
  --output /tmp/qtcp-regression.json
```

## Raw-protocol comparison (not default tunnel scores)

Use identical topology and data, without TLS, at a fixed 1000 Mbps goodput target or automatic probing on a 1000 Mbps bottleneck. Linux BBR / TCP Brutal v2.0.2 must already be loaded by the operator; TCP Brutal uses gain 2. Raw qtcp inherits actual product-default buffers. Linux uses the nominal send/receive capacities reported by the same qtcp binary, checking both Linux's doubled accounting and the actual receive-window limit. The runner does not modify global `tcp_mem`; it records global thresholds, kernel memory pressure, and virtual-NIC drops. Runs with kernel memory pressure, mismatched buffers, or significant extra virtual-NIC loss (>0.1% and >10 packets in one direction) are excluded from paired comparisons. Actual protocol receive-queue drops are reported separately.

```bash
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend tcp-brutal \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/brutal-fixed.json
sudo python3 tools/benchmark/tunnel.py --backend direct-qtcp --rate auto --bottleneck 1000 \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp-auto.json
sudo python3 tools/benchmark/tunnel.py --backend linux-bbr --rate auto --bottleneck 1000 \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/bbr-auto.json
```

Pair only matching link conditions, seeds, measurement windows, and actual buffer sizes. Separate raw-protocol and tunnel benchmarks cannot be directly mixed; use the dedicated layered comparison below. Identical runner, links, measurement settings, verified buffers, and host environment permit reuse of an independent kernel baseline without rerunning it solely because qtcp's binary changed. Older records without runner fingerprints generally require identical source and binary; exceptions are retained only for individually audited historical independent baselines tied to exact file and runner hashes. Rerun when the topology or baseline environment changes. The runner records the current checkout commit by default; if a binary comes from another checkout, provide its actual origin with `--source-commit` and record its SHA256.

Pairwise summary rejects mismatched environments, link conditions, offload settings, and experimental profiles. JSON schema 3 includes measurement duration and actual buffer validation; it does not pair older fixed-size runs or different buffers. Establish a new reference baseline using current schema 3 for regression tests.

```bash
python3 tools/benchmark/compare.py /tmp/qtcp-fixed.json /tmp/brutal-fixed.json --svg /tmp/fixed.svg
python3 tools/benchmark/compare.py /tmp/qtcp-auto.json /tmp/bbr-auto.json --svg /tmp/auto.svg
```

## Layered automatic probing comparison: raw Linux BBR and qtcp

Use the same gigabit bottleneck, two-veth topology, 300 ms RTT, MTU 1500, actual default buffers, seeds, and measurement windows. Raw protocols have no TLS; TCP/H2 tunnels use default mutually authenticated TLS 1.3. Run these four groups:

```bash
common=(--rate auto --bottleneck 1000 --topology two-veth \
  --warmup-seconds 60 --measure-seconds 60)
sudo python3 tools/benchmark/tunnel.py "${common[@]}" --backend linux-bbr \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/bbr.json
sudo python3 tools/benchmark/tunnel.py "${common[@]}" --backend direct-qtcp \
  --binary target/release/examples/qtcp_stream_bench --output /tmp/qtcp.json
sudo python3 tools/benchmark/tunnel.py "${common[@]}" --backend tunnel --protocol tcp \
  --binary target/release/examples/qtcp_tunnel --output /tmp/tcp.json
sudo python3 tools/benchmark/tunnel.py "${common[@]}" --backend tunnel --protocol h2 \
  --binary target/release/examples/qtcp_tunnel --output /tmp/h2.json
python3 tools/benchmark/compare_layers.py /tmp/{bbr,qtcp,tcp,h2}.json --svg /tmp/layers.svg
```

Charts show mean goodput of two runs per link condition. All three qtcp entry points must use the same source version; Linux BBR uses matching capacity, system, and test entry point. Local forwarding and TLS overhead are included in TCP/H2 tunnel goodput; raw protocol and tunnel are not treated as functionally identical.
