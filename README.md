# Apeiron

**English** · [简体中文](README.zh-CN.md)

**A high-performance userspace TCP stack written in Rust for tunnels, private networking, and port forwarding with both endpoints under your control. Designed for high throughput and low latency, particularly on links with high RTT, packet loss, or fluctuating bandwidth.**

Based on [smoltcp](https://github.com/smoltcp-rs/smoltcp).

## Core design

- **Smart Brutal:** Packet loss does not necessarily mean congestion. Building on [TCP Brutal](https://github.com/HyNetworks/tcp-brutal), Apeiron automatically probes bandwidth from actual delivery rates, dynamically accounts for loss and redundancy overhead, and remembers historical bandwidth peaks by time of day. These peaks provide a prior estimate for subsequent probes, improving cold starts and adapting to changing bandwidth.
- **Retransmission FEC**

  On high-RTT, lossy links, just a few consecutive losses can cause severe head-of-line blocking. For example, with independent random packet loss of 10%, the probability that a segment's original transmission and three consecutive retransmissions all fail is one in ten thousand. At 200 Mbps, such an event occurs more than once a second on average, yet a single unrecovered segment can stall an entire connection for seconds.

  Rather than applying FEC to all data, Apeiron protects only retransmitted data. It estimates the amount of redundancy required from the loss rate, targeting a 99.99% probability of recovery on each retransmission by default. This reduces tail latency with relatively little redundancy overhead.

## Project background

Just a homelab enthusiast tinkering with a few VPSes. Tailscale sometimes becomes unstable due to UDP rate limiting. EasyTier sometimes struggles with single-stream TCP head-of-line blocking. A single JavaScript file took half a minute to download through a Rathole reverse proxy, probably due to TCP congestion. Hysteria2 is powerful, but it is not a tool for tunneling into private networks or connecting them together, and it is also affected by UDP rate limiting.

So I decided to experiment with a high-performance userspace tunnel based on TCP.

The code in this project is 100% AI-written, mostly by Dot working autonomously on long-running development tasks.

Traffic disguise, protocol obfuscation, and evasion of network censorship are not design goals of this project.

**Apeiron (ἄπειρον):** an ancient Greek philosophical concept meaning the origin of all things, commonly translated as the indefinite, the infinite, or the boundless. It is also my favorite way of traveling through space and time in dreams: return to the source of the world, then appear anywhere, at any time, simply by intention.

## Compatibility

Both endpoints must use Apeiron; standard TCP peers are not compatible. Research on pure-Rust standard TCP compatibility is available in an [experimental branch](https://github.com/zmhawk/apeiron/tree/experiments/rust-tcp-compat).

## Benchmarks

Apeiron uses its default configuration, with matching buffer sizes for each comparison. Each link condition is tested twice; the tables report mean goodput, with every byte verified. See the [benchmark methodology](tools/benchmark/README.en.md).

### Raw protocol at a fixed rate: Apeiron vs. TCP Brutal

Both target 1,000 Mbps goodput. The link is capped at 2 Gbps with 300 ms RTT and MTU 1500; 2 vCPUs on an i3-8100, matching nominal 128 MiB send / 256 MiB receive buffers. 10 seconds of warm-up and 30 seconds of measurement.

![Fixed-rate goodput comparison](docs/benchmarks/fec-send-cohort/fixed-rate-goodput.en.svg)

| Link condition | Apeiron (Mbps) | TCP Brutal (Mbps) |
| --- | ---: | ---: |
| No loss, jitter, or reordering | 994.9 | 985.4 |
| 10% loss | 969.1 | 801.6 |
| 10% loss + 5 ms jitter + 1% reordering | 758.9 | 379.3 |

[Test configuration and per-run data](docs/benchmarks/fec-send-cohort/README.en.md).

### Raw protocol and TCP/H2 tunnels with automatic probing: Apeiron vs. Linux BBR

The link is capped at 1 Gbps with 300 ms RTT and MTU 1500; 2 vCPUs on an i3-8100, matching nominal 128 MiB send / 256 MiB receive buffers. Apeiron uses its default automatic probing; TCP/H2 tunnels use mutually authenticated TLS 1.3. 60 seconds of warm-up and 60 seconds of measurement.

![Layered automatic-probing goodput comparison](docs/benchmarks/layered-auto/auto-rate-goodput.en.svg)

| Link condition | Raw Linux BBR (Mbps) | Raw Apeiron (Mbps) | TCP+TLS (Mbps) | H2+mTLS (Mbps) |
| --- | ---: | ---: | ---: | ---: |
| No loss, jitter, or reordering | 884.3 | 961.8 | 960.1 | 960.3 |
| 10% loss | 653.0 | 799.2 | 704.4 | 684.0 |
| 10% loss + 5 ms jitter + 1% reordering | 318.9 | 596.6 | 555.2 | 532.8 |

[Test configuration and per-run data](docs/benchmarks/layered-auto/README.en.md).

## Usage

[Full documentation](docs/README.md)

- [Rust library integration and configuration](CONFIGURATION.en.md)
- [Apeiron Tunnel example](examples/TUNNELS.en.md): TCP and HTTP/2 CONNECT tunnels with transparent TCP/UDP access via virtual IP addresses, TLS 1.3 hybrid post-quantum key exchange, and mutual ML-DSA-87 public-key authentication by default.
- [Apeiron Web UI](examples/tunnel/webui/README.en.md): centralized management of nodes and TCP/UDP port ACLs.
- [Experimental tools and reproducibility](tools/rust-tcp-sender/README.md)

## Formal verification

Verus is used to formally verify key protocol algorithms. See the [verification scope and reproduction instructions](verification/README.md).

[Original smoltcp README](README.smoltcp.md) · [0BSD license](LICENSE-0BSD.txt)
