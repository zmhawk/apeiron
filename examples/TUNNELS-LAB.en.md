# Isolated qtcp tunnel lab (optional)

**English** · [简体中文](TUNNELS-LAB.md)

This document is only for creating isolated local network namespaces and verifying the protocol with the older explicit command-line interface. It is not a production deployment procedure. For normal usage, see [single-command TOML startup](TUNNELS.en.md).

## Common test environment

The commands require `iproute2`, `iptables`, Python, and curl. Build the tunnel first, then run from the repository root. Kernel RSTs matching the test connection are suppressed only in the temporary namespaces, without changing the host firewall. The example data port is 41000; qtcp client source ports are 24000–24999, so do not allow kernel applications to occupy this range.

```sh
sudo ip netns add qtcp-left
sudo ip netns add qtcp-right
sudo ip link add qtcp-vl type veth peer name qtcp-vr
sudo ip link set qtcp-vl netns qtcp-left
sudo ip link set qtcp-vr netns qtcp-right
sudo ip -n qtcp-left addr add 192.0.2.1/30 dev qtcp-vl
sudo ip -n qtcp-right addr add 192.0.2.2/30 dev qtcp-vr
sudo ip -n qtcp-left link set qtcp-vl up
sudo ip -n qtcp-right link set qtcp-vr up
sudo ip -n qtcp-left link set lo up
sudo ip -n qtcp-right link set lo up
sudo ip netns exec qtcp-left iptables -A OUTPUT -p tcp -s 192.0.2.1 -d 192.0.2.2 \
  --sport 24000:24999 --dport 41000 --tcp-flags RST RST -j DROP
sudo ip netns exec qtcp-right iptables -A OUTPUT -p tcp -s 192.0.2.2 -d 192.0.2.1 \
  --sport 41000 --dport 24000:24999 --tcp-flags RST RST -j DROP
```

## Transparent TCP forwarding

Start a local backend on the right side, shared by the following modes:

```sh
sudo ip netns exec qtcp-right python3 -m http.server 8080 --bind 127.0.0.1 --directory examples
```

Start the two endpoints in separate terminals:

```sh
sudo ip netns exec qtcp-right target/release/examples/qtcp_tunnel tcp accept qtcp-vr 192.0.2.2 192.0.2.1 41000 127.0.0.1:8080 --plaintext
sudo ip netns exec qtcp-left target/release/examples/qtcp_tunnel tcp dial qtcp-vl 192.0.2.1 192.0.2.2 41000 127.0.0.1:18080 --plaintext
```

```sh
sudo ip netns exec qtcp-left curl --fail --max-time 10 http://127.0.0.1:18080/TUNNELS.md
```

For TLS in TCP mode, stop both processes and replace their `--plaintext` arguments with:

- Server: `--tls server-chain.pem server-key.pem`
- Client: `--tls ca.pem demo.test`

Use ML-DSA-87-signed PEM certificates and private keys (including the trust chain). The server certificate must contain the corresponding DNS SAN. TLS 1.3 is required; certificate verification is not skipped, and there is no automatic plaintext fallback.

## HTTP/2 CONNECT

Stop the two TCP-mode processes and retain the right-side backend. Change only the protocol mode and TLS arguments:

```sh
sudo ip netns exec qtcp-right target/release/examples/qtcp_tunnel h2 accept qtcp-vr 192.0.2.2 192.0.2.1 41000 127.0.0.1:8080 server-chain.pem server-key.pem
sudo ip netns exec qtcp-left target/release/examples/qtcp_tunnel h2 dial qtcp-vl 192.0.2.1 192.0.2.2 41000 127.0.0.1:18080 ca.pem demo.test
```

Verify with the preceding curl command. H2 requires TLS 1.3 and ALPN `h2` by default; missing certificate arguments cause the program to exit. In a trusted isolated test environment, replace both endpoints' certificate arguments entirely with `--h2c`. The H2 data plane is always qtcp whether or not TLS is enabled.

## Mutual TLS (both modes)

mTLS uses [TOML configuration](TUNNELS.en.md#public-key-fingerprints-and-client-permissions). By default identity keys are generated locally at launch and public-key fingerprints exchanged manually. The older explicit commands do not support named authorization and cannot be used for an mTLS server. Do not commit private keys.

Stop both lab endpoints and the local backend, then clean up the namespaces:

```sh
sudo ip netns del qtcp-left
sudo ip netns del qtcp-right
```

### Experimental Linux kernel pacing

Native GSO is attempted automatically by default. For diagnostics, `QTCP_NATIVE_LINK_GSO=0` forces normal IP transmission (use `native_gso = false` for product configuration). The library identifies the source MAC and next hop from kernel routes and neighbor tables without manual entry. A separate background route monitor subscribes to interface, IPv4/IPv6 address, route, policy, and neighbor changes; notifications invalidate old results and trigger re-resolution, with periodic refresh every second. Results not refreshed for over two seconds expire as well. Unresolved neighbors at startup, invalid paths, and failed sends fall back to normal routed transmission; GSO resumes when the path recovers. A listener may omit `peer` and specify `interface`; routes are cached by the actual source and destination IPs of each packet. A new peer initially uses ordinary IP transmission and switches to GSO after background resolution succeeds. Each device caches up to 256 address-pair routes, reclaiming entries after 30 seconds of inactivity.

`native_gso_route_ready` indicates at least one usable path. `native_gso_cached_routes`, `native_gso_ready_routes`, and `native_gso_route_fallbacks` report cached routes, usable routes, and batches falling back due to unavailable routes. GSO uses AF_PACKET link-layer transmission rather than ordinary IP OUTPUT; check that the link and security policy permit it rather than directly replacing general public-network routing. Native GSO is attempted by default with ordinary IP routing as the compatibility fallback. Dedicated transport namespaces also support native IPv4/IPv6 GSO, as described in the routing and firewall deployment guide.

Set `QTCP_TX_STATS=1` to read device stats including send buffer capacity, batches, retries and drops, without changing the send policy. Pacing's `idle_by_gate` records unused microseconds by the reason for entering idle: empty send queue, simultaneous exhaustion of both windows, congestion window, receive window, exhausted retransmission-record space, or other. `rto_idle_us` separately records idle time starting when waiting for RTO head acknowledgment (a subset of the above); `rx_queue` reports actual Linux AF_PACKET receive buffer and cumulative kernel drops, distinct from the TCP receive window. Diagnostics do not change the sending budget. The older `QTCP_NATIVE_LINK_GSO_NEXT_HOP=<next-hop-MAC>` is only for explicitly specifying a dedicated link.

`QTCP_KERNEL_TXTIME=1` opts the tunnel example into `SO_TXTIME` on Linux.
The example verifies a root `fq` qdisc on the configured interface using
`tc`; if it cannot verify the qdisc or enable the socket option, the
established user-space pacing remains active. It does not modify qdisc or
host settings. The library exposes `LinuxTcpDevice::enable_kernel_txtime`
for applications that have verified their own egress qdisc and provide a
monotonic stack clock. Only the controlled-peer Smart Brutal path uses
timed trains; the ordinary congestion and receive-window constraints
remain. Short RTTs that cannot accommodate one train within the recovery
timing budget fall back to user-space pacing.

With both `QTCP_NATIVE_LINK_GSO=1` and `QTCP_KERNEL_TXTIME=1`, IPv4 link GSO uses `SCM_TXTIME` on AF_PACKET sockets. Each train contains at most 16 segments, spanning at most 200 µs between original scheduled send times. The aggregate's earliest send time is that of the last segment. Each segment is still charged its original IP/TCP wire-byte budget. Low-rate or oversized batches, unavailable routes, unsupported socket timing, or failed aggregate submission fall back to software batching with per-segment timing. `native_gso_timed_trains`, `native_gso_timed_segments`, and `native_gso_timing_fallbacks` report timed native trains, logical segments, and batches falling back because timing requirements were not met. Actual burst spacing and throughput depend on the qdisc and NIC.

This is an experimental backend, not the default; throughput and CPU benefits depend on the workload and kernel.
