# Apeiron Tunnel

**English** · [简体中文](TUNNELS.md)

A reliable tunnel built on the Apeiron userspace TCP stack. Transparent TCP/UDP access uses HTTP/2 CONNECT multiplexing to reach remote services directly via virtual IP addresses and their original destination ports. Access is authorized by node public key and port.

Supports Linux and macOS (amd64 / arm64). Download `qtcp_tunnel` from [GitHub Releases](https://github.com/zmhawk/apeiron/releases), or build it yourself:

```sh
cargo build --release --example qtcp_tunnel --features phy-linux-tcp,repair-fec
```

## Centralized management

Start the [Apeiron Web UI](tunnel/webui/README.en.md), copy the registration command from the dashboard, and run it on each node:

```sh
sudo ./qtcp_tunnel --controller 'https://controller.example.com:19092#SHA512:...'
```

Nodes initiate registration and synchronize heartbeats and configuration versions every 15 seconds. They fetch and hot-reload changed configurations. For outbound-only nodes, authorized reverse TCP access reuses the H2 connection initiated by the node; UDP access requires a listening target. Select communication addresses, source and destination nodes, and TCP/UDP port ACLs in the dashboard. The controller allocates virtual IP addresses and manages keys and configuration centrally.

With a private CA, add `--ca ca.pem`. Configuration changes synchronize automatically; nodes use verified local cache when the controller is unavailable.

## Quick start

Without a controller, use the local TOML templates: [server.toml](tunnel/configs/server.toml) and [client.toml](tunnel/configs/client.toml).

1. Generate an identity at each endpoint with `qtcp_tunnel keygen qtcp.key`, and exchange public-key fingerprints.
2. Generate a FEC key using `openssl rand -hex 32`, and set it in `[defaults].fec_key` on both endpoints. Fill in the actual server IP, both public-key fingerprints, and permitted TCP/UDP ports.
3. Start the endpoints separately:

```sh
sudo ./qtcp_tunnel -c server.toml
sudo ./qtcp_tunnel -c client.toml
```

4. Access the destination directly from the client, e.g. `ssh user@10.250.0.2` or `https://10.250.0.2`.

Choose non-overlapping private IPv4 or ULA IPv6 virtual addresses. The destination forwards authorized traffic to the corresponding local loopback port. For UDP, the address family of the virtual IP determines whether the remote uses IPv4 or IPv6 loopback. A single TOML file can define both a listener and multiple outbound peers.

Local configuration and controller mode are mutually exclusive. Without arguments, the program reads `qtcp.toml` in the current directory.

## Public-key fingerprints and client permissions

TLS 1.3 requires SecP384r1MLKEM1024 hybrid post-quantum key exchange and ML-DSA-87 mutual Raw Public Key authentication. On first launch the program generates or reuses the ML-DSA-87 private key `qtcp.key` alongside the configuration. Run `qtcp_tunnel fingerprint qtcp.key` to view the SHA-512 public-key fingerprint (unpadded Base64 digest of the DER SPKI).

| Field | Meaning |
| --- | --- |
| `[listen]` | Local inbound tunnel listener; omit to disable incoming connections |
| `listen.protocol` / `port` | Use `h2` for transparent access; network listening port |
| `listen.transparent` | `true` enables transparent TCP port routing |
| `[clients.NAME]` | Incoming node's public-key fingerprint and permitted TCP/UDP ports |
| `clients.NAME.fingerprint` / `ports` | Public-key fingerprint and TCP port ACL; an empty list grants no access |
| `clients.NAME.udp_ports` | UDP port ACL, independent of TCP |
| `[peers.NAME]` | Outbound peer |
| `peer` / `port` / `protocol` | Peer's actual IP, tunnel port, and protocol |
| `virtual_ip` | Virtual IP used locally to access the peer |
| `peers.NAME.udp_ports` | UDP ports accessible through that virtual IP |
| `peers.NAME.tls.server_fingerprint` | Peer public-key fingerprint |
| `tls.key` | Optional identity private-key path; default `qtcp.key` |
| `local_ip` / `interface` | Optional local address and interface; outbound routing is detected automatically, listeners default to IPv4 + IPv6 |
| `max_connections` | Underlying TCP connection limit, default 8 |
| `max_h2_streams` | Maximum simultaneous TCP streams per H2 receiving listener group (shared across IPv4/IPv6 and all H2 sessions), default 1024; includes reverse standby streams, does not limit transfer rate, UDP counted independently |

Linux uses nftables TPROXY for virtual-IP access; macOS uses PF. See [transparent access](TRANSPARENT.en.md) for container bridges.

## UDP over H2

An independent CONNECT stream is established per UDP source and destination port. Datagrams use a two-byte length prefix to preserve message boundaries. Multiple UDP associations and TCP streams share an H2 session; UDP is subject to head-of-line blocking in the underlying reliable, ordered transport.

## Tuning

Omit tuning fields to use library defaults. Put shared tuning in `[defaults]`, with per-listener or per-peer overrides in `[listen.tuning]` or `[peers.NAME.tuning]`.

| Tuning field | Default and meaning |
| --- | --- |
| `rate_mbps` | `"auto"` for automatic probing; positive integer for fixed goodput target in Mbps |
| `cold_start_mbps` | 40, starting rate without path history |
| `window_gain` | 2.0, congestion-window multiplier of BDP |
| `receive_mib` / `send_mib` | 256 / 256, per-connection TCP receive/send buffers in MiB |
| `h2_receive_mib` | Follows TCP receive buffer |
| `controlled_span_mib` | Logical send span calculated automatically |
| `fec_enabled` | true, retransmission FEC |
| `fec_key` | 32-byte key represented by 64 hexadecimal characters; must match on both ends in local configuration |
| `fec_success_probability` | 0.9999, target used to plan retransmission FEC redundancy |
| `timeout_secs` | 60, TCP timeout in seconds; 0 disables timeout |
| `native_gso` | true, Linux automatically attempts Native GSO according to hardware and path capabilities |

Standalone TCP tunnels and fixed-service forwarding remain available. See the [isolated tunnel lab](TUNNELS-LAB.en.md) and [routing deployment lab](TUNNELS-ROUTER.en.md) for protocol verification and dedicated transport namespaces.
