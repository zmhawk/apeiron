# Link GSO, routing, and firewall deployment lab

**English** · [简体中文](TUNNELS-ROUTER.md)

Create a separate Linux network namespace for qtcp transport threads, attached to the application's network namespace through a dedicated veth pair. The router handles qtcp packets using ordinary IP forwarding. Inbound traffic passes through PREROUTING (including DNAT) and FORWARD before reaching the qtcp device; outbound traffic passes through PREROUTING, FORWARD, and POSTROUTING (including SNAT). Application listeners, authentication, backend connections, and DNS remain in their original namespace and can continue using local loopback addresses.

Requires Linux, iproute2 (including `tc`), nftables, iptables, and Python 3. Creating the topology and managing rules requires root; qtcp needs the appropriate `CAP_SYS_ADMIN`, `CAP_NET_RAW`, and `CAP_NET_ADMIN` permissions to enter the transport namespace, use link devices, and manage its firewall. The helper supports native IPv4/IPv6 routing and optional NAT, one address family per dedicated veth. The transport namespace must contain only lo and the designated veth, with the other end in the application's launch namespace.

## Outbound endpoint

The following addresses are examples only. Replace interfaces, networks, addresses, and ports for your deployment. First enable IPv4 forwarding in the routing namespace (`net.ipv4.ip_forward=1`), and permit necessary forwarding according to the existing firewall configuration.

```sh
sudo tools/qtcp-router.py create --namespace qtcp-client --host-if qc-host --transport-if qc-net \
    --host-address 192.0.2.1/30 --transport-address 192.0.2.2/30
sudo tools/qtcp-router.py policy --table qtcp_client --host-if qc-host --wan-if eth0 \
    --transport-ip 192.0.2.2 --peer 203.0.113.10:42000 --masquerade
```

Fixed SNAT is optional, e.g. `--snat 198.51.100.10:35000-35100`. Repeat `--peer` to permit multiple destination IP and TCP port pairs. Outbound qtcp connections use the local port pool 24000–24999.

Add the following transport parameters to the existing outbound TOML configuration:

```toml
[peers.server]
protocol = "tcp"
peer = "203.0.113.10"
port = 42000
interface = "qc-net"
local_ip = "192.0.2.2"
transport_namespace = "qtcp-client"
```

## Inbound endpoint

```sh
sudo tools/qtcp-router.py create --namespace qtcp-server --host-if qs-host --transport-if qs-net \
    --host-address 198.51.100.1/30 --transport-address 198.51.100.2/30
sudo tools/qtcp-router.py policy --table qtcp_server --host-if qs-host --wan-if eth0 \
    --transport-ip 198.51.100.2 --publish 203.0.113.10:42000:41000
```

```toml
[listen]
protocol = "tcp"
port = 41000
interface = "qs-net"
local_ip = "198.51.100.2"
transport_namespace = "qtcp-server"
```

Repeat `--publish` to specify multiple external addresses, external ports, and transport ports. The helper implements DNAT from the WAN; configure hairpin/OUTPUT NAT separately for host access to the external address. Configure TOML sections for services, forwarding, shared FEC keys, public-key fingerprints, etc. as usual. See [Tunnel configuration](TUNNELS.en.md) for full examples. Start the application on the host directly, without `ip netns exec`.

## IPv6 routing and NAT66

Enable IPv6 forwarding in the routing namespace (`net.ipv6.conf.all.forwarding=1`), allocate a routable IPv6 subnet to the transport veth, and ensure upstream routes reach that subnet. The client can select an explicit IPv6 peer and port; the server can open the transport port directly.

```sh
sudo tools/qtcp-router.py create --namespace qtcp-client6 --host-if qc6-host --transport-if qc6-net \
    --host-address 2001:db8:1::1/64 --transport-address 2001:db8:1::2/64
sudo tools/qtcp-router.py policy --table qtcp_client6 --host-if qc6-host --wan-if eth0 \
    --transport-ip 2001:db8:1::2 --peer '[2001:db8:2::2]:41000'
sudo tools/qtcp-router.py create --namespace qtcp-server6 --host-if qs6-host --transport-if qs6-net \
    --host-address 2001:db8:2::1/64 --transport-address 2001:db8:2::2/64
sudo tools/qtcp-router.py policy --table qtcp_server6 --host-if qs6-host --wan-if eth0 \
    --transport-ip 2001:db8:2::2 --listen-port 41000
```

Use the corresponding IPv6 `local_ip` and `peer` in TOML; other fields match IPv4. NAT66 may be used where necessary. IPv6 addresses with ports must be bracketed, e.g. `--snat '[2001:db8:3::10]:35000-35100'` or `--publish '[2001:db8:3::10]:42000:41000'`. `--masquerade` is also supported. The IPv6 firewall permits neighbor solicitations and advertisements with hop limit 255 on the dedicated veth and connection-related ICMPv6 errors. Native TCPv6 GSO uses kernel IPv6 routes and NDP neighbor tables, falling back to normal IPv6 routed sending if resolution fails. The current tunnel device MTU is fixed at 1400 bytes, requiring path MTU of at least 1400; dynamic TCP MSS reduction remains to be implemented.

## Firewall constraints

- The dedicated nftables table governs only the designated veth traffic, allowing explicitly configured TCP sessions and conntrack-related ICMP. Other veth forwarding and host INPUT traffic from the veth are dropped. Bidirectional conntrack and port translation are supported.
- Existing host FORWARD policy remains effective; configure prior OUTPUT rules in FORWARD according to the actual transport path. The helper does not change global forwarding switches, overwrite existing tables, or flush existing rules. Install policy before starting the tunnel.
- `manage_firewall` is enabled by default. It isolates kernel TCP only within the transport namespace and cleans up on exit. Native link GSO and software-segmentation fallback use the same veth path.
- After stopping the tunnel, remove the dedicated filtering table with `nft delete table inet qtcp_client`; if a NAT table was created, run `nft delete table ip qtcp_client` (use `ip6` for IPv6), then delete the namespace and veth with `ip netns del qtcp-client`. The server uses `qtcp_server` and `qtcp-server` respectively.

## Verification

```sh
cargo build --release --example qtcp_tunnel --features repair-fec
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv4-nat
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-routed
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-nat
sudo tools/qtcp-router-smoke.sh target/release/examples/qtcp_tunnel ipv6-masquerade
```

The test creates a two-endpoint topology in isolated mount and network namespaces, runs actual qtcp TCP tunnels with mutual public-key fingerprint authentication (default retransmission FEC enabled; set `QTCP_SMOKE_PROTOCOL=h2` to test H2), and checks exact 1 MiB bidirectional transfer, native GSO counters at both endpoints, SNAT/DNAT addresses and port translation, FORWARD drop counters for both directions of established connections, recovery after removal of deny rules, and cleanup on exit.
