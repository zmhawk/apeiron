# Transparent TCP/UDP access

**English** · [简体中文](TRANSPARENT.md)

Each peer is represented by a virtual IP; connections retain the service's original port. Linux uses TPROXY and macOS uses PF to terminate TCP locally, then forwards the application byte stream through Apeiron H2 CONNECT. The remote authorizes the node's public key and TCP/UDP port ACL before connecting to the corresponding IPv4 or IPv6 loopback address.

UDP datagrams travel through independent H2 CONNECT streams. Both sides authorize specified ports with `udp_ports`; TCP permissions never imply UDP permissions or vice versa.

Configuration: [centralized controller or local TOML](TUNNELS.en.md). Complete local templates: [server.toml](tunnel/configs/server.toml), [client.toml](tunnel/configs/client.toml).

## Container bridges

On Linux, the local environment variable `APEIRON_INGRESS_INTERFACES=br-xxx,br-yyy` allows virtual-IP access from selected container bridges. Clients on these bridges share the node's ACL. By default, only the host has access.

## Centralized management

Nodes start with an HTTPS controller URL containing the controller signing-key fingerprint in its fragment. Once approved, they automatically fetch configuration based on their public-key identities. Report a listener via `--address IP --port 41000`, or enter it in the dashboard, then select the actual communication address.

The node verifies configuration signatures, saves `qtcp.key.controller-cache` atomically, and restarts local connection groups when configuration changes. When the controller is offline it uses its verified cache; it synchronizes new ACLs when the controller returns.

See [Apeiron Web UI](tunnel/webui/README.en.md).
