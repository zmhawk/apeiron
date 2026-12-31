# Apeiron Web UI

**English** · [简体中文](README.md)

Manage Apeiron Tunnel nodes, virtual IP addresses, and TCP/UDP port ACLs centrally. Built with Go 1.27, SQLite, and Vue 3; the frontend is embedded in a single binary.

## Build

Run in this directory:

```sh
(cd web && npm ci && npm run build)
go test ./...
go build -trimpath -o apeiron-webui .
```

## Start

```sh
./apeiron-webui --listen 100.64.0.10:19092 --db catalog.db \
  --tls-cert cert.pem --tls-key key.pem
```

Replace the listen address with the controller's Tailscale address. The certificate must match it; if using a domain, also specify `--public-host hostname:port`. Administrative operations are accessible only from the controller machine. Node enrollment proofs and controller configuration signatures both use ML-DSA-87. Back up the SQLite database securely: it holds the controller signing key and FEC keys.

## Usage

1. Open the controller dashboard, copy the node enrollment command, and start Tunnel on each node. For a private CA, add `--ca ca.pem`.
2. Approve nodes and select the addresses used to establish tunnel connections. Unapproved automatic enrollments are limited to 8 per source and 128 overall. Unconfigured pending records expire after 24 hours; approved nodes' polling does not consume pending enrollment capacity.
3. Create ACLs by selecting source nodes, target nodes, and permitted TCP/UDP ports. Optionally add a remark to identify the ACL's purpose.
4. On the source node, access a destination using its virtual IP and port, e.g. `ssh user@10.250.0.2`.

See [transparent access and centralized management](../../TRANSPARENT.en.md).
