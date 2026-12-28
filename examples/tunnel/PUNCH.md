# TCP hole punching (experiment)

Establish a fixed-target TCP tunnel between two authenticated qtcp peers behind separate NATs. The public coordinator observes each peer's kernel TCP source endpoint and exchanges endpoints over pinned TLS 1.3. Both peers reuse their respective source ports for qtcp simultaneous open; the coordinator carries no tunnel traffic.

## Run (Linux)

Build:

```sh
cargo build --release --example qtcp_tunnel --features repair-fec
```

Generate distinct keys on the coordinator and both peers with `qtcp_tunnel keygen node.key`. Exchange their printed SHA256 public-key fingerprints. Configure the coordinator (publicly reachable TCP port):

```toml
listen = "0.0.0.0:41000"
key = "coordinator.key"
dial_fingerprint = "<dial peer fingerprint>"
accept_fingerprint = "<accept peer fingerprint>"
```

Run `qtcp_tunnel punch-coordinator coordinator.toml`.

Dial peer:

```toml
role = "dial"
coordinator = "198.51.100.1:41000"
coordinator_fingerprint = "<coordinator fingerprint>"
peer_fingerprint = "<accept peer fingerprint>"
key = "dial.key"
listen = "127.0.0.1:18080"

[tuning]
fec_key = "<shared 64 hex digits>"
```

Accept peer:

```toml
role = "accept"
coordinator = "198.51.100.1:41000"
coordinator_fingerprint = "<coordinator fingerprint>"
peer_fingerprint = "<dial peer fingerprint>"
key = "accept.key"
target = "127.0.0.1:8080"

[tuning]
fec_key = "<same shared 64 hex digits>"
```

On each peer, run `sudo qtcp_tunnel punch peer.toml`; then connect to the dial peer's local listener. Each invocation serves one connection. The coordinator exits once both data-plane TLS handshakes complete. The peer transport owns only its specific TCP tuple.

This initial experiment supports one pair using a reusable NAT mapping and compatible simultaneous-open stateful filtering. It does not include automatic relay fallback, multiple concurrent sessions, or H2 integration.

## Test

In a disposable Linux VM/container with network administration capabilities, run the isolated namespace smoke test:

```sh
sudo unshare --mount --net --propagation private sh -c '
  mount -t tmpfs tmpfs /run/netns
  QTCP_BIN="$1" sh "$2" direct
' sh "$(realpath target/release/examples/qtcp_tunnel)" "$(realpath examples/tunnel/tests/punch-smoke.sh)"
```

Modes: `direct`, `direct-delayed` (asymmetric RTT), `blocked`, `wrong-pin`. Direct tests reject unsolicited inbound TCP on both NAT routers, terminate the coordinator, cut its path and verify a bidirectional payload. Negative tests verify unreachable peers and failed data-plane authentication do not reach the backend.
