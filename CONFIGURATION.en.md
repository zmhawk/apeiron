# Rust TCP library integration and configuration

**English** · [简体中文](CONFIGURATION.md)

> For the production userspace tunnel, see [Tunnel configuration](examples/TUNNELS.en.md): traditional SACK, retransmission FEC, and Smart Brutal by default. This document also retains the lower-level Rust library APIs. `SmartBrutalConfig::default()` itself belongs to an older low-level combination and is not the same as the current tunnel defaults.

This repository provides a **userspace TCP stack**, not a standalone application. The application supplies a device for sending and receiving IP packets or Ethernet frames, implements or selects smoltcp's `phy::Device`, and drives a `SocketSet` with an `Interface`. Policies are configured on **each `tcp::Socket`**; they neither affect the system's `std::net::TcpStream` nor change Linux kernel parameters.

## Linux receive backend and default reordering capacity

Linux applications enable the Cargo feature `phy-linux-tcp` (included in the default Cargo features) and use `phy::LinuxTcpDevice::<1400>::new(interface, local_ip, peer_ip, ports)`. Here, `1400` is an example IP MTU; `ports` uses `LinuxTcpPorts` to restrict remote and local ports. The Linux receive path defaults to nonblocking `recvmmsg`, fetching packets in batches without waiting for a full batch. Ordinary packets borrow the receive buffer directly; GRO records are split into segments while reusing the same buffer, avoiding per-packet allocation. This reduces copies in userspace reception; it does not mean end-to-end zero-copy.

The backend automatically reads Virtio metadata supplied by Linux network interfaces, splits GRO records, and completes checksums explicitly marked partial, without requiring NIC offloads to be disabled. The default mode fails explicitly when metadata is unavailable; only explicit selection of `LinuxTcpRxMode::LegacyIpv4` disables this behavior. Read receive counters with `rx_stats()` and wait on `rx_fd()` in the receive event loop. For single-packet polling, check `rx_buffered()` for records already buffered in userspace before deciding whether to sleep.

This backend supports controlled IPv4/IPv6 TCP endpoints on Linux and Ethernet interfaces without VLAN tags. IPv6 uses ordinary TCP packets without extension headers. It requires `CAP_NET_RAW`. Dual-stack applications can use `LinuxTcpDevice::new_ip` and `listen_ip`. When the latter uses `0.0.0.0` or `::`, it accepts only addresses owned by the local host and periodically refreshes the address list. Applications must enable AnyIP when driving the Interface and isolate the system TCP path for the relevant address family. The backend does not take over routing, firewalls, or system TCP RSTs. The AF_PACKET receive queue requests 32 MiB by default (Linux usually doubles the accounting value). With CAP_NET_ADMIN, if the normal request is clipped by the system limit, the backend automatically attempts RCVBUFFORCE for this socket alone without changing global parameters. `packet_rx_queue_stats()` reports the actual queue capacity and cumulative receive drops. Applications providing a custom `Device` must supply normal packets themselves; NIC metadata is not adapted automatically.

Low-level library constructors retain ordinary IP transmission by default; the Linux Tunnel example automatically attempts Native GSO by default. Configure `native_gso = false` to select normal routing.

When an application is authorized to send at the link layer, it can explicitly call `LinuxTcpDevice::enable_native_link_gso_auto(interface)` to enable native IPv4/IPv6 TCP GSO. A background worker resolves the kernel route, path MTU, egress interface, and ARP/NDP neighbor table for actual source and destination addresses; wildcard listeners also work. Ordinary routed transmission remains available when resolution is unavailable, cache entries expire, or submissions fail. Native GSO resumes automatically when the route recovers. The existing manually addressed `enable_native_link_gso` remains available for explicitly controlled devices. The library does not change host qdiscs, routes, or NIC offload settings. **AF_PACKET link-layer transmission bypasses ordinary IP OUTPUT firewall and NAT paths in its namespace; it is not an equivalent substitute.** To retain host firewall and NAT processing, the tunnel example supports a dedicated transport namespace and veth through the host FORWARD path; see [routing deployment](examples/TUNNELS-ROUTER.en.md).

With `std` enabled, TCP out-of-order assembly supports **8192 disjoint intervals** by default, without downstream build scripts or environment variables. The `no_std` default remains 4 to preserve embedded memory budgets. Explicit `assembler-max-segment-count-*` features and `SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT` can override the default (environment variables take priority). Segment capacity and receive-window bytes are distinct.

### Controlled-peer acknowledgment contract, segment batching, and bandwidth history

Mainline tunnels use traditional SACK with retransmission FEC. The low-level library also retains an experimental irrevocable-SACK interface. Selected data can be freed early only when both controlled endpoints explicitly opt into that contract; it is not the production tunnel default.

`set_smart_brutal` and `set_fixed_brutal` automatically configure the logical span and recovery-record budget. Query `controlled_peer_sack_active()`, use `send_room()` to find safe enqueue space, and send data with `send_slice()` or `send_slices()`. If too many short segments exhaust the record budget, only new data is paused; normal retransmission and acknowledgment continue.

Standard TCP peers are not supported on main; research on pure-Rust TCP compatibility is in the `experiments/rust-tcp-compat` branch. Both ends must be upgraded together. Application authentication remains the responsibility of upper layers.

The Linux TCP backend supports passing groups of TCP segments to `sendmmsg` by default. Within the pacing time budget, the library segments in software and calculates TCP checksums. Each packet references its header and original payload separately without copying the payload again; only the unsubmitted suffix must be retained and retried in batches. Software aggregation can span up to 65535 bytes of IP packet length. Each syscall handles a finite batch, not a forced sending rate or batch size. It still uses ordinary IP routing and firewall processing, not native GSO/TSO.

The small-block batch path is enabled only when the controlled contract is active and the device supports batching. `tx_stats()` reports actual groups, send calls, batch retries, and drops; a capability flag alone does not prove batching has occurred. The send socket requests a 4 MiB buffer (typically 8 MiB in Linux accounting). If the ordinary request is clipped and CAP_NET_ADMIN is available, it attempts SNDBUFFORCE for this socket only. With insufficient privileges it retains the system-permitted capacity, without changing global sysctl parameters. `tx_socket_buffer_bytes()` reports actual accounted capacity.

Smart Brutal shares verified delivery peaks within an `Interface` by directed local-IP/peer-IP path by default. It records the highest valid delivery rate in each of six four-hour daily slots. Existing history for the current slot is used to initialize probing, otherwise the all-time historical peak is used. Older peaks can still guide subsequent probing. Peaks are not removed due to inactivity, low workload, or the passage of time.

The built-in Linux TCP device persists history by default in the user state directory `$XDG_STATE_HOME/qtcp/bandwidth` (or `$HOME/.local/state/qtcp/bandwidth` if unset). Directional path identifiers are derived from interface, MAC, local IP, and peer IP, excluding ephemeral ports. History is loaded on device startup; a background thread merges and persists peaks, with no disk I/O in the ACK path. If storage is unavailable, in-memory history remains; `brutal_path_persistence_active()` reports persistence availability. Custom devices with stable identity from `Device::brutal_history_path()` also persist automatically; devices without a stable identity still share in-process history. Applications may use `brutal_path_bandwidth` and `remember_brutal_path_bandwidth` to export or import other trusted history, but ordinary tunnel deployments need not reimplement this.

## 1. Add the dependency

Add this fork's checkout directory to the application's `Cargo.toml` and adjust the path for your layout:

```toml
[dependencies]
smoltcp = { path = "../smoltcp", default-features = false, features = ["std", "medium-ip", "proto-ipv4", "socket-tcp"] }
```

This example uses IPv4 and an IP-layer device. Use `medium-ethernet` for Ethernet. These experimental policies require `alloc`, included by `std`. Applications using this fork should pin their version; `set_lab_*` is an experimental API, not a stable upstream smoltcp interface.

## 2. Create a socket and configure the policy

qtcp disables Nagle by default, allowing small segments before the preceding segment is acknowledged, avoiding unnecessary RTT delays for interactive traffic or the tail of TLS handshakes. Applications wanting fewer small packets can explicitly call `socket.set_nagle_enabled(true)`. This default does not change delayed ACK, retransmission, or congestion control.

The application selects its own configuration source (e.g. TOML or CLI) and passes values to the following APIs. **The library does not read the lab tool's `SMOL_*` runtime environment variables.** The example uses the full low-level Smart Brutal profile by default, or the same recovery behavior with a fixed goodput target.

```rust
use smoltcp::socket::tcp::{HostedBufferConfig, SmartBrutalConfig, Socket};

fn new_sender(fixed_bps: Option<u64>) -> Socket<'static> {
    let mut socket = Socket::new_hosted(HostedBufferConfig::default());
    let profile = SmartBrutalConfig::default();
    assert!(match fixed_bps {
        Some(rate) => socket.set_fixed_brutal(rate, profile),
        None => socket.set_smart_brutal(profile),
    });
    socket
}
```

`new_sender(None)` automatically adjusts rates; `new_sender(Some(100_000_000))` sets a fixed goodput target of 100 Mbps. Both low-level profiles default to retransmission copies and use the irrevocable-SACK contract without standard TCP fallback. The production benchmark uses qtcp at both ends. Set `SmartBrutalConfig::repair_copies = false` explicitly for comparisons without copies. Default RACK declares loss by send time, RTT, and the reordering tolerance window; enable `SmartBrutalConfig::rack_packet_shortcuts = true` only for experimental comparisons.

Once the socket is available:

1. Use `socket.connect(iface.context(), remote, local_port)` for outbound connections; use `socket.listen(local_port)` for inbound connections. Set the example policy **before** calling either method. A production controlled qtcp connection must configure matching acknowledgment contracts at both ends.
2. Register the socket in your application `SocketSet` with `sockets.add(socket)`. Call `iface.poll(now, &mut device, &mut sockets)` when the device is readable or timers expire; schedule the next wakeup with `iface.poll_delay(now, &sockets)`. Do not drive the stack only on reception. The Linux backend retains unsubmitted packets during local send backpressure. While `device.tx_pending()` is true, keep listening for readability on `rx_fd()` and schedule retries using `tx_retry_delay()` or writability on `tx_fd()`. `iface.poll_egress()` flushes queued packets the device has accepted but not yet submitted, even when the socket has no new data. A nonblocking send failure must not be treated as transmission to the network.
   The built-in Linux backend refreshes the monotonic clock inside `iface.poll()` during reception so a long ACK batch is not assigned a single timestamp. Custom devices with a real monotonic clock may implement `Device::poll_clock()`; otherwise the caller can step through `poll_maintenance(now)`, `poll_ingress_single(now, ...)`, and `poll_egress(now, ...)`, refreshing time promptly.
3. Send and receive application data with `send_slice` / `recv_slice`, advancing buffers by the actual number of bytes returned. The application manages devices, addresses, routes, and connection lifecycles. See the [smoltcp client example](examples/client.rs) for a full event loop.

## APIs and units

| API | Configuration meaning |
| --- | --- |
| `set_smart_brutal(config)` | Full low-level automatic profile: recovery, irrevocable SACK, bandwidth history, and automatic probing. |
| `set_fixed_brutal(target_bps, config)` | Full low-level fixed-rate profile with the same recovery and buffering; target is goodput payload bit/s, converted to a send budget using recent actual costs. History never overrides the explicit target. |
| `set_lab_brutal(target_bps, gain_tenths)` | Low-level experimental entry point; does not configure the complete qtcp profile. IP-layer total data sending target (new data, retransmissions, copies, and TCP/IP headers), in bit/s, must be positive. Window gain is in tenths; `5–100` means 0.5×–10×. Does not guarantee goodput. |
| `set_lab_bbr(true)` | Experimental BBRv1 comparison. Choose one of BBR, Brutal, or standalone pacing; do not stack them. |
| `set_lab_second_copy_target(loss_ppm, target_ppm, spacing_ms, lifetime_ms)` | Enable Brutal first, then configure the copy budget. Fixed estimate 0–100000 ppm, target 1–1000000 ppm, spacing 1–100 ms; `None` calculates lifetime automatically. `false` means parameters were rejected. Validate input parameters first, since some invalid values trigger assertions. |
| `set_brutal_repair_copy_policy(target_ppm, spacing_ms, max_extra)` | Online Brutal copy policy, called before connect/listen. Target ppm, spacing ms, extra-copy limit 1–5; loss is estimated from feedback rather than supplied. Second and subsequent ordinary retransmissions receive at least one additional copy. |
| `set_lab_every_repair_copy()` | Call after budget configuration for a fixed loss estimate. Optionally limit extra copies with `set_lab_second_copy_cap(1..=5)`. |
| `set_lab_every_repair_feedback()` | Alternative to the previous call. Online mode estimates original packet loss from ACK/SACK and normal retransmission records; set fixed loss to 0. If lifetime is explicitly configured, it must be strictly greater than five times spacing. Online mode defaults to at most five extra copies; the formal API may lower this cap. |

### Hosted TCP send and receive buffers

qtcp integrations running on general-purpose operating systems should use `Socket::new_hosted(HostedBufferConfig::default())`. The library supplies uniform per-connection defaults of **256 MiB receive and 256 MiB send**, for both clients and servers. The receive buffer retains out-of-order data and is advertised according to TCP window scaling; it is not a NIC queue. Override either capacity using `HostedBufferConfig::new(rx_bytes, tx_bytes)?` when memory or path requirements warrant it.

Default capacities accommodate high-bandwidth, high-RTT links and loss recovery. At 2.5 Gbps and 300 ms RTT, BDP is about 89.4 MiB; both buffers are approximately 2.9× BDP. The experimental irrevocable-SACK logical send span is 384 MiB without allocating that much payload memory in addition. Actual usage depends on allocator and workload; memory-constrained devices can explicitly configure smaller buffers. Embedded callers still supply their own storage via `Socket::new(rx, tx)`; no buffers are allocated by the library for them.

### Smart Brutal (default profile of the qtcp forwarder)

The actual qtcp forwarder selects Smart Brutal by default, with BBRv1 for benchmarks and BBR Next for experiments only. `Socket::new` alone does not choose congestion control on the application's behalf; integrations should explicitly select their defaults.

When a target is specified, use `set_fixed_brutal(target_bps, SmartBrutalConfig::default())` to retain the same recovery, copies, SACK, and pacing as the automatic profile; history never changes the fixed target. **Only when the application has selected Brutal without a target** should it call the following automatic profile; do not default all TCP connections lacking a rate setting to Brutal.

```rust
use smoltcp::socket::tcp::SmartBrutalConfig;

// Before connect/listen. Default cold start: 40 Mbps, congestion-window gain: 2.0×.
assert!(socket.set_smart_brutal(SmartBrutalConfig::default()));
```

The low-level profile enables phase-based pacing, RACK loss recovery, time-filtered timeout retransmission, feedback-based copies on the second and subsequent ordinary retransmissions (8 ms spacing, at most five extra copies, target group failure of 10 ppm), and the fixed irrevocable-SACK contract. Controlled Brutal connections coalesce cumulative ACKs for in-order data at sub-millisecond granularity based on measured RTT (at most 500 µs); reordering, gap filling, control packets, and necessary window updates are not delayed. Low-level nonproduction experimental sockets are unaffected.

Linux devices automatically use kernel-provided GRO metadata. Complete in-order data batches on controlled Brutal connections can be processed directly, and their cumulative ACK is processed once per batch. Reordering, window overlap, SACK, and control packets remain segment-by-segment. Only packets whose checksum has already been reconstructed by the device avoid repeating calculation; ordinary packets are still normally validated. The default logical send span is the larger of receive capacity and 1.5× send capacity (384 MiB by default); the physical send buffer is 256 MiB by default. Acknowledged data can be reclaimed, records are allocated dynamically by actual logical span, and bandwidth-sampling and RACK capacities are dimensioned by the upper bound of at least one payload byte per record, not a fixed number of packets or SACK intervals. Send payload is indexed by application write batch and reclaimed independently by MSS. Recently reclaimed complete MSS payloads can be reused within the same physical cache budget; an empty queue releases reserved payload, without changing SACK acknowledgment semantics.

When no new data is available, the head is in recovery or has already been retransmitted, no segment is marked lost awaiting retransmission, and cumulative acknowledgment remains blocked at an old gap, Brutal can initiate a quiet-tail probe two smoothed RTTs after the segment's last transmission. It also schedules other unacknowledged retransmitted segments to be sent when their own probe deadlines arrive. Separate gaps need not wait for head recovery one at a time; normal RACK/RTO scheduling and copy policy remain intact. If only the local FIN is unacknowledged, a controlled Brutal connection can probe once more two smoothed RTTs after the last normal FIN transmission, without delaying or canceling RTO. Comparison experiments can explicitly override the configuration; general TCP is unaffected.

`SmartBrutalConfig::historical_bps` explicitly supplies externally verified path history; default `None` does not disable automatic history. The library looks up learned peaks for the directed local/target path within the same Interface. With history, startup remains 90% of the historical goodput. After connecting, verified history and new connection peaks are retained instead of aging out of the recent delivery window. Cruise and queueing phases still use recent delivery rate. If a historical peak exceeds the usual probing target, the probing phase tries that peak and enters draining after one minimum RTT without counting a target as delivered bandwidth. Before a valid network delivery sample, the configured starting point is used; handshake packets and application idle time do not estimate bandwidth.

The automatic profile estimates bandwidth from valid ACK/SACK delivery samples, retaining the peak of the last 10 valid delivery rounds. Cold startup targets about 2.89× estimated delivery rate. Three consecutive valid rounds without at least 25% growth trigger a drain phase, then cyclical probing at 1.25, 0.75, and 1.0×. Phases progress by measured RTT and inflight data, not fixed-duration stages.

Both fixed and automatic Brutal target **payload goodput**, converting to a pacing budget using the recent ratio of unique first-transmission payload bytes to actual IP-layer transmitted bytes, including new data, retransmissions, FEC, copies, and TCP/IP headers. Pure ACKs, setup, and close control packets are sent independently and promptly; Ethernet and other link-layer overhead is excluded. The fixed profile expresses desired goodput, not a wire-rate cap or guarantee of physical capacity. Automatic probing increases or decreases based on delivered samples. The low-level `set_lab_brutal` still means an explicit wire-rate budget. `lab_brutal_auto_stats()` returns `[delivery rate model, persistable goodput peak, valid bandwidth sample count, target increase count, target decrease count]`. History stores goodput supported by consecutive valid delivery rounds, not probing targets or sending rates.

Connections on the same path share historical knowledge automatically, but not their send budgets. The library persists path history across processes by default but has no interprocess send-budget coordination. Production applications must manage concurrent budgets on the same path. The experimental Linux sender already stores history by path and four-hour slot and locks automatic probing instances for the same path; see [experimental sender configuration](tools/rust-tcp-sender/lab-configuration.en.md).

### BBR short-flow pacing comparison (experimental)

After selecting BBR and before connecting, set `set_lab_bbr_short_spacing_ms(ms)` for comparisons. 0 disables, 5–40 ms is configurable. Only normal single-segment sends with a small queue, high RTT, and no recovery receive extra credit (at most approximately eight segments per smoothed RTT), without enlarging congestion or receive windows. This is not Smart Brutal's default path. Async or nonblocking forwarders should also call `lab_delivery_workload(false)` when they know the application has temporarily run out of data, avoiding misinterpreting application idleness as insufficient bandwidth. The library independently excludes window-limited and recovery periods.

### BBR Next (experimental profile)

Call `socket.set_lab_bbr_next()` before `connect` / `listen`. It builds on this project's BBRv1, reuses existing SACK/RACK/TLP recovery, and can evolve independently rather than only adjusting BBRv1 parameters:

- **Batched ACKs:** Allow limited congestion-window headroom, without increasing pacing rate.
- **Startup encountering loss:** If retransmission RTT shows no obvious queueing, check at most two extra rounds per bandwidth plateau. At least 25% further growth resets both plateau count and recheck budget, avoiding confusing recovery throttling with path capacity.
- **ProbeRTT:** When measuring minimum RTT, Next sets the temporary inflight limit to roughly half the estimated BDP (at least four MSS). Once drained to the same threshold, it still waits a full 200 ms and an ACK round. BBRv1 continues to use four MSS.
- **Limit probing duration:** ProbeBW increases for at most two minimum RTTs (updated on ACK); during recovery, it can exit after one RTT at the earliest.
- **Retiming a long wait when ACKs raise the target:** Only when the existing clock would wait longer than one smoothed RTT (threshold at least 250 ms) is the remaining wait recalculated at the new rate. No extra send credit is granted; normal pacing and rate reductions stay unchanged. Enabled only in Next; comparison experiments can disable it with `set_lab_bbr_ack_retime(false)`.

**Negotiation and fallback.** Congestion control is a sender-side policy, so choosing Next manually does not require peer changes. If Next should be selected only for confirmed peer capability, set the socket to BBRv1 first, then pass the verified application-handshake version of the current peer connection to `negotiate_lab_bbr_next(Some(LAB_BBR_NEXT_V1))` after TCP connects but before sending any data in that direction. Missing, unknown, or late versions retain BBRv1; repeated calls do not revert an already selected Next connection. When capability is already confirmed before connection, choose with `set_lab_bbr_negotiated(verified_peer_version)`; `None` selects BBRv1. Neither API adds TCP options or stream bytes. They select experimental congestion control independently of the fixed acknowledgment contract.

#### Receive buffers for controlled desktop endpoints

General-purpose OS integrations use the Hosted TCP defaults above (256 MiB receive); selecting BBR Next does not change them. System TCP is unchanged, and ordinary peers are not assumed to adjust their window. The receiver advertises its own window. Choosing BBR Next is independent of local irrevocable-SACK configuration.

To explicitly adjust send capacity while retaining the default receive capacity:

```rust
use smoltcp::socket::tcp::{HostedBufferConfig, HostedBufferError, Socket};

fn new_managed_desktop_receiver(tx_bytes: usize) -> Result<Socket<'static>, HostedBufferError> {
    let buffers = HostedBufferConfig::new(HostedBufferConfig::DEFAULT_RX_BYTES, tx_bytes)?;
    Ok(Socket::new_hosted(buffers))
}
```

Receive buffers make room for out-of-order data beyond a gap, but cannot skip the head gap or replace the congestion window. Memory-constrained devices can explicitly choose smaller capacities; multi-connection applications should manage concurrency within their total memory budget.

Original experimental BBRv1 remains available with `socket.set_lab_bbr(true)` and does not automatically enable irrevocable SACK or retransmission copies. Controlled two-endpoint experiments may explicitly configure irrevocable SACK as below. For copy comparisons, also call `socket.set_lab_bbr_repair_feedback(10, 40, 280)` (target ppm, spacing ms, lifetime ms), which uses BBR's pacing and inflight windows without enabling Brutal. BBRv1 copy experiments must configure mature SACK/RACK recovery before connecting. The corresponding experimental sender switch is `SMOL_BBR_REPAIR_FEEDBACK=1`, not a library-read variable.

To verify startup rechecks separately, call `set_lab_bbr_startup_deferral_budget(Some(2))` before connection, limiting extra rechecks over all of Startup to two rounds. `Some(0)` disables; `None` retains the current two-per-plateau rule. This neither limits Startup with genuine growth nor changes send gains.

Another comparison disabled by default is `set_lab_bbr_startup_delivery_watermark(true)`. It validates the Startup growth watermark only using the rate of bytes first acknowledged across at least one minimum RTT (the smaller of this value and the existing maximum bandwidth sample), so an isolated peak does not reset the plateau counter. It does not change the bandwidth filter used for pacing/BDP or count application undersupply as a saturated path.

Call `set_lab_bbr_head_credit()` before connecting to enable the head-recovery experiment, disabled by default. When ordinary recovery credit is insufficient, only the already-lost head retransmission may temporarily exceed it by up to 1 MSS, at most once per smoothed RTT per connection. The receive window and pacing still apply; new data, copies, and loss detection receive no extra credit.

After enabling BBR copies, optionally call `socket.set_lab_bbr_copy_spare_only(true)` before connecting for a conservative copy-budget comparison. Before sending copies, reserve at least 4 MSS or 1/8 of the congestion window (whichever is greater) for ordinary data and retransmissions. Limit extra-copy inflight payload to 1 MSS or 1/16 of the window (whichever is greater). Normal retransmission priority, loss estimates, and pacing rate are unchanged. This switch defaults off.

### Copy count and online estimation

Per-segment mode schedules copies starting with the second ordinary retransmission, not only protecting the head. Find the minimum nonnegative integer `k` satisfying `p^(1+k) ≤ q`, where `p` is the loss probability of an individual copy, `q` the target probability of all copies being lost this time, and `1` the normal retransmission. For instance, `p=10%`, `q=10 ppm` needs one normal retransmission and four copies, exactly meeting the model target. The formula assumes independent losses and does not guarantee results under burst loss.

Online mode needs at least 128 recent valid samples to estimate loss rate. Starting with the second normal retransmission it schedules at least one copy; with insufficient or expired samples it schedules only that copy, without treating it as a probability guarantee. Pacing and send-window constraints still apply. `lab_feedback_copy_budgets()` reports fallback counts due to insufficient samples and budget saturation; `lab_copy_loss_feedback(now)` reports the current estimate and sample count.

### Irrevocable SACK for controlled endpoints

The full low-level Smart Brutal and fixed Brutal profiles always use this contract. Experimental controllers that join the same controlled data plane should configure mature RACK recovery before connection, then call `socket.set_controlled_peer_sack(seq_span_bytes)`; the span must not be smaller than the send buffer. Both sides must use compatible versions, and the receiver must not revoke selectively acknowledged data. If local preconditions fail, activation is rejected rather than falling back to standard acknowledgment semantics.

This contract neither enlarges the peer's receive window nor changes in-order delivery. It is not authentication: TCP setup precedes TLS authentication, so tunnel services must separately limit unauthenticated resource usage.

## Experimental tools

[Linux experimental sender configuration](tools/rust-tcp-sender/lab-configuration.en.md) records environment variables and reproduction commands separately; it is not the library's configuration mechanism.
