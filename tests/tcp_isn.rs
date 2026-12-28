// Exercise actual emitted SYNs through the production (non-cfg(test)) library.
#![cfg(all(
    feature = "std",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "socket-tcp"
))]

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, Loopback, Medium, RxToken};
use smoltcp::socket::tcp::{Socket, SocketBuffer};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Packet, TcpPacket, TcpSeqNumber};

fn outgoing_syn(iface: &mut Interface, device: &mut Loopback) -> TcpSeqNumber {
    let mut socket = Socket::new(
        SocketBuffer::new(vec![0; 4096]),
        SocketBuffer::new(vec![0; 4096]),
    );
    socket
        .connect(iface.context(), (IpAddress::v4(127, 0, 0, 1), 9000), 49152)
        .unwrap();
    let mut sockets = SocketSet::new(vec![]);
    sockets.add(socket);
    iface.poll_egress(Instant::ZERO, device, &mut sockets);
    let (rx, _) = device.receive(Instant::ZERO).unwrap();
    rx.consume(|bytes| {
        let ip = Ipv4Packet::new_checked(bytes).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.syn());
        tcp.seq_number()
    })
}

#[test]
fn emitted_isns_use_independent_interface_secret_and_monotonic_clock() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let mut first_isns = Vec::new();
            for _ in 0..3 {
                let mut device = Loopback::new(Medium::Ip);
                // Keep the public non-cryptographic configuration seed identical.
                let mut config = Config::new(HardwareAddress::Ip);
                config.random_seed = 42;
                let mut iface = Interface::new(config, &mut device, Instant::ZERO);
                iface.update_ip_addrs(|addrs| {
                    addrs.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)).unwrap();
                });
                let first = outgoing_syn(&mut iface, &mut device);
                // Simulated immediate reuse of the same tuple at the same timestamp.
                let second = outgoing_syn(&mut iface, &mut device);
                assert_eq!(second, first + 1);
                first_isns.push(first);
            }
            // Independent uniformly random 32-bit outputs could all match with
            // probability 2^-64, rather than always as with the old seed.
            assert!(first_isns.iter().any(|seq| *seq != first_isns[0]));
        })
        .unwrap()
        .join()
        .unwrap();
}
