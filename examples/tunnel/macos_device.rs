//! Native macOS Ethernet/BPF transport. The system route and neighbor table
//! select the next hop; the device validates ownership and the TCP tuple.
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    process::Command,
    time::{Duration, Instant as StdInstant},
};

const ETH: usize = 14;
const BPF_HDR: usize = 18;
const BIOCSBLEN: libc::c_ulong = 0xc0044266;
const BIOCGBLEN: libc::c_ulong = 0x40044266;
const BIOCSETF: libc::c_ulong = 0x80104267;
const BIOCSETIF: libc::c_ulong = 0x8020426c;
const BIOCGDLT: libc::c_ulong = 0x4004426a;
const BIOCIMMEDIATE: libc::c_ulong = 0x80044270;
const BIOCSHDRCMPLT: libc::c_ulong = 0x80044275;
const BIOCSSEESENT: libc::c_ulong = 0x80044277;
const BIOCGSTATS: libc::c_ulong = 0x4008426f;
const DLT_EN10MB: u32 = 1;
const QUEUE: usize = 256;

#[derive(Clone, Copy, Debug)]
pub enum MacTcpPorts {
    Accept {
        local_port: u16,
    },
    Dial {
        peer_port: u16,
        local_first: u16,
        local_last: u16,
    },
}
impl MacTcpPorts {
    fn incoming(self, src: u16, dst: u16) -> bool {
        match self {
            Self::Accept { local_port } => dst == local_port,
            Self::Dial {
                peer_port,
                local_first,
                local_last,
            } => src == peer_port && (local_first..=local_last).contains(&dst),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}
#[repr(C)]
struct Program {
    len: u32,
    insns: *const Insn,
}
fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}
fn jump(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

// Classic BPF, rejects all non-matching packets before entering userspace.
// Program uses Ethernet II, IPv4 header length, rejects fragments, and bounds
// both IP addresses and the role-specific TCP ports.
fn filter_scope(local: IpAddr, peer: Option<IpAddr>, ports: MacTcpPorts) -> Vec<Insn> {
    let mut p = vec![];
    let mut rejects = vec![];
    macro_rules! eq {
        ($load:expr,$k:expr) => {{
            p.push($load);
            rejects.push((p.len(), false));
            p.push(jump(0x15, $k));
        }};
    }
    match local {
        IpAddr::V4(local) => {
            eq!(stmt(0x28, 12), 0x0800);
            eq!(stmt(0x30, 23), 6);
            if let Some(IpAddr::V4(peer)) = peer { eq!(stmt(0x20, 26), u32::from(peer)); }
            if !local.is_unspecified() { eq!(stmt(0x20, 30), u32::from(local)); }
            p.push(stmt(0x28, 20));
            rejects.push((p.len(), true));
            p.push(jump(0x45, 0x3fff));
            p.push(stmt(0x30, 14));
            p.push(stmt(0x54, 0xf0));
            rejects.push((p.len(), false));
            p.push(jump(0x15, 0x40));
            p.push(stmt(0x30, 14));
            p.push(stmt(0x54, 0x0f));
            rejects.push((p.len(), false));
            p.push(jump(0x35, 5));
            p.push(stmt(0xb1, 14)); // X = IPv4 header bytes
        }
        IpAddr::V6(local) => {
            eq!(stmt(0x28, 12), 0x86dd);
            eq!(stmt(0x30, 20), 6); // direct TCP; no fragmented/extension chain
            p.push(stmt(0x30, 14));
            p.push(stmt(0x54, 0xf0));
            rejects.push((p.len(), false));
            p.push(jump(0x15, 0x60));
            if let Some(IpAddr::V6(peer)) = peer {
                for (i, word) in peer.octets().chunks_exact(4).enumerate() {
                    eq!(stmt(0x20, 22 + i as u32 * 4), u32::from_be_bytes(word.try_into().unwrap()));
                }
            }
            if !local.is_unspecified() {
                for (i, word) in local.octets().chunks_exact(4).enumerate() {
                    eq!(stmt(0x20, 38 + i as u32 * 4), u32::from_be_bytes(word.try_into().unwrap()));
                }
            }
            p.push(stmt(0x01, 40)); // X = fixed IPv6 header bytes
        }
    }
    match ports {
        MacTcpPorts::Accept { local_port } => {
            eq!(stmt(0x48, 16), u32::from(local_port));
        }
        MacTcpPorts::Dial {
            peer_port,
            local_first,
            local_last,
        } => {
            eq!(stmt(0x48, 14), u32::from(peer_port));
            p.push(stmt(0x48, 16));
            rejects.push((p.len(), false));
            p.push(jump(0x35, u32::from(local_first)));
            rejects.push((p.len(), true));
            p.push(jump(0x25, u32::from(local_last)));
        }
    }
    p.push(stmt(0x06, 65535));
    let reject = p.len();
    p.push(stmt(0x06, 0));
    for (at, on_true) in rejects {
        let offset = (reject - at - 1) as u8;
        if on_true {
            p[at].jt = offset;
        } else {
            p[at].jf = offset;
        }
    }
    p
}

#[derive(Clone, Debug)]
struct Scope {
    local: IpAddr,
    peer: Option<IpAddr>,
    owned: Vec<IpAddr>,
    ports: MacTcpPorts,
}
impl Scope {
    fn accepts_local(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.local.is_ipv4() &&
            if self.local.is_unspecified() { self.owned.contains(&ip) } else { ip == self.local }
    }
    fn packet<'a>(&self, frame: &'a [u8], inbound: bool) -> Option<(&'a [u8], IpAddr)> {
        let ip = frame.get(ETH..)?;
        let (src, dst, hdr, len) = match frame.get(12..14)? {
            [8, 0] if ip.len() >= 40 && ip[0] >> 4 == 4 && ip[9] == 6 => {
                let hdr = usize::from(ip[0] & 15) * 4;
                let len = usize::from(u16::from_be_bytes([ip[2],ip[3]]));
                if hdr < 20 || u16::from_be_bytes([ip[6],ip[7]]) & 0x3fff != 0 { return None; }
                (IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(&ip[12..16]).ok()?)),
                 IpAddr::V4(Ipv4Addr::from(<[u8;4]>::try_from(&ip[16..20]).ok()?)), hdr,len)
            }
            [0x86,0xdd] if ip.len() >= 60 && ip[0] >> 4 == 6 && ip[6] == 6 => {
                (IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(&ip[8..24]).ok()?)),
                 IpAddr::V6(Ipv6Addr::from(<[u8;16]>::try_from(&ip[24..40]).ok()?)), 40,
                 40+usize::from(u16::from_be_bytes([ip[4],ip[5]])))
            }
            _ => return None,
        };
        if len < hdr+20 || len > ip.len() { return None; }
        let (local,remote) = if inbound { (dst,src) } else { (src,dst) };
        if !self.accepts_local(local) || remote.is_unspecified() || remote.is_multicast()
            || remote.is_loopback() || self.peer.is_some_and(|p| p != remote) { return None; }
        let a = u16::from_be_bytes([ip[hdr],ip[hdr+1]]);
        let b = u16::from_be_bytes([ip[hdr+2],ip[hdr+3]]);
        if !(if inbound { self.ports.incoming(a,b) } else { self.ports.incoming(b,a) }) { return None; }
        let tcp_hdr = usize::from(ip[hdr+12] >> 4)*4;
        if tcp_hdr < 20 || hdr+tcp_hdr > len { return None; }
        Some((&ip[..len],remote))
    }
}
#[cfg(test)]
fn filter(local: Ipv4Addr, peer: Ipv4Addr, ports: MacTcpPorts) -> Vec<Insn> {
    filter_scope(local.into(),Some(peer.into()),ports)
}
#[cfg(test)]
fn packet(frame: &[u8], local: Ipv4Addr, peer: Ipv4Addr, ports: MacTcpPorts, inbound: bool) -> Option<&[u8]> {
    Scope{local:local.into(),peer:Some(peer.into()),owned:vec![],ports}.packet(frame,inbound).map(|(p,_)|p)
}
fn record(buf: &[u8], start: usize) -> Option<(std::ops::Range<usize>, usize)> {
    let h = buf.get(start..start.checked_add(BPF_HDR)?)?;
    let cap = u32::from_ne_bytes(h[8..12].try_into().ok()?) as usize;
    let wire = u32::from_ne_bytes(h[12..16].try_into().ok()?) as usize;
    let hdr = u16::from_ne_bytes(h[16..18].try_into().ok()?) as usize;
    if hdr < BPF_HDR || cap != wire || cap == 0 {
        return None;
    }
    let a = start.checked_add(hdr)?;
    let b = a.checked_add(cap)?;
    if b > buf.len() {
        return None;
    }
    let next = if b == buf.len() {
        b
    } else {
        (b.checked_add(3)?) & !3
    };
    if next > buf.len() {
        return None;
    }
    Some((a..b, next))
}
fn ioctl<T>(fd: RawFd, cmd: libc::c_ulong, v: &mut T) -> io::Result<()> {
    if unsafe { libc::ioctl(fd, cmd, v) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn open_bpf() -> io::Result<OwnedFd> {
    for i in 0..256 {
        let path = std::ffi::CString::new(format!("/dev/bpf{i}")).unwrap();
        let n = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if n >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(n) });
        }
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EBUSY) {
            return Err(e);
        }
    }
    Err(io::Error::other("all BPF devices busy"))
}
fn output(program: &str, args: &[&str]) -> io::Result<String> {
    let r = Command::new(program).args(args).output()?;
    if !r.status.success() {
        return Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&r.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&r.stdout).into_owned())
}
fn mac(s: &str) -> io::Result<[u8; 6]> {
    let fields: Vec<_> = s.split(':').collect();
    let mut a = [0; 6];
    if fields.len() != 6 {
        return Err(io::Error::other("invalid Ethernet address"));
    }
    for (o, x) in a.iter_mut().zip(fields) {
        *o = u8::from_str_radix(x, 16).map_err(io::Error::other)?
    }
    if a == [0; 6] || a[0] & 1 != 0 {
        return Err(io::Error::other("non-unicast Ethernet address"));
    }
    Ok(a)
}
fn field<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    out.lines().find_map(|line| line.trim().strip_prefix(name).map(str::trim))
}
fn plain_ip(s: &str) -> Option<IpAddr> { s.split('%').next()?.parse().ok() }
fn route_table(peer: Option<IpAddr>, family_v6: bool, interface: Option<&str>) -> io::Result<String> {
    let query = peer.map_or_else(|| "default".to_owned(), |p|p.to_string());
    let mut args = vec!["-n","get"];
    if family_v6 { args.push("-inet6"); }
    if let Some(dev)=interface { args.extend(["-ifscope",dev]); }
    args.push(&query);
    output("/sbin/route",&args)
}
fn interface_info(interface: &str) -> io::Result<String> {
    if interface.is_empty() || interface.len() >= libc::IF_NAMESIZE ||
        !interface.bytes().all(|b|b.is_ascii_alphanumeric()) {
        return Err(io::Error::other("invalid macOS interface"));
    }
    output("/sbin/ifconfig",&[interface])
}
fn addresses(info: &str) -> Vec<IpAddr> {
    info.lines().filter_map(|l|{
        let mut w=l.split_whitespace();
        if !matches!(w.next(),Some("inet"|"inet6")) {return None;}
        plain_ip(w.next()?)
    }).filter(|p| !p.is_unspecified() && !p.is_loopback() && !p.is_multicast()).collect()
}
fn interface_index(interface:&str) -> io::Result<u32> {
    let name=std::ffi::CString::new(interface).map_err(io::Error::other)?;
    let idx=unsafe{libc::if_nametoindex(name.as_ptr())};
    if idx==0 { Err(io::Error::last_os_error()) } else { Ok(idx) }
}
pub(super) fn resolve_route(peer: Option<IpAddr>, interface: Option<&str>, local: Option<IpAddr>) -> io::Result<(String,IpAddr)> {
    let v6 = peer.or(local).is_some_and(|p|p.is_ipv6());
    let route;
    let dev=if let (None,Some(dev))=(peer,interface) {dev}else{
        route=route_table(peer,v6,interface).or_else(|e|{
            if peer.is_none()&&v6&&interface.is_none(){route_table(None,false,None)}else{Err(e)}
        })?;
        let dev=field(&route,"interface:").ok_or_else(||io::Error::other("macOS route has no interface"))?;
        if interface.is_some_and(|i|i!=dev) {return Err(io::Error::other("route/interface mismatch"));}
        dev
    };
    let info=interface_info(dev)?;
    if !info.lines().any(|l|l.trim_start().starts_with("ether ")) {
        return Err(io::Error::other("macOS native transport requires an Ethernet/Wi-Fi route"));
    }
    let owned=addresses(&info);
    let ip=if let Some(ip)=local {ip}
        else if let Some(peer)=peer {
            // UDP connect performs source-address/route selection without transmitting.
            let bind=if v6 {"[::]:0"}else{"0.0.0.0:0"};
            let socket=UdpSocket::bind(bind)?;
            let idx=interface_index(dev)?;
            let (level,opt)=if v6 {(libc::IPPROTO_IPV6,libc::IPV6_BOUND_IF)}else{(libc::IPPROTO_IP,libc::IP_BOUND_IF)};
            if unsafe{libc::setsockopt(socket.as_raw_fd(),level,opt,(&idx as *const u32).cast(),4)}!=0{
                return Err(io::Error::last_os_error());
            }
            let dst=match peer {
                IpAddr::V6(p)=>SocketAddr::V6(std::net::SocketAddrV6::new(p,9,0,if p.is_unicast_link_local(){idx}else{0})),
                _=>SocketAddr::new(peer,9)
            };
            socket.connect(dst)?;
            socket.local_addr()?.ip()
        } else if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    if !ip.is_unspecified() && !owned.contains(&ip) {return Err(io::Error::other("local IP is not owned by selected interface"));}
    Ok((dev.to_owned(),ip))
}
fn next_hop(route: &str, peer: IpAddr) -> IpAddr {
    if field(route,"flags:").is_some_and(|f| f.contains("GATEWAY")) {
        field(route,"gateway:").and_then(plain_ip).unwrap_or(peer)
    }else{peer}
}
fn neighbor(interface:&str, hop:IpAddr)->io::Result<[u8;6]>{
    let lookup=|| -> io::Result<[u8;6]>{
        let table=if hop.is_ipv4(){output("/usr/sbin/arp",&["-an"])?}else{output("/usr/sbin/ndp",&["-an"])?};
        let addr=table.lines().find_map(|l|{
            let w:Vec<_>=l.split_whitespace().collect();
            if hop.is_ipv4(){
                if w.get(1).and_then(|t|plain_ip(t.trim_matches(['(',')'])))!=Some(hop)||!w.windows(2).any(|p|p==["on",interface]){return None;}
                w.windows(2).find(|p|p[0]=="at").map(|p|p[1])
            }else{
                if w.first().and_then(|t|plain_ip(t))!=Some(hop)||w.get(2)!=Some(&interface){return None;}
                w.get(1).copied()
            }
        }).ok_or_else(||io::Error::other("next-hop neighbor unavailable"))?;
        mac(addr)
    };
    if let Ok(addr)=lookup(){return Ok(addr);}
    // Trigger ordinary kernel ARP/NDP on the selected link, never modify the
    // route or neighbor table. A single ICMP request is sufficient even when
    // the destination does not answer ICMP.
    let target=if hop.is_ipv6() && matches!(hop,IpAddr::V6(p) if p.is_unicast_link_local()){
        format!("{hop}%{interface}")
    }else{hop.to_string()};
    let mut cmd=if hop.is_ipv4(){let mut c=Command::new("/sbin/ping");c.args(["-c","1","-W","1000","-b",interface]);c}
        else{let mut c=Command::new("/sbin/ping6");c.args(["-c","1","-W","1000","-I",interface]);c};
    let _=cmd.arg(&target).output();
    lookup()
}
fn route_mac(interface:&str, peer:IpAddr)->io::Result<[u8;6]>{
    let route=route_table(Some(peer),peer.is_ipv6(),Some(interface))?;
    if field(&route,"interface:")!=Some(interface) {return Err(io::Error::other("next hop route changed"));}
    neighbor(interface,next_hop(&route,peer))
}
#[derive(Debug, Default)]
pub struct TxStats {
    pub sent: u64,
    pub backpressure: u64,
    pub failed: u64,
}
#[derive(Debug, Default)]
pub struct RxStats {
    pub records: u64,
    pub rejected: u64,
}
struct Sender {
    fd: RawFd,
    scope: Scope,
    interface: String,
    own: [u8; 6],
    routes: BTreeMap<IpAddr, ([u8;6],StdInstant)>,
    pending: VecDeque<Vec<u8>>,
    stats: TxStats,
    error: Option<io::Error>,
}
impl Sender {
    fn put(&mut self, mut frame: Vec<u8>) {
        if self.error.is_some() {
            return;
        }
        let Some((_, remote)) = self.scope.packet(&frame, false) else {
            self.error = Some(io::Error::other("out-of-scope macOS TX packet")); return;
        };
        let next=match self.routes.get(&remote).filter(|(_,at)|at.elapsed()<Duration::from_secs(30)).map(|(mac,_)|*mac) {
            Some(mac)=>mac,
            None=>match route_mac(&self.interface,remote) {
                Ok(mac)=>{ if self.routes.len()>=4096 {self.routes.clear();} self.routes.insert(remote,(mac,StdInstant::now())); mac }
                Err(e)=>{ self.stats.failed+=1; eprintln!("qtcp neighbor lookup: {e}"); return }
            }
        };
        frame[..6].copy_from_slice(&next);
        frame[6..12].copy_from_slice(&self.own);
        if self.pending.len() >= QUEUE {
            self.error = Some(io::Error::other("macOS TX queue overflow"));
            return;
        }
        self.pending.push_back(frame);
        self.flush();
    }
    fn flush(&mut self) -> bool {
        while let Some(frame) = self.pending.front() {
            if self.error.is_some() {
                return false;
            }
            let n = unsafe { libc::write(self.fd, frame.as_ptr().cast(), frame.len()) };
            if n == frame.len() as isize {
                self.pending.pop_front();
                self.stats.sent += 1;
                continue;
            }
            let e = if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::other("short BPF frame write")
            };
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS) {
                self.stats.backpressure += 1;
                return false;
            }
            self.stats.failed += 1;
            self.error = Some(e);
            return false;
        }
        true
    }
}
pub struct MacTcpDevice<const MTU: usize> {
    fd: OwnedFd,
    buf: Vec<u8>,
    used: usize,
    pos: usize,
    scope: Scope,
    tx: Sender,
    rx: RxStats,
    rx_error: Option<io::Error>,
}
impl<const MTU: usize> MacTcpDevice<MTU> {
    pub fn new_ip(
        interface: &str,
        local: IpAddr,
        peer: IpAddr,
        ports: MacTcpPorts,
    ) -> io::Result<Self> {
        Self::open(interface,local,Some(peer),ports)
    }
    fn open(interface:&str,local:IpAddr,peer:Option<IpAddr>,ports:MacTcpPorts)->io::Result<Self>{
        if peer.is_some_and(|p|p.is_ipv4()!=local.is_ipv4()||p==local||p.is_unspecified()||p.is_loopback()||p.is_multicast()) {
            return Err(io::Error::other("invalid peer address"));
        }
        let (interface,local)=resolve_route(peer,(!interface.is_empty()).then_some(interface),Some(local))?;
        let info=interface_info(&interface)?;
        let mtu=info.split_whitespace().skip_while(|&w|w!="mtu").nth(1).and_then(|w|w.parse::<usize>().ok());
        if mtu.is_none_or(|m|m<MTU) {return Err(io::Error::other("interface MTU too small"));}
        let own=mac(info.lines().find_map(|l|l.trim().strip_prefix("ether ")).ok_or_else(||io::Error::other("missing MAC"))?.trim())?;
        let scope=Scope{local,peer,owned:addresses(&info),ports};
        let mut routes=BTreeMap::new();
        if let Some(peer)=peer {routes.insert(peer,(route_mac(&interface,peer)?,StdInstant::now()));}

        let fd = open_bpf()?;
        let raw = fd.as_raw_fd();
        let mut size = 1024 * 1024u32;
        ioctl(raw, BIOCSBLEN, &mut size)?;
        let mut req = [0u8; 32];
        req[..interface.len()].copy_from_slice(interface.as_bytes());
        ioctl(raw, BIOCSETIF, &mut req)?;
        let mut dlt = 0u32;
        ioctl(raw, BIOCGDLT, &mut dlt)?;
        if dlt != DLT_EN10MB {
            return Err(io::Error::other("macOS BPF requires Ethernet link"));
        }
        // No reads before the exact filter is installed (BIOCSETF flushes).
        let code = filter_scope(local, peer, ports);
        let mut prog = Program {
            len: code.len() as u32,
            insns: code.as_ptr(),
        };
        ioctl(raw, BIOCSETF, &mut prog)?;
        ioctl(raw, BIOCSSEESENT, &mut 0u32)?;
        ioctl(raw, BIOCIMMEDIATE, &mut 1u32)?;
        ioctl(raw, BIOCSHDRCMPLT, &mut 1u32)?;
        ioctl(raw, BIOCGBLEN, &mut size)?;
        if (size as usize) < ETH + MTU + BPF_HDR {
            return Err(io::Error::other("BPF buffer too small"));
        }
        Ok(Self {
            fd,
            buf: vec![0; size as usize],
            used: 0,
            pos: 0,
            scope: scope.clone(),
            tx: Sender {
                fd: raw,
                scope,
                interface,
                own,
                routes,
                pending: VecDeque::new(),
                stats: TxStats::default(),
                error: None,
            },
            rx: RxStats::default(),
            rx_error: None,
        })
    }
    pub fn listen_ip(interface: &str, local: IpAddr, port: u16) -> io::Result<Self> {
        Self::open(interface,local,None,MacTcpPorts::Accept{local_port:port})
    }
    pub fn rx_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    pub fn tx_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
    pub fn tx_pending(&self) -> bool {
        !self.tx.pending.is_empty()
    }
    pub fn rx_buffered(&self) -> bool {
        self.pos < self.used
    }
    pub fn tx_retry_delay(&self) -> Option<Duration> {
        self.tx_pending().then_some(Duration::from_millis(1))
    }
    pub fn begin_ingress_ack_syscall_batch(&mut self) {}
    pub fn end_ingress_ack_syscall_batch(&mut self) {}
    pub fn tx_stats(&self) -> &TxStats {
        &self.tx.stats
    }
    pub fn rx_stats(&self) -> &RxStats {
        &self.rx
    }
    pub fn tx_socket_buffer_bytes(&self) -> Option<usize> {
        None
    }
    pub fn packet_rx_queue_stats(&self) -> io::Result<[u32; 2]> {
        let mut s = [0; 2];
        ioctl(self.rx_fd(), BIOCGSTATS, &mut s)?;
        Ok(s)
    }
    pub fn take_error(&mut self) -> Option<io::Error> {
        self.rx_error.take().or_else(|| self.tx.error.take())
    }
}
pub struct Incoming<'a>(&'a [u8]);
impl RxToken for Incoming<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
pub struct Outgoing<'a>(&'a mut Sender);
impl TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len + ETH];
        let r = f(&mut frame[ETH..]);
        frame[12..14].copy_from_slice(if self.0.scope.local.is_ipv4(){&[8,0]}else{&[0x86,0xdd]});
        self.0.put(frame);
        r
    }
}
impl<const MTU: usize> Device for MacTcpDevice<MTU> {
    type RxToken<'a>
        = Incoming<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Outgoing<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.rx_error.is_some() || self.tx.error.is_some() {
            return None;
        }
        loop {
            if self.pos >= self.used {
                let n = unsafe {
                    libc::read(self.rx_fd(), self.buf.as_mut_ptr().cast(), self.buf.len())
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if e.kind() != io::ErrorKind::WouldBlock {
                        self.rx_error = Some(e)
                    }
                    return None;
                }
                if n == 0 {
                    return None;
                }
                self.used = n as usize;
                self.pos = 0;
            }
            let Some((range, next)) = record(&self.buf[..self.used], self.pos) else {
                self.rx.rejected += 1;
                self.pos = self.used;
                continue;
            };
            self.pos = next;
            self.rx.records += 1;
            let valid = self.buf[range.clone()].get(..6)==Some(self.tx.own.as_slice())
                && self.scope.packet(&self.buf[range.clone()],true).is_some_and(|(p,_)|p.len()<=MTU);
            if valid {
                let (p,_)=self.scope.packet(&self.buf[range],true).unwrap();
                return Some((Incoming(p),Outgoing(&mut self.tx)));
            }
            self.rx.rejected += 1;
        }
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        self.tx.flush();
        if self.tx.error.is_none() && self.tx.pending.len() < QUEUE {
            Some(Outgoing(&mut self.tx))
        } else {
            None
        }
    }
    fn poll_tx(&mut self) -> bool {
        self.tx.flush()
    }
    fn poll_clock(&self) -> Option<fn() -> Instant> {
        Some(|| Instant::from(std::time::Instant::now()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const DIAL: MacTcpPorts = MacTcpPorts::Dial {
        peer_port: 41000,
        local_first: 24000,
        local_last: 24999,
    };
    fn frame(src: u16, dst: u16, ihl: usize) -> Vec<u8> {
        let mut b = vec![0; ETH + ihl + 20];
        b[12..14].copy_from_slice(&[8, 0]);
        let ip = &mut b[ETH..];
        ip[0] = 0x40 | (ihl / 4) as u8;
        ip[2..4].copy_from_slice(&((ihl + 20) as u16).to_be_bytes());
        ip[9] = 6;
        ip[12..16].copy_from_slice(&PEER.octets());
        ip[16..20].copy_from_slice(&LOCAL.octets());
        ip[ihl..ihl + 2].copy_from_slice(&src.to_be_bytes());
        ip[ihl + 2..ihl + 4].copy_from_slice(&dst.to_be_bytes());
        ip[ihl + 12] = 0x50;
        b
    }
    #[repr(C)]
    struct PcapHeader {
        ts: libc::timeval,
        caplen: u32,
        len: u32,
    }
    #[link(name = "pcap")]
    unsafe extern "C" {
        fn pcap_offline_filter(p: *const Program, h: *const PcapHeader, b: *const u8) -> i32;
    }
    fn accepted_filter(b: &[u8], ports: MacTcpPorts) -> bool {
        let insns = filter(LOCAL, PEER, ports);
        let p = Program {
            len: insns.len() as u32,
            insns: insns.as_ptr(),
        };
        let h = PcapHeader {
            ts: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            caplen: b.len() as u32,
            len: b.len() as u32,
        };
        (unsafe { pcap_offline_filter(&p, &h, b.as_ptr()) }) != 0
    }
    #[test]
    fn bpf_exact_tuple_and_variable_ipv4_header() {
        for ihl in [20, 24, 60] {
            for (src, dst, expected) in [
                (41000, 24000, true),
                (41000, 24999, true),
                (41000, 23999, false),
                (41000, 25000, false),
                (41001, 24000, false),
            ] {
                let b = frame(src, dst, ihl);
                assert_eq!(accepted_filter(&b, DIAL), expected);
                assert_eq!(packet(&b, LOCAL, PEER, DIAL, true).is_some(), expected);
            }
        }
        let a = MacTcpPorts::Accept { local_port: 41000 };
        assert!(accepted_filter(&frame(23456, 41000, 20), a));
        assert!(!accepted_filter(&frame(23456, 41001, 20), a));
    }
    #[test]
    fn bpf_rejects_other_hosts_protocols_fragments_and_truncation() {
        let b = frame(41000, 24000, 20);
        for (offset, value) in [
            (12, 0x86),
            (23, 17),
            (26, 193),
            (30, 193),
            (20, 0x20),
            (21, 1),
            (14, 0x44),
        ] {
            let mut bad = b.clone();
            bad[offset] = value;
            assert!(!accepted_filter(&bad, DIAL), "{offset}");
            assert!(packet(&bad, LOCAL, PEER, DIAL, true).is_none(), "{offset}");
        }
        for n in 0..ETH + 24 {
            assert!(!accepted_filter(&b[..n], DIAL));
        }
        for n in 0..b.len() {
            assert!(packet(&b[..n], LOCAL, PEER, DIAL, true).is_none());
        }
    }
    #[test]
    fn outbound_scope_is_reverse_of_incoming() {
        let mut b = frame(24000, 41000, 20);
        b[ETH + 12..ETH + 16].copy_from_slice(&LOCAL.octets());
        b[ETH + 16..ETH + 20].copy_from_slice(&PEER.octets());
        assert!(packet(&b, LOCAL, PEER, DIAL, false).is_some());
        assert!(packet(&b, LOCAL, PEER, DIAL, true).is_none());
    }
    fn frame6(local:Ipv6Addr,peer:Ipv6Addr,src:u16,dst:u16)->Vec<u8>{
        let mut b=vec![0;ETH+60];b[12..14].copy_from_slice(&[0x86,0xdd]);
        let ip=&mut b[ETH..];ip[0]=0x60;ip[4..6].copy_from_slice(&20u16.to_be_bytes());ip[6]=6;
        ip[8..24].copy_from_slice(&peer.octets());ip[24..40].copy_from_slice(&local.octets());
        ip[40..42].copy_from_slice(&src.to_be_bytes());ip[42..44].copy_from_slice(&dst.to_be_bytes());ip[52]=0x50;b
    }
    fn matches_filter(b:&[u8],code:&[Insn])->bool {
        let p=Program{len:code.len() as u32,insns:code.as_ptr()};
        let h=PcapHeader{ts:libc::timeval{tv_sec:0,tv_usec:0},caplen:b.len() as u32,len:b.len() as u32};
        unsafe{pcap_offline_filter(&p,&h,b.as_ptr())!=0}
    }
    #[test]
    fn ipv6_exact_scope_and_wildcard_local_ownership(){
        let local:Ipv6Addr="2001:db8::2".parse().unwrap();let peer:Ipv6Addr="2001:db8::1".parse().unwrap();
        let packet=frame6(local,peer,41000,24000);
        let scope=Scope{local:local.into(),peer:Some(peer.into()),owned:vec![],ports:DIAL};
        let code=filter_scope(scope.local,scope.peer,DIAL);
        assert!(matches_filter(&packet,&code));assert!(scope.packet(&packet,true).is_some());
        for n in 0..packet.len(){assert!(scope.packet(&packet[..n],true).is_none());}
        for (at,value) in [(ETH+6,44),(ETH+8,0x21),(ETH+24,0x21),(ETH+41,0)] {
            let mut bad=packet.clone();bad[at]=value;
            assert!(!matches_filter(&bad,&code));assert!(scope.packet(&bad,true).is_none());
        }
        let wildcard=Scope{local:Ipv6Addr::UNSPECIFIED.into(),peer:None,owned:vec![local.into()],ports:DIAL};
        assert!(wildcard.packet(&packet,true).is_some());
        let other=frame6("2001:db8::3".parse().unwrap(),peer,41000,24000);
        assert!(wildcard.packet(&other,true).is_none());
    }
    #[test]
    fn gateway_route_and_neighbor_interface_are_selected(){
        let peer:IpAddr="2001:db8::1".parse().unwrap();
        assert_eq!(next_hop("gateway: fe80::1%en0\nflags: <UP,GATEWAY>\n",peer),"fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(next_hop("flags: <UP,HOST>\n",peer),peer);
        assert_eq!(addresses(" inet 192.0.2.2 netmask 0xffffff00\n inet6 fe80::1%en0 prefixlen 64\n").len(),2);
    }
    fn rec(frame: &[u8], hdr: usize, pad: bool) -> Vec<u8> {
        let mut b = vec![0; hdr];
        let n = (frame.len() as u32).to_ne_bytes();
        b[8..12].copy_from_slice(&n);
        b[12..16].copy_from_slice(&n);
        b[16..18].copy_from_slice(&(hdr as u16).to_ne_bytes());
        b.extend_from_slice(frame);
        if pad {
            b.resize((b.len() + 3) & !3, 0);
        }
        b
    }
    #[test]
    fn read_multiple_bpf_records_and_alignment() {
        let a = frame(41000, 24000, 20);
        let b = frame(41000, 24999, 24);
        let mut buf = rec(&a, 18, true);
        let start = buf.len();
        buf.extend_from_slice(&rec(&b, 22, false));
        let (r, n) = record(&buf, 0).unwrap();
        assert_eq!(&buf[r], a);
        assert_eq!(n, start);
        let (r, n) = record(&buf, n).unwrap();
        assert_eq!(&buf[r], b);
        assert_eq!(n, buf.len());
    }
    #[test]
    fn malformed_bpf_records_rejected() {
        let b = rec(&frame(41000, 24000, 20), 18, false);
        for n in 0..b.len() {
            assert!(record(&b[..n], 0).is_none());
        }
        let mut bad = b.clone();
        bad[8..12].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(record(&bad, 0).is_none());
        let mut bad = b.clone();
        bad[16..18].copy_from_slice(&17u16.to_ne_bytes());
        assert!(record(&bad, 0).is_none());
        assert!(record(&b, usize::MAX).is_none());
    }
}
