//! macOS kernel TCP termination. PF redirects loopback traffic for one exact
//! virtual host; DIOCNATLOOK recovers its original destination.
use super::{valid_virtual_ip,UdpIngress};
use std::{collections::BTreeSet,sync::Arc};
use crate::firewall::{enable_token, owned_lock, pf};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    process::Command,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

// Darwin XNU bsd/net/pfvar.h: struct pfioc_natlook, DIOCNATLOOK.
// Four 16-byte addresses, four 4-byte transport-port unions, four u8 fields.
#[repr(C, align(4))]
struct NatLookup([u8; 84]);
const DIOCNATLOOK: libc::c_ulong = 0xc000_0000 | (84 << 16) | (b'D' as libc::c_ulong) << 8 | 23;
const PF_OUT: u8 = 2;
const PREFIX: &str = "com.apple/apeiron-l4-";

impl NatLookup {
    fn new(peer: SocketAddr, local: SocketAddr, protocol: u8) -> io::Result<Self> {
        if peer.is_ipv4() != local.is_ipv4() {
            return Err(io::Error::other("PF socket address families differ"));
        }
        let mut req = Self([0; 84]);
        match (peer.ip(), local.ip()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                req.0[..4].copy_from_slice(&src.octets());
                req.0[16..20].copy_from_slice(&dst.octets());
                req.0[80] = libc::AF_INET as u8;
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                req.0[..16].copy_from_slice(&src.octets());
                req.0[16..32].copy_from_slice(&dst.octets());
                req.0[80] = libc::AF_INET6 as u8;
            }
            _ => unreachable!(),
        }
        req.0[64..66].copy_from_slice(&peer.port().to_be_bytes());
        req.0[68..70].copy_from_slice(&local.port().to_be_bytes());
        req.0[81] = protocol;
        // XNU pf.c assigns UDP states PF_EXTFILTER_APD (1) by
        // default; the variant is part of DIOCNATLOOK's lookup key.
        if protocol == libc::IPPROTO_UDP as u8 { req.0[82] = 1; }
        req.0[83] = PF_OUT;
        Ok(req)
    }
    fn destination(&self) -> io::Result<SocketAddr> {
        let ip = match self.0[80] as libc::c_int {
            libc::AF_INET => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&self.0[48..52]).unwrap())),
            libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&self.0[48..64]).unwrap())),
            _ => return Err(io::Error::other("invalid PF result address family")),
        };
        Ok(SocketAddr::new(ip, u16::from_be_bytes([self.0[76], self.0[77]])))
    }
}

fn family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "-inet" } else { "-inet6" }
}
fn rules(ip: IpAddr, local: SocketAddr, udp: &[(u16,SocketAddr)]) -> io::Result<String> {
    if !valid_virtual_ip(ip) || !local.ip().is_loopback() || ip.is_ipv4() != local.is_ipv4() || local.port() == 0 {
        return Err(io::Error::other("invalid virtual PF listener"));
    }
    let fam = if ip.is_ipv4() { "inet" } else { "inet6" };
    let mut redirect=format!("rdr pass on lo0 {fam} proto tcp from any to {ip} -> {} port {}\n",local.ip(),local.port());
    let mut filter=format!("pass out quick on lo0 {fam} proto tcp from any to {ip} no state\n");
    for &(port,socket) in udp {
        if port==0 || socket.ip()!=local.ip() || socket.port()==0 {return Err(io::Error::other("invalid UDP PF listener"));}
        redirect.push_str(&format!("rdr pass on lo0 {fam} proto udp from any to {ip} port {port} -> {} port {}\n",socket.ip(),socket.port()));
        filter.push_str(&format!("pass out quick on lo0 {fam} proto udp from any to {ip} port {port} no state\n"));
    }
    filter.push_str(&format!("block out quick on lo0 {fam} proto udp from any to {ip}\n"));
    Ok(redirect+&filter)
}
pub(super) fn udp_destination(dev:&File,peer:SocketAddr,local:SocketAddr,target:SocketAddr)->io::Result<bool> {
    let mut req=NatLookup::new(peer,local,libc::IPPROTO_UDP as u8)?;
    if unsafe{libc::ioctl(dev.as_raw_fd(),DIOCNATLOOK,&mut req)}!=0 {
        let error=io::Error::last_os_error();
        if matches!(error.raw_os_error(),Some(libc::ENOENT|libc::E2BIG|libc::EINVAL)){return Ok(false)}
        return Err(error);
    }
    Ok(req.destination()?==target)
}

fn route(args: &[&str]) -> io::Result<String> {
    let out = Command::new("/sbin/route").arg("-n").args(args).output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!("route {args:?}: {}", String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
fn is_owned_route(out: &str, ip: IpAddr) -> bool {
    let value = |key: &str| out.lines().find_map(|line| {
        let (k, v) = line.trim().split_once(':')?;
        (k == key).then_some(v.trim())
    });
    value("destination").and_then(|v| v.parse::<IpAddr>().ok()) == Some(ip)
        && value("interface") == Some("lo0")
        && value("flags").is_some_and(|v| v.trim_matches(['<', '>']).split(',').any(|f| f == "HOST"))
}
fn remove_route(ip: IpAddr) -> io::Result<()> {
    let addr = ip.to_string();
    // Refuse to delete a route that was changed by another owner.
    if is_owned_route(&route(&["get", family(ip), &addr])?, ip) {
        route(&["delete", family(ip), "-host", &addr, "-interface", "lo0"])?;
    }
    Ok(())
}
fn anchor_linked(out: &str, kind: &str) -> bool {
    out.lines().any(|l| l.trim_start().starts_with(&format!("{kind} \"com.apple/*\"")))
}
fn valid_anchor(anchor: &str) -> bool {
    anchor.strip_prefix(PREFIX).is_some_and(|suffix| !suffix.is_empty()
        && suffix.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
}
fn remove_anchor(anchor: &str) -> io::Result<()> {
    // Do not touch the root PF ruleset.
    pf(&["-a", anchor, "-F", "nat"], None)?;
    pf(&["-a", anchor, "-F", "rules"], None)?;
    Ok(())
}
fn clear_record(lock: &mut File) -> io::Result<()> {
    lock.set_len(0)?;
    lock.seek(SeekFrom::Start(0))?;
    lock.sync_data()
}

pub struct Ingress {
    listener: TcpListener,
    dev: Arc<File>,
    udp_sockets: Vec<Arc<UdpIngress>>,
    ip: IpAddr,
    anchor: String,
    anchor_installed: bool,
    token: Option<u64>,
    route_installed: bool,
    lock: File,
}
impl Ingress {
    pub fn bind(ip: IpAddr, udp_ports:&BTreeSet<u16>) -> io::Result<Self> {
        if !valid_virtual_ip(ip) { return Err(io::Error::other("invalid virtual IP")); }
        let mut lock = owned_lock(&format!("transparent-{ip}"))?;
        // Root-owned per-address recovery record. Only clean a previous
        // instance's exact anchor, PF reference and loopback host route.
        let mut stale = String::new();
        lock.read_to_string(&mut stale)?;
        if !stale.is_empty() {
            let fields: Vec<_> = stale.split_whitespace().collect();
            let [anchor, token, installed] = fields.as_slice() else {
                return Err(io::Error::other("invalid transparent ownership record"));
            };
            if !valid_anchor(anchor) || !matches!(*installed, "0" | "1") {
                return Err(io::Error::other("invalid transparent ownership record"));
            }
            let token: u64 = token.parse().map_err(|_| io::Error::other("invalid PF token"))?;
            remove_anchor(anchor)?;
            if *installed == "1" { remove_route(ip)?; }
            if token != 0 { let _ = pf(&["-X", &token.to_string()], None); }
            clear_record(&mut lock)?;
        }
        if !anchor_linked(&pf(&["-sr"], None)?, "anchor")
            || !anchor_linked(&pf(&["-sn"], None)?, "rdr-anchor") {
            return Err(io::Error::other("PF root ruleset has no com.apple/* filter/redirect anchors"));
        }
        let socket = if ip.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
        let loopback = if ip.is_ipv4() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { IpAddr::V6(Ipv6Addr::LOCALHOST) };
        socket.bind(SocketAddr::new(loopback, 0))?;
        let listener = socket.listen(1024)?;
        let dev = Arc::new(File::open("/dev/pf")?);
        let mut udp_sockets=Vec::new();
        for &port in udp_ports {
            let socket=std::net::UdpSocket::bind(SocketAddr::new(loopback,0))?;
            socket.set_nonblocking(true)?;
            udp_sockets.push(Arc::new(UdpIngress{socket:UdpSocket::from_std(socket)?,target:SocketAddr::new(ip,port),dev:dev.clone()}));
        }
        let udp_rules=udp_sockets.iter().map(|sock|Ok((sock.target.port(),sock.socket.local_addr()?))).collect::<io::Result<Vec<_>>>()?;
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        ip.hash(&mut hash);
        let anchor = format!("{PREFIX}{}-{:016x}", std::process::id(), hash.finish());
        let rule = rules(ip, listener.local_addr()?, &udp_rules)?;
        pf(&["-a", &anchor, "-n", "-f", "-"], Some(&rule))?;
        let mut ingress = Self {
            listener, dev, udp_sockets, ip, anchor, anchor_installed: false, token: None,
            route_installed: false, lock,
        };
        ingress.record()?;
        ingress.anchor_installed = true;
        pf(&["-a", &ingress.anchor, "-f", "-"], Some(&rule))?;
        ingress.token = enable_token(&pf(&["-E"], None)?);
        if ingress.token.is_none() { return Err(io::Error::other("PF enable reference token not returned")); }
        ingress.record()?;
        // Never replace an existing exact host route. RDR is active
        // before publishing the route; failures unwind only owned objects.
        let addr = ip.to_string();
        route(&["add", family(ip), "-host", &addr, "-interface", "lo0"])?;
        ingress.route_installed = true;
        ingress.record()?;
        Ok(ingress)
    }
    fn record(&mut self) -> io::Result<()> {
        self.lock.set_len(0)?;
        self.lock.seek(SeekFrom::Start(0))?;
        writeln!(self.lock, "{} {} {}", self.anchor, self.token.unwrap_or(0), self.route_installed as u8)?;
        self.lock.sync_data()
    }
    pub fn udp_sockets(&self)->Vec<Arc<UdpIngress>> {self.udp_sockets.clone()}
    pub async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        loop {
            let (stream, peer) = self.listener.accept().await?;
            let mut req = NatLookup::new(peer, stream.local_addr()?,libc::IPPROTO_TCP as u8)?;
            let result = unsafe { libc::ioctl(self.dev.as_raw_fd(), DIOCNATLOOK, &mut req) };
            if result != 0 {
                let error = io::Error::last_os_error();
                // A direct connection to the private listener has no RDR
                // state. Do not turn an unverified destination into CONNECT.
                if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::E2BIG | libc::EINVAL)) {
                    continue;
                }
                return Err(error);
            }
            let target = req.destination()?;
            if target.ip() == self.ip && target.port() != 0 {
                return Ok((stream, target));
            }
        }
    }
}
impl Drop for Ingress {
    fn drop(&mut self) {
        let mut clean = true;
        if self.route_installed {
            if let Err(e) = remove_route(self.ip) { eprintln!("transparent route cleanup: {e}"); clean = false; }
        }
        if self.anchor_installed {
            if let Err(e) = remove_anchor(&self.anchor) { eprintln!("transparent PF cleanup: {e}"); clean = false; }
        }
        if let Some(token) = self.token {
            if let Err(e) = pf(&["-X", &token.to_string()], None) { eprintln!("transparent PF reference cleanup: {e}"); clean = false; }
        }
        if clean { let _ = clear_record(&mut self.lock); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn natlookup_abi_and_ports() {
        assert_eq!(std::mem::size_of::<NatLookup>(), 84);
        assert_eq!(std::mem::align_of::<NatLookup>(), 4);
        assert_eq!(DIOCNATLOOK, 0xc0544417);
        for (peer, local, target) in [
            ("127.0.0.1:54321", "127.0.0.1:8080", "10.250.0.2:10808"),
            ("[::1]:54321", "[::1]:8080", "[fdab::2]:10808"),
        ] {
            let peer: SocketAddr = peer.parse().unwrap();
            let local: SocketAddr = local.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            let mut req = NatLookup::new(peer, local,libc::IPPROTO_TCP as u8).unwrap();
            assert_eq!(&req.0[64..66], &54321u16.to_be_bytes());
            assert_eq!(&req.0[68..70], &8080u16.to_be_bytes());
            assert_eq!(req.0[83], PF_OUT);
            assert_eq!(req.0[82], 0);
            let udp=NatLookup::new(peer,local,libc::IPPROTO_UDP as u8).unwrap();
            assert_eq!(&udp.0[81..84], &[libc::IPPROTO_UDP as u8,1,PF_OUT]);
            match target.ip() {
                IpAddr::V4(v) => req.0[48..52].copy_from_slice(&v.octets()),
                IpAddr::V6(v) => req.0[48..64].copy_from_slice(&v.octets()),
            }
            req.0[76..78].copy_from_slice(&target.port().to_be_bytes());
            assert_eq!(req.destination().unwrap(), target);
        }
    }
    #[test]
    fn exact_loopback_scope_and_cleanup() {
        let ip = "10.250.0.2".parse().unwrap();
        assert_eq!(rules(ip, "127.0.0.1:5555".parse().unwrap(),&[]).unwrap(),
            "rdr pass on lo0 inet proto tcp from any to 10.250.0.2 -> 127.0.0.1 port 5555\npass out quick on lo0 inet proto tcp from any to 10.250.0.2 no state\nblock out quick on lo0 inet proto udp from any to 10.250.0.2\n");
        assert!(rules(ip, "0.0.0.0:5555".parse().unwrap(),&[]).is_err());
        assert!(is_owned_route("destination: 10.250.0.2\ninterface: lo0\nflags: <UP,HOST,DONE,STATIC>\n", ip));
        assert!(!is_owned_route("destination: 10.250.0.0\ninterface: lo0\nflags: <UP,DONE,STATIC>\n", ip));
        assert!(!is_owned_route("destination: 10.250.0.2\ninterface: en0\nflags: <UP,HOST,DONE,STATIC>\n", ip));
        assert!(valid_anchor("com.apple/apeiron-l4-123-abcdef"));
        assert!(!valid_anchor("com.apple/apeiron-l4-../other"));
    }
}
