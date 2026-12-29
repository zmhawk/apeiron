//! Virtual-IP stream ingress. Linux terminates application TCP in the kernel;
//! the H2 CONNECT carries bytes, not original IP packets.
use super::config::valid_virtual_ip;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::net::UdpSocket;

pub struct UdpIngress {
    pub target: SocketAddr,
    socket: UdpSocket,
    #[cfg(target_os="macos")]
    dev: Arc<std::fs::File>,
}
impl UdpIngress {
    pub async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (n, peer) = self.socket.recv_from(buffer).await?;
            #[cfg(target_os="macos")]
            if !pf::udp_destination(&self.dev,peer,self.socket.local_addr()?,self.target)? { continue; }
            return Ok((n,peer));
        }
    }
    pub async fn send(&self, buffer: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(buffer,peer).await
    }
}


#[cfg(target_os = "linux")]
mod linux {
    use super::{valid_virtual_ip,UdpIngress};
    use std::{collections::BTreeSet,sync::Arc};
    use tokio::net::UdpSocket;
    use std::{io::{self, Write}, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        os::fd::AsRawFd, process::{Command, Stdio}, sync::atomic::{AtomicU64, Ordering}};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    static NEXT_TABLE: AtomicU64 = AtomicU64::new(1);

    // The controller owns destinations/ACLs; a host administrator owns
    // which local ingress networks may use that node's authenticated identity.
    fn ingress_match(configured: &str) -> io::Result<String> {
        let mut names = std::collections::BTreeSet::from(["lo"]);
        if !configured.trim().is_empty() {
            for name in configured.split(',').map(str::trim) {
                if name.is_empty() || name.len() >= libc::IF_NAMESIZE
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
                    return Err(io::Error::other("invalid APEIRON_INGRESS_INTERFACES name"));
                }
                names.insert(name);
                if names.len() > 32 { return Err(io::Error::other("too many transparent ingress interfaces")); }
            }
        }
        if names.len() == 1 { return Ok("\"lo\"".into()); }
        Ok(format!("{{ {} }}", names.into_iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ")))
    }


    fn command(program: &str, args: &[&str]) -> io::Result<()> {
        let out = Command::new(program).args(args).output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!("{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr))));
        }
        Ok(())
    }

    fn nft(script: &str) -> io::Result<()> {
        let mut child = Command::new("nft").args(["-f", "-"])
            .stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        child.stdin.take().ok_or_else(|| io::Error::other("nft stdin"))?.write_all(script.as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(io::Error::other(format!("nft: {}", String::from_utf8_lossy(&out.stderr))));
        }
        Ok(())
    }

    fn udp_bind(target: SocketAddr) -> io::Result<UdpSocket> {
        use std::os::fd::FromRawFd;
        let (family, level, option) = if target.is_ipv4() {
            (libc::AF_INET,libc::SOL_IP,libc::IP_TRANSPARENT)
        } else { (libc::AF_INET6,libc::SOL_IPV6,libc::IPV6_TRANSPARENT) };
        let fd=unsafe{libc::socket(family,libc::SOCK_DGRAM|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,0)};
        if fd<0 {return Err(io::Error::last_os_error());}
        let socket=unsafe{std::net::UdpSocket::from_raw_fd(fd)};
        let one: libc::c_int=1;
        if unsafe{libc::setsockopt(fd,level,option,(&one as *const libc::c_int).cast(),std::mem::size_of_val(&one) as _)}!=0 {
            return Err(io::Error::last_os_error());
        }
        let bound=match target {
            SocketAddr::V4(v)=>{
                let addr=libc::sockaddr_in {sin_family:family as _,sin_port:v.port().to_be(),
                    sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(v.ip().octets())},sin_zero:[0;8]};
                unsafe{libc::bind(fd,(&addr as *const libc::sockaddr_in).cast(),std::mem::size_of_val(&addr) as _)}
            }
            SocketAddr::V6(v)=>{
                let addr=libc::sockaddr_in6 {sin6_family:family as _,sin6_port:v.port().to_be(),sin6_flowinfo:0,
                    sin6_addr:libc::in6_addr{s6_addr:v.ip().octets()},sin6_scope_id:v.scope_id()};
                unsafe{libc::bind(fd,(&addr as *const libc::sockaddr_in6).cast(),std::mem::size_of_val(&addr) as _)}
            }
        };
        if bound!=0{return Err(io::Error::last_os_error());}
        UdpSocket::from_std(socket)
    }

    pub struct Ingress {
        listener: TcpListener,
        udp_sockets: Vec<Arc<UdpIngress>>,
        ip: IpAddr,
        prefix: String,
        table: String,
        route_installed: bool,
        nft_installed: bool,
    }

    impl Ingress {
        pub fn bind(ip: IpAddr, udp_ports: &BTreeSet<u16>) -> io::Result<Self> {
            if !valid_virtual_ip(ip) { return Err(io::Error::other("invalid virtual IP")); }
            let configured = match std::env::var("APEIRON_INGRESS_INTERFACES") {
                Ok(value) => value,
                Err(std::env::VarError::NotPresent) => String::new(),
                Err(error) => return Err(io::Error::other(error)),
            };
            let inputs = ingress_match(&configured)?;
            let (family, level, option, loopback, socket, bits) = match ip {
                IpAddr::V4(_) => ("ip", libc::SOL_IP, libc::IP_TRANSPARENT, IpAddr::V4(Ipv4Addr::LOCALHOST), TcpSocket::new_v4()?, 32),
                IpAddr::V6(_) => ("ip6", libc::SOL_IPV6, libc::IPV6_TRANSPARENT, IpAddr::V6(Ipv6Addr::LOCALHOST), TcpSocket::new_v6()?, 128),
            };
            let value: libc::c_int = 1;
            if unsafe { libc::setsockopt(socket.as_raw_fd(), level, option, (&value as *const libc::c_int).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t) } != 0 {
                return Err(io::Error::last_os_error());
            }
            socket.bind(SocketAddr::new(loopback, 0))?;
            let listener = socket.listen(1024)?;
            let port = listener.local_addr()?.port();
            let udp_sockets=udp_ports.iter().map(|&port| {
                let target=SocketAddr::new(ip,port);
                Ok(Arc::new(UdpIngress{target,socket:udp_bind(target)?}))
            }).collect::<io::Result<Vec<_>>>()?;
            let mut ingress = Self {
                listener, udp_sockets, ip, prefix: format!("{ip}/{bits}"),
                table: format!("qtcp_l4_{}_{}", std::process::id(), NEXT_TABLE.fetch_add(1, Ordering::Relaxed)),
                route_installed: false, nft_installed: false,
            };
            // Never replace an existing route. Scope interception to this
            // specific address and explicitly authorized local ingress interfaces.
            let addr = ip.to_string();
            let source = loopback.to_string();
            let route_check = Command::new("ip").args([if ip.is_ipv4() {"-4"} else {"-6"}, "route", "show", "table", "local", "exact", &ingress.prefix]).output()?;
            if !route_check.status.success() || !route_check.stdout.is_empty() {
                return Err(io::Error::other(format!("virtual IP already local or route check failed: {addr}")));
            }
            // Install scoped filtering before publishing the local route.
            // UDP sockets bind the exact virtual IP/port: never expose them
            // to an unselected ingress interface or a non-ACL port.
            let mut rules=format!("add table {family} {table}\nadd chain {family} {table} intercept {{ type filter hook prerouting priority -150; policy accept; }}\nadd rule {family} {table} intercept iifname {inputs} {family} daddr {addr} meta l4proto tcp tproxy to {endpoint} accept\n",
                table=ingress.table, endpoint=SocketAddr::new(loopback, port));
            if !udp_ports.is_empty() {
                let ports=udp_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
                rules.push_str(&format!("add rule {family} {table} intercept iifname {inputs} {family} daddr {addr} udp dport {{ {ports} }} accept\n",table=ingress.table));
            }
            rules.push_str(&format!("add rule {family} {table} intercept {family} daddr {addr} meta l4proto udp drop\n",table=ingress.table));
            nft(&rules)?;
            ingress.nft_installed = true;
            command("ip", &[if ip.is_ipv4() {"-4"} else {"-6"}, "route", "add", "local", &ingress.prefix, "dev", "lo", "src", &source, "table", "main"])?;
            ingress.route_installed = true;
            Ok(ingress)
        }

        pub fn udp_sockets(&self) -> Vec<Arc<UdpIngress>> {self.udp_sockets.clone()}
        pub async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
            loop {
                let (stream, _) = self.listener.accept().await?;
                let target = stream.local_addr()?;
                if target.ip() == self.ip && target.port() != 0 { return Ok((stream, target)); }
                // A direct connection to the internal loopback listener
                // is not a transparent flow and must not open a tunnel.
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn ingress_interfaces_are_exact_and_opt_in() {
            assert_eq!(ingress_match("").unwrap(), "\"lo\"");
            assert_eq!(ingress_match("br-termix,lo,br-termix").unwrap(), "{ \"br-termix\", \"lo\" }");
            for invalid in ["br-*", "br-foo,", "eth0;drop", "br-foo\" ", "abcdefghijklmnop", "a b"] {
                assert!(ingress_match(invalid).is_err(), "{invalid}");
            }
        }
    }

    impl Drop for Ingress {
        fn drop(&mut self) {
            let family = if self.ip.is_ipv4() { "ip" } else { "ip6" };
            let flag = if self.ip.is_ipv4() { "-4" } else { "-6" };
            if self.nft_installed {
                if let Err(error) = command("nft", &["delete", "table", family, &self.table]) { eprintln!("transparent cleanup: {error}"); }
            }
            if self.route_installed {
                if let Err(error) = command("ip", &[flag,"route","del","local",&self.prefix,"dev","lo","table","main"]) { eprintln!("transparent cleanup: {error}"); }
            }
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::Ingress;

#[cfg(target_os = "macos")]
#[path = "transparent_pf.rs"]
mod pf;
#[cfg(target_os = "macos")]
pub use pf::Ingress;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtual_addresses_exclude_real_public_control_and_loopback_addresses() {
        for value in ["10.250.0.1", "192.168.1.2", "fdab::1"] {
            assert!(valid_virtual_ip(value.parse().unwrap()));
        }
        for value in ["127.0.0.1", "100.64.90.10", "::1", "2001:db8::1", "0.0.0.0"] {
            assert!(!valid_virtual_ip(value.parse().unwrap()));
        }
    }
}
