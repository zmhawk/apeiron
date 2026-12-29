//! Scoped PF ownership for the native macOS qtcp transport.
use super::{config::{Mode, Settings}, macos_device, qtcp_stream};
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Seek, SeekFrom, Write}, net::IpAddr,
    os::{fd::{AsRawFd, FromRawFd, OwnedFd}, unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt}},
    path::Path, process::{Command, Stdio}};

pub struct Firewall {
    anchor: String,
    token: Option<u64>,
    _lock: File,
    _port: Option<OwnedFd>,
}
pub(super) fn pf(args:&[&str], input:Option<&str>)->io::Result<String>{
    let mut c=Command::new("/sbin/pfctl");
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some(){c.stdin(Stdio::piped());}
    let mut child=c.spawn()?;
    if let Some(input)=input {
        if let Err(e)=child.stdin.take().unwrap().write_all(input.as_bytes()){
            let _=child.kill();let _=child.wait();return Err(e);
        }
    }
    let r=child.wait_with_output()?;
    let out=format!("{}\n{}",String::from_utf8_lossy(&r.stdout),String::from_utf8_lossy(&r.stderr));
    if !r.status.success(){return Err(io::Error::other(out.trim().to_owned()));}
    Ok(out)
}
fn linked_anchor(rules:&str)->bool{
    rules.lines().any(|l|l.trim_start().starts_with("anchor \"com.apple/*\""))
}
pub(super) fn enable_token(out:&str)->Option<u64>{
    out.lines().find_map(|l|{
        let (label,value)=l.split_once(':')?;
        (label.trim()=="Token").then(||value.trim().parse::<u64>().ok()).flatten()
    })
}
fn tuple_rule(mode:Mode,interface:&str,local:IpAddr,peer:Option<IpAddr>,port:u16)->io::Result<String>{
    if interface.is_empty()||interface.len()>=libc::IF_NAMESIZE||
        !interface.bytes().all(|b|b.is_ascii_alphanumeric())||port==0||
        peer.is_some_and(|p|p.is_ipv4()!=local.is_ipv4()||p.is_unspecified()||p.is_multicast())||
        (mode==Mode::Dial&&(peer.is_none()||local.is_unspecified())){
        return Err(io::Error::other("invalid macOS PF tuple"));
    }
    let family=if local.is_ipv4(){"inet"}else{"inet6"};
    let from=peer.map_or_else(||"any".to_owned(),|p|p.to_string());
    let to=if local.is_unspecified(){format!("({interface})")}else{local.to_string()};
    let (source_port,destination_port)=if mode==Mode::Dial{
        (format!(" port {port}"),format!("{}:{}",qtcp_stream::FIRST,qtcp_stream::LAST))
    }else{(String::new(),port.to_string())};
    Ok(format!("block drop in quick on {interface} {family} proto tcp from {from}{source_port} to {to} port {destination_port}\n"))
}
fn reserve(local:IpAddr,port:u16)->io::Result<OwnedFd>{
    let family=if local.is_ipv4(){libc::AF_INET}else{libc::AF_INET6};
    let n=unsafe{libc::socket(family,libc::SOCK_STREAM,libc::IPPROTO_TCP)};
    if n<0{return Err(io::Error::last_os_error());}
    let fd=unsafe{OwnedFd::from_raw_fd(n)};
    if unsafe{libc::fcntl(n,libc::F_SETFD,libc::FD_CLOEXEC)}<0{return Err(io::Error::last_os_error());}
    let result=match local{
        IpAddr::V4(ip)=>{
            let a=libc::sockaddr_in {sin_len:std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family:libc::AF_INET as _,sin_port:port.to_be(),sin_addr:libc::in_addr{s_addr:u32::from_ne_bytes(ip.octets())},sin_zero:[0;8]};
            unsafe{libc::bind(n,(&a as *const libc::sockaddr_in).cast(),std::mem::size_of_val(&a) as _)}
        }
        IpAddr::V6(ip)=>{
            let one=1i32;
            if unsafe{libc::setsockopt(n,libc::IPPROTO_IPV6,libc::IPV6_V6ONLY,(&one as *const i32).cast(),4)}!=0{return Err(io::Error::last_os_error());}
            let a=libc::sockaddr_in6{sin6_len:std::mem::size_of::<libc::sockaddr_in6>() as u8,sin6_family:libc::AF_INET6 as _,
                sin6_port:port.to_be(),sin6_flowinfo:0,sin6_addr:libc::in6_addr{s6_addr:ip.octets()},sin6_scope_id:0};
            unsafe{libc::bind(n,(&a as *const libc::sockaddr_in6).cast(),std::mem::size_of_val(&a) as _)}
        }
    };
    if result!=0{return Err(io::Error::last_os_error());}
    Ok(fd)
}
fn tuple_lock(config:&Settings)->io::Result<File>{
    let name=match config.mode{
        Mode::Accept=>format!("accept-{}-{}",config.local_ip,config.wire_port),
        Mode::Dial=>format!("dial-{}-{}-{}",config.local_ip,config.peer_ip.unwrap(),config.wire_port),
    };
    owned_lock(&name)
}
pub(super) fn owned_lock(name:&str)->io::Result<File>{
    let dir=Path::new("/var/run/qtcp");
    let mut db=fs::DirBuilder::new();db.mode(0o700);
    if let Err(e)=db.create(dir){if e.kind()!=io::ErrorKind::AlreadyExists{return Err(e);}}
    let md=fs::symlink_metadata(dir)?;
    if !md.is_dir()||md.uid()!=0||md.mode()&0o077!=0{return Err(io::Error::other("unsafe qtcp lock directory"));}
    let lock=OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(name))?;
    let md=lock.metadata()?;
    if !md.is_file()||md.uid()!=0||md.mode()&0o077!=0{return Err(io::Error::other("unsafe qtcp lock file"));}
    if unsafe{libc::flock(lock.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}!=0{return Err(io::Error::other("qtcp tuple already in use"));}
    Ok(lock)
}
impl Firewall {
    pub fn install(config:&Settings)->io::Result<Vec<Self>>{
        if !config.manage_firewall {return Ok(vec![]);}
        if unsafe{libc::geteuid()}!=0{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"macOS qtcp requires administrator privileges for BPF/PF"));}
        let (interface,local)=macos_device::resolve_route(config.peer_ip,(!config.interface.is_empty()).then_some(config.interface.as_str()),Some(config.local_ip))?;
        let rule=tuple_rule(config.mode,&interface,local,config.peer_ip,config.wire_port)?;
        let mut lock=tuple_lock(config)?;
        // The exclusive root-owned tuple lock survives a forced exit as a
        // recovery record. Clean only the anchor/reference previously owned
        // by this tuple; no global ruleset reload or flush.
        let mut stale=String::new();
        lock.read_to_string(&mut stale)?;
        let fields:Vec<_>=stale.split_whitespace().collect();
        if let [anchor,token]=fields.as_slice() {
            if let Some(suffix)=anchor.strip_prefix("com.apple/qtcp-") {
                if suffix.bytes().all(|c|c.is_ascii_hexdigit()||c==b'-') {
                    pf(&["-a",anchor,"-F","rules"],None)?;
                    if let Ok(token)=token.parse::<u64>() {
                        let _=pf(&["-X",&token.to_string()],None);
                    }
                }
            }
        }
        lock.set_len(0)?;
        lock.seek(SeekFrom::Start(0))?;
        let port=if config.mode==Mode::Accept{Some(reserve(local,config.wire_port)?)}else{None};
        if !linked_anchor(&pf(&["-sr"],None)?){
            return Err(io::Error::other("macOS PF ruleset has no com.apple/* anchor; refusing to replace the host ruleset"));
        }
        // Distinct named peers often share the same remote port.
        use std::hash::{Hash,Hasher};
        let mut hash=std::collections::hash_map::DefaultHasher::new();
        rule.hash(&mut hash);
        let anchor=format!("com.apple/qtcp-{}-{:016x}",std::process::id(),hash.finish());
        // Load only our own anchor, never -f the root ruleset. The guard
        // removes the rules before releasing our PF enable reference.
        pf(&["-a",&anchor,"-n","-f","-"],Some(&rule))?;
        let mut guard=Self{anchor,token:None,_lock:lock,_port:port};
        pf(&["-a",&guard.anchor,"-f","-"],Some(&rule))?;
        let out=pf(&["-E"],None)?;
        guard.token=enable_token(&out);
        let token=guard.token.ok_or_else(||io::Error::other("PF enable reference token not returned"))?;
        writeln!(guard._lock,"{} {}",guard.anchor,token)?;
        guard._lock.sync_data()?;
        Ok(vec![guard])
    }
}
impl Drop for Firewall{
    fn drop(&mut self){
        let mut clean=true;
        if let Err(e)=pf(&["-a",&self.anchor,"-F","rules"],None){eprintln!("cannot remove qtcp PF anchor {}: {e}",self.anchor);clean=false;}
        if let Some(token)=self.token{
            if let Err(e)=pf(&["-X",&token.to_string()],None){eprintln!("cannot release qtcp PF reference: {e}");clean=false;}
        }
        if clean { let _=self._lock.set_len(0); }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn pf_scope_is_exact_and_wildcard_is_interface_local(){
        assert_eq!(tuple_rule(Mode::Dial,"en0","192.0.2.2".parse().unwrap(),Some("192.0.2.1".parse().unwrap()),41000).unwrap(),
            "block drop in quick on en0 inet proto tcp from 192.0.2.1 port 41000 to 192.0.2.2 port 24000:24999\n");
        assert_eq!(tuple_rule(Mode::Accept,"en0","::".parse().unwrap(),None,41000).unwrap(),
            "block drop in quick on en0 inet6 proto tcp from any to (en0) port 41000\n");
        assert!(tuple_rule(Mode::Accept,"en0\nblock all","::".parse().unwrap(),None,41000).is_err());
        assert!(!linked_anchor("anchor \"another/*\" all"));
        assert!(linked_anchor("anchor \"com.apple/*\" all"));
        assert_eq!(enable_token("pf enabled\nToken : 123456789\n"),Some(123456789));
    }
}
