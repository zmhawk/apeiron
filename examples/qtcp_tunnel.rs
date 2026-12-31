//! TCP or HTTP/2 CONNECT tunnel over one qtcp data plane.
// Reuse the backing pages of short-lived H2 buffers on musl. Keep this
// policy local to the tunnel binary, independent of the library allocator.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("qtcp_tunnel requires Linux or macOS; see examples/TUNNELS.md");
    std::process::exit(1);
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/config.rs"]
mod config;
#[cfg(target_os = "linux")]
#[path = "tunnel/firewall.rs"]
mod firewall;
#[cfg(target_os = "linux")]
#[path = "tunnel/network_namespace.rs"]
mod network_namespace;
#[cfg(target_os = "macos")]
#[path = "tunnel/macos_firewall.rs"]
mod firewall;
#[cfg(target_os = "macos")]
#[path = "tunnel/macos_device.rs"]
mod macos_device;
#[cfg(target_os = "macos")]
mod network_namespace {
    pub fn validate_name(_: &str) -> std::io::Result<()> {
        Err(std::io::Error::other("transport_namespace is Linux-only"))
    }
    pub fn enter(_: &str, _: &str) -> std::io::Result<()> { validate_name("") }
}
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/http2.rs"]
mod http2;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/qtcp_stream.rs"]
mod qtcp_stream;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/permissions.rs"]
mod permissions;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/reverse.rs"]
mod reverse;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/services.rs"]
mod services;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/socks5.rs"]
mod socks5;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/tuning.rs"]
mod tuning;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/transparent.rs"]
mod transparent;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/tls_config.rs"]
mod tls_config;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "tunnel/enrollment.rs"]
mod enrollment;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> { linux::run() }

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod linux {
    use super::{
        config::{Mode, Protocol, Settings},
        http2, reverse::Broker, permissions::{self, ClientPermissions}, qtcp_stream::{self, Dialer, QStream},
        services::{self, Egress, NamedRoutes, Routing}, socks5::{self, SocksAuth}, tls_config::TlsConfig, tuning::Tuning,
    };
    use std::{collections::BTreeMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Mutex, Semaphore, oneshot},
        time::timeout,
        signal::unix::{signal, SignalKind},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    type Error = Box<dyn std::error::Error + Send + Sync>;
    const SETUP: Duration = Duration::from_secs(10);
    fn heartbeat_secs(tuning: Tuning) -> u64 {
        if tuning.timeout_secs == 0 { 15 } else { (tuning.timeout_secs / 2).clamp(1, 15) }
    }

    fn verify_alpn(protocol: Protocol, alpn: Option<&[u8]>) -> Result<(), Error> {
        if protocol == Protocol::H2 && alpn != Some(b"h2".as_slice()) {
            return Err(io::Error::other("TLS peer did not negotiate ALPN h2").into());
        }
        Ok(())
    }

    async fn relay_tcp(
        mut local: TcpStream,
        mut wire: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<(), Error> {
        tokio::io::copy_bidirectional_with_sizes(&mut local, &mut wire, 256 * 1024, 256 * 1024).await?;
        Ok(())
    }

    struct H2Session {
        dialer: Dialer,
        tls: TlsConfig,
        tuning: Tuning,
        client: Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    }
    impl H2Session {
        async fn open(&self, destination: Option<&http::uri::Authority>, name: Option<&str>, reverse: bool)
            -> Result<(h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>), Error> {
            http2::open_request(&mut self.ready().await?, destination, name, reverse)
        }
        async fn open_udp(&self, destination: &http::uri::Authority)
            -> Result<(h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>), Error> {
            http2::open_udp_request(&mut self.ready().await?,destination)
        }
        async fn ready(&self) -> Result<h2::client::SendRequest<bytes::Bytes>, Error> {
            // Serialize the cold handshake only, not data transfer. All
            // callers subsequently get independent CONNECT streams.
            let mut cached = self.client.lock().await;
            if let Some(client) = cached.as_ref() {
                if let Ok(Ok(ready)) = timeout(SETUP, client.clone().ready()).await {
                    return Ok(ready);
                }
                *cached = None;
            }
            let upstream = timeout(SETUP, self.dialer.connect(self.tuning)).await??;
            let heartbeat = Duration::from_secs(heartbeat_secs(self.tuning));
            let activity = upstream.h2_activity()?;
            let client = match self.tls.clone() {
                TlsConfig::Plain => {
                    http2::session(upstream, self.tuning.h2_window(), heartbeat, activity, self.tuning.configured_fec()).await?
                }
                TlsConfig::Dial(config, server_name) => {
                    let tls = timeout(SETUP, TlsConnector::from(config).connect(server_name, upstream)).await??;
                    verify_alpn(Protocol::H2, tls.get_ref().1.alpn_protocol())?;
                    http2::session(tls, self.tuning.h2_window(), heartbeat, activity, self.tuning.configured_fec()).await?
                }
                _ => return Err("wrong TLS role".into()),
            };
            *cached = Some(client.clone());
            Ok(timeout(SETUP, client.ready()).await??)
        }
    }

    struct PendingDatagram {
        data: bytes::Bytes,
        _budget: tokio::sync::OwnedSemaphorePermit,
    }

    async fn udp_association(
        socket: Arc<super::transparent::UdpIngress>,
        source: SocketAddr,
        session: Arc<H2Session>,
        mut queue: tokio::sync::mpsc::Receiver<PendingDatagram>,
    ) -> Result<(),Error> {
        let (reply, mut send) = session.open_udp(&socket.target.to_string().parse()?).await?;
        let reply=timeout(SETUP,reply).await??;
        if !reply.status().is_success() {return Err(format!("UDP CONNECT: {}",reply.status()).into());}
        let mut reader=http2::udp::Reader::new(reply.into_body());
        let activity=http2::udp::Activity::new();
        let upload=async {
            while let Some(packet)=tokio::select! {
                packet=queue.recv()=>packet,
                reset=std::future::poll_fn(|cx|send.poll_reset(cx))=>return Err::<(),Error>(match reset {Ok(r)=>h2::Error::from(r),Err(e)=>e}.into()),
            } {
                http2::udp::send(&mut send,&packet.data).await?;
                activity.touch();
            }
            Ok::<(),Error>(())
        };
        let download=async {
            while let Some(packet)=reader.next().await? {
                match socket.send(&packet,source).await {
                    Ok(_) => (),
                    Err(e) if e.raw_os_error()==Some(libc::EMSGSIZE) => (),
                    Err(e) => return Err(e.into()),
                }
                activity.touch();
            }
            Ok::<(),Error>(())
        };
        tokio::select! {r=upload=>r,r=download=>r,_=activity.expired()=>Ok(())}
    }

    async fn udp_ingress(
        socket: Arc<super::transparent::UdpIngress>,
        session: Arc<H2Session>,
        slots: Arc<Semaphore>,
        budget: Arc<Semaphore>,
    ) -> Result<(),Error> {
        use tokio::sync::mpsc;
        let mut flows=std::collections::HashMap::<SocketAddr,(u64,mpsc::Sender<PendingDatagram>)>::new();
        let mut active=tokio::task::JoinSet::new();
        let mut sequence=0u64;
        let mut buffer=vec![0u8;http2::udp::MAX_DATAGRAM+1];
        loop {
            tokio::select! {
                biased;
                done=active.join_next(),if !active.is_empty()=>{
                    if let Some(Ok((source,id)))=done {
                        if flows.get(&source).is_some_and(|(current,_)|*current==id){flows.remove(&source);}
                    }
                }
                result=socket.recv(&mut buffer)=>{
                    let (n,source)=result?;
                    if n>http2::udp::MAX_DATAGRAM{continue}
                    let Ok(permit)=budget.clone().try_acquire_many_owned((n+2) as u32) else {continue};
                    let packet=PendingDatagram{data:bytes::Bytes::copy_from_slice(&buffer[..n]),_budget:permit};
                    let packet=if let Some((_,tx))=flows.get(&source) {
                        match tx.try_send(packet){
                            Ok(())|Err(mpsc::error::TrySendError::Full(_))=>continue,
                            Err(mpsc::error::TrySendError::Closed(packet))=>{
                                flows.remove(&source);
                                packet
                            }
                        }
                    } else {packet};
                    let Ok(slot)=slots.clone().try_acquire_owned() else {continue};
                    sequence=sequence.wrapping_add(1);
                    let id=sequence;
                    let (tx,rx)=mpsc::channel(64);
                    if tx.try_send(packet).is_err(){continue}
                    flows.insert(source,(id,tx));
                    let (sock,session)=(socket.clone(),session.clone());
                    active.spawn(async move{
                        let _slot=slot;
                        if let Err(e)=udp_association(sock,source,session,rx).await {
                            eprintln!("UDP association {source}: {e}");
                        }
                        (source,id)
                    });
                }
            }
        }
    }

    async fn dial(
        mut local: TcpStream,
        dialer: Dialer,
        config: TlsConfig,
        protocol: Protocol,
        dynamic: bool,
        auth: Option<&SocksAuth>,
        service_name: Option<&str>,
        tuning: Tuning,
        h2: Option<Arc<H2Session>>,
    ) -> Result<(), Error> {
        let destination = if dynamic {
            Some(timeout(SETUP, socks5::destination(&mut local, auth)).await??)
        } else { None };
        if protocol == Protocol::Tcp {
            let mut upstream = timeout(SETUP, dialer.connect(tuning)).await??;
            return match config {
                TlsConfig::Plain => {
                    if let Some(name) = service_name { timeout(SETUP, services::write_name(&mut upstream, name)).await??; }
                    Ok(qtcp_stream::relay_plain_tcp(local, upstream).await?)
                }
                TlsConfig::Dial(config, name) => {
                    let mut tls = timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                    if let Some(name) = service_name { timeout(SETUP, services::write_name(&mut tls, name)).await??; }
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        let mut socks_connected = false;
        let result: Result<(), Error> = async {
            let h2 = h2.ok_or("H2 session not configured")?;
            let (reply, send) = h2.open(destination.as_ref(), service_name, false).await?;
            http2::forward(&mut local, reply, send, dynamic, &mut socks_connected).await
        }.await;
        if result.is_err() && dynamic && !socks_connected {
            let _ = socks5::reply(&mut local, 1).await;
        }
        result
    }

    async fn tcp_route(wire: &mut (impl AsyncRead + Unpin), routing: &Routing) -> Result<Egress, Error> {
        let (name, reverse) = if routing.is_named() {
            let (name, reverse) = timeout(SETUP, services::read_route(wire)).await??;
            (Some(name), reverse)
        } else { (None, false) };
        match routing.select(name.as_deref(), reverse) {
            Some(route @ Egress::Fixed(_)) if !reverse => Ok(route),
            Some(route @ Egress::Reverse(_)) if reverse => Ok(route),
            _ if routing.is_forbidden(name.as_deref(), reverse) =>
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "TCP service forbidden for authenticated client").into()),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "unknown TCP service or direction").into()),
        }
    }

    async fn reverse_accept(mut wire: impl AsyncRead + AsyncWrite + Unpin, broker: Arc<Broker>) -> Result<(), Error> {
        let mut registration = broker.register();
        let mut unexpected = [0; 1];
        let assignment = tokio::select! {
            registered = &mut registration => registered?,
            // EOF, reset or unsolicited bytes cancel this unused offer.
            _ = wire.read(&mut unexpected) => return Ok(()),
        };
        let activated: Result<(), Error> = async {
            timeout(SETUP, wire.write_all(&[1])).await??;
            if timeout(SETUP, wire.read_u8()).await?? != 2 { return Err("reverse backend not ready".into()); }
            Ok(())
        }.await;
        if let Err(error) = activated { assignment.retry(); return Err(error); }
        relay_tcp(assignment.commit()?, wire).await
    }

    async fn reverse_dial(name: &str, target: SocketAddr, dialer: Dialer, tls: TlsConfig,
        tuning: Tuning, session: Option<Arc<H2Session>>, activated: oneshot::Sender<()>, transparent: bool) -> Result<(), Error> {
        if let Some(session) = session {
            let (reply, send) = session.open(None, Some(name), true).await?;
            return http2::reverse(target, reply, send, activated, transparent).await;
        }
        let wire = timeout(SETUP, dialer.connect(tuning)).await??;
        wire.keep_alive(heartbeat_secs(tuning))?;
        let TlsConfig::Dial(config, server_name) = tls else { return Err("reverse TCP requires mTLS".into()); };
        let mut wire = timeout(SETUP, TlsConnector::from(config).connect(server_name, wire)).await??;
        timeout(SETUP, services::write_reverse(&mut wire, name)).await??;
        if wire.read_u8().await? != 1 { return Err("invalid reverse activation".into()); }
        let _ = activated.send(());
        let local = timeout(SETUP, TcpStream::connect(target)).await??;
        local.set_nodelay(true)?;
        timeout(SETUP, wire.write_all(&[2])).await??;
        relay_tcp(local, wire).await
    }

    async fn maintain_reverse(name: String, target: SocketAddr, dialer: Dialer, tls: TlsConfig,
        tuning: Tuning, session: Option<Arc<H2Session>>, slots: Arc<Semaphore>, transparent: bool) -> Result<(), Error> {
        loop {
            let permit = if session.is_none() { Some(slots.clone().acquire_owned().await?) } else { None };
            let (activated, wait) = oneshot::channel();
            let (name, dialer, tls, session) = (name.clone(), dialer.clone(), tls.clone(), session.clone());
            let mut task = tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = reverse_dial(&name, target, dialer, tls, tuning, session, activated, transparent).await {
                    eprintln!("reverse service [{name}]: {e}");
                }
            });
            tokio::select! {
                result = wait => {
                    if result.is_ok() { continue; }
                    let _ = task.await;
                }
                _ = &mut task => {}
            }
            // Offline or unauthorized peer: reconnect without busy-looping.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn accept(
        mut io: QStream,
        routing: Routing,
        permissions: Option<ClientPermissions>,
        group_tuning: Tuning,
        config: TlsConfig,
        protocol: Protocol,
        h2_budget: http2::TcpBudget,
    ) -> Result<(), Error> {
        if permissions.is_some() && !matches!(&config, TlsConfig::Accept(_)) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "client permissions require mTLS").into());
        }
        if protocol == Protocol::Tcp {
            return match config {
                TlsConfig::Plain => {
                    let Egress::Fixed(target) = tcp_route(&mut io, &routing).await? else { return Err("reverse TCP requires mTLS".into()); };
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    Ok(qtcp_stream::relay_plain_tcp(local, io).await?)
                }
                TlsConfig::Accept(config) => {
                    let mut tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                    let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                    tls.get_mut().0.authorize_peer()?;
                    let target = match tcp_route(&mut tls, &routing).await? {
                        Egress::Fixed(target) => target,
                        Egress::Reverse(broker) => {
                            tls.get_ref().0.keep_alive(heartbeat_secs(group_tuning))?;
                            return reverse_accept(tls, broker).await;
                        }
                        Egress::Dynamic => return Err("not a fixed TCP service".into()),
                    };
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        let activity = io.h2_activity()?;
        match config {
            TlsConfig::Plain => http2::accept(
                io,
                routing,
                group_tuning.h2_window(),
                Duration::from_secs(heartbeat_secs(group_tuning)),
                activity, group_tuning.configured_fec(), h2_budget,
            )
            .await,
            TlsConfig::Accept(config) => {
                let mut tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                tls.get_mut().0.authorize_peer()?;
                http2::accept(
                    tls,
                    routing,
                    group_tuning.h2_window(),
                    Duration::from_secs(heartbeat_secs(group_tuning)),
                    activity, group_tuning.configured_fec(), h2_budget,
                )
                .await
            }
            _ => Err("wrong TLS role".into()),
        }
    }

    async fn listen_service(
        listener: TcpListener,
        name: Option<String>,
        dynamic: bool,
        auth: Option<SocksAuth>,
        dialer: Dialer,
        tls: TlsConfig,
        protocol: Protocol,
        slots: Arc<Semaphore>,
        tuning: Tuning,
        h2: Option<Arc<H2Session>>,
    ) -> Result<(), Error> {
        let name = name.map(Arc::new);
        loop {
            // Idle named ports must not consume any of the shared connection
            // budget. Accept a local application first, then acquire capacity.
            let (io, _) = listener.accept().await?;
            let permit = if h2.is_none() { Some(slots.clone().acquire_owned().await?) } else { None };
            let tls = tls.clone();
            let dialer = dialer.clone();
            let auth = auth.clone();
            let name = name.clone();
            let h2 = h2.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = async {
                    io.set_nodelay(true)?;
                    dial(io, dialer, tls, protocol, dynamic, auth.as_ref(),
                        name.as_deref().map(String::as_str), tuning, h2).await
                }.await;
                if let Err(e) = result {
                    eprintln!("qtcp tunnel connection [{}]: {e}", name.as_deref().map_or("default", String::as_str));
                }
            });
        }
    }

    pub(crate) async fn serve(group: String, config: Settings) -> Result<(), Error> {
        // Bind every local port first: partial startup cannot leave a
        // firewall rule or device behind if a second mapping fails.
        let mut listeners = Vec::new();
        let mut reverse_listeners = BTreeMap::new();
        if config.mode == Mode::Dial {
            if config.services.is_empty() && config.forwards.is_empty() && config.virtual_ip.is_none() && config.reverse_ports.is_empty() {
                let addr = config.listen.ok_or("missing local listener")?;
                listeners.push((None, None, TcpListener::bind(addr).await?, config.dynamic, config.socks_auth.clone(), config.tuning));
            } else {
                for (name, forward) in &config.forwards {
                    listeners.push((Some(name.clone()), Some(forward.service.clone()), TcpListener::bind(forward.listen).await?,
                        forward.dynamic, forward.socks5.clone(), config.forward_tuning[name]));
                }
            }
        }
        if config.mode == Mode::Accept {
            for (name, forward) in &config.forwards {
                reverse_listeners.insert(name.clone(), TcpListener::bind(forward.listen).await?);
            }
        }
        let is_dial = config.mode == Mode::Dial;
        let admission_budget=if matches!(&config.tls,TlsConfig::Accept(_)) {
            Some(qtcp_stream::AdmissionBudget::new(config.max_connections)?)
        } else {None};
        let accept_slots=(config.dual_stack && admission_budget.is_none()).then(||Arc::new(Semaphore::new(config.max_connections)));
        let local_ips=config.local_ips().collect::<Vec<_>>();
        let (_transport, dialer, mut inbound) = qtcp_stream::start_config(
            &config, local_ips[0], accept_slots.clone(), admission_budget.clone(),
        )?;
        let mut second_listener=if let Some(&ip)=local_ips.get(1) {
            Some(qtcp_stream::start_config(&config, ip, accept_slots, admission_budget)?)
        } else {None};
        eprintln!("qtcp_tunnel [{group}] {:?} {:?}: local={} peer={} port={}, interface={}, TLS={}, services={}, forwards={}",
            config.protocol, config.mode, if config.dual_stack {"0.0.0.0 + ::".to_string()}else{config.local_ip.to_string()},
            config.peer_ip.map(|peer| peer.to_string()).unwrap_or_else(|| "any IP in listener family".into()), config.wire_port,
            config.interface, config.tls.enabled(), config.services.len(), config.forwards.len());
        if is_dial {
            let slots = Arc::new(Semaphore::new(config.max_connections));
            let mut tasks = tokio::task::JoinSet::new();
            // Identical effective profiles share a single H2 transport, even
            // across distinct named services and forward/reverse directions.
            let mut sessions: Vec<(Tuning, Arc<H2Session>)> = Vec::new();
            let mut get_session = |tuning| {
                if config.protocol != Protocol::H2 { return None; }
                if let Some((_, session)) = sessions.iter().find(|(p, _)| *p == tuning) {
                    return Some(session.clone());
                }
                let session = Arc::new(H2Session { dialer: dialer.clone(), tls: config.tls.clone(),
                    tuning, client: Mutex::new(None) });
                sessions.push((tuning, session.clone()));
                Some(session)
            };
            for (name, service, listener, dynamic, auth, tuning) in listeners {
                eprintln!("forward [{group}/{}] listening on {}", name.as_deref().unwrap_or("default"), listener.local_addr()?);
                tasks.spawn(listen_service(listener, service, dynamic, auth, dialer.clone(),
                    config.tls.clone(), config.protocol, slots.clone(), tuning, get_session(tuning)));
            }
            if let Some(ip) = config.virtual_ip {
                let mut ingress = super::transparent::Ingress::bind(ip,&config.udp_ports)?;
                let session = get_session(config.tuning).ok_or("transparent ingress requires H2")?;
                let udp_slots=Arc::new(Semaphore::new(http2::udp::MAX_ASSOCIATIONS));
                let udp_budget=Arc::new(Semaphore::new(16*1024*1024));
                for socket in ingress.udp_sockets() {
                    eprintln!("transparent [{group}] UDP {}",socket.target);
                    tasks.spawn(udp_ingress(socket,session.clone(),udp_slots.clone(),udp_budget.clone()));
                }
                eprintln!("transparent [{group}] listening on {ip}:*");
                tasks.spawn(async move {
                    loop {
                        let (mut local, target) = ingress.accept().await?;
                        let session = session.clone();
                        tokio::spawn(async move {
                            let result: Result<(), Error> = async {
                                let authority = target.to_string().parse()?;
                                let (reply, send) = session.open(Some(&authority), None, false).await?;
                                local.set_nodelay(true)?;
                                http2::forward(&mut local, reply, send, false, &mut false).await
                            }.await;
                            if let Err(e) = result { eprintln!("transparent {target}: {e}"); }
                        });
                    }
                    #[allow(unreachable_code)]
                    Ok(())
                });
            }
            for &port in &config.reverse_ports {
                let session=get_session(config.tuning).ok_or("reverse transparent requires H2")?;
                tasks.spawn(maintain_reverse(services::reverse_port_name(port),
                    SocketAddr::from(([127,0,0,1],port)),dialer.clone(),config.tls.clone(),
                    config.tuning,Some(session),slots.clone(),true));
            }
            for (name, service) in &config.services {
                let target = service.target.ok_or("missing reverse target")?;
                let tuning = config.service_tuning[name];
                let session = get_session(tuning);
                for _ in 0..service.reverse_pool.unwrap_or(1) {
                    tasks.spawn(maintain_reverse(name.clone(), target, dialer.clone(), config.tls.clone(),
                        tuning, session.clone(), slots.clone(), false));
                }
            }
            if let Some(result) = tasks.join_next().await { result??; }
            Err("qtcp local listener stopped".into())
        } else {
            let mut reverse_tasks = tokio::task::JoinSet::new();
            let routing = if config.services.is_empty() && config.forwards.is_empty() && !config.transparent {
                Routing::Single(config.target.map_or(Egress::Dynamic, Egress::Fixed))
            } else {
                let services = config.services.iter().map(|(name, service)| {
                    let route = service.target.map_or(Egress::Dynamic, Egress::Fixed);
                    eprintln!("service [{group}/{name}]: {route:?}");
                    (name.clone(), route)
                }).collect();
                let mut forwards: BTreeMap<String, BTreeMap<String, Egress>> = BTreeMap::new();
                for (name, listener) in reverse_listeners {
                    let forward = &config.forwards[&name];
                    let client = forward.client.as_ref().ok_or("missing forward client identity")?;
                    let route = forwards.entry(client.clone()).or_default().entry(forward.service.clone())
                        .or_insert_with(|| Egress::Reverse(Arc::new(Broker::default())));
                    let Egress::Reverse(broker) = route else { return Err("invalid reverse route".into()); };
                    eprintln!("forward [{group}/{name}] listening on {} for client {client}/{}", listener.local_addr()?, forward.service);
                    reverse_tasks.spawn(broker.clone().listen(listener));
                }
                for (client,(ip,ports)) in &config.reverse_ingress {
                    let mut ingress=super::transparent::Ingress::bind(*ip,&Default::default())?;
                    let mut brokers=BTreeMap::new();
                    for &port in ports {
                        let broker=Arc::new(Broker::default());
                        forwards.entry(client.clone()).or_default().insert(services::reverse_port_name(port),Egress::Reverse(broker.clone()));
                        brokers.insert(port,broker);
                    }
                    let waiting=Arc::new(Semaphore::new(128));
                    eprintln!("transparent reverse [{group}/{client}] listening on {ip} permitted ports {ports:?}");
                    reverse_tasks.spawn(async move {
                        loop {
                            let (local,target)=ingress.accept().await?;
                            let Some(broker)=brokers.get(&target.port()).cloned() else {continue;};
                            let Ok(permit)=waiting.clone().try_acquire_owned() else {continue;};
                            local.set_nodelay(true)?;
                            tokio::spawn(async move {
                                let _permit=permit;
                                let _=timeout(SETUP,broker.assign(local)).await;
                            });
                        }
                        #[allow(unreachable_code)] Ok(())
                    });
                }
                Routing::Named(Arc::new(NamedRoutes { services, forwards, transparent: config.transparent }))
            };
            let group_tuning = config.tuning;
            let h2_budget = http2::TcpBudget::new(config.max_h2_streams);
            let mut accept_tasks = tokio::task::JoinSet::new();
            loop {
                let io = tokio::select! {
                    _ = accept_tasks.join_next(), if !accept_tasks.is_empty()=>continue,
                    result = reverse_tasks.join_next(), if !reverse_tasks.is_empty() => {
                        if let Some(result) = result { result??; }
                        return Err("reverse listener stopped".into());
                    }
                    inbound = inbound.recv() => match inbound {
                        Some(io) => io,
                        None => return Err("qtcp listener stopped".into()),
                    },
                    second = async {
                        if let Some((_,_,incoming))=&mut second_listener { incoming.recv().await }
                        else { std::future::pending::<Option<QStream>>().await }
                    } => match second {
                        Some(io)=>io,
                        None=>return Err("qtcp IPv6 listener stopped".into()),
                    },
                };
                let io=io.claim();
                let tls = config.tls.clone();
                let protocol = config.protocol;
                let routing = routing.clone();
                let permissions = config.client_permissions.clone();
                let h2_budget = h2_budget.clone();
                accept_tasks.spawn(async move {
                    if let Err(e) = accept(io, routing, permissions, group_tuning, tls, protocol, h2_budget).await {
                        eprintln!("qtcp tunnel connection: {e}");
                    }
                });
            }
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn unblock_shutdown_signals() -> std::io::Result<()> {
        let mut set = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        let rc = unsafe {
            if libc::sigemptyset(set.as_mut_ptr()) != 0 ||
                libc::sigaddset(set.as_mut_ptr(), libc::SIGTERM) != 0 ||
                libc::sigaddset(set.as_mut_ptr(), libc::SIGINT) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::pthread_sigmask(libc::SIG_UNBLOCK, set.as_ptr(), std::ptr::null_mut())
        };
        if rc != 0 { return Err(std::io::Error::from_raw_os_error(rc)); }
        Ok(())
    }

    #[cfg(all(test,target_os = "macos"))]
    #[test]
    fn inherited_signal_mask_cannot_block_shutdown() {
        unsafe {
            let mut set=std::mem::zeroed::<libc::sigset_t>();
            let mut old=std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set,libc::SIGTERM);
            libc::sigaddset(&mut set,libc::SIGINT);
            libc::sigaddset(&mut set,libc::SIGUSR1);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK,&set,&mut old),0);
            let result=unblock_shutdown_signals();
            let mut current=std::mem::zeroed::<libc::sigset_t>();
            assert_eq!(libc::pthread_sigmask(libc::SIG_SETMASK,std::ptr::null(),&mut current),0);
            assert_eq!(libc::pthread_sigmask(libc::SIG_SETMASK,&old,std::ptr::null_mut()),0);
            result.unwrap();
            assert_eq!(libc::sigismember(&current,libc::SIGTERM),0);
            assert_eq!(libc::sigismember(&current,libc::SIGINT),0);
            assert_eq!(libc::sigismember(&current,libc::SIGUSR1),1);
        }
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Result<(), Error> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.iter().any(|a| a=="--controller") && args.iter().any(|a|a=="-c"||a=="--config") {
            return Err("local and controller modes are mutually exclusive".into());
        }
        let groups = match args.as_slice() {
            [flag] if flag == "--print-default-buffers" => {
                let b = Tuning::default().buffers;
                println!("{{\"tx_bytes\":{},\"rx_bytes\":{}}}", b.tx_bytes(), b.rx_bytes());
                return Ok(());
            }
            [command,path] if command=="keygen" => {println!("{}",super::tls_config::generate_key(path)?);return Ok(());}
            [command,path] if command=="fingerprint" => {println!("{}",super::tls_config::fingerprint_file(path)?);return Ok(());}
            [flag, url, rest @ ..] if flag == "--controller" => return super::enrollment::run(url,rest).await,
            [flag, path] if flag == "-c" || flag == "--config" => Settings::load_all(Path::new(path))?,
            [flag] if flag == "-h" || flag == "--help" => {
                println!("Usage: qtcp_tunnel -c config.toml\n       qtcp_tunnel --controller HTTPS_URL#SHA512:...\n       qtcp_tunnel keygen key.pem\n       qtcp_tunnel fingerprint key.pem\nSee examples/TUNNELS.md. The legacy positional invocation is still supported.");
                return Ok(());
            }
            [] => Settings::load_all(Path::new("qtcp.toml"))?,
            _ => vec![("default".to_owned(), Settings::legacy(&args)?)],
        };
        // Register signals first. Await every aborted group on shutdown so
        // their scoped firewall guards definitely run before process exit.
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        // macOS service/authorization launchers can inherit a signal mask.
        // Tokio installs handlers but cannot receive blocked signals. Unblock
        // only the two signals owned by this tunnel, after installation.
        #[cfg(target_os = "macos")]
        unblock_shutdown_signals()?;

        let mut tasks = tokio::task::JoinSet::new();
        for (name, config) in groups {
            tasks.spawn(async move {
                serve(name.clone(), config).await.map_err(|err| -> Error {
                    format!("connection group {name}: {err}").into()
                })
            });
        }
        let result: Result<(), Error> = tokio::select! {
            result = tasks.join_next() => match result {
                Some(Ok(result)) => result,
                Some(Err(error)) => Err(error.into()),
                None => Err("no connection groups".into()),
            },
            _ = term.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }
}
