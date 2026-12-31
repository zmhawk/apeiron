//! HTTP/2 CONNECT framing. Transport is supplied by the unified qtcp entry point.
use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, Version, uri::Authority};
use super::{socks5, services::{self, Egress, Routing}};
use std::{future::{poll_fn,Future}, io, pin::Pin,
    sync::{Arc,atomic::{AtomicU64,Ordering}}, task::{Context,Poll}, time::Duration};
#[path="../../src/verified/h2_flow.rs"]
mod flow;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    time::timeout,
};
type Error = Box<dyn std::error::Error + Send + Sync>;
#[path="udp_h2.rs"]
pub(super) mod udp;
const AUTHORITY: &str = "tunnel.invalid:443";
// The HTTP/2 encoder's local queue is separate from the network flow window.
// Larger frames and source reads reduce wakeups and frame bookkeeping.
const SEND_BUFFER: usize = 4 * 1024 * 1024;
const FRAME_SIZE: u32 = 64 * 1024;
const READ_BATCH: usize = 256 * 1024;
const SETUP: Duration = Duration::from_secs(10);

/// A listener group shares one admission budget across all underlying
/// H2 sessions (IPv4 and IPv6 included). It bounds backend sockets and
/// tasks, not flow windows, pacing or bytes/sec. UDP keeps its own budget.
#[derive(Clone)]
pub(super) struct TcpBudget {
    slots: Arc<tokio::sync::Semaphore>,
    limit: usize,
}
impl TcpBudget {
    pub(super) fn valid_limit(limit: usize) -> bool {
        limit > 0 && limit <= tokio::sync::Semaphore::MAX_PERMITS
            && limit <= u32::MAX as usize - udp::MAX_ASSOCIATIONS
    }
    pub(super) fn new(limit: usize) -> Self {
        assert!(Self::valid_limit(limit));
        Self { slots: Arc::new(tokio::sync::Semaphore::new(limit)), limit }
    }
    fn try_acquire(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().ok()
    }
    fn advertised_limit(&self) -> u32 {
        (self.limit + udp::MAX_ASSOCIATIONS) as u32
    }
}

async fn upload(mut src: impl AsyncRead + Unpin, mut dst: SendStream<Bytes>) -> Result<(), Error> {
    let mut buf = BytesMut::with_capacity(READ_BATCH);
    loop {
        if buf.capacity() == 0 { buf.reserve(READ_BATCH); }
        // A remote RST_STREAM must interrupt an idle local read, even
        // after the reverse direction has already seen END_STREAM.
        let n = tokio::select! {
            biased;
            reset=poll_fn(|cx|dst.poll_reset(cx))=>{
                return Err(match reset {Ok(reason)=>h2::Error::from(reason),Err(e)=>e}.into());
            }
            result=src.read_buf(&mut buf)=>result?,
        };
        if n == 0 {
            dst.send_data(Bytes::new(), true)?;
            return Ok(());
        }
        let mut rest = buf.split_to(n).freeze();
        while !rest.is_empty() {
            dst.reserve_capacity(rest.len());
            let granted = match poll_fn(|cx| dst.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(n)) => n,
                Some(Err(e)) => return Err(e.into()),
                None => return Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
            };
            let chunk = rest.split_to(flow::granted_prefix(rest.len(),granted));
            dst.send_data(chunk, false)?;
        }
    }
}

// Single-flow lab journal. H2 and QTCP are driven by different tasks.
fn delivery_log() -> Option<&'static std::sync::Mutex<io::BufWriter<std::fs::File>>> {
    static LOG: std::sync::OnceLock<Option<std::sync::Mutex<io::BufWriter<std::fs::File>>>> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        if std::env::var("QTCP_LAB_H2_PHASES").as_deref() != Ok("1") { return None; }
        std::env::var_os("QTCP_LAB_RX_TRACE").map(|mut path| {
            path.push(".h2");
            std::sync::Mutex::new(io::BufWriter::new(std::fs::File::create_new(path).expect("create H2 trace")))
        })
    }).as_ref()
}
struct DeliveryTrace {
    log: Option<&'static std::sync::Mutex<io::BufWriter<std::fs::File>>>,
    id: u64,
    received: u64,
    written: u64,
}
impl DeliveryTrace {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self { log: delivery_log(), id: NEXT.fetch_add(1, Ordering::Relaxed), received:0, written:0 }
    }
    fn start(&self) -> Option<std::time::Instant> { self.log.map(|_| std::time::Instant::now()) }
    fn advance(&mut self, read: bool, n: usize, started: Option<std::time::Instant>) {
        use std::io::Write;
        let Some(log)=self.log else { return; };
        let total=if read { &mut self.received } else { &mut self.written };
        let old=*total;
        *total=total.saturating_add(n as u64);
        let wait=started.map_or(0, |t|t.elapsed().as_micros());
        if old/65536 != *total/65536 || wait>=10000 || n==0 {
            let ns=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let kind=if read {'D'} else {'W'};
            let mut out=log.lock().unwrap();
            writeln!(out,"{ns} {kind} {} {} {n} {wait}",self.id,*total).expect("write H2 trace");
            if n==0 {out.flush().expect("flush H2 trace");}
        }
    }
}
/// Snapshot only on a pending write or its eventual completion. Kernel
/// readiness can change between observations; do not label every Pending
/// as actual backpressure (Tokio's cooperative budget can also yield).
#[derive(Clone,Copy,Debug)]
struct LocalWriteState { writable: i32, outq: i32 }
impl LocalWriteState {
    fn sample(fd:std::os::fd::RawFd)->Self {
        let mut p=libc::pollfd{fd,events:libc::POLLOUT,revents:0};
        let ready=unsafe{libc::poll(&mut p,1,0)};
        let writable=if ready<0 {-1} else {i32::from(p.revents&libc::POLLOUT!=0)};
        let mut outq=0i32;
        if unsafe{libc::ioctl(fd,libc::TIOCOUTQ,&mut outq)}<0 {outq=-1;}
        Self{writable,outq}
    }
}
async fn traced_local_write(dst:&mut (impl AsyncWrite+Unpin),data:&[u8],trace:&DeliveryTrace,fd:std::os::fd::RawFd)->io::Result<usize> {
    use std::io::Write;
    let start=std::time::Instant::now();
    let mut prior=start;
    let mut polls=0u64;
    let mut max_gap=0u128;
    let mut max_poll=0u128;
    let mut first_pending=None;
    let mut last_pending=None;
    let result=poll_fn(|cx|{
        let now=std::time::Instant::now();
        max_gap=max_gap.max(now.duration_since(prior).as_micros());
        polls+=1;
        let result=Pin::new(&mut *dst).poll_write(cx,data);
        prior=std::time::Instant::now();
        max_poll=max_poll.max(prior.duration_since(now).as_micros());
        if result.is_pending() {
            let state=LocalWriteState::sample(fd);
            first_pending.get_or_insert(state);
            last_pending=Some(state);
        }
        result
    }).await;
    if let (Some(log),Some(first),Some(last))=(trace.log,first_pending,last_pending) {
        let elapsed=start.elapsed().as_micros();
        if elapsed>=10_000 {
            let end=LocalWriteState::sample(fd);
            let ns=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            // B completion, stream id, byte frontier before write, elapsed,
            // polls, max inter-poll gap, max execution time, first/last/end
            // (POLLOUT 0/1/-1, SIOCOUTQ bytes/-1).
            writeln!(log.lock().unwrap(),"{ns} B {} {} {elapsed} {polls} {max_gap} {max_poll} {} {} {} {} {} {}",
                trace.id,trace.written,first.writable,first.outq,last.writable,last.outq,end.writable,end.outq)
                .expect("write local TCP probe");
        }
    }
    result
}

async fn download(mut src: RecvStream, mut dst: impl AsyncWrite + Unpin, local_fd:Option<std::os::fd::RawFd>) -> Result<(), Error> {
    let mut trace=DeliveryTrace::new();
    let probe=local_fd.filter(|_|trace.log.is_some() && std::env::var("QTCP_LAB_LOCAL_WRITE_PROBE").as_deref()==Ok("1"));
    loop {
        let start=trace.start();
        let Some(chunk)=src.data().await else { trace.advance(true,0,start); break; };
        let chunk=chunk?;
        trace.advance(true,chunk.len(),start);
        let mut offset=0;
        while offset<chunk.len() {
            let start=trace.start();
            let written=if let Some(fd)=probe {traced_local_write(&mut dst,&chunk[offset..],&trace,fd).await?} else {dst.write(&chunk[offset..]).await?};
            trace.advance(false,written,start);
            let Some((next,credit))=flow::commit_written(chunk.len(),offset,written) else {
                return Err(io::Error::from(if written==0 {io::ErrorKind::WriteZero} else {io::ErrorKind::InvalidData}).into());
            };
            // Release the exact accepted prefix immediately, not a whole
            // frame after an arbitrarily slow remaining local write.
            src.flow_control().release_capacity(credit)?;
            offset=next;
        }
    }
    dst.shutdown().await?;
    Ok(())
}

async fn bridge(io: &mut TcpStream, rx: RecvStream, tx: SendStream<Bytes>) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    let fd=io.as_raw_fd();
    let (read, write) = io.split();
    tokio::try_join!(upload(read, tx), download(rx, write,Some(fd)))?;
    Ok(())
}

/// A PING can sit behind a large outbound backlog. The peer may be
/// acknowledging data while its H2 flow-control window still has room,
/// so no WINDOW_UPDATE (or PONG) has arrived on the reverse stream yet.
pub(super) struct PeerActivity {
    origin: tokio::time::Instant,
    last: AtomicU64,
}

impl PeerActivity {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            origin: tokio::time::Instant::now(),
            last: AtomicU64::new(0),
        })
    }

    fn now(&self) -> u64 {
        self.origin.elapsed().as_micros().min(u64::MAX as u128) as u64
    }

    fn received(&self) {
        // The H2 reader and device reactor can run concurrently.
        self.last.fetch_max(self.now(), Ordering::Release);
    }

    pub(super) fn observe_delivery(&self, previous: &mut u64, delivered: u64) {
        if delivered > *previous {
            *previous = delivered;
            self.received();
        }
    }

    pub(super) fn remaining(&self, start: u64, limit: u64) -> u64 {
        flow::heartbeat_idle_remaining(start, self.last.load(Ordering::Acquire), self.now(), limit)
    }
}

struct ActivityIo<T> {
    inner: T,
    activity: Arc<PeerActivity>,
    read_quantum: Option<usize>,
    read_since_yield: usize,
}
impl<T> ActivityIo<T> {
    #[cfg(test)]
    fn new(inner:T,activity:Arc<PeerActivity>)->Self { Self::with_profile(inner,activity,false) }
    fn with_profile(inner:T,activity:Arc<PeerActivity>,configured_fec:bool)->Self {
        let read_quantum=if configured_fec { Some(1024*1024) } else {
            std::env::var("QTCP_LAB_H2_READ_QUANTUM_KIB").ok()
                .map(|v|v.parse::<usize>().expect("H2 read quantum KiB"))
                .and_then(|v|v.checked_mul(1024)).filter(|&v|v!=0)
        };
        Self{inner,activity,read_quantum,read_since_yield:0}
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // A continuously ready H2 connection can parse tens of MiB of DATA
        // without ever returning to the single-threaded executor. Yield
        // with immediate rescheduling, not a timer or a bandwidth cap.
        if buf.remaining()!=0 && self.read_quantum.is_some_and(|q|self.read_since_yield>=q) {
            self.read_since_yield=0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.received();
            if self.read_quantum.is_some() {
                self.read_since_yield=self.read_since_yield.saturating_add(buf.filled().len()-before);
            }
        } else if matches!(result,Poll::Pending) {self.read_since_yield=0;}
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A PONG can be queued behind data in a reliable ordered transport. Do not
/// abort usable streams solely because that control frame is still in flight.
/// Keep the *same* ping future pending. A completely silent peer still gets
/// the original inactivity budget, measured from ping start or last receipt.
async fn wait_for_pong<F: Future>(
    pong: F,
    activity: &PeerActivity,
    budget: Duration,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    let start = activity.now();
    let limit = budget.as_micros().min(u64::MAX as u128) as u64;
    let mut remaining = budget;
    tokio::pin!(pong);
    loop {
        match timeout(remaining, &mut pong).await {
            Ok(value) => return Ok(value),
            Err(expired) => {
                let left = activity.remaining(start, limit);
                if left == 0 {
                    if std::env::var_os("QTCP_H2_HEARTBEAT_STATS").is_some() {
                        eprintln!("H2 heartbeat expired without peer progress");
                    }
                    return Err(expired);
                }
                if std::env::var_os("QTCP_H2_HEARTBEAT_STATS").is_some() {
                    eprintln!("H2 heartbeat pending; peer progress, remaining_us={left}");
                }
                remaining = Duration::from_micros(left);
            }
        }
    }
}

/// One long-lived HTTP/2 connection, driven independently of every CONNECT
/// stream. The caller keeps a SendRequest clone for future streams.
async fn keep_alive(mut ping: h2::PingPong, heartbeat: Duration, activity:Arc<PeerActivity>) -> Result<(), Error> {
    loop {
        tokio::time::sleep(heartbeat).await;
        wait_for_pong(ping.ping(h2::Ping::opaque()),&activity,SETUP).await??;
    }
}

pub async fn session<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    upstream: T,
    window: u32,
    heartbeat: Duration,
    activity: Arc<PeerActivity>,
    configured_fec: bool,
) -> Result<h2::client::SendRequest<Bytes>, Error> {
    let (client, mut connection) = timeout(
        SETUP,
        h2::client::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake(ActivityIo::with_profile(upstream,activity.clone(),configured_fec)),
    ).await??;
    let ping = connection.ping_pong().ok_or("H2 ping handle unavailable")?;
    tokio::spawn(async move {
        let result = tokio::select! {
            result = connection => result.map_err(|e| -> Error { e.into() }),
            result = keep_alive(ping, heartbeat, activity) => result,
        };
        if let Err(e) = result { eprintln!("H2 session closed: {e}"); }
    });
    Ok(client)
}

pub fn open_request(
    client: &mut h2::client::SendRequest<Bytes>,
    destination: Option<&Authority>, service_name: Option<&str>, reverse: bool,
) -> Result<(h2::client::ResponseFuture, SendStream<Bytes>), Error> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(destination.map_or(AUTHORITY, Authority::as_str));
    if let Some(name) = service_name {
        request = request.header(services::HEADER, http::HeaderValue::from_bytes(name.as_bytes())?);
    }
    if reverse { request = request.header(services::DIRECTION_HEADER, "reverse"); }
    Ok(client.send_request(request.body(())?, false)?)
}

pub fn open_udp_request(
    client: &mut h2::client::SendRequest<Bytes>, destination: &Authority,
) -> Result<(h2::client::ResponseFuture, SendStream<Bytes>), Error> {
    let request = Request::builder().method(Method::CONNECT)
        .version(Version::HTTP_2).uri(destination.as_str())
        .header(udp::HEADER,"udp").body(())?;
    Ok(client.send_request(request, false)?)
}

pub async fn forward(local: &mut TcpStream, reply: h2::client::ResponseFuture,
    send: SendStream<Bytes>, dynamic: bool, socks_connected: &mut bool) -> Result<(), Error> {
    let reply = timeout(SETUP, reply).await??;
    if !reply.status().is_success() {
        return Err(io::Error::other(format!("CONNECT: {}", reply.status())).into());
    }
    if dynamic {
        socks5::reply(local, 0).await?;
        *socks_connected = true;
    }
    bridge(local, reply.into_body(), send).await
}

pub async fn reverse(target: std::net::SocketAddr, reply: h2::client::ResponseFuture,
    send: SendStream<Bytes>, activated: tokio::sync::oneshot::Sender<()>, transparent: bool) -> Result<(), Error> {
    // A standby stream has no setup deadline: the peer may be idle for hours.
    let reply = reply.await?;
    if !reply.status().is_success() {
        return Err(io::Error::other(format!("reverse CONNECT: {}", reply.status())).into());
    }
    let _ = activated.send(());
    let connect=async {
        if transparent {
            let local=[std::net::SocketAddr::from(([127,0,0,1],target.port())),std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST,target.port()))];
            TcpStream::connect(&local[..]).await
        } else { TcpStream::connect(target).await }
    };
    let mut local = timeout(SETUP, connect).await??;
    local.set_nodelay(true)?;
    bridge(&mut local, reply.into_body(), send).await
}

fn requested_target(authority: &Authority) -> Option<(String, u16)> {
    // CONNECT must be an authority, not a URL or user-info. DNS resolution
    // belongs to the acceptor; bracketed IPv6 literals work as well.
    if authority.as_str().contains('@') { return None; }
    let port = authority.port_u16().filter(|port| *port != 0)?;
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() { return None; }
    Some((host.to_owned(), port))
}

/// Rejection is a stream-local operation. A concurrent RST can make the
/// response unsendable; only the connection driver decides session failure.
fn reject(reply:&mut h2::server::SendResponse<Bytes>,status:StatusCode) {
    let mut response=Response::new(());
    *response.status_mut()=status;
    let _=reply.send_response(response,true);
}

/// Do not start or continue backend setup after this CONNECT was canceled.
async fn until_reset<T>(reply:&mut h2::server::SendResponse<Bytes>,work:impl Future<Output=T>)->Option<T> {
    tokio::select! {
        biased;
        _=poll_fn(|cx|reply.poll_reset(cx))=>None,
        result=work=>Some(result),
    }
}


pub async fn accept<T: AsyncRead + AsyncWrite + Unpin>(
    io: T,
    routing: Routing,
    window: u32,
    heartbeat: Duration,
    activity: Arc<PeerActivity>,
    configured_fec: bool,
    tcp_budget: TcpBudget,
) -> Result<(), Error> {
    let mut conn = timeout(
        SETUP,
        h2::server::Builder::new()
            .max_concurrent_streams(tcp_budget.advertised_limit())
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake(ActivityIo::with_profile(io,activity.clone(),configured_fec)),
    )
    .await??;
    let ping = conn.ping_pong().ok_or("H2 ping handle unavailable")?;
    let heartbeat_task = keep_alive(ping, heartbeat, activity);
    tokio::pin!(heartbeat_task);
    let udp_slots=Arc::new(tokio::sync::Semaphore::new(udp::MAX_ASSOCIATIONS));
    // Session exit drops this JoinSet, canceling backend tasks immediately.
    let mut tasks=tokio::task::JoinSet::new();
    loop {
        let request = tokio::select! {
            result = &mut heartbeat_task => return result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            request = conn.accept() => match request {
                Some(request) => request,
                None => return Ok(()),
            },
        };
        let (req, mut reply) = request?;
        if req.method() != Method::CONNECT {
            reject(&mut reply,StatusCode::METHOD_NOT_ALLOWED);
            continue;
        }
        let mut headers = req.headers().get_all(services::HEADER).iter();
        let name = match headers.next() {
            Some(value) => {
                let Ok(name) = std::str::from_utf8(value.as_bytes()) else {
                    reject(&mut reply,StatusCode::BAD_REQUEST);
                    continue;
                };
                if headers.next().is_some() || services::validate_name(name).is_err() {
                    reject(&mut reply,StatusCode::BAD_REQUEST);
                    continue;
                }
                Some(name)
            }
            None => None,
        };
        let mut direction = req.headers().get_all(services::DIRECTION_HEADER).iter();
        let reverse = match (direction.next(), direction.next()) {
            (None, None) => false,
            (Some(value), None) if value.as_bytes() == b"reverse" => true,
            _ => {
                reject(&mut reply,StatusCode::BAD_REQUEST);
                continue;
            }
        };
        // An unnamed CONNECT with a private literal destination identifies
        // a virtual-node port. The server connects only to the local port
        // granted by the authenticated client ACL.
        let transparent = if routing.is_named() && name.is_none() && !reverse && req.uri().scheme().is_none()
            && req.uri().path_and_query().is_none() {
            req.uri().authority().and_then(requested_target).and_then(|(host, port)| {
                let ip = host.parse::<std::net::IpAddr>().ok()?;
                super::config::valid_virtual_ip(ip).then_some(port)
            })
        } else { None };
        let mut transports = req.headers().get_all(udp::HEADER).iter();
        if let Some(transport) = transports.next() {
            if transport.as_bytes() != b"udp" || transports.next().is_some() || transparent.is_none() {
                reject(&mut reply, StatusCode::BAD_REQUEST);
                continue;
            }
            let port=transparent.unwrap();
            if !routing.select_udp_port(port) {
                reject(&mut reply, StatusCode::FORBIDDEN);
                continue;
            }
            let Ok(slot)=udp_slots.clone().try_acquire_owned() else {
                reject(&mut reply, StatusCode::SERVICE_UNAVAILABLE);
                continue;
            };
            let ip: std::net::IpAddr=req.uri().authority().and_then(requested_target)
                .and_then(|(host,_)|host.parse().ok()).expect("validated virtual address");
            tasks.spawn(async move {
                let _slot=slot;
                let result: Result<(),Error>=async {
                    let Some(socket)=until_reset(&mut reply,udp::backend(ip,port)).await else {return Ok(())};
                    let Ok(socket)=socket else {reject(&mut reply,StatusCode::BAD_GATEWAY);return Ok(())};
                    let send=reply.send_response(Response::new(()),false)?;
                    udp::relay(socket,req.into_body(),send).await
                }.await;
                if let Err(e)=result {eprintln!("UDP CONNECT: {e}");}
            });
            continue;
        }
        let egress = if let Some(port) = transparent {
            let Some(target) = routing.select_port(port) else {
                reject(&mut reply, StatusCode::FORBIDDEN);
                continue;
            };
            Egress::Fixed(target)
        } else {
            let Some(egress) = routing.select(name, reverse) else {
                let status = if routing.is_forbidden(name, reverse) { StatusCode::FORBIDDEN } else { StatusCode::NOT_FOUND };
                reject(&mut reply,status);
                continue;
            };
            egress
        };
        let egress = match egress {
            Egress::Reverse(broker) if reverse && req.uri().authority().is_some_and(|a| a.as_str() == AUTHORITY) => {
                let Some(slot)=tcp_budget.try_acquire() else {
                    reject(&mut reply,StatusCode::SERVICE_UNAVAILABLE);
                    continue;
                };
                let registration = if name.is_some_and(|n|n.starts_with("apeiron-l4-")) {
                    broker.register_bounded(8)
                } else { Some(broker.register()) };
                let Some(mut registration)=registration else {
                    reject(&mut reply,StatusCode::SERVICE_UNAVAILABLE);
                    continue;
                };
                tasks.spawn(async move {
                    let _slot=slot;
                    let result: Result<(), Error> = async {
                        let assignment = tokio::select! {
                            result = &mut registration => result?,
                            _ = poll_fn(|cx| reply.poll_reset(cx)) => return Ok(()),
                        };
                        let send = match reply.send_response(Response::new(()), false) {
                            Ok(send) => send,
                            Err(error) => { assignment.retry(); return Err(error.into()); }
                        };
                        let mut local = assignment.commit()?;
                        bridge(&mut local, req.into_body(), send).await
                    }.await;
                    if let Err(e) = result { eprintln!("reverse CONNECT: {e}"); }
                });
                continue;
            }
            Egress::Reverse(_) => {
                reject(&mut reply,StatusCode::BAD_REQUEST);
                continue;
            }
            route if !reverse => route,
            _ => {
                reject(&mut reply,StatusCode::BAD_REQUEST);
                continue;
            }
        };
        let target = match (egress, req.uri().authority()) {
            (Egress::Fixed(addr), Some(authority)) if authority.as_str() == AUTHORITY || transparent.is_some() =>
                Some((addr.ip().to_string(), addr.port())),
            (Egress::Dynamic, Some(authority)) if req.uri().scheme().is_none()
                && req.uri().path_and_query().is_none() => requested_target(authority),
            _ => None,
        };
        let Some((host, port)) = target else {
            reject(&mut reply,StatusCode::BAD_REQUEST);
            continue;
        };
        let Some(slot)=tcp_budget.try_acquire() else {
            reject(&mut reply,StatusCode::SERVICE_UNAVAILABLE);
            continue;
        };
        tasks.spawn(async move {
            let _slot=slot;
            let result: Result<(), Error> = async {
                let connect = async {
                    if transparent.is_some() {
                        let local = [std::net::SocketAddr::from(([127,0,0,1],port)),std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST,port))];
                        TcpStream::connect(&local[..]).await
                    } else { TcpStream::connect((host.as_str(),port)).await }
                };
                let Some(connected)=until_reset(&mut reply,timeout(SETUP,connect)).await
                    else {return Ok(())};
                let Ok(Ok(mut upstream))=connected else {
                    reject(&mut reply,StatusCode::BAD_GATEWAY);
                    return Ok(());
                };
                upstream.set_nodelay(true)?;
                let send = reply.send_response(Response::new(()), false)?;
                bridge(&mut upstream, req.into_body(), send).await
            }
            .await;
            if let Err(e) = result { eprintln!("CONNECT stream: {e}"); }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Incoming=(Request<RecvStream>,h2::server::SendResponse<Bytes>);

    async fn pair()->(h2::client::SendRequest<Bytes>,tokio::sync::mpsc::UnboundedReceiver<Incoming>) {
        let (client_io,server_io)=tokio::io::duplex(128*1024);
        let (incoming,rx)=tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut server=h2::server::handshake(server_io).await.unwrap();
            while let Some(req)=server.accept().await {
                let Ok(req)=req else {break};
                if incoming.send(req).is_err() {break;}
            }
        });
        let (client,conn)=h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {let _=conn.await;});
        (client,rx)
    }

    #[tokio::test]
    async fn udp_connect_preserves_datagrams_and_separate_acl() {
        use std::collections::BTreeSet;
        use tokio::net::UdpSocket;
        let backend=UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port=backend.local_addr().unwrap().port();
        let echo=tokio::spawn(async move {
            let mut data=vec![0u8;udp::MAX_DATAGRAM+1];
            loop {
                let (n,src)=backend.recv_from(&mut data).await.unwrap();
                backend.send_to(&data[..n],src).await.unwrap();
            }
        });
        let routing=Routing::Named(Arc::new(services::NamedRoutes {transparent:true,..Default::default()}))
            .restrict(Arc::new(BTreeSet::new()),Arc::from("test"),Arc::new(BTreeSet::from([1])),Arc::new(BTreeSet::from([port]))).unwrap();
        let (a,b)=tokio::io::duplex(256*1024);
        let server=tokio::spawn(accept(b,routing,1024*1024,Duration::from_secs(15),PeerActivity::new(),false,TcpBudget::new(1024)));
        let client=session(a,1024*1024,Duration::from_secs(15),PeerActivity::new(),false).await.unwrap();
        let target=format!("10.250.0.2:{port}").parse().unwrap();
        let mut ready=client.clone().ready().await.unwrap();
        let (reply,mut send)=open_udp_request(&mut ready,&target).unwrap();
        let response=reply.await.unwrap();
        assert_eq!(response.status(),StatusCode::OK);
        let mut reader=udp::Reader::new(response.into_body());
        for payload in [b"one".to_vec(), vec![], vec![0xab;if cfg!(target_os="macos"){8192}else{udp::MAX_DATAGRAM}],b"two".to_vec()] {
            udp::send(&mut send,&payload).await.unwrap();
            let got=timeout(SETUP,reader.next()).await.unwrap().unwrap().unwrap();
            assert_eq!(&got[..],&payload[..]);
        }
        let (reply,_send)=open_udp_request(&mut client.clone().ready().await.unwrap(),&"10.250.0.2:1".parse().unwrap()).unwrap();
        assert_eq!(reply.await.unwrap().status(),StatusCode::FORBIDDEN);
        let (reply,_send)=open_request(&mut client.clone().ready().await.unwrap(),Some(&target),None,false).unwrap();
        assert_eq!(reply.await.unwrap().status(),StatusCode::FORBIDDEN);
        echo.abort();server.abort();
    }

    #[tokio::test]
    async fn tcp_budget_is_shared_across_sessions_and_released_on_reset_and_exit() {
        use tokio::net::TcpListener;
        let backend=TcpListener::bind("127.0.0.1:0").await.unwrap();
        let routing=Routing::Single(Egress::Fixed(backend.local_addr().unwrap()));
        let budget=TcpBudget::new(2);
        let (a,b)=tokio::io::duplex(256*1024);
        let (c,d)=tokio::io::duplex(256*1024);
        let server1=tokio::spawn(accept(b,routing.clone(),1024*1024,Duration::from_secs(15),PeerActivity::new(),false,budget.clone()));
        let server2=tokio::spawn(accept(d,routing,1024*1024,Duration::from_secs(15),PeerActivity::new(),false,budget.clone()));
        let client1=session(a,1024*1024,Duration::from_secs(15),PeerActivity::new(),false).await.unwrap();
        let client2=session(c,1024*1024,Duration::from_secs(15),PeerActivity::new(),false).await.unwrap();
        let (r1,mut s1)=open_request(&mut client1.clone().ready().await.unwrap(),None,None,false).unwrap();
        let _r1=r1.await.unwrap().into_body();
        let (_local1,_)=timeout(SETUP,backend.accept()).await.unwrap().unwrap();
        let (r2,_s2)=open_request(&mut client2.clone().ready().await.unwrap(),None,None,false).unwrap();
        let _r2=r2.await.unwrap().into_body();
        let (_local2,_)=timeout(SETUP,backend.accept()).await.unwrap().unwrap();
        assert_eq!(budget.slots.available_permits(),0);
        let (rejected,_send)=open_request(&mut client2.clone().ready().await.unwrap(),None,None,false).unwrap();
        assert_eq!(rejected.await.unwrap().status(),StatusCode::SERVICE_UNAVAILABLE);
        assert!(timeout(Duration::from_millis(50),backend.accept()).await.is_err());
        s1.send_reset(h2::Reason::CANCEL);
        timeout(SETUP,async {
            while budget.slots.available_permits()!=1 {tokio::task::yield_now().await}
        }).await.unwrap();
        let (r3,mut s3)=open_request(&mut client2.clone().ready().await.unwrap(),None,None,false).unwrap();
        let r3=r3.await.unwrap();
        assert_eq!(r3.status(),StatusCode::OK);
        let mut r3=r3.into_body();
        let (mut local3,_)=timeout(SETUP,backend.accept()).await.unwrap().unwrap();
        s3.send_data(Bytes::from_static(b"hello"),false).unwrap();
        let mut data=[0;5];
        timeout(SETUP,local3.read_exact(&mut data)).await.unwrap().unwrap();
        assert_eq!(&data,b"hello");
        local3.write_all(b"world").await.unwrap();
        let data=timeout(SETUP,r3.data()).await.unwrap().unwrap().unwrap();
        assert_eq!(data,b"world".as_slice());
        server2.abort();
        let _=server2.await;
        timeout(SETUP,async {
            while budget.slots.available_permits()!=2 {tokio::task::yield_now().await}
        }).await.unwrap();
        server1.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn h2_heartbeat_only_fresh_delivery_refreshes_an_outstanding_ping() {
        let activity = PeerActivity::new();
        let task = tokio::spawn({
            let activity = activity.clone();
            async move {
                wait_for_pong(std::future::pending::<()>(), &activity, Duration::from_secs(10)).await
            }
        });
        tokio::task::yield_now().await;
        let mut delivered = 100;
        for n in [101, 102, 103] {
            tokio::time::advance(Duration::from_secs(6)).await;
            activity.observe_delivery(&mut delivered, n);
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
        }
        tokio::time::advance(Duration::from_secs(9)).await;
        activity.observe_delivery(&mut delivered, 103);
        activity.observe_delivery(&mut delivered, 102);
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(task.is_finished());
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn h2_heartbeat_pending_pong_does_not_abort_active_read_progress() {
        let activity = PeerActivity::new();
        let (tx,rx)=tokio::sync::oneshot::channel::<u8>();
        let task=tokio::spawn({let activity=activity.clone();async move {
            wait_for_pong(rx,&activity,Duration::from_secs(10)).await
        }});
        tokio::task::yield_now().await;
        for _ in 0..4 {
            tokio::time::advance(Duration::from_secs(6)).await;
            activity.received();
            tokio::task::yield_now().await;
            assert!(!task.is_finished(),"active session abandoned pending PONG");
        }
        tx.send(7).unwrap();
        assert_eq!(task.await.unwrap().unwrap().unwrap(),7);
    }

    #[tokio::test(start_paused = true)]
    async fn h2_heartbeat_still_expires_after_last_inbound_progress() {
        let activity = PeerActivity::new();
        let task=tokio::spawn({let activity=activity.clone();async move {
            wait_for_pong(std::future::pending::<()>(),&activity,Duration::from_secs(10)).await
        }});
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        activity.received();
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(task.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn h2_read_quantum_yields_without_consuming_or_delaying_ready_input() {
        let (mut peer,local)=tokio::io::duplex(64);
        let mut io=ActivityIo::new(local,PeerActivity::new());
        io.read_quantum=Some(2);
        peer.write_all(b"abcd").await.unwrap();
        let mut a=[0u8;2]; io.read_exact(&mut a).await.unwrap();
        assert_eq!(&a,b"ab");
        let mut b=[0u8;2];let mut buf=ReadBuf::new(&mut b);
        let mut yielded=false;
        poll_fn(|cx| {
            let result=Pin::new(&mut io).poll_read(cx,&mut buf);
            if !yielded {
                assert!(result.is_pending());assert!(buf.filled().is_empty());yielded=true;
            }
            result
        }).await.unwrap();
        assert_eq!(&b,b"cd");
    }

    #[tokio::test(start_paused = true)]
    async fn h2_heartbeat_silent_peer_has_original_deadline_and_write_is_not_progress() {
        let activity = PeerActivity::new();
        let (mut peer,local)=tokio::io::duplex(64);
        let mut io=ActivityIo::new(local,activity.clone());
        let task=tokio::spawn({let activity=activity.clone();async move {
            wait_for_pong(std::future::pending::<()>(),&activity,Duration::from_secs(10)).await
        }});
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        io.write_all(b"outbound").await.unwrap();
        assert_eq!(activity.last.load(Ordering::Acquire),0);
        peer.write_all(b"in").await.unwrap();
        let mut buf=[0u8;2]; io.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf,*b"in");
        assert_eq!(activity.last.load(Ordering::Acquire),6_000_000);
        drop(peer);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(io.read(&mut buf).await.unwrap(),0);
        assert_eq!(activity.last.load(Ordering::Acquire),6_000_000,"EOF isn't progress");
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(task.await.unwrap().is_err());
        let start=activity.now();
        assert!(wait_for_pong(std::future::pending::<()>(),&activity,Duration::from_secs(10)).await.is_err());
        assert!(activity.now()-start>=10_000_000 && activity.now()-start<10_010_000);
    }

    #[tokio::test]
    async fn h2_regression_idle_upload_wakes_on_peer_reset_after_end_stream() {
        let (client,mut incoming)=pair().await;
        let mut client=client.ready().await.unwrap();
        let (response,send)=open_request(&mut client,None,None,false).unwrap();
        let (_request,mut reply)=incoming.recv().await.unwrap();
        let mut remote=reply.send_response(Response::new(()),false).unwrap();
        let mut recv=response.await.unwrap().into_body();
        remote.send_data(Bytes::new(),true).unwrap();
        while let Some(data)=recv.data().await {assert!(data.unwrap().is_empty());}
        let (_local,local_read)=tokio::io::duplex(16);
        let mut task=tokio::spawn(upload(local_read,send));
        tokio::task::yield_now().await;
        remote.send_reset(h2::Reason::CANCEL);
        let result=tokio::time::timeout(Duration::from_millis(300),&mut task).await;
        if result.is_err() {task.abort();}
        assert!(result.expect("idle H2 upload remained pending after RST_STREAM").unwrap().is_err());
    }

    struct PartialSink {
        accepted:bool,
        progress:std::sync::Arc<tokio::sync::Notify>,
    }
    impl AsyncWrite for PartialSink {
        fn poll_write(mut self:std::pin::Pin<&mut Self>,_:&mut std::task::Context<'_>,buf:&[u8])
            ->std::task::Poll<io::Result<usize>> {
            if self.accepted {return std::task::Poll::Pending;}
            self.accepted=true;
            self.progress.notify_one();
            std::task::Poll::Ready(Ok(buf.len().min(4096)))
        }
        fn poll_flush(self:std::pin::Pin<&mut Self>,_:&mut std::task::Context<'_>)->std::task::Poll<io::Result<()>> {std::task::Poll::Ready(Ok(()))}
        fn poll_shutdown(self:std::pin::Pin<&mut Self>,_:&mut std::task::Context<'_>)->std::task::Poll<io::Result<()>> {std::task::Poll::Ready(Ok(()))}
    }

    #[tokio::test]
    async fn h2_regression_download_returns_capacity_for_written_prefix() {
        let (client,mut incoming)=pair().await;
        let mut client=client.ready().await.unwrap();
        let (response,_send)=open_request(&mut client,None,None,false).unwrap();
        let (_request,mut reply)=incoming.recv().await.unwrap();
        let mut remote=reply.send_response(Response::new(()),false).unwrap();
        let mut recv=response.await.unwrap().into_body();
        let flow=recv.flow_control().clone();
        let progress=std::sync::Arc::new(tokio::sync::Notify::new());
        let task=tokio::spawn(download(recv,PartialSink{accepted:false,progress:progress.clone()},None));
        remote.send_data(Bytes::from(vec![7;8192]),false).unwrap();
        tokio::time::timeout(Duration::from_secs(1),progress.notified()).await.unwrap();
        let held=flow.used_capacity();
        task.abort();
        assert_eq!(held,4096,"written prefix still occupied H2 connection credit");
    }

    #[tokio::test]
    async fn h2_regression_rejected_canceled_stream_does_not_abort_session() {
        let (client,mut incoming)=pair().await;
        let mut client=client.ready().await.unwrap();
        let (_response,mut send)=client.send_request(Request::builder().method(Method::GET).uri("https://tunnel.invalid/").body(()).unwrap(),false).unwrap();
        let (_req,mut reply)=incoming.recv().await.unwrap();
        send.send_reset(h2::Reason::CANCEL);
        assert_eq!(poll_fn(|cx|reply.poll_reset(cx)).await.unwrap(),h2::Reason::CANCEL);
        // This is the same helper used by the accept loop before "continue".
        reject(&mut reply,StatusCode::METHOD_NOT_ALLOWED);
        let (next,_send)=open_request(&mut client,None,None,false).unwrap();
        let (_req,mut reply)=incoming.recv().await.unwrap();
        reply.send_response(Response::new(()),true).unwrap();
        assert_eq!(next.await.unwrap().status(),StatusCode::OK);
    }

    #[tokio::test]
    async fn h2_half_close_keeps_reverse_upload_and_exact_credit() {
        let (client,mut incoming)=pair().await;
        let mut client=client.ready().await.unwrap();
        let (response,send)=open_request(&mut client,None,None,false).unwrap();
        let (request,mut reply)=incoming.recv().await.unwrap();
        let mut remote=reply.send_response(Response::new(()),false).unwrap();
        remote.send_data(Bytes::from_static(b"reverse done"),true).unwrap();
        let mut recv=response.await.unwrap().into_body();
        let mut reverse=Vec::new();
        while let Some(chunk)=recv.data().await {
            let chunk=chunk.unwrap();
            reverse.extend_from_slice(&chunk);
            recv.flow_control().release_capacity(chunk.len()).unwrap();
        }
        assert_eq!(reverse,b"reverse done");

        // Large compared with the default H2 window; force multiple
        // capacity grants without changing the tunnel's configured sizes.
        let payload:Vec<u8>=(0..200_000).map(|i|(i%251) as u8).collect();
        let (mut local,reader)=tokio::io::duplex(8192);
        let write_local=async {
            local.write_all(&payload).await.unwrap();
            local.shutdown().await.unwrap();
        };
        let receive=async {
            let mut body=request.into_body();
            let mut got=Vec::new();
            while let Some(chunk)=body.data().await {
                let chunk=chunk.unwrap();
                got.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            assert_eq!(body.flow_control().used_capacity(),0);
            got
        };
        let ((),sent,got)=tokio::time::timeout(Duration::from_secs(2),async {
            tokio::join!(write_local,upload(reader,send),receive)
        }).await.unwrap();
        sent.unwrap();
        assert_eq!(got,payload);
    }

    #[tokio::test]
    async fn h2_reset_prevents_backend_setup_from_even_being_polled() {
        let (client,mut incoming)=pair().await;
        let mut client=client.ready().await.unwrap();
        let (_response,mut send)=open_request(&mut client,None,None,false).unwrap();
        let (_req,mut reply)=incoming.recv().await.unwrap();
        send.send_reset(h2::Reason::CANCEL);
        poll_fn(|cx|reply.poll_reset(cx)).await.unwrap();
        let started=std::cell::Cell::new(false);
        let result=until_reset(&mut reply,async {started.set(true);7usize}).await;
        assert_eq!(result,None);
        assert!(!started.get());
    }

    #[test]
    fn authorities_support_dns_and_both_address_families() {
        for (authority, host, port) in [
            ("example.test:443", "example.test", 443),
            ("127.0.0.1:80", "127.0.0.1", 80),
            ("[::1]:8080", "::1", 8080),
        ] {
            assert_eq!(requested_target(&authority.parse().unwrap()), Some((host.to_owned(), port)));
        }
        assert!(requested_target(&"example.test:0".parse().unwrap()).is_none());
        assert!(requested_target(&"example.test".parse().unwrap()).is_none());
    }
}
