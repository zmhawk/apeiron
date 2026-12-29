//! One H2 CONNECT stream carries one bidirectional UDP association.
//! Each data record is a two-byte network-order length followed by one datagram.
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use std::{future::poll_fn, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, sync::{Arc, atomic::{AtomicU64, Ordering}}, time::Duration};
use tokio::{net::UdpSocket, time::{Instant, sleep}};
type Error = Box<dyn std::error::Error + Send + Sync>;

pub const MAX_DATAGRAM: usize = 65_507;
pub const MAX_ASSOCIATIONS: usize = 1024;
pub const IDLE: Duration = Duration::from_secs(60);
pub const HEADER: &str = "qtcp-transport";

pub struct Reader { stream: RecvStream, buffered: BytesMut }
impl Reader {
    pub fn new(stream: RecvStream) -> Self { Self { stream, buffered: BytesMut::new() } }
    pub async fn next(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            if self.buffered.len() >= 2 {
                let len = u16::from_be_bytes([self.buffered[0], self.buffered[1]]) as usize;
                if len > MAX_DATAGRAM { return Err("oversized UDP datagram".into()); }
                if self.buffered.len() >= len + 2 {
                    self.buffered.advance(2);
                    return Ok(Some(self.buffered.split_to(len).freeze()));
                }
            }
            let Some(data) = self.stream.data().await else {
                if self.buffered.is_empty() { return Ok(None); }
                return Err("truncated UDP datagram".into());
            };
            let data = data?;
            self.buffered.extend_from_slice(&data);
            self.stream.flow_control().release_capacity(data.len())?;
        }
    }
}
pub async fn send(stream: &mut SendStream<Bytes>, payload: &[u8]) -> Result<(), Error> {
    if payload.len() > MAX_DATAGRAM { return Err("oversized UDP datagram".into()); }
    let mut frame = BytesMut::with_capacity(payload.len()+2);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    let mut frame=frame.freeze();
    while !frame.is_empty() {
        stream.reserve_capacity(frame.len());
        let capacity = match poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(0)) => continue,
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(e.into()),
            None => return Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
        };
        let n=capacity.min(frame.len());
        stream.send_data(frame.split_to(n), false)?;
    }
    Ok(())
}

/// Shared clock for both flow directions. A busy one-way UDP flow must
/// not expire merely because the other direction remains silent.
pub struct Activity { start: Instant, last: AtomicU64 }
impl Activity {
    pub fn new() -> Arc<Self> { Arc::new(Self { start: Instant::now(), last: AtomicU64::new(0) }) }
    pub fn touch(&self) { self.last.store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed); }
    pub async fn expired(&self) {
        loop {
            let elapsed = self.start.elapsed().saturating_sub(Duration::from_millis(self.last.load(Ordering::Relaxed)));
            if elapsed >= IDLE { return; }
            sleep(IDLE-elapsed).await;
        }
    }
}
pub async fn backend(ip: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let local = if ip.is_ipv4() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { IpAddr::V6(Ipv6Addr::LOCALHOST) };
    let socket = UdpSocket::bind(SocketAddr::new(local,0)).await?;
    socket.connect(SocketAddr::new(local,port)).await?;
    Ok(socket)
}
pub async fn relay(socket: UdpSocket, rx: RecvStream, mut tx: SendStream<Bytes>) -> Result<(), Error> {
    let activity=Activity::new();
    let mut reader=Reader::new(rx);
    let upload = async {
        let mut data=vec![0u8;MAX_DATAGRAM+1];
        loop {
            let n=tokio::select! {
                n=socket.recv(&mut data)=>n?,
                reset=poll_fn(|cx|tx.poll_reset(cx))=>return Err::<(),Error>(match reset {Ok(r)=>h2::Error::from(r),Err(e)=>e}.into()),
            };
            if n>MAX_DATAGRAM { continue; }
            send(&mut tx,&data[..n]).await?;
            activity.touch();
        }
    };
    let download = async {
        while let Some(data)=reader.next().await? {
            match socket.send(&data).await {
                Ok(_) => (),
                Err(e) if e.raw_os_error()==Some(libc::EMSGSIZE) => (),
                Err(e) => return Err(e.into()),
            }
            activity.touch();
        }
        Ok::<(),Error>(())
    };
    tokio::select! { r=upload=>r, r=download=>r, _=activity.expired()=>Ok(()) }
}
