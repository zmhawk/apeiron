//! Standalone, two-peer TCP simultaneous-open experiment. An authenticated
//! kernel TCP control connection doubles as the public endpoint reflector.
//! Reuse the existing qtcp fixed-port transport, scoped firewall and RPK TLS.
use super::{
    config::route,
    firewall::Firewall,
    qtcp_stream,
    tls_config::{self, Fingerprint, TlsConfig},
    tuning::{Tuning, TuningSpec},
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

type Error = Box<dyn std::error::Error + Send + Sync>;
const CONTROL: Duration = Duration::from_secs(30);
const SETUP: Duration = Duration::from_secs(10);
const READY: u8 = 1;
const GO: u8 = 2;
const CONNECTED: u8 = 3;
const DATA: u8 = 4;
const MAGIC: &[u8; 8] = b"QTPUNCH1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coordinator {
    listen: SocketAddr,
    key: PathBuf,
    dial_fingerprint: Fingerprint,
    accept_fingerprint: Fingerprint,
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Dial,
    Accept,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    role: Role,
    coordinator: SocketAddr,
    coordinator_fingerprint: Fingerprint,
    peer_fingerprint: Fingerprint,
    key: PathBuf,
    listen: Option<SocketAddr>,
    target: Option<SocketAddr>,
    #[serde(default)]
    tuning: TuningSpec,
}

fn key_path(base: &Path, key: &Path) -> Result<String, Error> {
    let path = base.join(key);
    let path = path.to_str().ok_or("non-UTF8 key path")?.to_owned();
    tls_config::rpk::ensure_key(&path)?;
    Ok(path)
}
fn valid_endpoint(endpoint: SocketAddr) -> bool {
    let ip = endpoint.ip();
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !matches!(ip,IpAddr::V4(ip) if ip.is_broadcast())
        && !matches!(endpoint,SocketAddr::V6(v6) if v6.scope_id()!=0 || v6.ip().to_ipv4_mapped().is_some())
}
async fn send_endpoint(
    stream: &mut (impl AsyncWrite + Unpin),
    endpoint: SocketAddr,
) -> Result<(), Error> {
    if !valid_endpoint(endpoint) {
        return Err("invalid reflected TCP endpoint".into());
    }
    let addr = endpoint.to_string();
    stream.write_u8(addr.len() as u8).await?;
    stream.write_all(addr.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
async fn read_endpoint(stream: &mut (impl AsyncRead + Unpin)) -> Result<SocketAddr, Error> {
    let n = stream.read_u8().await? as usize;
    if n == 0 || n > 64 {
        return Err("invalid endpoint frame".into());
    }
    let mut bytes = [0u8; 64];
    stream.read_exact(&mut bytes[..n]).await?;
    let addr: SocketAddr = std::str::from_utf8(&bytes[..n])?.parse()?;
    if !valid_endpoint(addr) {
        return Err("invalid reflected TCP endpoint".into());
    }
    Ok(addr)
}
async fn expect(stream: &mut (impl AsyncRead + Unpin), expected: u8) -> Result<(), Error> {
    if stream.read_u8().await? != expected {
        return Err("unexpected punch control phase".into());
    }
    Ok(())
}
async fn phase(stream: &mut (impl AsyncWrite + Unpin), value: u8) -> Result<(), Error> {
    stream.write_u8(value).await?;
    stream.flush().await?;
    Ok(())
}
type Control = (SocketAddr, TlsStream<TcpStream>);
async fn authenticate(
    listener: &TcpListener,
    tls: &TlsAcceptor,
) -> Result<(Fingerprint, Control), Error> {
    let (stream, remote) = listener.accept().await?;
    let mut stream = timeout(SETUP, tls.accept(stream)).await??;
    let fp = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|keys| keys.first())
        .map(|key| Fingerprint::from_spki(key.as_ref()))
        .ok_or("missing client identity")?;
    let mut magic = [0; 8];
    timeout(SETUP, stream.read_exact(&mut magic)).await??;
    if &magic != MAGIC || !valid_endpoint(remote) {
        return Err("invalid punch registration".into());
    }
    Ok((fp, (remote, stream)))
}
async fn coordinate(config: Coordinator, base: &Path) -> Result<(), Error> {
    if config.dial_fingerprint == config.accept_fingerprint {
        return Err("two distinct peer identities required".into());
    }
    let key = key_path(base, &config.key)?;
    let TlsConfig::Accept(tls) = tls_config::rpk::accept(
        &key,
        BTreeSet::from([config.dial_fingerprint, config.accept_fingerprint]),
        false,
    )?
    else {
        unreachable!()
    };
    let tls = TlsAcceptor::from(tls);
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!(
        "qtcp punch coordinator listening {}",
        listener.local_addr()?
    );
    // One authorized pair per experiment. Bound pending registrations and
    // expire the entire attempt instead of retaining stale candidates forever.
    let deadline = Instant::now() + CONTROL;
    let mut dial = None;
    let mut accept = None;
    while dial.is_none() || accept.is_none() {
        match timeout_at(deadline, authenticate(&listener, &tls)).await? {
            Ok((fp, peer)) if fp == config.dial_fingerprint && dial.is_none() => dial = Some(peer),
            Ok((fp, peer)) if fp == config.accept_fingerprint && accept.is_none() => {
                accept = Some(peer)
            }
            Ok(_) => eprintln!("duplicate punch identity rejected"),
            Err(error) => eprintln!("punch registration rejected: {error}"),
        }
    }
    let (a, mut left) = dial.unwrap();
    let (b, mut right) = accept.unwrap();
    if a == b || a.is_ipv4() != b.is_ipv4() {
        return Err("incompatible observed endpoints".into());
    }
    timeout(SETUP, async {
        // Only send endpoints observed on authenticated sockets; clients
        // cannot request that arbitrary destinations be contacted.
        tokio::try_join!(send_endpoint(&mut left, b), send_endpoint(&mut right, a))?;
        tokio::try_join!(expect(&mut left, READY), expect(&mut right, READY))?;
        tokio::try_join!(phase(&mut left, GO), phase(&mut right, GO))?;
        Ok::<_, Error>(())
    })
    .await??;
    timeout(CONTROL, async {
        tokio::try_join!(expect(&mut left, CONNECTED), expect(&mut right, CONNECTED))?;
        tokio::try_join!(phase(&mut left, DATA), phase(&mut right, DATA))?;
        tokio::try_join!(left.shutdown(), right.shutdown())?;
        Ok::<_, Error>(())
    })
    .await??;
    eprintln!("qtcp punch direct authenticated; coordinator finished");
    Ok(())
}

async fn peer(config: Peer, base: &Path) -> Result<(), Error> {
    let tuning = config.tuning.resolve(Tuning::default())?;
    tuning.validate_endpoint()?;
    let key = key_path(base, &config.key)?;
    if config.coordinator_fingerprint == config.peer_fingerprint {
        return Err("coordinator and data peer must have distinct identities".into());
    }
    if !valid_endpoint(config.coordinator) {
        return Err("invalid coordinator endpoint".into());
    }
    let local_application = match (config.role, config.listen, config.target) {
        (Role::Dial, Some(addr), None) => {
            if !addr.ip().is_loopback() {
                return Err("experimental forward must listen on loopback".into());
            }
            let listener = TcpListener::bind(addr).await?;
            eprintln!("qtcp punch forward listening {}", listener.local_addr()?);
            Some(listener.accept().await?.0)
        }
        (Role::Accept, None, Some(_)) => None,
        _ => return Err("dial requires listen; accept requires target".into()),
    };
    let (interface, source) = route(Some(config.coordinator.ip()), None, None)?;
    let kernel = timeout(SETUP, TcpStream::connect(config.coordinator)).await??;
    kernel.set_nodelay(true)?;
    let local = kernel.local_addr()?;
    if local.ip() != source {
        return Err("coordinator route changed".into());
    }
    let TlsConfig::Dial(tls, name) =
        tls_config::rpk::dial(&key, config.coordinator_fingerprint, false)?
    else {
        unreachable!()
    };
    let mut control = timeout(SETUP, TlsConnector::from(tls).connect(name, kernel)).await??;
    control.write_all(MAGIC).await?;
    control.flush().await?;
    let remote = timeout(CONTROL, read_endpoint(&mut control)).await??;
    if remote == config.coordinator || remote.is_ipv4() != local.is_ipv4() {
        return Err("incompatible peer address".into());
    }
    let (peer_interface, peer_source) = route(Some(remote.ip()), None, None)?;
    if peer_interface != interface || peer_source != source {
        return Err("peer must use coordinator uplink".into());
    }

    // Keep the original TCP socket alive to reserve the source port.
    // Drop worker before removing its exact-tuple firewall ownership.
    let _firewall = Firewall::install_punch(&interface, local, remote)?;
    let (transport, dialer) = qtcp_stream::start_punch_scoped(&interface, local, remote, tuning)?;
    phase(&mut control, READY).await?;
    timeout(SETUP, expect(&mut control, GO)).await??;
    let stream = timeout(SETUP, dialer.connect(tuning)).await??;
    // Both peers actively opened the raw TCP tuple. Only the application
    // TLS role differs; pin the data peer independently of the coordinator.
    match config.role {
        Role::Dial => {
            let TlsConfig::Dial(tls, name) =
                tls_config::rpk::dial(&key, config.peer_fingerprint, false)?
            else {
                unreachable!()
            };
            let mut wire = timeout(SETUP, TlsConnector::from(tls).connect(name, stream)).await??;
            phase(&mut control, CONNECTED).await?;
            timeout(SETUP, expect(&mut control, DATA)).await??;
            eprintln!("qtcp punch direct authenticated {local} -> {remote}");
            relay(local_application.unwrap(), &mut wire).await?;
        }
        Role::Accept => {
            let TlsConfig::Accept(tls) =
                tls_config::rpk::accept(&key, BTreeSet::from([config.peer_fingerprint]), false)?
            else {
                unreachable!()
            };
            let mut wire = timeout(SETUP, TlsAcceptor::from(tls).accept(stream)).await??;
            wire.get_mut().0.authorize_peer();
            phase(&mut control, CONNECTED).await?;
            timeout(SETUP, expect(&mut control, DATA)).await??;
            eprintln!("qtcp punch direct authenticated {local} -> {remote}");
            let backend = timeout(SETUP, TcpStream::connect(config.target.unwrap())).await??;
            relay(backend, &mut wire).await?;
        }
    }
    // AsyncWrite shutdown stages TCP close; it is not an ACK barrier.
    // Keep the scoped reactor alive through normal TCP retirement.
    drop(dialer);
    timeout(Duration::from_secs(75), transport.finish()).await??;
    Ok(())
}
async fn relay(
    mut local: TcpStream,
    wire: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<(), Error> {
    local.set_nodelay(true)?;
    let (up, down) =
        tokio::io::copy_bidirectional_with_sizes(&mut local, wire, 256 * 1024, 256 * 1024).await?;
    eprintln!("qtcp punch transfer complete {up} up {down} down");
    Ok(())
}
pub(super) async fn run(command: &str, path: &Path) -> Result<(), Error> {
    let document = std::fs::read_to_string(path)?;
    let base = path.parent().unwrap_or(Path::new("."));
    match command {
        "punch-coordinator" => coordinate(toml::from_str(&document)?, base).await,
        "punch" => peer(toml::from_str(&document)?, base).await,
        _ => Err(io::Error::other("unknown punch command").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn endpoint_frame_roundtrip_and_validation() {
        let (mut tx, mut rx) = tokio::io::duplex(128);
        for address in ["198.51.100.1:12345", "[2001:db8::1]:23456"] {
            let address = address.parse().unwrap();
            send_endpoint(&mut tx, address).await.unwrap();
            assert_eq!(read_endpoint(&mut rx).await.unwrap(), address);
        }
        assert!(
            send_endpoint(&mut tx, "0.0.0.0:123".parse().unwrap())
                .await
                .is_err()
        );
        assert!(
            send_endpoint(&mut tx, "127.0.0.1:123".parse().unwrap())
                .await
                .is_err()
        );
        tx.write_u8(65).await.unwrap();
        assert!(read_endpoint(&mut rx).await.is_err());
    }
}
