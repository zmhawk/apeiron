//! Control-plane enrollment; intentionally separate from the tunnel data plane.
use super::tls_config::{Fingerprint, rpk};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rustls::{SignatureScheme, sign::CertifiedKey};
use serde::{Deserialize, Serialize};
use std::{ffi::CStr, sync::Arc, time::Duration};

type Error = Box<dyn std::error::Error + Send + Sync>;
const DOMAIN: &[u8] = b"qtcp-enroll-v1\0";

#[derive(Serialize, Clone)]
struct Metadata {
    name: String,
    addresses: Vec<String>,
    listen_port: u16,
    protocol: String,
    version: &'static str,
}

struct Options {
    key: String,
    metadata: Metadata,
    once: bool,
}

#[derive(Deserialize)]
struct Challenge {
    nonce: String,
}
#[derive(Serialize)]
struct Proof {
    nonce: String,
    public_key: String,
    payload: String,
    signature: String,
}
#[derive(Deserialize, Debug)]
struct Registration {
    id: u64,
    status: String,
    fingerprint: String,
}

fn hostname() -> String {
    let mut buf = [0 as libc::c_char; 256];
    // The last byte remains NUL even if a platform truncates the hostname.
    if unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len() - 1) } == 0 {
        let name = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
        let name: String = name.trim().chars().take(64).collect();
        if !name.is_empty() {
            return name;
        }
    }
    "qtcp-node".into()
}

fn options(args: &[String]) -> Result<Options, Error> {
    let mut out = Options {
        key: "qtcp.key".into(),
        once: false,
        metadata: Metadata {
            name: hostname(),
            addresses: Vec::new(),
            listen_port: 41000,
            protocol: "h2".into(),
            version: env!("CARGO_PKG_VERSION"),
        },
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--once" {
            out.once = true;
            continue;
        }
        let value = it
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--key" => out.key = value.clone(),
            "--name" => out.metadata.name = value.clone(),
            "--address" => out.metadata.addresses.push(value.clone()),
            "--port" => out.metadata.listen_port = value.parse()?,
            "--protocol" if value == "h2" || value == "tcp" => {
                out.metadata.protocol = value.clone()
            }
            _ => return Err(format!("unknown enrollment argument: {flag}").into()),
        }
    }
    if out.metadata.name.trim().is_empty()
        || out.metadata.name.chars().count() > 64
        || out.metadata.addresses.len() > 16
        || (!out.metadata.addresses.is_empty() && out.metadata.listen_port == 0)
    {
        return Err("invalid node enrollment metadata".into());
    }
    if out.metadata.addresses.is_empty() {
        out.metadata.listen_port = 0;
    }
    Ok(out)
}

fn controller_base(input: &str) -> Result<String, Error> {
    let u = url::Url::parse(input)?;
    if u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("controller must be a URL without credentials, query, or fragment".into());
    }
    match u.scheme() {
        "https" => {}
        "http" => {
            // The initial controller is intentionally available only over
            // private Tailscale transport or localhost. Do not send signed
            // enrollment traffic over arbitrary public cleartext HTTP.
            let local = match u.host() {
                Some(url::Host::Ipv4(ip)) => {
                    ip.is_loopback() || (u32::from(ip) & 0xffc00000) == 0x64400000
                }
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain("localhost")) => true,
                _ => false,
            };
            if !local {
                return Err("HTTP controller requires localhost or a Tailscale IPv4 address; otherwise use HTTPS".into());
            }
        }
        _ => return Err("controller must use HTTP or HTTPS".into()),
    }
    Ok(u.as_str().trim_end_matches('/').to_owned())
}

fn proof(identity: &CertifiedKey, nonce: &str, metadata: &Metadata) -> Result<Proof, Error> {
    let challenge = STANDARD_NO_PAD.decode(nonce)?;
    if challenge.len() != 32 {
        return Err("controller returned an invalid nonce".into());
    }
    let data = serde_json::to_vec(metadata)?;
    let mut signed = Vec::with_capacity(DOMAIN.len() + challenge.len() + data.len());
    signed.extend_from_slice(DOMAIN);
    signed.extend_from_slice(&challenge);
    signed.extend_from_slice(&data);
    let signer = identity
        .key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or("enrollment requires the node's Ed25519 identity")?;
    let signature = signer.sign(&signed)?;
    let spki = identity.cert.first().ok_or("missing node SPKI")?;
    Ok(Proof {
        nonce: nonce.into(),
        public_key: STANDARD_NO_PAD.encode(spki.as_ref()),
        payload: STANDARD_NO_PAD.encode(data),
        signature: STANDARD_NO_PAD.encode(signature),
    })
}

fn register(
    base: &str,
    agent: &ureq::Agent,
    identity: &CertifiedKey,
    metadata: &Metadata,
) -> Result<Registration, Error> {
    let challenge: Challenge = agent
        .post(&format!("{base}/api/enrollment/challenge"))
        .send_json(serde_json::json!({}))?
        .body_mut()
        .with_config()
        .limit(4096)
        .read_json()?;
    let proof = proof(identity, &challenge.nonce, metadata)?;
    let registration: Registration = agent
        .post(&format!("{base}/api/enrollment/register"))
        .send_json(&proof)?
        .body_mut()
        .with_config()
        .limit(4096)
        .read_json()?;
    let expected = Fingerprint::from_spki(identity.cert[0].as_ref()).to_string();
    if registration.fingerprint != expected
        || registration.id == 0
        || !matches!(
            registration.status.as_str(),
            "pending" | "approved" | "rejected"
        )
    {
        return Err("controller returned an inconsistent registration".into());
    }
    Ok(registration)
}

pub(crate) async fn run(url: &str, args: &[String]) -> Result<(), Error> {
    let base = controller_base(url)?;
    let opts = options(args)?;
    let identity = rpk::enrollment_identity(&opts.key)?;
    let fingerprint = Fingerprint::from_spki(identity.cert[0].as_ref());
    // Never delegate the private controller connection to an ambient proxy.
    // Also do not follow redirects to a different origin.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    eprintln!(
        "QTCP node {} ({fingerprint}), controller {base}",
        opts.metadata.name
    );
    let mut last = String::new();
    let mut delay = 2;
    loop {
        let agent = agent.clone();
        let identity = Arc::clone(&identity);
        let metadata = opts.metadata.clone();
        let base = base.clone();
        let result =
            tokio::task::spawn_blocking(move || register(&base, &agent, &identity, &metadata))
                .await?;
        match result {
            Ok(state) => {
                if state.status != last || opts.once {
                    println!("Node {}: {}", state.id, state.status);
                    last = state.status;
                }
                if opts.once {
                    return Ok(());
                }
                delay = 2;
                tokio::time::sleep(Duration::from_secs(if last == "pending" { 10 } else { 30 }))
                    .await;
            }
            Err(error) => {
                if opts.once {
                    return Err(error);
                }
                eprintln!("Enrollment failed: {error}; retry in {delay}s");
                tokio::time::sleep(Duration::from_secs(delay)).await;
                delay = (delay * 2).min(60);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_private_cleartext_controller() {
        assert!(controller_base("http://100.64.0.10:19092").is_ok());
        assert!(controller_base("http://127.0.0.1:19093").is_ok());
        assert!(controller_base("https://manager.example").is_ok());
        for u in [
            "http://example.com",
            "http://8.8.8.8",
            "https://me@manager.example",
            "https://manager.example/?token=x",
        ] {
            assert!(controller_base(u).is_err(), "{u}");
        }
    }
    #[test]
    fn options_client_only_and_explicit_endpoint() {
        assert_eq!(options(&[]).unwrap().metadata.listen_port, 0);
        let a = ["--address", "192.0.2.1", "--port", "42000"].map(str::to_owned);
        assert_eq!(options(&a).unwrap().metadata.listen_port, 42000);
    }
}
