//! Control-plane enrollment; intentionally separate from the tunnel data plane.
use super::tls_config::{Fingerprint, rpk};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use rustls::{SignatureScheme, sign::CertifiedKey};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CStr,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

type Error = Box<dyn std::error::Error + Send + Sync>;
const POLL_DOMAIN: &[u8] = b"apeiron-poll-v3\0";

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
    ca: Option<String>,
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
        ca: None,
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
            "--ca" => out.ca = Some(value.clone()),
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

fn controller_base(input: &str) -> Result<(String, String), Error> {
    let mut u = url::Url::parse(input)?;
    if u.scheme() != "https"
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
    {
        return Err("managed mode requires an HTTPS controller URL".into());
    }
    let pin = u
        .fragment()
        .ok_or("controller URL requires #SHA512:... signing-key fingerprint")?
        .to_owned();
    Fingerprint::parse(&pin).map_err(|_| "invalid controller fingerprint")?;
    u.set_fragment(None);
    Ok((u.as_str().trim_end_matches('/').to_owned(), pin))
}

fn proof_data(
    identity: &CertifiedKey,
    nonce: &str,
    domain: &[u8],
    data: &[u8],
) -> Result<Proof, Error> {
    let challenge = STANDARD_NO_PAD.decode(nonce)?;
    if challenge.len() != 32 {
        return Err("controller returned an invalid nonce".into());
    }
    let mut signed = Vec::with_capacity(domain.len() + challenge.len() + data.len());
    signed.extend_from_slice(domain);
    signed.extend_from_slice(&challenge);
    signed.extend_from_slice(data);
    let signer = identity
        .key
        .choose_scheme(&[SignatureScheme::ML_DSA_87])
        .ok_or("enrollment requires the node's ML-DSA-87 identity")?;
    let signature = signer.sign(&signed)?;
    let spki = identity.cert.first().ok_or("missing node SPKI")?;
    Ok(Proof {
        nonce: nonce.into(),
        public_key: STANDARD_NO_PAD.encode(spki.as_ref()),
        payload: STANDARD_NO_PAD.encode(data),
        signature: STANDARD_NO_PAD.encode(signature),
    })
}

const CONFIG_DOMAIN: &[u8] = b"apeiron-config-v3\0";
#[derive(Serialize, Deserialize, Clone)]
struct SignedConfig {
    public_key: String,
    payload: String,
    signature: String,
}
#[derive(Deserialize, Clone)]
struct ManagedConfig {
    id: u64,
    fingerprint: String,
    nonce: String,
    status: String,
    #[serde(default)]
    config: String,
    revision: String,
    unchanged: bool,
}
fn config_revision(id: u64, status: &str, config: &str) -> String {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA512);
    digest.update(b"apeiron-config-revision-v1\0");
    digest.update(&id.to_be_bytes());
    digest.update(status.as_bytes());
    digest.update(b"\0");
    digest.update(config.as_bytes());
    format!("SHA512:{}", STANDARD_NO_PAD.encode(digest.finish().as_ref()))
}
fn verify(
    s: &SignedConfig,
    pin: &str,
    recipient: &str,
    nonce: Option<&str>,
) -> Result<ManagedConfig, Error> {
    let spki = STANDARD_NO_PAD.decode(&s.public_key)?;
    if !rpk::is_mldsa87_spki(&spki) || Fingerprint::from_spki(&spki).to_string() != pin {
        return Err("controller signing identity mismatch".into());
    }
    let data = STANDARD_NO_PAD.decode(&s.payload)?;
    let sig = STANDARD_NO_PAD.decode(&s.signature)?;
    if sig.len() != rpk::ML_DSA_87_SIGNATURE_BYTES {
        return Err("invalid controller signature length".into());
    }
    let signed = [CONFIG_DOMAIN, data.as_slice()].concat();
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, &spki)
        .verify(&signed, &sig)
        .map_err(|_| "controller signature verification failed")?;
    let p: ManagedConfig = serde_json::from_slice(&data)?;
    if p.id == 0 || p.fingerprint != recipient
        || nonce.is_some_and(|n| p.nonce != n)
        || !matches!(p.status.as_str(), "approved" | "pending" | "rejected")
        || p.status != "approved" && !p.config.is_empty()
        || Fingerprint::parse(&p.revision).is_err()
        || (p.unchanged && (nonce.is_none() || !p.config.is_empty()))
        || (!p.unchanged && p.revision != config_revision(p.id,&p.status,&p.config))
    {
        return Err("invalid controller configuration binding".into());
    }
    Ok(p)
}
fn pull(
    base: &str,
    agent: &ureq::Agent,
    identity: &CertifiedKey,
    pin: &str,
    metadata: &Metadata,
    known_revision: &str,
) -> Result<(SignedConfig, ManagedConfig), Error> {
    let challenge: Challenge = agent
        .post(&format!("{base}/api/enrollment/challenge"))
        .send_json(serde_json::json!({}))?
        .body_mut()
        .with_config()
        .limit(4096)
        .read_json()?;
    #[derive(Serialize)]
    struct Poll<'a> {
        #[serde(flatten)]
        metadata: &'a Metadata,
        known_revision: &'a str,
    }
    let payload = serde_json::to_vec(&Poll { metadata, known_revision })?;
    let proof = proof_data(identity, &challenge.nonce, POLL_DOMAIN, &payload)?;
    let s: SignedConfig = agent
        .post(&format!("{base}/api/config/poll"))
        .send_json(&proof)?
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_json()?;
    let recipient = Fingerprint::from_spki(identity.cert[0].as_ref()).to_string();
    let p = verify(&s, pin, &recipient, Some(&challenge.nonce))?;
    if p.unchanged && (known_revision.is_empty() || p.revision != known_revision) {
        return Err("unchanged revision does not match the requested configuration".into());
    }
    Ok((s, p))
}
fn write_cache(path: &Path, s: &SignedConfig) -> Result<(), Error> {
    let temp = path.with_extension(format!("tmp.{}", std::process::id()));
    let result = (|| -> Result<(), Error> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(&serde_json::to_vec(s)?)?;
        f.sync_all()?;
        std::fs::rename(&temp, path)?;
        if let Some(parent) = path.parent() {
            std::fs::File::open(parent)?.sync_all()?
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}
type Groups = Vec<(String, super::config::Settings)>;
async fn stop(tasks: &mut tokio::task::JoinSet<Result<(), Error>>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
fn start(tasks: &mut tokio::task::JoinSet<Result<(), Error>>, groups: Groups) {
    for (group, config) in groups {
        tasks.spawn(super::linux::serve(group, config));
    }
}
fn prepare(p: &ManagedConfig, key: &Path) -> Result<Groups, Error> {
    if p.status == "approved" {
        super::config::Settings::managed(&p.config, key)
    } else {
        Ok(Vec::new())
    }
}
fn read_cache(path: &Path, pin: &str, recipient: &str) -> Result<ManagedConfig, Error> {
    use std::io::Read;
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut data)?;
    if data.len() > 4 * 1024 * 1024 {
        return Err("oversize controller cache".into());
    }
    verify(&serde_json::from_slice(&data)?, pin, recipient, None)
}
pub(crate) async fn run(url: &str, args: &[String]) -> Result<(), Error> {
    let (base, pin) = controller_base(url)?;
    let opts = options(args)?;
    if opts.metadata.protocol != "h2" {
        return Err("managed transparent nodes use H2".into());
    }
    let identity = rpk::enrollment_identity(&opts.key)?;
    let key = std::fs::canonicalize(&opts.key)?;
    let cache = PathBuf::from(format!("{}.controller-cache", key.display()));
    let recipient = Fingerprint::from_spki(identity.cert[0].as_ref()).to_string();
    let mut builder = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(10)));
    if let Some(ca) = opts.ca.as_ref() {
        let bytes = std::fs::read(ca)?;
        let cert = ureq::tls::Certificate::from_pem(&bytes)?;
        builder = builder.tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]))
                .build(),
        );
    }
    let agent: ureq::Agent = builder.build().into();
    let mut tasks = tokio::task::JoinSet::new();
    let mut current: Option<ManagedConfig> = None;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(target_os = "macos")]
    super::linux::unblock_shutdown_signals()?;
    if !opts.once {
        if let Ok(p) = read_cache(&cache, &pin, &recipient) {
            match prepare(&p, &key) {
                Ok(groups) => {
                    eprintln!("verified cached controller configuration ({})", p.status);
                    current = Some(p);
                    start(&mut tasks, groups);
                }
                Err(e) => eprintln!("cached configuration unavailable: {e}"),
            }
        }
    }
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _=term.recv()=>break,
            _=interrupt.recv()=>break,
            result=tasks.join_next(),if !tasks.is_empty()=>{
                eprintln!("managed tunnel group stopped: {result:?}");stop(&mut tasks).await;current=None;
            }
            _=tick.tick()=>{
                let (agent,base,pin2,identity,metadata)=(agent.clone(),base.clone(),pin.clone(),identity.clone(),opts.metadata.clone());
                let known_revision = current.as_ref().map(|p|p.revision.clone()).unwrap_or_default();
                let request=tokio::task::spawn_blocking(move||pull(&base,&agent,&identity,&pin2,&metadata,&known_revision));
                let result=tokio::select!{r=request=>r?,_=term.recv()=>break,_=interrupt.recv()=>break};
                match result{
                    Ok((signed,p))=>{
                        if p.unchanged {
                            if !current.as_ref().is_some_and(|old|old.status==p.status&&old.revision==p.revision&&old.id==p.id) {
                                eprintln!("controller unchanged response does not match current configuration");
                            }
                            continue;
                        }
                        let changed=current.as_ref().is_none_or(|old|old.revision!=p.revision||old.id!=p.id);
                        if changed||opts.once{
                            match prepare(&p,&key){
                                Ok(groups)=>{
                                    if let Err(e)=write_cache(&cache,&signed){
                                        if p.status!="approved"{
                                            stop(&mut tasks).await;current=Some(p);
                                            let _=std::fs::remove_file(&cache);
                                        }
                                        if opts.once{return Err(e)}
                                        eprintln!("controller cache write failed: {e}");
                                        continue;
                                    }
                                    eprintln!("controller configuration verified ({})",p.status);
                                    if opts.once {return Ok(())}
                                    stop(&mut tasks).await;
                                    current=Some(p);
                                    start(&mut tasks,groups);
                                }
                                Err(e)=>{if opts.once{return Err(e)};eprintln!("controller configuration rejected: {e}");}
                            }
                        }
                    }
                    Err(e)=>{
                        if opts.once{return Err(e)}
                        eprintln!("controller unavailable; keep last verified configuration: {e}");
                        if current.is_none(){if let Ok(p)=read_cache(&cache,&pin,&recipient){if let Ok(groups)=prepare(&p,&key){current=Some(p);start(&mut tasks,groups)}}}
                    }
                }
            }
        }
    }
    stop(&mut tasks).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controller_must_use_https_and_pin() {
        assert!(controller_base("http://100.64.0.1").is_err());
        assert!(controller_base("https://manager.example").is_err());
        let p = Fingerprint::from_spki(b"test").to_string();
        assert!(controller_base(&format!("https://manager.example#{p}")).is_ok());
    }
    #[test]
    fn signed_configuration_is_bound_to_controller_node_and_nonce() {
        use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING, KeyPair};
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let spki = [rpk::ML_DSA_87_SPKI_PREFIX, pair.public_key().as_ref()].concat();
        let pin = Fingerprint::from_spki(&spki).to_string();
        let data = serde_json::to_vec(&serde_json::json!({"id":1,"fingerprint":"node","nonce":"nonce","status":"approved","config":"","revision":config_revision(1,"approved",""),"unchanged":false})).unwrap();
        let data = data.as_slice();
        let mut signature=vec![0; rpk::ML_DSA_87_SIGNATURE_BYTES];
        let n=pair.sign(&[CONFIG_DOMAIN, data].concat(), &mut signature).unwrap();
        signature.truncate(n);
        let mut signed = SignedConfig {
            public_key: STANDARD_NO_PAD.encode(spki),
            payload: STANDARD_NO_PAD.encode(data),
            signature: STANDARD_NO_PAD.encode(&signature),
        };
        assert!(verify(&signed, &pin, "node", Some("nonce")).is_ok());
        assert!(verify(&signed, &pin, "node", None).is_ok());
        assert!(verify(&signed, &pin, "other", None).is_err());
        assert!(verify(&signed, &pin, "node", Some("different")).is_err());
        assert!(verify(&signed, "wrong", "node", None).is_err());
        signed.payload = STANDARD_NO_PAD
            .encode(br#"{"fingerprint":"node","nonce":"nonce","status":"rejected","config":""}"#);
        assert!(verify(&signed, &pin, "node", None).is_err());
    }

    #[test]
    fn unchanged_confirmation_cannot_replace_the_full_signed_cache() {
        use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87_SIGNING, KeyPair};
        let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
        let spki = [rpk::ML_DSA_87_SPKI_PREFIX, pair.public_key().as_ref()].concat();
        let pin = Fingerprint::from_spki(&spki).to_string();
        let revision = config_revision(1,"approved","active config");
        let sign = |p: serde_json::Value| {
            let data = serde_json::to_vec(&p).unwrap();
            let mut sig = vec![0; rpk::ML_DSA_87_SIGNATURE_BYTES];
            let n = pair.sign(&[CONFIG_DOMAIN,data.as_slice()].concat(),&mut sig).unwrap();
            sig.truncate(n);
            SignedConfig { public_key: STANDARD_NO_PAD.encode(&spki), payload: STANDARD_NO_PAD.encode(data), signature: STANDARD_NO_PAD.encode(sig) }
        };
        let mut p = serde_json::json!({"id":1,"fingerprint":"node","nonce":"fresh","status":"approved","revision":revision,"unchanged":true});
        let ack=sign(p.clone());
        assert!(verify(&ack,&pin,"node",Some("fresh")).unwrap().unchanged);
        assert!(verify(&ack,&pin,"node",None).is_err());
        assert!(verify(&ack,&pin,"node",Some("old")).is_err());
        p["config"]=serde_json::json!("active config");
        assert!(verify(&sign(p.clone()),&pin,"node",Some("fresh")).is_err());
        p["unchanged"]=serde_json::json!(false);
        assert!(verify(&sign(p.clone()),&pin,"node",Some("fresh")).is_ok());
        p["config"]=serde_json::json!("changed config");
        assert!(verify(&sign(p),&pin,"node",Some("fresh")).is_err());
    }

    #[test]
    fn signed_config_rejects_classical_or_lower_mldsa_even_with_matching_pin() {
        use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_44_SIGNING};
        let data=serde_json::to_vec(&serde_json::json!({"id":1,"fingerprint":"node","nonce":"nonce","status":"approved","config":"","revision":config_revision(1,"approved",""),"unchanged":false})).unwrap();
        let data=data.as_slice();
        let message=[CONFIG_DOMAIN,data].concat();
        let ed=ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let ed=ring::signature::Ed25519KeyPair::from_pkcs8(ed.as_ref()).unwrap();
        use ring::signature::KeyPair as _;
        let old_spki=[&[0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0][..],ed.public_key().as_ref()].concat();
        let old_sig=ed.sign(&message);
        let signed=SignedConfig {
            public_key: STANDARD_NO_PAD.encode(&old_spki),
            payload: STANDARD_NO_PAD.encode(data),
            signature: STANDARD_NO_PAD.encode(old_sig.as_ref()),
        };
        assert!(verify(&signed,&Fingerprint::from_spki(&old_spki).to_string(),"node",Some("nonce")).is_err());

        let pair=PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let der=pair.to_pkcs8v1().unwrap();
        let key=rustls::crypto::aws_lc_rs::default_provider().key_provider.load_private_key(
            rustls::pki_types::PrivatePkcs8KeyDer::from(der.as_ref().to_vec()).into()).unwrap();
        let spki=key.public_key().unwrap();
        let signer=key.choose_scheme(&[SignatureScheme::ML_DSA_44]).unwrap();
        let sig=signer.sign(&message).unwrap();
        let signed=SignedConfig {
            public_key: STANDARD_NO_PAD.encode(spki.as_ref()),
            payload: STANDARD_NO_PAD.encode(data),
            signature: STANDARD_NO_PAD.encode(sig),
        };
        assert!(verify(&signed,&Fingerprint::from_spki(spki.as_ref()).to_string(),"node",None).is_err());
    }

    #[test]
    fn options_client_only_and_explicit_endpoint() {
        assert_eq!(options(&[]).unwrap().metadata.listen_port, 0);
        let a = ["--address", "192.0.2.1", "--port", "42000"].map(str::to_owned);
        assert_eq!(options(&a).unwrap().metadata.listen_port, 42000);
        assert!(options(&["-c".into(), "qtcp.toml".into()]).is_err());
    }
}
