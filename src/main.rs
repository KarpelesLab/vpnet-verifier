//! vpnet-verifier: check that every vp.net WireGuard server runs inside an
//! Intel SGX enclave, and fetch each server's WireGuard public key over a TLS
//! session bound to that enclave.
//!
//! The server list and the enclave list are checked against vp.net's list
//! signing key (keys/serverlist.pem, from the vp.net desktop client).
//!
//! For each server in the public server list we:
//!  1. open TLS to ip:443 with SNI "WG"; the server answers with a self-signed
//!     RA-TLS certificate whose extension carries an SGX DCAP quote;
//!  2. let rustls check the handshake signature against that certificate's key
//!     (so the peer really holds the key the quote vouches for);
//!  3. verify the quote offline with `echeck` (report data = SHA-256 of the
//!     certificate key, quote signature, PCK chain up to Intel's SGX root CA).
//!     No request is sent to Intel, so the caller's IP is not exposed;
//!  4. check the quote's MRENCLAVE against vp.net's published list of
//!     acceptable enclaves, look up the source commit vp.net says it was built
//!     from, and require a reproducible build released at
//!     github.com/vpdotnet/vpnetd-sgx from that same commit with that same
//!     MRENCLAVE (or check it against a value pinned on the command line);
//!  5. send `GET /pubkey` on that same session to read the WireGuard key.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;

const DEFAULT_LIST: &str = "https://serverlist.vp.net/vpninfo/servers/v6";
const DEFAULT_ENCLAVES: &str = "https://serverlist.vp.net/vpninfo/enclaves/v1";
const DEFAULT_SOURCE_REPO: &str = "vpdotnet/vpnetd-sgx";
const DEFAULT_ENCLAVE_API: &str = "https://vp.net/_rest/VPNET/Enclave/";
/// RSA key signing vp.net's list documents (the desktop client's
/// defaultRegionsListPublicKey).
const LIST_KEY_PEM: &str = include_str!("../keys/serverlist.pem");

#[derive(Parser)]
#[command(about = "Verify the SGX attestation of vp.net WireGuard servers")]
struct Args {
    /// Server list URL
    #[arg(long, default_value = DEFAULT_LIST)]
    list: String,
    /// List of acceptable enclaves (MRENCLAVE values with a status)
    #[arg(long, default_value = DEFAULT_ENCLAVES)]
    enclaves: String,
    /// vp.net API giving the source commit of an enclave (MRENCLAVE appended)
    #[arg(long, default_value = DEFAULT_ENCLAVE_API)]
    enclave_api: String,
    /// GitHub repository whose releases publish reproducible enclave builds
    /// (each with a mrenclave.txt asset)
    #[arg(long, default_value = DEFAULT_SOURCE_REPO)]
    source_repo: String,
    /// Expected MRENCLAVE (64 hex chars), e.g. from your own build with
    /// reproduce.sh; replaces the enclave list and the release check
    #[arg(long, value_parser = parse_hash)]
    mrenclave: Option<[u8; 32]>,
    /// Expected MRSIGNER (64 hex chars); servers with another value fail
    #[arg(long, value_parser = parse_hash)]
    mrsigner: Option<[u8; 32]>,
    /// Only check regions whose id, name or country contains this text
    #[arg(long)]
    filter: Option<String>,
    /// Parallel connections
    #[arg(long, default_value_t = 8)]
    jobs: usize,
    /// Timeout per server, in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,
    /// Print results as JSON lines
    #[arg(long)]
    json: bool,
}

fn parse_hash(s: &str) -> Result<[u8; 32], String> {
    let v = hex::decode(s).map_err(|e| e.to_string())?;
    v.try_into().map_err(|_| "expected 32 bytes (64 hex chars)".into())
}

#[derive(Deserialize)]
struct ServerList {
    regions: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    id: String,
    name: String,
    country: String,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    tech: Option<String>,
    servers: BTreeMap<String, Vec<Server>>,
}

#[derive(Deserialize)]
struct Enclave {
    mr_enclave: String,
    status: String,
}

/// What vp.net says about an enclave.
struct EnclaveEntry {
    /// From the enclave list: "valid", "expired", ...
    status: String,
    /// Source commit ("" if vp.net names none), from the enclave API. Only
    /// looked up for enclaves that servers actually run.
    commit: std::sync::OnceLock<Result<String, String>>,
}

/// MRENCLAVE (hex, lowercase) -> entry.
type EnclaveList = BTreeMap<String, EnclaveEntry>;

struct Build {
    tag: String,
    commit: String,
}

/// MRENCLAVE (hex, lowercase) -> release whose build produced it.
type BuildList = BTreeMap<String, Build>;

#[derive(Deserialize)]
struct ApiResponse {
    result: String,
    data: Option<ApiEnclave>,
}

#[derive(Deserialize)]
struct ApiEnclave {
    #[serde(rename = "Commit")]
    commit: Option<String>,
}

#[derive(Deserialize)]
struct GitRef {
    object: GitObject,
}

#[derive(Deserialize)]
struct GitObject {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

#[derive(Deserialize, Clone)]
struct Server {
    ip: String,
    #[serde(default)]
    port: Option<u16>,
    cn: String,
}

struct Target {
    region: String,
    country: String,
    tech: String,
    offline: bool,
    ip: String,
    port: u16,
    cn: String,
}

#[derive(serde::Serialize)]
struct Outcome {
    region: String,
    country: String,
    ip: String,
    port: u16,
    ok: bool,
    error: Option<String>,
    mr_enclave: Option<String>,
    mr_signer: Option<String>,
    isv_prod_id: Option<u16>,
    isv_svn: Option<u16>,
    build: Option<String>,
    commit: Option<String>,
    wg_pubkey: Option<String>,
}

fn main() {
    let args = Args::parse();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (enclaves, builds) = if args.mrenclave.is_some() {
        (EnclaveList::new(), BuildList::new())
    } else {
        let enclaves = fetch_enclaves(&args.enclaves).unwrap_or_else(|e| {
            eprintln!("error: cannot load enclave list: {e}");
            std::process::exit(2);
        });
        let builds = fetch_builds(&args.source_repo).unwrap_or_else(|e| {
            eprintln!("error: cannot load releases of {}: {e}", args.source_repo);
            std::process::exit(2);
        });
        (enclaves, builds)
    };

    let targets = match fetch_targets(&args) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: cannot load server list: {e}");
            std::process::exit(2);
        }
    };
    if targets.is_empty() {
        eprintln!("error: no WireGuard servers in the list");
        std::process::exit(2);
    }
    eprintln!("checking {} servers...", targets.len());

    let queue = Mutex::new(targets.into_iter().enumerate().collect::<Vec<_>>());
    let results = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..args.jobs.max(1) {
            s.spawn(|| {
                loop {
                    let Some((i, t)) = queue.lock().unwrap().pop() else { break };
                    let o = check(&t, &args, &enclaves, &builds);
                    results.lock().unwrap().push((i, o));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap();
    results.sort_by_key(|(i, _)| *i);

    let mut by_enclave: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
    let mut failed = 0;
    for (_, o) in &results {
        if args.json {
            println!("{}", serde_json::to_string(o).unwrap());
        } else if o.ok {
            println!(
                "OK    {:<28} {:<16} wg={} mrenclave={} build={}",
                o.region,
                o.ip,
                o.wg_pubkey.as_deref().unwrap_or("?"),
                o.mr_enclave.as_deref().unwrap_or("?"),
                o.build.as_deref().unwrap_or("pinned"),
            );
        } else {
            println!("FAIL  {:<28} {:<16} {}", o.region, o.ip, o.error.as_deref().unwrap_or(""));
        }
        if o.ok {
            *by_enclave
                .entry((
                    o.mr_enclave.clone().unwrap(),
                    o.mr_signer.clone().unwrap(),
                    o.commit.clone().unwrap_or_else(|| "-".into()),
                    o.build.clone().unwrap_or_else(|| "pinned".into()),
                ))
                .or_default() += 1;
        } else {
            failed += 1;
        }
    }

    eprintln!();
    eprintln!("{} verified, {} failed", results.len() - failed, failed);
    for ((enc, sig, commit, build), n) in &by_enclave {
        eprintln!(
            "  {n:>3} server(s) MRENCLAVE={enc} MRSIGNER={sig} commit={commit} release={build}"
        );
    }
    if by_enclave.len() > 1 {
        eprintln!("warning: servers run different enclave builds");
    }

    std::process::exit(if failed == 0 { 0 } else { 1 });
}

/// Fetch a signed vp.net list document: a JSON value, then (after a blank
/// line) a base64 RSA PKCS#1 v1.5 SHA-256 signature of the JSON bytes. As in
/// the vp.net client, the JSON ends at the last '}' or ']' of the body.
fn fetch_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, String> {
    let body = ureq::get(url)
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_vec()
        .map_err(|e| e.to_string())?;
    let json = verify_signed(&body)?;
    serde_json::from_slice(json).map_err(|e| e.to_string())
}

/// Check a signed list document and return its JSON part.
fn verify_signed(body: &[u8]) -> Result<&[u8], String> {
    use base64::Engine;
    let close = match body.first() {
        Some(b'{') => b'}',
        Some(b'[') => b']',
        _ => return Err("document does not start with JSON".into()),
    };
    let end = body.iter().rposition(|&b| b == close).ok_or("truncated JSON")? + 1;
    let (json, rest) = body.split_at(end);
    let sig_b64: Vec<u8> = rest.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    if sig_b64.is_empty() {
        return Err("document is not signed".into());
    }
    let sig = base64::engine::general_purpose::STANDARD
        .decode(&sig_b64)
        .map_err(|e| format!("bad signature encoding: {e}"))?;
    let key = pem::parse(LIST_KEY_PEM).expect("embedded list key is valid PEM");
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
        key.contents(),
    )
    .verify(json, &sig)
    .map_err(|_| "invalid signature".to_string())?;
    Ok(json)
}

fn fetch_enclaves(url: &str) -> Result<EnclaveList, String> {
    let list: Vec<Enclave> = fetch_json(url)?;
    if list.is_empty() {
        return Err("no enclaves listed".into());
    }
    let mut out = EnclaveList::new();
    for e in list {
        let mr = e.mr_enclave.to_lowercase();
        parse_hash(&mr).map_err(|_| format!("malformed mr_enclave {mr:?}"))?;
        out.insert(mr, EnclaveEntry { status: e.status, commit: Default::default() });
    }
    Ok(out)
}

/// Source commit vp.net names for an enclave ("" if none), looked up once.
fn enclave_commit(api: &str, mr: &str, e: &EnclaveEntry) -> Result<String, String> {
    e.commit
        .get_or_init(|| {
            fetch_enclave_info(api, mr).map(|i| i.commit.unwrap_or_default().to_lowercase())
        })
        .clone()
}

fn fetch_enclave_info(api: &str, mr: &str) -> Result<ApiEnclave, String> {
    let body = ureq::get(&format!("{api}{mr}"))
        .call()
        .map_err(|e| format!("enclave API for {mr}: {e}"))?
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("enclave API for {mr}: {e}"))?;
    let r: ApiResponse =
        serde_json::from_str(&body).map_err(|e| format!("enclave API for {mr}: {e}"))?;
    match (r.result.as_str(), r.data) {
        ("success", Some(d)) => Ok(d),
        _ => Err(format!("enclave API for {mr}: {}", r.result)),
    }
}

/// Whether a release reproduces this enclave from the commit vp.net names.
fn build_matches(builds: &BuildList, mr: &str, commit: &str) -> Result<String, String> {
    let b = builds
        .get(mr)
        .ok_or_else(|| "no reproducible release build has this MRENCLAVE".to_string())?;
    if commit.is_empty() {
        return Err(format!("vp.net names no source commit (release {} has it)", b.tag));
    }
    if b.commit != commit {
        return Err(format!(
            "vp.net says commit {commit} but release {} was built from {}",
            b.tag, b.commit
        ));
    }
    Ok(b.tag.clone())
}

fn github_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, String> {
    ureq::get(url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_str(&b).map_err(|e| e.to_string()))
}

/// Commit a tag points to (following annotated tags).
fn tag_commit(repo: &str, tag: &str) -> Result<String, String> {
    let r: GitRef = github_json(&format!("https://api.github.com/repos/{repo}/git/ref/tags/{tag}"))?;
    let mut obj = r.object;
    while obj.kind == "tag" {
        #[derive(Deserialize)]
        struct Tag {
            object: GitObject,
        }
        let t: Tag = github_json(&format!("https://api.github.com/repos/{repo}/git/tags/{}", obj.sha))?;
        obj = t.object;
    }
    Ok(obj.sha.to_lowercase())
}

/// Read the MRENCLAVE published with each release of the source repository.
fn fetch_builds(repo: &str) -> Result<BuildList, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=100");
    let releases: Vec<Release> = github_json(&url)?;
    let mut out = BuildList::new();
    for r in releases.into_iter().filter(|r| !r.draft) {
        let Some(a) = r.assets.iter().find(|a| a.name == "mrenclave.txt") else { continue };
        let text = ureq::get(&a.browser_download_url)
            .call()
            .map_err(|e| format!("{}: {e}", r.tag_name))?
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("{}: {e}", r.tag_name))?;
        let mr = text.trim().to_lowercase();
        if parse_hash(&mr).is_err() {
            return Err(format!("{}: malformed mrenclave.txt", r.tag_name));
        }
        let commit = tag_commit(repo, &r.tag_name).map_err(|e| format!("{}: {e}", r.tag_name))?;
        out.entry(mr).or_insert(Build { tag: r.tag_name, commit });
    }
    if out.is_empty() {
        return Err("no release publishes a mrenclave.txt".into());
    }
    Ok(out)
}

fn fetch_targets(args: &Args) -> Result<Vec<Target>, String> {
    let list: ServerList = fetch_json(&args.list)?;

    let filter = args.filter.as_ref().map(|f| f.to_lowercase());
    let mut out = Vec::new();
    for r in list.regions {
        if let Some(f) = &filter {
            let hay = format!("{} {} {}", r.id, r.name, r.country).to_lowercase();
            if !hay.contains(f) {
                continue;
            }
        }
        for s in r.servers.get("wg").into_iter().flatten() {
            out.push(Target {
                region: r.name.clone(),
                country: r.country.clone(),
                tech: r.tech.clone().unwrap_or_default(),
                offline: r.offline,
                ip: s.ip.clone(),
                port: s.port.unwrap_or(443),
                cn: s.cn.clone(),
            });
        }
    }
    Ok(out)
}

fn check(t: &Target, args: &Args, enclaves: &EnclaveList, builds: &BuildList) -> Outcome {
    let mut o = Outcome {
        region: t.region.clone(),
        country: t.country.clone(),
        ip: t.ip.clone(),
        port: t.port,
        ok: false,
        error: None,
        mr_enclave: None,
        mr_signer: None,
        isv_prod_id: None,
        isv_svn: None,
        build: None,
        commit: None,
        wg_pubkey: None,
    };
    if let Err(e) = check_inner(t, args, enclaves, builds, &mut o) {
        let mut e = e;
        if t.offline {
            e.push_str(" (region marked offline)");
        }
        if !t.tech.is_empty() && t.tech != "sgx" {
            e.push_str(&format!(" (region tech: {})", t.tech));
        }
        o.error = Some(e);
    } else {
        o.ok = true;
    }
    o
}

fn check_inner(
    t: &Target,
    args: &Args,
    enclaves: &EnclaveList,
    builds: &BuildList,
    o: &mut Outcome,
) -> Result<(), String> {
    let timeout = Duration::from_secs(args.timeout);
    let addr: SocketAddr = format!("{}:{}", t.ip, t.port)
        .parse()
        .or_else(|_| format!("[{}]:{}", t.ip, t.port).parse())
        .map_err(|e| format!("bad address: {e}"))?;
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect: {e}"))?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();

    let verifier = Arc::new(CaptureVerifier::new());
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(t.cn.clone()).map_err(|e| format!("bad cn {:?}: {e}", t.cn))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);

    // Request /pubkey. Writing drives the handshake, during which rustls
    // checks the server's signature with the key of the certificate captured
    // below. The response is only read after the quote is verified.
    let req = format!("GET /pubkey HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", t.cn);
    tls.write_all(req.as_bytes()).map_err(|e| format!("tls: {e}"))?;
    tls.flush().map_err(|e| format!("tls: {e}"))?;

    let cert = verifier.cert.lock().unwrap().clone().ok_or("no certificate received")?;
    let cert_pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert));
    let quote = echeck::extract_quote(cert_pem.as_bytes()).map_err(|e| format!("no SGX quote: {e}"))?;
    let body = &quote.report_body;
    o.mr_enclave = Some(hex::encode(body.mr_enclave));
    o.mr_signer = Some(hex::encode(body.mr_signer));
    o.isv_prod_id = Some(body.isv_prod_id);
    o.isv_svn = Some(body.isv_svn);

    echeck::verify_quote(cert_pem.as_bytes(), &quote).map_err(|e| format!("attestation: {e}"))?;
    if body.attributes[0] & 0x02 != 0 {
        return Err("attestation: enclave runs in DEBUG mode".into());
    }
    echeck::verify_measurements(&quote, args.mrenclave.as_ref(), args.mrsigner.as_ref())
        .map_err(|e| format!("measurement: {e}"))?;
    if args.mrenclave.is_none() {
        let mr = o.mr_enclave.as_deref().unwrap();
        let e = enclaves
            .get(mr)
            .ok_or_else(|| format!("enclave {mr} is not in the acceptable enclave list"))?;
        if e.status != "valid" {
            return Err(format!("enclave {mr} is {}", e.status));
        }
        let commit = enclave_commit(&args.enclave_api, mr, e)?;
        o.commit = Some(commit.clone()).filter(|c| !c.is_empty());
        let tag = build_matches(builds, mr, &commit).map_err(|why| format!("enclave {mr}: {why}"))?;
        o.build = Some(tag);
    }

    let mut resp = Vec::new();
    match tls.read_to_end(&mut resp) {
        Ok(_) => {}
        // Some servers close without close_notify; keep what we got.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => {}
        Err(e) => return Err(format!("reading /pubkey: {e}")),
    }
    o.wg_pubkey = Some(parse_pubkey(&resp)?);
    Ok(())
}

fn parse_pubkey(resp: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(resp).map_err(|_| "/pubkey: non-UTF-8 response")?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or("/pubkey: malformed HTTP response")?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("/pubkey: {status}"));
    }
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:")) {
        return Err("/pubkey: unexpected chunked response".into());
    }
    let key = body.trim();
    // A WireGuard key is 32 bytes: 44 base64 chars ending in '='.
    let valid = key.len() == 44
        && key.ends_with('=')
        && key[..43].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !valid {
        return Err(format!("/pubkey: not a WireGuard key: {key:?}"));
    }
    Ok(key.to_string())
}

/// Accepts any certificate chain but keeps the end-entity certificate, so we
/// can check its SGX quote ourselves. Handshake signatures are still verified
/// against that certificate's public key.
#[derive(Debug)]
struct CaptureVerifier {
    cert: Mutex<Option<Vec<u8>>>,
    algs: WebPkiSupportedAlgorithms,
}

impl CaptureVerifier {
    fn new() -> Self {
        let provider = CryptoProvider::get_default().expect("crypto provider installed");
        Self { cert: Mutex::new(None), algs: provider.signature_verification_algorithms }
    }
}

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.cert.lock().unwrap() = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}
