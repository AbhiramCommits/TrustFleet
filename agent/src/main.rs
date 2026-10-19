//! TrustFleet node agent: mutual-TLS heartbeat with a TPM-attested leaf.
//!
//! The trust store contains exactly the TrustFleet root, so a certificate from
//! any other CA is rejected by rustls. The agent re-enrolls when its leaf is
//! inside the renewal window and exits non-zero with an explicit status when
//! the control plane rejects a revoked certificate.

use std::error::Error;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize, Clone)]
pub struct AgentConfig {
    pub node_id: String,
    pub control_plane_url: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_path: PathBuf,
    #[serde(default = "default_status_path")]
    pub status_path: PathBuf,
    #[serde(default = "default_renew_before")]
    pub renew_before_seconds: u64,
    #[serde(default)]
    pub enroll_command: Vec<String>,
}

fn default_status_path() -> PathBuf {
    PathBuf::from("/var/lib/trustfleet/pki/last-enrollment.json")
}

fn default_renew_before() -> u64 {
    6 * 3600
}

#[derive(Debug, Serialize)]
pub struct HeartbeatResult {
    pub status: u16,
    pub body: String,
    pub serial: String,
}

#[derive(Debug, Deserialize)]
pub struct EnrollmentStatus {
    #[serde(default)]
    pcrs: std::collections::BTreeMap<String, String>,
}

/// Parse an `https://host:port` control-plane URL. Plain HTTP is rejected.
pub fn parse_https(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "control_plane_url must start with https://".to_string())?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err("missing host".to_string());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let parsed = port
                .parse::<u16>()
                .map_err(|_| format!("invalid port {port}"))?;
            (host.to_string(), parsed)
        }
        None => (authority.to_string(), 8443),
    };
    Ok((host, port))
}

pub fn renewal_needed(now_epoch: u64, not_after_epoch: u64, window_seconds: u64) -> bool {
    now_epoch.saturating_add(window_seconds) >= not_after_epoch
}

pub fn status_is_rejection(status: u16) -> bool {
    status == 401 || status == 403
}

/// SHA-256 over the PCR bank in ascending PCR order, matching `tpm2_quote -F values`.
pub fn pcr_digest(pcrs: &std::collections::BTreeMap<String, String>) -> Result<String, String> {
    let mut hasher = Sha256::new();
    for index in ["0", "1", "4", "7"] {
        let value = pcrs
            .get(index)
            .ok_or_else(|| format!("missing PCR {index}"))?;
        let bytes = hex_decode(value)?;
        hasher.update(bytes);
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn hex_decode(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Box<dyn Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut reader).collect();
    Ok(certs?)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    rustls_pemfile::private_key(&mut reader)?.ok_or_else(|| "no private key in file".into())
}

fn tls_config(config: &AgentConfig) -> Result<Arc<ClientConfig>, Box<dyn Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut roots = RootCertStore::empty();
    for cert in load_certs(&config.ca_path)? {
        roots.add(cert)?;
    }
    if roots.is_empty() {
        return Err("TrustFleet root store is empty".into());
    }

    // Pinning: the verifier trusts only the certificates loaded from
    // /etc/trustfleet/ca.crt (the TrustFleet root), not the system store.
    let verifier = WebPkiServerVerifier::builder(Arc::new(roots)).build()?;
    let client_config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier { inner: verifier }))
        .with_client_auth_cert(load_certs(&config.cert_path)?, load_key(&config.key_path)?)?;
    Ok(Arc::new(client_config))
}

/// Thin wrapper documenting that the only trust anchor is the TrustFleet root.
#[derive(Debug)]
struct PinnedVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn certificate_serial(cert_path: &Path) -> Result<String, Box<dyn Error>> {
    let pem = std::fs::read(cert_path)?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)?;
    let raw = cert.raw_serial_as_string().replace(':', "");
    let trimmed = raw.trim_start_matches('0');
    Ok(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

pub fn cert_not_after(cert_path: &Path) -> Result<u64, Box<dyn Error>> {
    let pem = std::fs::read(cert_path)?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&pem.contents)?;
    Ok(cert.validity().not_after.timestamp() as u64)
}

pub fn read_enrollment_status(path: &Path) -> Result<EnrollmentStatus, Box<dyn Error>> {
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

pub fn heartbeat(config: &AgentConfig) -> Result<HeartbeatResult, Box<dyn Error>> {
    let (host, port) = parse_https(&config.control_plane_url)?;
    let serial = certificate_serial(&config.cert_path)?;
    let status = read_enrollment_status(&config.status_path)?;
    let digest = pcr_digest(&status.pcrs)?;
    let payload = serde_json::json!({
        "node_id": config.node_id,
        "pcr_digest": digest,
        "cert_serial": serial,
    });
    let body = serde_json::to_string(&payload)?;

    let tls = tls_config(config)?;
    let server_name = ServerName::try_from(host.clone())?;
    let conn = ClientConnection::new(tls, server_name)?;
    let sock = TcpStream::connect((host.as_str(), port))?;
    sock.set_read_timeout(Some(Duration::from_secs(15)))?;
    sock.set_write_timeout(Some(Duration::from_secs(15)))?;
    let mut stream = StreamOwned::new(conn, sock);

    let request = format!(
        "POST /v1/agent/heartbeat HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let response = String::from_utf8_lossy(&raw).to_string();
    let status_code = response
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("no HTTP status line in response")?;
    let response_body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Ok(HeartbeatResult {
        status: status_code,
        body: response_body,
        serial,
    })
}

fn maybe_reenroll(config: &AgentConfig) -> Result<(), Box<dyn Error>> {
    let not_after = cert_not_after(&config.cert_path)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if !renewal_needed(now, not_after, config.renew_before_seconds) {
        return Ok(());
    }
    if config.enroll_command.is_empty() {
        eprintln!("RENEWAL_DUE but no enroll_command configured");
        return Ok(());
    }
    eprintln!("RENEWAL_DUE serial expires at {not_after}; re-enrolling");
    let (program, args) = config
        .enroll_command
        .split_first()
        .ok_or("empty enroll command")?;
    let status = std::process::Command::new(program).args(args).status()?;
    if !status.success() {
        return Err(format!("re-enrollment command failed with {status}").into());
    }
    Ok(())
}

fn run_once(config: &AgentConfig) -> Result<i32, Box<dyn Error>> {
    maybe_reenroll(config)?;
    let result = heartbeat(config)?;
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "event": "heartbeat",
            "node_id": config.node_id,
            "serial": result.serial,
            "status": result.status,
            "body": result.body,
        }))?
    );
    if status_is_rejection(result.status) {
        eprintln!(
            "HEARTBEAT_REJECTED status={} body={}",
            result.status, result.body
        );
        return Ok(3);
    }
    if result.status != 200 {
        return Ok(4);
    }
    Ok(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut config_path = PathBuf::from("/etc/trustfleet/agent.json");
    let mut once = false;
    let mut interval = 30u64;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--config" => {
                index += 1;
                config_path = PathBuf::from(args.get(index).expect("--config needs a path"));
            }
            "--once" => once = true,
            "--interval" => {
                index += 1;
                interval = args
                    .get(index)
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(30);
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        index += 1;
    }
    let config: AgentConfig = match std::fs::read_to_string(&config_path)
        .map_err(std::convert::Into::<Box<dyn Error>>::into)
        .and_then(|text| serde_json::from_str(&text).map_err(std::convert::Into::into))
    {
        Ok(config) => config,
        Err(error) => {
            eprintln!("failed to load {config_path:?}: {error}");
            std::process::exit(2);
        }
    };
    loop {
        match run_once(&config) {
            Ok(0) => println!("HEARTBEAT_OK node={}", config.node_id),
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("HEARTBEAT_ERROR: {error}");
                std::process::exit(5);
            }
        }
        if once {
            return;
        }
        std::thread::sleep(Duration::from_secs(interval));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn parses_https_with_port() {
        assert_eq!(
            parse_https("https://edge:8443").unwrap(),
            ("edge".to_string(), 8443)
        );
    }

    #[test]
    fn parses_https_default_port() {
        assert_eq!(
            parse_https("https://edge").unwrap(),
            ("edge".to_string(), 8443)
        );
    }

    #[test]
    fn rejects_plain_http() {
        assert!(parse_https("http://edge:8443").is_err());
    }

    #[test]
    fn renewal_window_logic() {
        assert!(renewal_needed(1000, 2000, 1500));
        assert!(!renewal_needed(1000, 9000, 1500));
    }

    #[test]
    fn classifies_rejections() {
        assert!(status_is_rejection(401));
        assert!(status_is_rejection(403));
        assert!(!status_is_rejection(200));
    }

    #[test]
    fn computes_pcr_digest_in_order() {
        let mut pcrs = BTreeMap::new();
        for (index, value) in [("0", "00"), ("1", "11"), ("4", "44"), ("7", "77")] {
            pcrs.insert(index.to_string(), value.repeat(32));
        }
        let expected = {
            let mut hasher = Sha256::new();
            for byte in [0x00u8, 0x11, 0x44, 0x77] {
                hasher.update([byte; 32]);
            }
            hex_encode(&hasher.finalize())
        };
        assert_eq!(pcr_digest(&pcrs).unwrap(), expected);
    }

    #[test]
    fn loads_generated_cert_expiry_and_serial() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["edge".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("tf-agent-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("leaf.pem");
        std::fs::write(&path, cert.pem()).unwrap();
        assert!(cert_not_after(&path).unwrap() > 0);
        assert!(!certificate_serial(&path).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
