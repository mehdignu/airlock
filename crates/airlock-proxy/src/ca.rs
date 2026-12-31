//! Ephemeral per-session Root CA in host RAM + bounded LRU leaf-cert cache (SPEC S1, L3).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use lru::LruCache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use zeroize::Zeroize;

/// Maximum number of per-host leaf TLS configs cached in RAM (prevents OOM DoS).
const LEAF_CACHE_CAPACITY: usize = 256;

#[derive(Debug, Error)]
pub enum CaError {
    #[error("failed to generate certificate/keypair: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("failed to build rustls ServerConfig: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("failed to write temporary CA bundle: {0}")]
    Io(#[from] std::io::Error),
}

/// Ephemeral session Root CA.
///
/// The Root CA private key stays strictly in host RAM and is never written to disk (SPEC S1).
/// Only the public CA certificate bundle (system roots + Airlock Root CA) is written to a
/// `0600` temporary file that is automatically removed on `Drop` (SPEC L3).
pub struct EphemeralCa {
    ca_cert: Certificate,
    ca_issuer: Issuer<'static, KeyPair>,
    ca_cert_pem: String,
    bundle_path: PathBuf,
    leaf_cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
}

impl EphemeralCa {
    /// Creates a fresh ephemeral Root CA and writes a combined public CA bundle file into `dir`.
    pub fn generate(bundle_dir: &Path, session_id: &str) -> Result<Self, CaError> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name.push(
            DnType::CommonName,
            format!("Airlock Ephemeral CA ({session_id})"),
        );
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Airlock Zero-Trust Proxy");

        let ca_key = KeyPair::generate()?;
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_cert_pem = ca_cert.pem();
        let ca_issuer = Issuer::new(params, ca_key);

        fs::create_dir_all(bundle_dir)?;
        let bundle_path = bundle_dir.join(format!("airlock-ca-{session_id}.pem"));
        write_combined_ca_bundle(&bundle_path, &ca_cert_pem)?;

        let cap = NonZeroUsize::new(LEAF_CACHE_CAPACITY).expect("non-zero cache capacity");
        Ok(Self {
            ca_cert,
            ca_issuer,
            ca_cert_pem,
            bundle_path,
            leaf_cache: Mutex::new(LruCache::new(cap)),
        })
    }

    /// Path to the temporary public CA bundle (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`).
    pub fn bundle_path(&self) -> &Path {
        &self.bundle_path
    }

    /// Public PEM of the ephemeral Root CA certificate (never includes the private key).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns a cached or freshly minted TLS `ServerConfig` for `normalized_host`.
    pub fn server_config_for_host(
        &self,
        normalized_host: &str,
    ) -> Result<Arc<ServerConfig>, CaError> {
        {
            let mut cache = self.leaf_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(cfg) = cache.get(normalized_host) {
                return Ok(Arc::clone(cfg));
            }
        }

        let mut params = CertificateParams::new(vec![normalized_host.to_string()])?;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .distinguished_name
            .push(DnType::CommonName, normalized_host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        if let Ok(ip) = normalized_host.parse() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        }

        let leaf_key = KeyPair::generate()?;
        let leaf_cert = params.signed_by(&leaf_key, &self.ca_issuer)?;

        let mut key_der_bytes = leaf_key.serialize_der();
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der_bytes.clone()));
        key_der_bytes.zeroize();

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert.der().to_vec()),
        ];

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc_cfg = Arc::new(cfg);
        let mut cache = self.leaf_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.put(normalized_host.to_string(), Arc::clone(&arc_cfg));
        Ok(arc_cfg)
    }
}

impl Drop for EphemeralCa {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.bundle_path);
    }
}

/// Writes the public CA bundle (system roots if available + Airlock ephemeral CA) with `0600` perms.
fn write_combined_ca_bundle(path: &Path, airlock_ca_pem: &str) -> Result<(), std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;

    // Include OS CA bundle when available so tools that replace their trust store via
    // SSL_CERT_FILE still recognize standard roots alongside Airlock's ephemeral CA.
    for system_bundle in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = fs::read(system_bundle) {
            file.write_all(&bytes)?;
            file.write_all(b"\n")?;
            break;
        }
    }

    file.write_all(airlock_ca_pem.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

/// Builds the default upstream `RootCertStore` backed by Mozilla WebPKI roots.
pub fn default_upstream_roots() -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(roots)
}

/// Builds an upstream `RootCertStore` combining Mozilla WebPKI roots with additional
/// PEM-encoded CA certificates (e.g. enterprise/internal PKI or local test CAs).
pub fn upstream_roots_with_extra_pem(
    extra_pem: &[u8],
) -> Result<Arc<rustls::RootCertStore>, CaError> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut reader = std::io::BufReader::new(extra_pem);
    let mut added = 0usize;
    for cert_res in CertificateDer::pem_reader_iter(&mut reader) {
        let cert = cert_res.map_err(|e| {
            CaError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid PEM certificate: {e}"),
            ))
        })?;
        roots.add(cert)?;
        added += 1;
    }
    if added == 0 {
        return Err(CaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "no PEM certificates found in --upstream-ca file",
        )));
    }
    Ok(Arc::new(roots))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_public_bundle_without_private_key_and_cleans_up_on_drop() {
        let dir = std::env::temp_dir().join("airlock-ca-unit-test");
        let bundle_path;
        {
            let ca = EphemeralCa::generate(&dir, "test_sess").expect("generate CA");
            bundle_path = ca.bundle_path().to_path_buf();
            assert!(bundle_path.exists());
            let contents = fs::read_to_string(&bundle_path).unwrap();
            assert!(contents.contains("BEGIN CERTIFICATE"));
            assert!(
                !contents.contains("PRIVATE KEY"),
                "CA private key must NEVER be written to disk"
            );
            let cfg1 = ca.server_config_for_host("api.github.com").unwrap();
            let cfg2 = ca.server_config_for_host("api.github.com").unwrap();
            assert!(Arc::ptr_eq(&cfg1, &cfg2));
        }
        assert!(
            !bundle_path.exists(),
            "CA bundle file must be removed on drop"
        );
    }
}
