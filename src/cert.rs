//! Self-signed CA + server certificate generation using `rcgen` 0.13.
//!
//! Replaces `generate_certs.py` from the Python implementation. Produces
//! four files:
//!   * `ca.key`        — CA private key (PEM, PKCS#8)
//!   * `ca.crt`        — CA certificate (PEM)
//!   * `server.key`    — server private key (PEM, PKCS#8)
//!   * `server.crt`    — server certificate (PEM, signed by CA)
//!
//! The server certificate's SAN includes the requested hostname,
//! `smtp.<parent-domain>` and `localhost`.

use std::path::Path;

use anyhow::{Context, Result};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};

pub struct GeneratedCerts {
    pub ca_key_pem: String,
    pub ca_cert_pem: String,
    pub server_key_pem: String,
    pub server_cert_pem: String,
}

pub fn generate(hostname: &str) -> Result<GeneratedCerts> {
    // ─── CA key + cert ──────────────────────────────────────────────────
    // Ed25519 keys are tiny, fast, and supported by every modern TLS
    // stack — including rustls, OpenSSL 1.1+, and Firefox/Chrome. For a
    // self-signed tunnel CA this is strictly better than RSA-2048.
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name = ca_dn();
    let ca_key = KeyPair::generate().context("generating CA key")?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .context("self-signing CA certificate")?;

    // ─── Server key + cert (signed by CA) ───────────────────────────────
    let mut server_params = CertificateParams::new(Vec::<String>::new())?;
    server_params.subject_alt_names = sans_for(hostname);
    server_params.distinguished_name = server_dn(hostname);
    server_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    server_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let server_key = KeyPair::generate().context("generating server key")?;
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .context("signing server certificate with CA")?;

    Ok(GeneratedCerts {
        ca_key_pem: ca_key.serialize_pem(),
        ca_cert_pem: ca_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        server_cert_pem: server_cert.pem(),
    })
}

fn ca_dn() -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "US");
    dn.push(DnType::StateOrProvinceName, "California");
    dn.push(DnType::LocalityName, "San Francisco");
    dn.push(DnType::OrganizationName, "SMTP Tunnel");
    dn.push(DnType::CommonName, "SMTP Tunnel CA");
    dn
}

fn server_dn(hostname: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CountryName, "US");
    dn.push(DnType::StateOrProvinceName, "California");
    dn.push(DnType::LocalityName, "San Francisco");
    dn.push(DnType::OrganizationName, "Example Mail Services");
    dn.push(DnType::CommonName, hostname);
    dn
}

fn sans_for(hostname: &str) -> Vec<SanType> {
    let mut sans: Vec<SanType> = Vec::with_capacity(3);
    if let Ok(dns) = hostname.try_into() {
        sans.push(SanType::DnsName(dns));
    }
    if let Some(parent) = parent_domain(hostname) {
        let smtp = format!("smtp.{}", parent);
        if let Ok(dns) = smtp.as_str().try_into() {
            sans.push(SanType::DnsName(dns));
        }
    }
    if let Ok(dns) = "localhost".try_into() {
        sans.push(SanType::DnsName(dns));
    }
    sans
}

fn parent_domain(hostname: &str) -> Option<String> {
    let h = hostname.trim_end_matches('.');
    match h.find('.') {
        Some(idx) if idx + 1 < h.len() => Some(h[idx + 1..].to_string()),
        _ => None,
    }
}

/// Write all four PEM files to the given directory. Returns the four
/// paths in the order (ca_key, ca_cert, server_key, server_cert).
pub fn write_to_dir(
    certs: &GeneratedCerts,
    dir: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    std::fs::create_dir_all(dir).context("creating cert output dir")?;
    let ca_key_path = dir.join("ca.key");
    let ca_cert_path = dir.join("ca.crt");
    let server_key_path = dir.join("server.key");
    let server_cert_path = dir.join("server.crt");

    std::fs::write(&ca_key_path, &certs.ca_key_pem).context("writing ca.key")?;
    secure_permissions(&ca_key_path);
    std::fs::write(&ca_cert_path, &certs.ca_cert_pem).context("writing ca.crt")?;
    std::fs::write(&server_key_path, &certs.server_key_pem).context("writing server.key")?;
    secure_permissions(&server_key_path);
    std::fs::write(&server_cert_path, &certs.server_cert_pem).context("writing server.crt")?;

    Ok((ca_key_path, ca_cert_path, server_key_path, server_cert_path))
}

#[cfg(unix)]
fn secure_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn secure_permissions(_path: &Path) {}

// Silence unused import warnings (Certificate is used implicitly via cert.pem()).
#[allow(dead_code)]
fn _silence_unused_imports(c: Certificate) -> Certificate {
    c
}
