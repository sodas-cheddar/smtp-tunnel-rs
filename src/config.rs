//! Configuration: server, client, user database. YAML format is wire-
//! compatible with the Python implementation so existing `config.yaml`
//! and `users.yaml` files work unchanged.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::ip_whitelist::IpWhitelist;

// ─── top-level config.yaml shape ─────────────────────────────────────────────

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RootConfig {
    #[serde(default)]
    pub server: ServerConfigYaml,
    #[serde(default)]
    pub client: ClientConfigYaml,
    #[serde(default)]
    pub stealth: StealthConfigYaml,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfigYaml {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_cert")]
    pub cert_file: String,
    #[serde(default = "default_key")]
    pub key_file: String,
    #[serde(default = "default_users_file")]
    pub users_file: String,
    #[serde(default = "default_true")]
    pub log_users: bool,
}

impl Default for ServerConfigYaml {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            hostname: default_hostname(),
            cert_file: default_cert(),
            key_file: default_key(),
            users_file: default_users_file(),
            log_users: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientConfigYaml {
    #[serde(default = "default_client_host")]
    pub server_host: String,
    #[serde(default = "default_port")]
    pub server_port: u16,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_socks_host")]
    pub socks_host: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub ca_cert: Option<String>,
}

impl Default for ClientConfigYaml {
    fn default() -> Self {
        Self {
            server_host: default_client_host(),
            server_port: default_port(),
            socks_port: default_socks_port(),
            socks_host: default_socks_host(),
            username: String::new(),
            secret: String::new(),
            ca_cert: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StealthConfigYaml {
    #[serde(default = "default_min_delay")]
    pub min_delay_ms: u32,
    #[serde(default = "default_max_delay")]
    pub max_delay_ms: u32,
    #[serde(default)]
    pub pad_to_sizes: Vec<u32>,
    #[serde(default = "default_dummy_prob")]
    pub dummy_message_probability: f32,
}

impl Default for StealthConfigYaml {
    fn default() -> Self {
        Self {
            min_delay_ms: 50,
            max_delay_ms: 500,
            pad_to_sizes: vec![4096, 8192, 16384],
            dummy_message_probability: 0.1,
        }
    }
}

fn default_host() -> String { "0.0.0.0".into() }
fn default_client_host() -> String { "localhost".into() }
fn default_port() -> u16 { 587 }
fn default_hostname() -> String { "mail.example.com".into() }
fn default_cert() -> String { "server.crt".into() }
fn default_key() -> String { "server.key".into() }
fn default_users_file() -> String { "users.yaml".into() }
fn default_socks_port() -> u16 { 1080 }
fn default_socks_host() -> String { "127.0.0.1".into() }
fn default_min_delay() -> u32 { 50 }
fn default_max_delay() -> u32 { 500 }
fn default_dummy_prob() -> f32 { 0.1 }
fn default_true() -> bool { true }

// ─── typed wrappers ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub hostname: String,
    pub cert_file: String,
    pub key_file: String,
    pub users_file: String,
    pub log_users: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let y = ServerConfigYaml::default();
        Self {
            host: y.host,
            port: y.port,
            hostname: y.hostname,
            cert_file: y.cert_file,
            key_file: y.key_file,
            users_file: y.users_file,
            log_users: y.log_users,
        }
    }
}

impl From<ServerConfigYaml> for ServerConfig {
    fn from(y: ServerConfigYaml) -> Self {
        Self {
            host: y.host,
            port: y.port,
            hostname: y.hostname,
            cert_file: y.cert_file,
            key_file: y.key_file,
            users_file: y.users_file,
            log_users: y.log_users,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server_host: String,
    pub server_port: u16,
    pub socks_port: u16,
    pub socks_host: String,
    pub username: String,
    pub secret: String,
    pub ca_cert: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        let y = ClientConfigYaml::default();
        Self {
            server_host: y.server_host,
            server_port: y.server_port,
            socks_port: y.socks_port,
            socks_host: y.socks_host,
            username: y.username,
            secret: y.secret,
            ca_cert: y.ca_cert,
        }
    }
}

impl From<ClientConfigYaml> for ClientConfig {
    fn from(y: ClientConfigYaml) -> Self {
        Self {
            server_host: y.server_host,
            server_port: y.server_port,
            socks_port: y.socks_port,
            socks_host: y.socks_host,
            username: y.username,
            secret: y.secret,
            ca_cert: y.ca_cert,
        }
    }
}

#[derive(Debug, Clone)]
pub struct UserConfig {
    pub username: String,
    pub secret: String,
    pub whitelist: Vec<String>,
    pub logging: bool,
}

impl UserConfig {
    pub fn whitelist_parsed(&self) -> IpWhitelist {
        IpWhitelist::new(self.whitelist.clone())
    }
}

// ─── load / save helpers ─────────────────────────────────────────────────────

pub fn load_config(path: &Path) -> Result<RootConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let cfg: RootConfig = serde_yaml::from_str(&raw)
        .with_context(|| format!("parsing YAML in {}", path.display()))?;
    Ok(cfg)
}

/// users.yaml shape:
/// ```yaml
/// users:
///   alice:
///     secret: "..."
///     whitelist:
///       - "10.0.0.0/8"
///     logging: true
///   # or simple form:
///   bob: "bobs-secret"
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsersFile {
    #[serde(default)]
    pub users: BTreeMap<String, UserEntryRaw>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UserEntryRaw {
    Simple(String),
    Full(UserFieldsRaw),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserFieldsRaw {
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub whitelist: Vec<String>,
    #[serde(default = "default_true")]
    pub logging: bool,
}

pub fn load_users(path: &Path) -> Result<BTreeMap<String, UserConfig>> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading users file {}", path.display()))?;
    let parsed: UsersFile = serde_yaml::from_str(&raw)
        .with_context(|| format!("parsing YAML in {}", path.display()))?;

    let mut out = BTreeMap::new();
    for (name, entry) in parsed.users {
        let (secret, whitelist, logging) = match entry {
            UserEntryRaw::Simple(s) => (s, Vec::new(), true),
            UserEntryRaw::Full(f) => (f.secret, f.whitelist, f.logging),
        };
        out.insert(
            name.clone(),
            UserConfig {
                username: name,
                secret,
                whitelist,
                logging,
            },
        );
    }
    Ok(out)
}

pub fn save_users(path: &Path, users: &BTreeMap<String, UserConfig>) -> Result<()> {
    let mut lines: Vec<String> = Vec::with_capacity(users.len() * 6 + 4);
    lines.push("# SMTP Tunnel Users".into());
    lines.push("# Managed by smtp-tunnel-adduser".into());
    lines.push(String::new());
    lines.push("users:".into());

    for (name, u) in users {
        lines.push(format!("  {}:", name));
        lines.push(format!("    secret: {}", yaml_string(&u.secret)));
        lines.push(format!("    logging: {}", u.logging));
        if u.whitelist.is_empty() {
            lines.push("    # whitelist:".into());
            lines.push("    #   - 192.168.1.100".into());
            lines.push("    #   - 10.0.0.0/8".into());
        } else {
            lines.push("    whitelist:".into());
            for ip in &u.whitelist {
                lines.push(format!("      - {}", yaml_string(ip)));
            }
        }
        lines.push(String::new());
    }

    std::fs::write(path, lines.join("\n"))
        .with_context(|| format!("writing users file {}", path.display()))?;
    Ok(())
}

/// Quote a string for YAML output. Always uses double quotes; escapes
/// backslash and double-quote.
fn yaml_string(s: &str) -> String {
    let escaped: String = s
        .chars()
        .flat_map(|c| match c {
            '\\' => Some("\\\\"),
            '"' => Some("\\\""),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("");
    let _ = escaped;
    // simpler: just wrap in quotes after escaping \ and "
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_simple_users() {
        let yaml = "users:\n  bob: \"bob-secret\"\n";
        let f: UsersFile = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(f.users.len(), 1);
        match f.users.get("bob").unwrap() {
            UserEntryRaw::Simple(s) => assert_eq!(s, "bob-secret"),
            _ => panic!("expected Simple"),
        }
    }

    #[test]
    fn parse_full_users() {
        let yaml = "users:\n  alice:\n    secret: \"xyz\"\n    logging: false\n    whitelist:\n      - \"10.0.0.0/8\"\n";
        let f: UsersFile = serde_yaml::from_str(yaml).unwrap();
        match f.users.get("alice").unwrap() {
            UserEntryRaw::Full(u) => {
                assert_eq!(u.secret, "xyz");
                assert!(!u.logging);
                assert_eq!(u.whitelist, vec!["10.0.0.0/8"]);
            }
            _ => panic!("expected Full"),
        }
    }

    #[test]
    fn save_load_roundtrip() {
        let mut users = BTreeMap::new();
        users.insert(
            "alice".into(),
            UserConfig {
                username: "alice".into(),
                secret: "s3cret-with-\"quotes\"".into(),
                whitelist: vec!["10.0.0.0/8".into()],
                logging: true,
            },
        );
        let tmp = std::env::temp_dir().join("smtp-tunnel-users-test.yaml");
        save_users(&tmp, &users).unwrap();
        let loaded = load_users(&tmp).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get("alice").unwrap().secret, "s3cret-with-\"quotes\"");
        assert_eq!(loaded.get("alice").unwrap().whitelist, vec!["10.0.0.0/8"]);
        let _ = std::fs::remove_file(&tmp);
    }
}
