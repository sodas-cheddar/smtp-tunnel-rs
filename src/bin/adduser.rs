//! Add a user to users.yaml and optionally generate a client ZIP package.
//! Replaces the Python smtp-tunnel-adduser script.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::{ArgAction, Parser};

use smtp_tunnel::{
    config::{load_config, load_users, save_users, UserConfig},
    crypto::generate_secret,
    package,
};

#[derive(Debug, Parser)]
#[command(
    name = "smtp-tunnel-adduser",
    version,
    about = "Add a user to SMTP Tunnel and optionally generate a client ZIP"
)]
struct Cli {
    /// Username to add.
    username: String,

    /// Secret (auto-generated if not provided).
    #[arg(short, long)]
    secret: Option<String>,

    /// IP whitelist entry (can be specified multiple times).
    #[arg(short = 'w', long = "whitelist")]
    whitelist: Vec<String>,

    /// Disable logging for this user.
    #[arg(long = "no-logging", action = ArgAction::SetTrue)]
    no_logging: bool,

    /// Path to users.yaml.
    #[arg(short = 'u', long = "users-file", default_value = "/etc/smtp-tunnel/users.yaml")]
    users_file: PathBuf,

    /// Path to server config.yaml.
    #[arg(short = 'c', long = "config", default_value = "/etc/smtp-tunnel/config.yaml")]
    config: PathBuf,

    /// Output directory for the client ZIP.
    #[arg(short = 'o', long = "output-dir", default_value = ".")]
    output_dir: PathBuf,

    /// Do not generate a client ZIP package.
    #[arg(long = "no-package", action = ArgAction::SetTrue)]
    no_package: bool,

    /// Path to a pre-built smtp-tunnel-client binary to bundle in the ZIP.
    /// Defaults to /opt/smtp-tunnel/bin/smtp-tunnel-client if present.
    #[arg(long = "client-binary")]
    client_binary: Option<PathBuf>,

    /// Path to the CA certificate (ca.crt) to bundle.
    /// Defaults to /etc/smtp-tunnel/ca.crt if present.
    #[arg(long = "ca-cert")]
    ca_cert: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();

    // Load existing users.
    let mut users: BTreeMap<String, UserConfig> = load_users(&cli.users_file)
        .with_context(|| format!("loading users from {}", cli.users_file.display()))?;

    if users.contains_key(&cli.username) {
        return Err(anyhow!("user '{}' already exists", cli.username));
    }

    let secret = cli.secret.unwrap_or_else(generate_secret);
    let user = UserConfig {
        username: cli.username.clone(),
        secret: secret.clone(),
        whitelist: cli.whitelist.clone(),
        logging: !cli.no_logging,
    };
    users.insert(cli.username.clone(), user);
    save_users(&cli.users_file, &users)?;
    println!("User '{}' added to {}", cli.username, cli.users_file.display());

    if cli.no_package {
        return Ok(());
    }

    // Resolve server host/port from config.
    let root_cfg = load_config(&cli.config).unwrap_or_default();
    let server_host = {
        let h = root_cfg.server.hostname.clone();
        if h.is_empty() || h == "mail.example.com" {
            root_cfg.client.server_host.clone()
        } else {
            h
        }
    };
    let server_port = root_cfg.server.port;

    // Resolve optional assets.
    let client_binary = cli
        .client_binary
        .or_else(|| {
            let p = PathBuf::from("/opt/smtp-tunnel/bin/smtp-tunnel-client");
            if p.exists() { Some(p) } else { None }
        });
    let ca_cert = cli
        .ca_cert
        .or_else(|| {
            let p = PathBuf::from("/etc/smtp-tunnel/ca.crt");
            if p.exists() { Some(p) } else { None }
        });

    let output_zip = cli.output_dir.join(format!("{}.zip", cli.username));
    let zip_path = package::create_client_package(
        package::PackageOptions {
            username: &cli.username,
            secret: &secret,
            server_host: &server_host,
            server_port,
            client_binary: client_binary.as_deref(),
            ca_cert: ca_cert.as_deref(),
        },
        &output_zip,
    )?;

    println!("Client package created: {}", zip_path.display());
    println!();
    println!("Send this ZIP file to the user. They just need to:");
    println!("  1. Unzip the file");
    println!("  2. Run ./start.sh   (Linux/Mac)   or   start.bat   (Windows)");
    println!("  3. Configure SOCKS5 proxy to 127.0.0.1:1080");

    Ok(())
}
