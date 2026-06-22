//! Generate CA + server TLS certificates. Replaces generate_certs.py.
//!
//! Usage:
//!     smtp-tunnel-gen-certs --hostname mail.example.com --output-dir /etc/smtp-tunnel
//!
//! Produces four files in the output directory:
//!   * ca.key / ca.crt     — CA private key + certificate (10× server validity)
//!   * server.key / server.crt — server private key + certificate (signed by CA)

use std::path::PathBuf;

use anyhow::Result;
use clap::{ArgAction, Parser};

use smtp_tunnel::cert;

#[derive(Debug, Parser)]
#[command(
    name = "smtp-tunnel-gen-certs",
    version,
    about = "Generate CA + server TLS certificates for SMTP Tunnel"
)]
struct Cli {
    /// Hostname for the server certificate (must match DNS).
    #[arg(long, default_value = "mail.example.com")]
    hostname: String,

    /// Output directory (will be created if needed).
    #[arg(long, default_value = ".")]
    output_dir: PathBuf,

    /// Suppress informational output.
    #[arg(short, long, action = ArgAction::SetTrue)]
    quiet: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();

    if !cli.quiet {
        println!("Generating certificates for hostname: {}", cli.hostname);
        println!("Output directory: {}", cli.output_dir.display());
        println!();
        println!("Generating CA private key...");
    }
    let certs = cert::generate(&cli.hostname)?;

    if !cli.quiet {
        println!("Generating CA certificate...");
        println!("Generating server private key...");
        println!("Generating server certificate...");
        println!();
        println!("Saving files...");
    }
    let (ca_key, ca_cert, srv_key, srv_cert) = cert::write_to_dir(&certs, &cli.output_dir)?;

    if !cli.quiet {
        println!("  CA private key:      {}", ca_key.display());
        println!("  CA certificate:      {}", ca_cert.display());
        println!("  Server private key:  {}", srv_key.display());
        println!("  Server certificate:  {}", srv_cert.display());
        println!();
        println!("Certificate generation complete!");
        println!();
        println!("For the server, you need:");
        println!("  - {}", srv_cert.display());
        println!("  - {}", srv_key.display());
        println!();
        println!("For the client (to verify the server), copy:");
        println!("  - {}", ca_cert.display());
    }
    Ok(())
}
