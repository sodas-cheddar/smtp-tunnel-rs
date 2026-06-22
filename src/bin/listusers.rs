//! List all SMTP Tunnel users. Replaces the Python smtp-tunnel-listusers.

use std::path::PathBuf;

use anyhow::Result;
use clap::{ArgAction, Parser};

use smtp_tunnel::config::load_users;

#[derive(Debug, Parser)]
#[command(name = "smtp-tunnel-listusers", version, about = "List SMTP Tunnel users")]
struct Cli {
    /// Path to users.yaml.
    #[arg(short = 'u', long = "users-file", default_value = "/etc/smtp-tunnel/users.yaml")]
    users_file: PathBuf,

    /// Show detailed info (secret prefix, whitelist, logging).
    #[arg(short, long, action = ArgAction::SetTrue)]
    verbose: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();

    let users = load_users(&cli.users_file)?;
    if users.is_empty() {
        println!("No users configured");
        println!("Use smtp-tunnel-adduser to add users");
        return Ok(());
    }

    println!("Users ({}):", users.len());
    println!("{}", "-".repeat(60));

    let mut names: Vec<_> = users.keys().cloned().collect();
    names.sort();

    for name in names {
        let u = &users[&name];
        if cli.verbose {
            println!();
            println!("  {}:", name);
            let secret_preview = if u.secret.len() > 12 {
                format!("{}...{}", &u.secret[..8], &u.secret[u.secret.len() - 4..])
            } else {
                u.secret.clone()
            };
            println!("    Secret: {}", secret_preview);
            if u.whitelist.is_empty() {
                println!("    Whitelist: (any IP)");
            } else {
                println!("    Whitelist: {}", u.whitelist.join(", "));
            }
            println!(
                "    Logging: {}",
                if u.logging { "enabled" } else { "disabled" }
            );
        } else {
            let whitelist_info = if u.whitelist.is_empty() {
                String::new()
            } else {
                format!(" [{} IPs]", u.whitelist.len())
            };
            let logging_info = if !u.logging { " [no-log]" } else { "" };
            println!("  {}{}{}", name, whitelist_info, logging_info);
        }
    }

    if !cli.verbose {
        println!();
        println!("Use -v for detailed information");
    }
    Ok(())
}
