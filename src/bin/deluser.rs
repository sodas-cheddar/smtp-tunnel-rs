//! Remove a user from users.yaml. Replaces the Python smtp-tunnel-deluser.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::{ArgAction, Parser};

use smtp_tunnel::config::{load_users, save_users, UserConfig};

#[derive(Debug, Parser)]
#[command(name = "smtp-tunnel-deluser", version, about = "Remove a user from SMTP Tunnel")]
struct Cli {
    /// Username to remove.
    username: String,

    /// Path to users.yaml.
    #[arg(short = 'u', long = "users-file", default_value = "/etc/smtp-tunnel/users.yaml")]
    users_file: PathBuf,

    /// Skip confirmation prompt.
    #[arg(short, long, action = ArgAction::SetTrue)]
    force: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .try_init();

    let mut users: BTreeMap<String, UserConfig> = load_users(&cli.users_file)
        .with_context(|| format!("loading users from {}", cli.users_file.display()))?;

    if !users.contains_key(&cli.username) {
        return Err(anyhow!("user '{}' not found", cli.username));
    }

    if !cli.force {
        use std::io::{self, BufRead, Write};
        print!("Delete user '{}'? [y/N]: ", cli.username);
        io::stdout().flush()?;
        let stdin = io::stdin();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? > 0 {
            let s = line.trim().to_lowercase();
            if s != "y" && s != "yes" {
                println!("Cancelled");
                return Ok(());
            }
        } else {
            // EOF — treat as no.
            println!("Cancelled");
            return Ok(());
        }
    }

    users.remove(&cli.username);
    save_users(&cli.users_file, &users)?;
    println!("User '{}' removed", cli.username);

    // Remind about ZIP files.
    let zip_file = format!("{}.zip", cli.username);
    if std::path::Path::new(&zip_file).exists() {
        println!("Note: Client package '{}' still exists — delete manually if needed", zip_file);
    }
    Ok(())
}
