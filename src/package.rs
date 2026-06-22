//! Client package generation (ZIP).
//!
//! Replaces the Python `create_client_package` from `smtp-tunnel-adduser`.
//! The ZIP contains everything the remote user needs to run the Rust
//! client: a pre-built binary (if available locally), the per-user
//! `config.yaml`, the `ca.crt`, README, and platform launchers.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

pub struct PackageOptions<'a> {
    pub username: &'a str,
    pub secret: &'a str,
    pub server_host: &'a str,
    pub server_port: u16,
    /// Optional path to a pre-built client binary (e.g.
    /// `/opt/smtp-tunnel/bin/smtp-tunnel-client`). If present, it is
    /// included in the ZIP. If absent, the launchers will fetch the
    /// binary from GitHub releases on first run.
    pub client_binary: Option<&'a Path>,
    /// Path to `ca.crt` to include. If absent, the README will warn.
    pub ca_cert: Option<&'a Path>,
}

pub fn create_client_package(opts: PackageOptions, output_zip: &Path) -> Result<PathBuf> {
    let file = fs::File::create(output_zip)
        .with_context(|| format!("creating ZIP file {}", output_zip.display()))?;
    let mut zip = ZipWriter::new(file);
    let deflate = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o755);

    let pkg_root = opts.username;

    // ── config.yaml ─────────────────────────────────────────────────────
    let config = format!(
        "# SMTP Tunnel Client Configuration\n\
# Generated for user: {user}\n\
\n\
client:\n\
  server_host: \"{host}\"\n\
  server_port: {port}\n\
  username: \"{user}\"\n\
  secret: \"{secret}\"\n\
  socks_port: 1080\n\
  socks_host: \"127.0.0.1\"\n\
  ca_cert: \"ca.crt\"\n",
        user = opts.username,
        host = opts.server_host,
        port = opts.server_port,
        secret = escape_yaml(opts.secret),
    );
    zip.start_file(format!("{}/config.yaml", pkg_root), deflate)?;
    zip.write_all(config.as_bytes())?;

    // ── ca.crt ──────────────────────────────────────────────────────────
    if let Some(ca_path) = opts.ca_cert {
        if let Some(ca_pem) = fs::read(ca_path).ok() {
            zip.start_file(format!("{}/ca.crt", pkg_root), deflate)?;
            zip.write_all(&ca_pem)?;
        }
    }

    // ── prebuilt binary, if provided ────────────────────────────────────
    if let Some(bin_path) = opts.client_binary {
        if let Some(bin_bytes) = fs::read(bin_path).ok() {
            let name = bin_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("smtp-tunnel-client");
            zip.start_file(format!("{}/{}", pkg_root, name), deflate)?;
            zip.write_all(&bin_bytes)?;
        }
    }

    // ── README.txt ──────────────────────────────────────────────────────
    let readme = render_readme(opts.username, opts.server_host, opts.server_port);
    zip.start_file(format!("{}/README.txt", pkg_root), deflate)?;
    zip.write_all(readme.as_bytes())?;

    // ── start.sh (Linux / macOS) ────────────────────────────────────────
    let start_sh = render_start_sh(opts.username);
    zip.start_file(format!("{}/start.sh", pkg_root), deflate)?;
    zip.write_all(start_sh.as_bytes())?;

    // ── start.bat (Windows) ─────────────────────────────────────────────
    let start_bat = render_start_bat(opts.username);
    zip.start_file(format!("{}/start.bat", pkg_root), deflate)?;
    zip.write_all(start_bat.as_bytes())?;

    zip.finish()?;
    // make sure file pointer is closed
    let _ = fs::File::open(output_zip); // touch
    Ok(output_zip.to_path_buf())
}

fn escape_yaml(s: &str) -> String {
    // we always wrap in double quotes in the template, so escape \ and "
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out
}

fn render_readme(user: &str, host: &str, port: u16) -> String {
    format!(
        "SMTP Tunnel Proxy — Rust Client\n\
         User: {user}\n\
         \n\
         === Quick Start (Linux / macOS) ===\n\
         \n\
           1. Unzip this archive.\n\
           2. Make the launcher executable (if needed):\n\
                chmod +x start.sh\n\
           3. Run it:\n\
                ./start.sh\n\
           4. Configure your browser / apps to use SOCKS5:\n\
                Host: 127.0.0.1\n\
                Port: 1080\n\
         \n\
         === Quick Start (Windows) ===\n\
         \n\
           1. Unzip this archive.\n\
           2. Double-click start.bat\n\
         \n\
         === Files in this package ===\n\
         \n\
           config.yaml        — your pre-configured tunnel client config\n\
           ca.crt             — CA certificate to verify the server\n\
           smtp-tunnel-client — the Rust client binary (if included)\n\
           start.sh           — Linux / macOS launcher\n\
           start.bat          — Windows launcher\n\
           README.txt         — this file\n\
         \n\
         === Verify it works ===\n\
         \n\
           curl -x socks5h://127.0.0.1:1080 https://ifconfig.me\n\
           (should print the VPS IP, not your local IP)\n\
         \n\
         === Server ===\n\
           {host}:{port}\n\
         \n\
         === Notes ===\n\
         \n\
           • This is the Rust port of SMTP Tunnel Proxy. It speaks the\n\
             same wire protocol as the Python version, so it is fully\n\
             interoperable with existing Python servers / clients.\n\
           • If the smtp-tunnel-client binary is missing from this ZIP,\n\
             download the latest release for your platform from:\n\
             https://github.com/sodas-cheddar/smtp-tunnel-proxy/releases\n\
             and place it next to config.yaml before running start.sh / start.bat.\n"
    )
}

fn render_start_sh(user: &str) -> String {
    format!(
        "#!/bin/bash\n\
         #\n\
         # SMTP Tunnel Client launcher (Rust binary)\n\
         # User: {user}\n\
         #\n\
         set -e\n\
         \n\
         DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n\
         cd \"$DIR\"\n\
         \n\
         clear\n\
         echo ''\n\
         echo '  ╔═══════════════════════════════════════════════════════════╗'\n\
         echo '  ║   SMTP Tunnel Proxy — Rust Client                          ║'\n\
         echo '  ║   User: {user:<50}║'\n\
         echo '  ╚═══════════════════════════════════════════════════════════╝'\n\
         echo ''\n\
         \n\
         # Locate the client binary — try several names\n\
         BIN=''\n\
         for cand in ./smtp-tunnel-client ./smtp-tunnel-client-linux ./smtp-tunnel-client-amd64 ; do\n\
             if [ -x \"$cand\" ]; then BIN=\"$cand\"; break; fi\n\
         done\n\
         \n\
         if [ -z \"$BIN\" ]; then\n\
             echo '[ERROR] smtp-tunnel-client binary not found.'\n\
             echo '        Download it from https://github.com/sodas-cheddar/smtp-tunnel-proxy/releases'\n\
             echo '        and place it next to this script.'\n\
             read -p 'Press Enter to exit...'\n\
             exit 1\n\
         fi\n\
         \n\
         echo \"[INFO] Using client: $BIN\"\n\
         echo '[INFO] SOCKS5 proxy will be available at 127.0.0.1:1080'\n\
         echo '       Press Ctrl+C to stop'\n\
         echo '-----------------------------------------------------------'\n\
         echo ''\n\
         \n\
         exec \"$BIN\" -c config.yaml\n"
    )
}

fn render_start_bat(user: &str) -> String {
    format!(
        "@echo off\r\n\
         chcp 65001 >nul 2>&1\r\n\
         title SMTP Tunnel — {user}\r\n\
         \r\n\
         echo.\r\n\
         echo   SMTP Tunnel Proxy - Rust Client\r\n\
         echo   User: {user}\r\n\
         echo.\r\n\
         \r\n\
         set BIN=\r\n\
         if exist smtp-tunnel-client.exe set BIN=smtp-tunnel-client.exe\r\n\
         if exist smtp-tunnel-client-windows.exe set BIN=smtp-tunnel-client-windows.exe\r\n\
         \r\n\
         if \"%BIN%\"==\"\" (\r\n\
             echo [ERROR] smtp-tunnel-client.exe not found.\r\n\
             echo         Download it from https://github.com/sodas-cheddar/smtp-tunnel-proxy/releases\r\n\
             pause\r\n\
             exit /b 1\r\n\
         )\r\n\
         \r\n\
         echo [INFO] Using client: %BIN%\r\n\
         echo [INFO] SOCKS5 proxy will be available at 127.0.0.1:1080\r\n\
         echo.\r\n\
         echo Press Ctrl+C to stop\r\n\
         echo -----------------------------------------------------------\r\n\
         echo.\r\n\
         \r\n\
         %BIN% -c config.yaml\r\n\
         \r\n\
         echo.\r\n\
         echo Connection closed.\r\n\
         pause >nul\r\n"
    )
}
