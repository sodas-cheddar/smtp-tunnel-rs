//! SMTP Tunnel Proxy — Rust port
//!
//! High-speed TCP tunnel that disguises traffic as SMTP over TLS to evade
//! DPI firewalls. Uses an SMTP handshake (EHLO / STARTTLS / AUTH) before
//! switching to a binary multiplexed streaming protocol.
//!
//! This crate is a library; the binaries live under `src/bin/`:
//!   * `smtp-tunnel-server`     — runs on the VPS
//!   * `smtp-tunnel-client`     — runs locally, exposes SOCKS5
//!   * `smtp-tunnel-gen-certs`  — replaces generate_certs.py
//!   * `smtp-tunnel-adduser`    — add user + create client ZIP
//!   * `smtp-tunnel-deluser`    — remove user
//!   * `smtp-tunnel-listusers`  — list users
//!
//! All public modules below are shared by both the server and client.

pub mod cert;
pub mod config;
pub mod crypto;
pub mod ip_whitelist;
pub mod package;
pub mod protocol;
pub mod smtp;
pub mod socks5;

pub use protocol::{Frame, FrameType, FRAME_HEADER_SIZE, MAX_PAYLOAD_SIZE};
pub use config::{ClientConfig, ServerConfig, UserConfig, load_config, load_users, save_users};

/// Protocol version advertised in the SMTP greeting / capabilities.
pub const PROTOCOL_VERSION: u8 = 1;

/// Default read buffer size for the tunnel transport — large to minimize
/// syscalls when streaming bulk data through the multiplexer.
pub const TUNNEL_READ_BUF: usize = 256 * 1024;

/// Read buffer for individual channel sockets (one per tunneled TCP flow).
/// Must be <= `MAX_PAYLOAD_SIZE` (65535) — the wire format's payload length
/// field is `u16`, so a read of exactly 65536 bytes would silently
/// truncate to 0 and desync the decoder. 32 KB is plenty for throughput
/// and matches what the Python implementation uses.
pub const CHANNEL_READ_BUF: usize = 32 * 1024;

/// Maximum number of pending outbound frames per tunnel before backpressure
/// kicks in. Bounded channel prevents a fast producer from OOMing the
/// server when the tunnel itself is slow.
pub const TUNNEL_TX_QUEUE: usize = 4096;

/// How long to wait (seconds) for the SMTP handshake to complete before
/// giving up on a client.
pub const SMTP_HANDSHAKE_TIMEOUT_SECS: u64 = 60;

/// Idle timeout on a channel (destination) socket before we close it.
pub const CHANNEL_IDLE_TIMEOUT_SECS: u64 = 300;

/// Socket buffer sizes applied via SO_RCVBUF / SO_SNDBUF when supported.
pub const SOCKET_BUF_SIZE: usize = 2 * 1024 * 1024;
