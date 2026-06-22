//! SMTP Tunnel Server (Rust port).
//!
//! High-speed multiplexed TCP tunnel server. Listens on a configurable
//! TCP port (default 587), performs an SMTP EHLO/STARTTLS/AUTH handshake
//! to evade DPI, then switches to a binary frame protocol over TLS.
//!
//! Speed design (vs. the Python original):
//!   • Tokio multi-threaded runtime — one worker per CPU core.
//!   • rustls (pure-Rust TLS, ring provider) — supports TLS 1.3, hardware-
//!     accelerated AES-GCM/ChaCha20-Poly1305.
//!   • TCP_NODELAY on every socket; large SO_RCVBUF/SO_SNDBUF.
//!   • Single writer task per tunnel, fed by a bounded mpsc. Frames from
//!     all channels are coalesced into one flush, minimizing syscalls.
//!   • Bounded channel provides backpressure: a slow tunnel can't OOM the
//!     server when many destinations are pushing data.
//!   • 256 KB tunnel read buffer; 64 KB per-channel read buffer.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use clap::{ArgAction, Parser};
use log::{debug, error, info, warn};
use rustls::server::ServerConfig as RustlsServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_rustls::TlsAcceptor;

use smtp_tunnel::{
    config::{load_config, load_users, ServerConfig, UserConfig},
    crypto::verify_auth_token,
    ip_whitelist::IpWhitelist,
    protocol::{Frame, FrameDecoder, FrameType},
    smtp,
    CHANNEL_IDLE_TIMEOUT_SECS, CHANNEL_READ_BUF, SOCKET_BUF_SIZE, SMTP_HANDSHAKE_TIMEOUT_SECS,
    TUNNEL_READ_BUF, TUNNEL_TX_QUEUE,
};

#[derive(Debug, Parser)]
#[command(name = "smtp-tunnel-server", version, about = "SMTP Tunnel server (Rust port)")]
struct Cli {
    /// Path to config.yaml
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,

    /// Path to users.yaml (overrides config)
    #[arg(short, long)]
    users: Option<PathBuf>,

    /// Enable debug logging
    #[arg(short, long, action = ArgAction::SetTrue)]
    debug: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let log_level = if cli.debug { "debug" } else { "info" };
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(log_level))
        .format_timestamp_secs()
        .try_init();

    // Install the ring crypto provider once at startup. rustls 0.23
    // requires this when both `ring` and `aws_lc_rs` features are
    // available, or when no default is set.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;

    rt.block_on(async move { run(cli).await })
}

async fn run(cli: Cli) -> Result<()> {
    let root_cfg = load_config(&cli.config).unwrap_or_default();
    let server_cfg: ServerConfig = root_cfg.server.into();

    let users_file = cli
        .users
        .unwrap_or_else(|| PathBuf::from(&server_cfg.users_file));
    let users = load_users(&users_file).context("loading users file")?;
    if users.is_empty() {
        error!("No users configured in {}", users_file.display());
        error!("Use smtp-tunnel-adduser to add users");
        std::process::exit(1);
    }
    if !std::path::Path::new(&server_cfg.cert_file).exists() {
        error!("Certificate not found: {}", server_cfg.cert_file);
        error!(
            "Run: smtp-tunnel-gen-certs --hostname {} --output-dir <dir>",
            server_cfg.hostname
        );
        std::process::exit(1);
    }

    let tls = build_tls_acceptor(&server_cfg.cert_file, &server_cfg.key_file)
        .context("building TLS acceptor")?;

    let listener = TcpListener::bind((server_cfg.host.as_str(), server_cfg.port))
        .await
        .with_context(|| format!("binding {}:{}", server_cfg.host, server_cfg.port))?;

    let local = listener.local_addr().ok();
    info!(
        "SMTP Tunnel Server (Rust) listening on {} — hostname='{}', users={}",
        local
            .map(|a| a.to_string())
            .unwrap_or_else(|| format!("{}:{}", server_cfg.host, server_cfg.port)),
        server_cfg.hostname,
        users.len(),
    );

    let users = Arc::new(users);
    let hostname = Arc::new(server_cfg.hostname.clone());

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = apply_socket_opts(&stream);
                let users = users.clone();
                let hostname = hostname.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let peer_str = peer.to_string();
                    let ip = peer.ip();
                    if let Err(e) =
                        handle_connection(stream, tls, users, hostname, ip, peer_str.clone()).await
                    {
                        debug!("connection {} ended: {}", peer_str, e);
                    }
                });
            }
            Err(e) => {
                error!("accept() error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

// ─── TLS acceptor ────────────────────────────────────────────────────────────

fn build_tls_acceptor(cert_file: &str, key_file: &str) -> Result<TlsAcceptor> {
    let cert_pem = std::fs::read(cert_file)
        .with_context(|| format!("reading cert file {}", cert_file))?;
    let key_pem =
        std::fs::read(key_file).with_context(|| format!("reading key file {}", key_file))?;

    let cert_chain: Vec<rustls::pki_types::CertificateDer> =
        rustls_pemfile::certs(&mut cert_pem.as_slice())
            .collect::<Result<Vec<_>, _>>()
            .context("parsing certificate PEM")?
            .into_iter()
            .map(|c| rustls::pki_types::CertificateDer::from(c.to_vec()))
            .collect();

    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .context("parsing private key PEM")?
        .ok_or_else(|| anyhow!("no private key found in {}", key_file))?;

    let cfg = RustlsServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .context("building rustls ServerConfig")?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

// ─── socket tuning ───────────────────────────────────────────────────────────

fn apply_socket_opts(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    #[cfg(unix)]
    {
        use socket2::SockRef;
        let s = SockRef::from(stream);
        let _ = s.set_recv_buffer_size(SOCKET_BUF_SIZE);
        let _ = s.set_send_buffer_size(SOCKET_BUF_SIZE);
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            const TCP_QUICKACK: i32 = 12;
            unsafe {
                let on: libc::c_uint = 1;
                let _ = libc::setsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_QUICKACK,
                    &on as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                );
            }
        }
    }
    Ok(())
}

// ─── per-connection state ────────────────────────────────────────────────────

struct ChannelState {
    /// Sender into the destination-writer task. Sending an empty Vec is a
    /// sentinel meaning "close the destination half".
    dst_tx: mpsc::Sender<Vec<u8>>,
}

struct Session {
    username: String,
    channels: HashMap<u16, ChannelState>,
    /// Outbound frame queue — frames from all channels coalesce here.
    tx: mpsc::Sender<Frame>,
    shutdown: Notify,
}

async fn handle_connection(
    stream: TcpStream,
    tls: TlsAcceptor,
    users: Arc<BTreeMap<String, UserConfig>>,
    hostname: Arc<String>,
    client_ip: IpAddr,
    peer_str: String,
) -> Result<()> {
    info!("connection from {}", peer_str);

    // Split the TcpStream so we can do line-based IO during the handshake.
    let (mut plain_read, mut plain_write) = stream.into_split();
    let mut pl_buf = BytesMut::with_capacity(8 * 1024);

    // Phase 1: plaintext SMTP handshake up to STARTTLS.
    if let Err(e) = smtp_handshake_plaintext(&mut plain_read, &mut plain_write, &mut pl_buf, &hostname).await {
        debug!("plaintext handshake failed ({}): {}", peer_str, e);
        return Ok(());
    }

    // Reunite for TLS upgrade.
    let stream = reunite(plain_read, plain_write)?;
    let tls_stream = match tls.accept(stream).await {
        Ok(s) => s,
        Err(e) => {
            warn!("TLS accept failed ({}): {}", peer_str, e);
            return Ok(());
        }
    };
    debug!("TLS established: {}", peer_str);

    let (mut tls_read, mut tls_write) = tokio::io::split(tls_stream);
    let mut tls_buf = BytesMut::with_capacity(8 * 1024);

    // Phase 2: post-TLS handshake — EHLO, AUTH (scan all users), BINARY.
    let user_cfg = match smtp_handshake_post_tls(
        &mut tls_read,
        &mut tls_write,
        &mut tls_buf,
        &hostname,
        &users,
        &client_ip,
        &peer_str,
    )
    .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            warn!("post-TLS handshake failed: {}", peer_str);
            return Ok(());
        }
        Err(e) => {
            warn!("post-TLS handshake error ({}): {}", peer_str, e);
            return Ok(());
        }
    };

    info!(
        "[{}] authenticated, binary mode active: {}",
        user_cfg.username, peer_str
    );

    // Phase 3: binary streaming.
    let (tx, rx) = mpsc::channel::<Frame>(TUNNEL_TX_QUEUE);
    let session = Arc::new(Mutex::new(Session {
        username: user_cfg.username.clone(),
        channels: HashMap::new(),
        tx,
        shutdown: Notify::new(),
    }));

    let writer_handle = tokio::spawn(tunnel_writer_task(rx, tls_write));
    tunnel_reader_task(tls_read, session.clone()).await;

    // Tear down: close all per-channel destination writers and let the
    // tunnel writer flush + shut down.
    {
        let mut s = session.lock().await;
        s.shutdown.notify_waiters();
        for (_, ch) in s.channels.drain() {
            let _ = ch.dst_tx.send(Vec::new()).await;
        }
    }
    let _ = writer_handle.await;
    info!("[{}] session ended: {}", user_cfg.username, peer_str);
    Ok(())
}

fn reunite(read: OwnedReadHalf, write: OwnedWriteHalf) -> Result<TcpStream> {
    read.reunite(write)
        .map_err(|e| anyhow!("failed to reunite TCP halves: {:?}", e))
}

// ─── SMTP handshake (plaintext) ──────────────────────────────────────────────

async fn smtp_handshake_plaintext<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut BytesMut,
    hostname: &str,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::time::timeout;
    let hto = Duration::from_secs(SMTP_HANDSHAKE_TIMEOUT_SECS);

    // 220 greeting
    timeout(
        hto,
        smtp::write_smtp_line(writer, &format!("220 {} ESMTP Postfix (Ubuntu)", hostname)),
    )
    .await
    .context("220 write timeout")??;

    // EHLO
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("EHLO read timeout")??
        .ok_or_else(|| anyhow!("client closed before EHLO"))?;
    let up = line.to_uppercase();
    if !up.starts_with("EHLO") && !up.starts_with("HELO") {
        return Err(anyhow!("expected EHLO/HELO, got: {}", line));
    }

    // Capabilities
    smtp::write_smtp_line(writer, &format!("250-{}", hostname)).await?;
    smtp::write_smtp_line(writer, "250-STARTTLS").await?;
    smtp::write_smtp_line(writer, "250-AUTH PLAIN LOGIN").await?;
    smtp::write_smtp_line(writer, "250 8BITMIME").await?;

    // STARTTLS
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("STARTTLS read timeout")??
        .ok_or_else(|| anyhow!("client closed before STARTTLS"))?;
    if line.to_uppercase() != "STARTTLS" {
        return Err(anyhow!("expected STARTTLS, got: {}", line));
    }
    smtp::write_smtp_line(writer, "220 2.0.0 Ready to start TLS").await?;
    Ok(())
}

// ─── SMTP handshake (post-TLS) ───────────────────────────────────────────────

async fn smtp_handshake_post_tls<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut BytesMut,
    hostname: &str,
    users: &BTreeMap<String, UserConfig>,
    client_ip: &IpAddr,
    peer_str: &str,
) -> Result<Option<UserConfig>>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::time::timeout;
    let hto = Duration::from_secs(SMTP_HANDSHAKE_TIMEOUT_SECS);

    // EHLO again
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("post-TLS EHLO read timeout")??
        .ok_or_else(|| anyhow!("client closed before second EHLO"))?;
    let up = line.to_uppercase();
    if !up.starts_with("EHLO") && !up.starts_with("HELO") {
        return Ok(None);
    }

    smtp::write_smtp_line(writer, &format!("250-{}", hostname)).await?;
    smtp::write_smtp_line(writer, "250-AUTH PLAIN LOGIN").await?;
    smtp::write_smtp_line(writer, "250 8BITMIME").await?;

    // AUTH PLAIN <token>
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("AUTH read timeout")??
        .ok_or_else(|| anyhow!("client closed before AUTH"))?;
    let up = line.to_uppercase();
    if !up.starts_with("AUTH ") {
        return Ok(None);
    }
    let token = line
        .splitn(3, ' ')
        .nth(2)
        .ok_or_else(|| anyhow!("malformed AUTH line"))?
        .trim();

    // Scan all users — token's first field carries the username.
    let mut matched: Option<UserConfig> = None;
    for (_name, u) in users.iter() {
        if let Ok(token_user) = verify_auth_token(token, &u.secret) {
            if token_user == u.username {
                matched = Some(u.clone());
                break;
            }
        }
    }

    let user_cfg = match matched {
        Some(u) => u,
        None => {
            warn!("Authentication failed from {}", peer_str);
            let _ = smtp::write_smtp_line(writer, "535 5.7.8 Authentication failed").await;
            return Ok(None);
        }
    };

    // Per-user IP whitelist.
    if !user_cfg.whitelist.is_empty() {
        let wl = IpWhitelist::new(user_cfg.whitelist.clone());
        if !wl.is_allowed(client_ip) {
            warn!(
                "User {} not allowed from IP {}",
                user_cfg.username, client_ip
            );
            let _ = smtp::write_smtp_line(writer, "535 5.7.8 Authentication failed").await;
            return Ok(None);
        }
    }

    smtp::write_smtp_line(writer, "235 2.7.0 Authentication successful").await?;

    // Wait for "BINARY"
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("BINARY read timeout")??
        .ok_or_else(|| anyhow!("client closed before BINARY"))?;
    if line != "BINARY" {
        return Ok(None);
    }
    smtp::write_smtp_line(writer, "299 Binary mode activated").await?;
    Ok(Some(user_cfg))
}

// ─── Tunnel reader task ──────────────────────────────────────────────────────

async fn tunnel_reader_task<R>(mut reader: R, session: Arc<Mutex<Session>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut decoder = FrameDecoder::new();
    let mut read_buf = vec![0u8; TUNNEL_READ_BUF];

    loop {
        let n = match reader.read(&mut read_buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                debug!("tunnel read error: {}", e);
                break;
            }
        };
        decoder.buffer_mut().extend_from_slice(&read_buf[..n]);

        loop {
            match decoder.next() {
                Ok(Some(frame)) => {
                    if let Err(e) = dispatch_frame(&session, frame).await {
                        debug!("dispatch error: {}", e);
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    warn!("frame decode error: {}", e);
                    // Drop buffered bytes to resync (best-effort recovery).
                    decoder.buffer_mut().clear();
                    break;
                }
            }
        }
    }
}

async fn dispatch_frame(session: &Arc<Mutex<Session>>, frame: Frame) -> Result<()> {
    match frame.frame_type {
        FrameType::Connect => handle_connect(session, frame.channel_id, &frame.payload).await?,
        FrameType::Data => handle_data(session, frame.channel_id, frame.payload).await?,
        FrameType::Close => handle_close(session, frame.channel_id).await,
        FrameType::ConnectOk | FrameType::ConnectFail => {}
    }
    Ok(())
}

async fn handle_connect(
    session: &Arc<Mutex<Session>>,
    channel_id: u16,
    payload: &[u8],
) -> Result<()> {
    let (host, port) = match Frame::parse_connect_payload(payload) {
        Ok(v) => v,
        Err(e) => {
            warn!("bad CONNECT payload: {}", e);
            let _ = send_frame(session, Frame::connect_fail(channel_id, b"bad payload".to_vec())).await;
            return Ok(());
        }
    };

    let username = { session.lock().await.username.clone() };
    info!("[{}] CONNECT ch={} -> {}:{}", username, channel_id, host, port);

    let connect = tokio::net::TcpStream::connect((host.as_str(), port)).await;
    match connect {
        Ok(dst) => {
            let _ = apply_socket_opts(&dst);
            let (mut dst_read, mut dst_write) = dst.into_split();

            // Per-channel write queue (tunnel → destination).
            let (dst_tx, mut dst_rx) = mpsc::channel::<Vec<u8>>(TUNNEL_TX_QUEUE);

            // destination-writer task
            tokio::spawn(async move {
                while let Some(data) = dst_rx.recv().await {
                    if data.is_empty() {
                        break;
                    }
                    if dst_write.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = dst_write.flush().await;
                }
                let _ = dst_write.shutdown().await;
            });

            // destination-reader task: pushes DATA frames back through tunnel
            let session2 = session.clone();
            let host_str = host.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; CHANNEL_READ_BUF];
                let idle = Duration::from_secs(CHANNEL_IDLE_TIMEOUT_SECS);
                loop {
                    let read_result = match tokio::time::timeout(idle, dst_read.read(&mut buf)).await {
                        Ok(r) => r,
                        Err(_) => {
                            debug!("channel {} idle timeout", channel_id);
                            break;
                        }
                    };
                    match read_result {
                        Ok(0) => break,
                        Ok(n) => {
                            let frame = Frame::data(channel_id, buf[..n].to_vec());
                            if send_frame(&session2, frame).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = send_frame(&session2, Frame::close(channel_id)).await;
                let mut s = session2.lock().await;
                if let Some(ch) = s.channels.remove(&channel_id) {
                    let _ = ch.dst_tx.send(Vec::new()).await;
                }
                debug!("channel {} -> {} closed", channel_id, host_str);
            });

            // Register channel.
            {
                let mut s = session.lock().await;
                s.channels.insert(channel_id, ChannelState { dst_tx });
            }

            let _ = send_frame(session, Frame::connect_ok(channel_id)).await;
            info!("[{}] CONNECTED ch={}", username, channel_id);
        }
        Err(e) => {
            warn!("connect failed ch={}: {}", channel_id, e);
            let reason = format!("{}", e);
            let _ = send_frame(session, Frame::connect_fail(channel_id, reason.into_bytes())).await;
        }
    }
    Ok(())
}

async fn handle_data(session: &Arc<Mutex<Session>>, channel_id: u16, payload: Vec<u8>) -> Result<()> {
    let dst_tx = {
        let s = session.lock().await;
        s.channels.get(&channel_id).map(|c| c.dst_tx.clone())
    };
    if let Some(tx) = dst_tx {
        if tx.send(payload).await.is_err() {
            handle_close(session, channel_id).await;
        }
    } else {
        debug!("DATA for unknown channel {}", channel_id);
    }
    Ok(())
}

async fn handle_close(session: &Arc<Mutex<Session>>, channel_id: u16) {
    let ch = {
        let mut s = session.lock().await;
        s.channels.remove(&channel_id)
    };
    if let Some(ch) = ch {
        let _ = ch.dst_tx.send(Vec::new()).await;
    }
}

/// Send a frame through the tunnel's outbound queue. Uses `send().await`
/// for proper backpressure: if the tunnel writer is slower than the
/// producers (e.g. many concurrent downloads), the producer will block
/// here instead of dropping data — preserving integrity and letting TCP
/// flow control propagate back to the origin.
async fn send_frame(session: &Arc<Mutex<Session>>, frame: Frame) -> Result<()> {
    let tx = { session.lock().await.tx.clone() };
    match tx.send(frame).await {
        Ok(()) => Ok(()),
        Err(mpsc::error::SendError(_)) => Err(anyhow!("tunnel closed")),
    }
}

// ─── Tunnel writer task ──────────────────────────────────────────────────────

async fn tunnel_writer_task<W>(mut rx: mpsc::Receiver<Frame>, mut writer: W)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut out_buf = BytesMut::with_capacity(64 * 1024);

    loop {
        match rx.recv().await {
            Some(f) => f.encode_into(&mut out_buf),
            None => break,
        }
        // Non-blocking drain — coalesce as many frames as possible.
        while let Ok(f) = rx.try_recv() {
            f.encode_into(&mut out_buf);
        }
        if writer.write_all(&out_buf).await.is_err() {
            break;
        }
        let _ = writer.flush().await;
        out_buf.clear();
    }
    let _ = writer.shutdown().await;
}
