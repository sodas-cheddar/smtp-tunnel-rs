//! SMTP Tunnel Client (Rust port).
//!
//! Connects to the tunnel server over TCP, performs the SMTP +
//! STARTTLS + AUTH handshake, then switches to binary mode. Exposes a
//! local SOCKS5 proxy that browser / application traffic is routed through.
//!
//! Speed design (vs. the Python original):
//!   • Tokio multi-threaded runtime.
//!   • rustls with `ring` provider — TLS 1.3 with AES-GCM hardware accel.
//!   • TCP_NODELAY on the tunnel and on every SOCKS5 connection; large
//!     SO_RCVBUF / SO_SNDBUF.
//!   • Single writer task per tunnel (frames coalesced through a bounded
//!     mpsc — one flush per wakeup instead of one flush per frame).
//!   • 256 KB tunnel read buffer; 64 KB per-channel read buffer.
//!   • Auto-reconnect with exponential backoff (capped at 30 s).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use bytes::BytesMut;
use clap::{ArgAction, Parser};
use log::{debug, error, info, warn};
use rustls::client::ClientConfig as RustlsClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify, oneshot};
use tokio_rustls::TlsConnector;

use smtp_tunnel::{
    config::{load_config, ClientConfig},
    crypto::{generate_auth_token, now_unix},
    protocol::{Frame, FrameDecoder, FrameType},
    smtp, socks5,
    CHANNEL_IDLE_TIMEOUT_SECS, CHANNEL_READ_BUF, SOCKET_BUF_SIZE, SMTP_HANDSHAKE_TIMEOUT_SECS,
    TUNNEL_READ_BUF, TUNNEL_TX_QUEUE,
};

#[derive(Debug, Parser)]
#[command(name = "smtp-tunnel-client", version, about = "SMTP Tunnel client (Rust port)")]
struct Cli {
    /// Path to config.yaml
    #[arg(short, long, default_value = "config.yaml")]
    config: PathBuf,
    /// Override server domain
    #[arg(long)]
    server: Option<String>,
    /// Override server port
    #[arg(long)]
    server_port: Option<u16>,
    /// Override local SOCKS5 port
    #[arg(short, long)]
    socks_port: Option<u16>,
    /// Username
    #[arg(short, long)]
    username: Option<String>,
    /// Secret
    #[arg(short, long)]
    secret: Option<String>,
    /// CA certificate path
    #[arg(long)]
    ca_cert: Option<String>,
    /// Debug logging
    #[arg(short, long, action = ArgAction::SetTrue)]
    debug: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let log_level = if cli.debug { "debug" } else { "info" };
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(log_level))
        .format_timestamp_secs()
        .try_init();

    // Install the ring crypto provider once at startup.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building tokio runtime")?;

    rt.block_on(async move { run(cli).await })
}

async fn run(cli: Cli) -> Result<()> {
    let root_cfg = load_config(&cli.config).unwrap_or_default();
    let mut client_cfg: ClientConfig = root_cfg.client.into();
    if let Some(s) = cli.server {
        client_cfg.server_host = s;
    }
    if let Some(p) = cli.server_port {
        client_cfg.server_port = p;
    }
    if let Some(p) = cli.socks_port {
        client_cfg.socks_port = p;
    }
    if let Some(u) = cli.username {
        client_cfg.username = u;
    }
    if let Some(s) = cli.secret {
        client_cfg.secret = s;
    }
    if let Some(c) = cli.ca_cert {
        client_cfg.ca_cert = Some(c);
    }

    if client_cfg.username.is_empty() {
        error!("No username configured");
        std::process::exit(1);
    }
    if client_cfg.secret.is_empty() {
        error!("No secret configured");
        std::process::exit(1);
    }

    let client_cfg = Arc::new(client_cfg);

    // Reconnect loop.
    let mut backoff = 2u64;
    let max_backoff = 30u64;
    loop {
        match run_session(&client_cfg).await {
            Ok(()) => {
                info!("Connection closed normally; reconnecting immediately.");
                backoff = 2;
            }
            Err(e) => {
                warn!("Session ended ({}); retrying in {}s...", e, backoff);
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

// ─── one full session lifecycle ──────────────────────────────────────────────

async fn run_session(cfg: &Arc<ClientConfig>) -> Result<()> {
    info!(
        "Connecting to {}:{}",
        cfg.server_host, cfg.server_port
    );

    let stream = tokio::time::timeout(
        Duration::from_secs(30),
        TcpStream::connect((cfg.server_host.as_str(), cfg.server_port)),
    )
    .await
    .context("TCP connect timeout")??;
    apply_socket_opts(&stream)?;

    let (mut plain_read, mut plain_write) = stream.into_split();
    let mut pl_buf = BytesMut::with_capacity(8 * 1024);

    // SMTP handshake (plaintext portion).
    smtp_handshake_plaintext(&mut plain_read, &mut plain_write, &mut pl_buf).await?;

    // TLS upgrade.
    let stream = reunite(plain_read, plain_write)?;
    let tls = build_tls_connector(&cfg.ca_cert)?;
    let server_name = ServerName::try_from(cfg.server_host.clone())
        .map_err(|e| anyhow!("invalid server hostname '{}': {}", cfg.server_host, e))?;
    let tls_stream = tokio::time::timeout(
        Duration::from_secs(30),
        tls.connect(server_name, stream),
    )
    .await
    .context("TLS connect timeout")??;
    debug!("TLS established");

    let (mut tls_read, mut tls_write) = tokio::io::split(tls_stream);
    let mut tls_buf = BytesMut::with_capacity(8 * 1024);

    // SMTP handshake (post-TLS portion: EHLO, AUTH, BINARY).
    smtp_handshake_post_tls(
        &mut tls_read,
        &mut tls_write,
        &mut tls_buf,
        &cfg.username,
        &cfg.secret,
    )
    .await?;
    info!("Connected - binary mode active");

    // Build the tunnel state.
    let (tx, rx) = mpsc::channel::<Frame>(TUNNEL_TX_QUEUE);
    let tunnel = Arc::new(TunnelState {
        tx,
        channels: Mutex::new(std::collections::HashMap::new()),
        next_channel_id: Default::default(),
        alive: Notify::new(),
    });

    // Writer task: coalesced frame flusher.
    let writer_handle = tokio::spawn(tunnel_writer_task(rx, tls_write));

    // Reader task: decodes frames, dispatches to per-channel buffers.
    let reader_t = tokio::spawn(tunnel_reader_task(tls_read, tunnel.clone()));

    // SOCKS5 listener.
    let socks_listener = TcpListener::bind((cfg.socks_host.as_str(), cfg.socks_port))
        .await
        .with_context(|| format!("binding SOCKS5 {}:{}", cfg.socks_host, cfg.socks_port))?;
    info!(
        "SOCKS5 proxy on {}",
        socks_listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| format!("{}:{}", cfg.socks_host, cfg.socks_port))
    );

    let tunnel_for_socks = tunnel.clone();
    let socks_accept = tokio::spawn(async move {
        loop {
            match socks_listener.accept().await {
                Ok((stream, peer)) => {
                    let _ = apply_socket_opts(&stream);
                    let t = tunnel_for_socks.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_socks_client(stream, t).await {
                            debug!("socks client {}: {}", peer, e);
                        }
                    });
                }
                Err(e) => {
                    warn!("socks accept error: {}", e);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    // Wait for the reader task to finish — that means the tunnel died.
    let _ = reader_t.await;
    let _ = socks_accept.abort();
    drop(tunnel.tx.send(Frame::close(0))); // best-effort flush signal
    let _ = writer_handle.await;
    Err(anyhow!("tunnel disconnected"))
}

// ─── TLS connector ───────────────────────────────────────────────────────────

fn build_tls_connector(ca_cert: &Option<String>) -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    let mut ca_loaded = false;
    if let Some(path) = ca_cert {
        if std::path::Path::new(path).exists() {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading CA cert {}", path))?;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                if let Ok(c) = cert {
                    let _ = roots.add(rustls::pki_types::CertificateDer::from(c.to_vec()));
                    ca_loaded = true;
                }
            }
        } else {
            warn!("CA cert file not found: {} — using webpki roots", path);
        }
    }
    if !ca_loaded {
        // Fall back to Mozilla's webpki roots (system trust store equivalent).
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let cfg = RustlsClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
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

fn reunite(read: OwnedReadHalf, write: OwnedWriteHalf) -> Result<TcpStream> {
    read.reunite(write)
        .map_err(|e| anyhow!("failed to reunite TCP halves: {:?}", e))
}

// ─── tunnel shared state ─────────────────────────────────────────────────────

struct ChannelState {
    /// Sender for data flowing tunnel → SOCKS client (i.e. the response
    /// bytes coming back from the remote destination).
    socks_tx: mpsc::Sender<Vec<u8>>,
    /// Used to signal CONNECT success/failure to the SOCKS handler.
    connect_reply: Option<oneshot::Sender<bool>>,
}

struct TunnelState {
    tx: mpsc::Sender<Frame>,
    channels: Mutex<std::collections::HashMap<u16, ChannelState>>,
    next_channel_id: Mutex<u16>,
    alive: Notify,
}

// ─── SMTP handshake (plaintext) ──────────────────────────────────────────────

async fn smtp_handshake_plaintext<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut BytesMut,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::time::timeout;
    let hto = Duration::from_secs(SMTP_HANDSHAKE_TIMEOUT_SECS);

    // 220 greeting
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("greeting read timeout")??
        .ok_or_else(|| anyhow!("server closed before greeting"))?;
    if !line.starts_with("220") {
        return Err(anyhow!("expected 220 greeting, got: {}", line));
    }

    // EHLO
    smtp::write_smtp_line(writer, "EHLO tunnel-client.local").await?;
    // Multi-line reply (250-..., 250 ...)
    let reply = timeout(hto, smtp::read_smtp_reply(reader, buf))
        .await
        .context("EHLO read timeout")??
        .ok_or_else(|| anyhow!("server closed after EHLO"))?;
    if !reply.starts_with("250") {
        return Err(anyhow!("expected 250 after EHLO, got: {}", reply));
    }

    // STARTTLS
    smtp::write_smtp_line(writer, "STARTTLS").await?;
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("STARTTLS reply timeout")??
        .ok_or_else(|| anyhow!("server closed after STARTTLS"))?;
    if !line.starts_with("220") {
        return Err(anyhow!("expected 220 after STARTTLS, got: {}", line));
    }
    Ok(())
}

// ─── SMTP handshake (post-TLS) ───────────────────────────────────────────────

async fn smtp_handshake_post_tls<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut BytesMut,
    username: &str,
    secret: &str,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::time::timeout;
    let hto = Duration::from_secs(SMTP_HANDSHAKE_TIMEOUT_SECS);

    smtp::write_smtp_line(writer, "EHLO tunnel-client.local").await?;
    let reply = timeout(hto, smtp::read_smtp_reply(reader, buf))
        .await
        .context("post-TLS EHLO read timeout")??
        .ok_or_else(|| anyhow!("server closed after second EHLO"))?;
    if !reply.starts_with("250") {
        return Err(anyhow!("expected 250 after post-TLS EHLO, got: {}", reply));
    }

    let ts = now_unix();
    let token = generate_auth_token(secret, username, ts);
    smtp::write_smtp_line(writer, &format!("AUTH PLAIN {}", token)).await?;
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("AUTH reply timeout")??
        .ok_or_else(|| anyhow!("server closed after AUTH"))?;
    if !line.starts_with("235") {
        return Err(anyhow!("auth failed: {}", line));
    }

    // BINARY switch
    smtp::write_smtp_line(writer, "BINARY").await?;
    let line = timeout(hto, smtp::read_smtp_line(reader, buf))
        .await
        .context("BINARY reply timeout")??
        .ok_or_else(|| anyhow!("server closed after BINARY"))?;
    if !line.starts_with("299") {
        return Err(anyhow!("binary mode failed: {}", line));
    }
    Ok(())
}

// ─── tunnel reader task ──────────────────────────────────────────────────────

async fn tunnel_reader_task<R>(mut reader: R, tunnel: Arc<TunnelState>)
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
                    if let Err(e) = dispatch_frame(&tunnel, frame).await {
                        debug!("dispatch error: {}", e);
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    warn!("frame decode error: {}", e);
                    decoder.buffer_mut().clear();
                    break;
                }
            }
        }
    }
    tunnel.alive.notify_waiters();
}

async fn dispatch_frame(tunnel: &Arc<TunnelState>, frame: Frame) -> Result<()> {
    match frame.frame_type {
        FrameType::ConnectOk => {
            let reply = {
                let mut ch = tunnel.channels.lock().await;
                ch.get_mut(&frame.channel_id).and_then(|c| c.connect_reply.take())
            };
            if let Some(tx) = reply {
                let _ = tx.send(true);
            }
        }
        FrameType::ConnectFail => {
            let reply = {
                let mut ch = tunnel.channels.lock().await;
                ch.get_mut(&frame.channel_id).and_then(|c| c.connect_reply.take())
            };
            if let Some(tx) = reply {
                let _ = tx.send(false);
            }
            // Remove channel.
            let mut ch = tunnel.channels.lock().await;
            ch.remove(&frame.channel_id);
        }
        FrameType::Data => {
            let socks_tx = {
                let ch = tunnel.channels.lock().await;
                ch.get(&frame.channel_id).map(|c| c.socks_tx.clone())
            };
            if let Some(tx) = socks_tx {
                if tx.send(frame.payload).await.is_err() {
                    let mut ch = tunnel.channels.lock().await;
                    ch.remove(&frame.channel_id);
                }
            }
        }
        FrameType::Close => {
            let removed = {
                let mut ch = tunnel.channels.lock().await;
                ch.remove(&frame.channel_id)
            };
            // Dropping socks_tx signals the SOCKS writer task to shut down.
            let _ = removed;
        }
        FrameType::Connect => {
            // Client never receives CONNECT from server.
        }
    }
    Ok(())
}

// ─── tunnel writer task ──────────────────────────────────────────────────────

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

// ─── SOCKS5 client handler ───────────────────────────────────────────────────

async fn handle_socks_client(stream: TcpStream, tunnel: Arc<TunnelState>) -> Result<()> {
    let (mut socks_read, mut socks_write) = stream.into_split();

    // SOCKS5 handshake.
    let target = match socks5::handle_socks5_handshake(&mut socks_read, &mut socks_write).await? {
        socks5::SocksRequest::Connect { host, port } => (host, port),
        socks5::SocksRequest::Unsupported => {
            return Ok(());
        }
    };

    let (host, port) = target;
    info!("CONNECT {}:{}", host, port);

    // Allocate a channel ID.
    let channel_id = {
        let mut g = tunnel.next_channel_id.lock().await;
        let id = *g;
        *g = g.wrapping_add(1);
        if *g == 0 {
            *g = 1;
        }
        id
    };

    // Set up per-channel state: a queue for data flowing back to the SOCKS
    // client, and a oneshot to wait for CONNECT_OK / CONNECT_FAIL.
    let (socks_tx, mut socks_rx) = mpsc::channel::<Vec<u8>>(TUNNEL_TX_QUEUE);
    let (reply_tx, reply_rx) = oneshot::channel::<bool>();

    {
        let mut ch = tunnel.channels.lock().await;
        ch.insert(
            channel_id,
            ChannelState {
                socks_tx,
                connect_reply: Some(reply_tx),
            },
        );
    }

    // Send CONNECT frame.
    if tunnel
        .tx
        .send(Frame::connect(channel_id, &host, port))
        .await
        .is_err()
    {
        let mut ch = tunnel.channels.lock().await;
        ch.remove(&channel_id);
        anyhow::bail!("tunnel closed during CONNECT");
    }

    // Wait for reply.
    let success = match tokio::time::timeout(Duration::from_secs(30), reply_rx).await {
        Ok(Ok(true)) => true,
        _ => false,
    };

    if !success {
        socks5::send_failure(&mut socks_write).await?;
        let mut ch = tunnel.channels.lock().await;
        ch.remove(&channel_id);
        let _ = tunnel.tx.send(Frame::close(channel_id)).await;
        return Ok(());
    }

    socks5::send_success(&mut socks_write).await?;

    // Spawn a writer task that drains socks_rx → socks_write.
    let writer_task = tokio::spawn(async move {
        while let Some(data) = socks_rx.recv().await {
            if socks_write.write_all(&data).await.is_err() {
                break;
            }
            let _ = socks_write.flush().await;
        }
        let _ = socks_write.shutdown().await;
    });

    // Read from SOCKS client and push DATA frames into the tunnel.
    let mut buf = vec![0u8; CHANNEL_READ_BUF];
    let idle = Duration::from_secs(CHANNEL_IDLE_TIMEOUT_SECS);
    loop {
        let r = tokio::time::timeout(idle, socks_read.read(&mut buf)).await;
        match r {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if tunnel
                    .tx
                    .send(Frame::data(channel_id, buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(Err(_)) => break,
            Err(_) => {
                debug!("socks idle timeout ch={}", channel_id);
                break;
            }
        }
    }

    // Close the channel from our side.
    let _ = tunnel.tx.send(Frame::close(channel_id)).await;
    {
        let mut ch = tunnel.channels.lock().await;
        ch.remove(&channel_id);
    }
    let _ = writer_task.await;
    Ok(())
}
