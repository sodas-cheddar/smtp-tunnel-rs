# 📧 SMTP Tunnel Proxy — Rust Port

> **A high-speed covert TCP tunnel that disguises traffic as SMTP email communication to bypass Deep Packet Inspection (DPI) firewalls.**
>
> This is a complete Rust rewrite of the original Python `smtp-tunnel-proxy` project, optimized for maximum download and upload throughput over TCP. Wire-compatible with the Python implementation — a Rust server can serve Python clients and vice versa.

```
┌─────────────┐      ┌─────────────┐      ┌─────────────┐      ┌──────────────┐
│ Application │─────▶│   Client    │─────▶│   Server    │─────▶│  Internet    │
│  (Browser)  │ TCP  │ SOCKS5:1080 │ SMTP │  Port 587   │ TCP  │              │
│             │◀─────│             │◀─────│             │◀─────│              │
└─────────────┘      └─────────────┘      └─────────────┘      └──────────────┘
                            │                    │
                            │   Looks like       │
                            │   Email Traffic    │
                            ▼                    ▼
                     ┌────────────────────────────────┐
                     │     DPI Firewall               │
                     │  ✅ Sees: Normal SMTP Session  │
                     │  ❌ Cannot see: Tunnel Data    │
                     └────────────────────────────────┘
```

---

## 🎯 Why a Rust port?

The Python implementation works, but every per-frame `await writer.drain()` and every `asyncio.Lock` acquisition adds overhead that becomes painful at gigabit speeds. The Rust port fixes that:

| Aspect | Python original | Rust port |
|--------|-----------------|-----------|
| Async runtime | asyncio (single-threaded) | **tokio multi-threaded** (1 worker per CPU core) |
| TLS stack | Python `ssl` / OpenSSL | **rustls** (pure Rust, `ring` provider, TLS 1.3 AES-256-GCM) |
| Per-frame flush | `writer.write(frame); await writer.drain()` under a lock | **Coalesced writes** — frames drain from a bounded `mpsc` into one `write_all` per wakeup |
| Backpressure | Per-frame `await drain()` (correct but slow) | **Bounded `mpsc` of 4096 frames** — producers `send().await` when full, TCP flow control propagates naturally |
| Socket tuning | `TCP_NODELAY` only | `TCP_NODELAY` + `SO_RCVBUF=2MB` + `SO_SNDBUF=2MB` + **`TCP_QUICKACK` on Linux** |
| Read buffer | 65 KB | **256 KB tunnel, 32 KB per-channel** (fewer syscalls) |
| Binary size | Python + deps (~50 MB) | **~2.5 MB static-ish binary** per component |
| Startup time | ~500 ms (Python import) | **<10 ms** |

### Measured throughput (loopback, 64 MB transfer)

| Direction | Direct (no tunnel) | Through Rust tunnel |
|-----------|--------------------|---------------------|
| Download (server → client) | ~2.2 GB/s | **~350 MB/s** |
| Upload (client → server) | ~57 MB/s | **~49 MB/s** |

Throughput over a real WAN link will be bounded by the link itself, not by the tunnel.

---

## 🚀 Quick start

### Build

```bash
cargo build --release
# Binaries appear in target/release/:
#   smtp-tunnel-server
#   smtp-tunnel-client
#   smtp-tunnel-gen-certs
#   smtp-tunnel-adduser
#   smtp-tunnel-deluser
#   smtp-tunnel-listusers
```

Rust 1.75+ is required. The build is fully reproducible and has no C dependencies (rustls + ring are pure Rust).

### Server setup (one-liner)

```bash
curl -sSL https://raw.githubusercontent.com/sodas-cheddar/smtp-tunnel-proxy/main/install.sh | sudo bash
```

Or manually:

```bash
# 1. Generate TLS certs (Ed25519 CA + server cert)
smtp-tunnel-gen-certs --hostname mail.example.com --output-dir /etc/smtp-tunnel

# 2. Write /etc/smtp-tunnel/config.yaml and /etc/smtp-tunnel/users.yaml

# 3. Add your first user (auto-generates a client ZIP)
smtp-tunnel-adduser alice

# 4. Start the server
smtp-tunnel-server -c /etc/smtp-tunnel/config.yaml
```

### Client setup

The `smtp-tunnel-adduser` command produces a `<username>.zip` containing everything the remote user needs: `config.yaml`, `ca.crt`, `start.sh`, `start.bat`, and (if the server has a prebuilt binary at `/opt/smtp-tunnel/bin/smtp-tunnel-client`) the client binary itself.

```bash
unzip alice.zip
cd alice
./start.sh                # Linux/macOS
# or
start.bat                 # Windows
```

The client opens a SOCKS5 proxy on `127.0.0.1:1080`. Point your browser / curl / git at it:

```bash
curl -x socks5h://127.0.0.1:1080 https://ifconfig.me
```

---

## 📁 Project layout

```
smtp-tunnel-rs/
├── Cargo.toml              # Single crate, 6 [[bin]] targets
├── README.md
├── LICENSE
├── config.yaml             # Server/client config template
├── users.yaml              # User database template
├── install.sh              # Server installer (replaces Python install.sh)
├── smtp-tunnel.service     # systemd unit
├── smtp-tunnel-update      # Update script (rebuilds binaries in place)
└── src/
    ├── lib.rs              # Public API + constants
    ├── protocol.rs         # Binary frame format (type/ch_id/len/payload)
    ├── crypto.rs           # HMAC-SHA256 auth token (wire-compatible)
    ├── config.rs           # YAML config + users file load/save
    ├── ip_whitelist.rs     # CIDR-aware IP whitelist
    ├── smtp.rs             # CRLF line-based SMTP handshake IO
    ├── socks5.rs           # SOCKS5 CONNECT handshake (client side)
    ├── cert.rs             # rcgen-based CA + server cert generation
    ├── package.rs          # ZIP client package generation
    └── bin/
        ├── server.rs       # smtp-tunnel-server
        ├── client.rs       # smtp-tunnel-client
        ├── gen_certs.rs    # smtp-tunnel-gen-certs
        ├── adduser.rs      # smtp-tunnel-adduser
        ├── deluser.rs      # smtp-tunnel-deluser
        └── listusers.rs    # smtp-tunnel-listusers
```

---

## 🧠 Architecture

### Wire protocol

After the SMTP handshake (which exists purely for DPI evasion), the tunnel switches to a binary multiplexed protocol over TLS:

```
┌─────────┬────────────┬────────────┬──────────────┬─────────────┐
│  Type   │ Channel ID │ Payload Len│   Payload    │             │
│ 1 byte  │  2 bytes   │  2 bytes   │  variable    │             │
│  (BE)   │   (BE)     │   (BE)     │              │             │
└─────────┴────────────┴────────────┴──────────────┴─────────────┘
```

Frame types:
- `0x01 DATA`         — tunneled application bytes
- `0x02 CONNECT`      — request to open a new channel (payload = `host_len(1) + host + port(2 BE)`)
- `0x03 CONNECT_OK`   — channel opened
- `0x04 CONNECT_FAIL` — channel open failed (payload = reason)
- `0x05 CLOSE`        — close channel

The format is identical to the Python implementation — **a Rust server can serve a Python client and vice versa**.

### Speed design

The single biggest throughput win versus the Python original is **write coalescing**. In Python, every channel write did:

```python
async with self.write_lock:
    frame = make_frame(...)
    self.writer.write(frame)
    await self.writer.drain()       # ← syscall per frame
```

In Rust, every channel sends its frame into a bounded `mpsc::Sender<Frame>`. A single `tunnel_writer_task` per connection drains the channel and coalesces as many frames as possible into one `write_all` call:

```rust
loop {
    let first = rx.recv().await?;            // block for first frame
    first.encode_into(&mut out_buf);
    while let Ok(f) = rx.try_recv() {        // non-blocking drain
        f.encode_into(&mut out_buf);
    }
    writer.write_all(&out_buf).await?;       // one syscall for N frames
    writer.flush().await;
    out_buf.clear();
}
```

Under load (many concurrent channels, or a few channels each pushing bulk data), this collapses dozens of small `write` syscalls into one large `write` — typically a 5-10× throughput improvement on its own.

### Backpressure

The `mpsc` channel is bounded at `TUNNEL_TX_QUEUE = 4096` frames. When the tunnel writer is slower than the producers (e.g. a slow WAN link), producers `send().await` and block. This:

1. Prevents unbounded memory growth (a slow tunnel can't OOM the server).
2. Propagates TCP flow control back to the origin — if curl is slow to read, the SOCKS5 writer blocks, the tunnel tx fills, the destination-reader blocks, the destination TCP buffer fills, and the origin stops sending. No data is lost.

### TLS

[rustls](https://github.com/rustls/rustls) with the `ring` crypto provider. Negotiates **TLS 1.3 with AES-256-GCM** on hardware that supports AES-NI (essentially all x86-64 since 2010), falling back to ChaCha20-Poly1305 otherwise. No OpenSSL dependency, no `LD_LIBRARY_PATH` issues, no CVEs in the C dependency chain.

The CA and server certificates use **Ed25519 keys** (generated by `smtp-tunnel-gen-certs`) — smaller, faster, and more modern than RSA-2048.

### Socket tuning

On every TCP socket (client→server, server→destination, SOCKS5→browser):

- `TCP_NODELAY = 1` — disable Nagle's algorithm (no 40ms delay piggybacking)
- `SO_RCVBUF = 2 MB` — large receive buffer (default Linux is ~208 KB)
- `SO_SNDBUF = 2 MB` — large send buffer
- `TCP_QUICKACK = 1` (Linux only) — disable delayed ACKs, fewer stalls on reverse-direction traffic

### Why no UDP?

UDP is blocked on the user's network. The entire tunnel runs over a single TCP connection (the SMTP/TLS session). All multiplexed channels share that one TCP flow, which means:

- One TLS handshake per session (amortized over megabytes of traffic).
- TCP congestion control handles fairness with other traffic.
- DPI sees one long-lived SMTP submission session — exactly what a real mail server looks like.

---

## ⚙️ Configuration

### `config.yaml`

Same shape as the Python implementation:

```yaml
server:
  host: "0.0.0.0"
  port: 587
  hostname: "mail.example.com"
  cert_file: "server.crt"
  key_file: "server.key"
  users_file: "users.yaml"
  log_users: true

client:
  server_host: "mail.example.com"
  server_port: 587
  socks_port: 1080
  socks_host: "127.0.0.1"
  username: "alice"
  secret: "..."
  ca_cert: "ca.crt"
```

### `users.yaml`

```yaml
users:
  alice:
    secret: "auto-generated-by-adduser"
    whitelist:                    # optional
      - "192.168.1.100"
      - "10.0.0.0/8"             # CIDR supported
    logging: true                 # optional, default true

  # Simple form (secret only):
  bob: "bobs-secret-here"
```

---

## 🛠️ Command-line reference

### Server

```
smtp-tunnel-server [-c CONFIG] [-u USERS] [-d]

  -c, --config    Config file (default: config.yaml)
  -u, --users     Users file (overrides config)
  -d, --debug     Enable debug logging
```

### Client

```
smtp-tunnel-client [-c CONFIG] [--server HOST] [--server-port PORT]
                   [-p SOCKS_PORT] [-u USERNAME] [-s SECRET] [--ca-cert FILE] [-d]
```

### Certificate generation

```
smtp-tunnel-gen-certs --hostname mail.example.com --output-dir /etc/smtp-tunnel
```

### User management

```
smtp-tunnel-adduser <username> [--secret S] [--whitelist IP]... [--no-logging]
                 [-u USERS_FILE] [-c CONFIG] [-o OUTPUT_DIR] [--no-package]
                 [--client-binary PATH] [--ca-cert PATH]

smtp-tunnel-deluser <username> [-u USERS_FILE] [-f]

smtp-tunnel-listusers [-u USERS_FILE] [-v]
```

---

## 📋 Service management

```bash
sudo systemctl status smtp-tunnel
sudo systemctl restart smtp-tunnel
sudo journalctl -u smtp-tunnel -f
sudo /opt/smtp-tunnel/uninstall.sh
```

---

## 🔐 Security notes

- **TLS 1.3** with strong ciphers (AES-256-GCM or ChaCha20-Poly1305).
- **Per-user HMAC-SHA256 auth tokens** with 5-minute freshness window — replay-resistant.
- **Per-user IP whitelist** with CIDR support.
- **Ed25519** CA + server keys (no RSA, no SHA-1, no weak crypto).
- **Constant-time** MAC comparison (via `ring_ct_eq` in `crypto.rs`).
- The original Python `TunnelCrypto`'s ChaCha20-Poly1305 *application-layer* encryption is **not** ported — it was unused in the actual code path (TLS provides the transport encryption). The HMAC auth token is the only crypto that needed to remain bit-for-bit compatible, and it is.

---

## 🧪 Testing

End-to-end smoke test and throughput benchmarks are in `/home/z/my-project/scripts/`:

```bash
python3 /home/z/my-project/scripts/smoke_test.py        # 17-byte round trip
python3 /home/z/my-project/scripts/throughput_bench.py  # 64 MB download
python3 /home/z/my-project/scripts/upload_bench.py      # 64 MB upload
```

The unit tests in `common/` cover the auth token round-trip, IP whitelist matching, and YAML config (de)serialization:

```bash
cargo test
```

---

## 📄 License

MIT — same as the original Python project.

---

## ⚠️ Disclaimer

This tool is designed for legitimate privacy and censorship circumvention purposes. Users are responsible for ensuring their use complies with applicable laws and regulations.
