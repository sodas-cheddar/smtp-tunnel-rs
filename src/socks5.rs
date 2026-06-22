//! SOCKS5 server implementation (RFC 1928), CONNECT command only.
//!
//! Used by the tunnel client to accept browser / application connections on
//! a local port and forward them through the tunnel as new channels.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const AUTH_NONE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;
pub const REP_SUCCESS: u8 = 0x00;
pub const REP_FAILURE: u8 = 0x01;
pub const REP_CMD_UNSUPPORTED: u8 = 0x07;
pub const REP_ATYP_UNSUPPORTED: u8 = 0x08;

/// Outcome of parsing a SOCKS5 CONNECT request.
pub enum SocksRequest {
    Connect { host: String, port: u16 },
    Unsupported,
}

/// Read the SOCKS5 greeting + request and return the parsed target. On
/// unsupported commands or address types, sends the appropriate error
/// reply and returns `SocksRequest::Unsupported`.
pub async fn handle_socks5_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<SocksRequest> {
    // Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
    let mut header = [0u8; 2];
    if reader.read_exact(&mut header).await.is_err() {
        return Ok(SocksRequest::Unsupported);
    }
    if header[0] != SOCKS5_VERSION {
        return Ok(SocksRequest::Unsupported);
    }
    let nmethods = header[1] as usize;
    if nmethods > 0 {
        let mut methods = vec![0u8; nmethods];
        if reader.read_exact(&mut methods).await.is_err() {
            return Ok(SocksRequest::Unsupported);
        }
    }
    // We only support NO-AUTH.
    writer
        .write_all(&[SOCKS5_VERSION, AUTH_NONE])
        .await?;
    writer.flush().await?;

    // Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req = [0u8; 4];
    if reader.read_exact(&mut req).await.is_err() {
        return Ok(SocksRequest::Unsupported);
    }
    let cmd = req[1];
    let atyp = req[3];

    if cmd != CMD_CONNECT {
        let _ = writer.write_all(&[SOCKS5_VERSION, REP_CMD_UNSUPPORTED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]).await;
        let _ = writer.flush().await;
        return Ok(SocksRequest::Unsupported);
    }

    let host = match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await?;
            format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            reader.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            reader.read_exact(&mut b).await?;
            let segs: Vec<String> = (0..8)
                .map(|i| format!("{:x}", u16::from_be_bytes([b[i * 2], b[i * 2 + 1]])))
                .collect();
            segs.join(":")
        }
        _ => {
            let _ = writer.write_all(&[SOCKS5_VERSION, REP_ATYP_UNSUPPORTED, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]).await;
            let _ = writer.flush().await;
            return Ok(SocksRequest::Unsupported);
        }
    };

    let mut port_bytes = [0u8; 2];
    if reader.read_exact(&mut port_bytes).await.is_err() {
        return Ok(SocksRequest::Unsupported);
    }
    let port = u16::from_be_bytes(port_bytes);

    Ok(SocksRequest::Connect { host, port })
}

/// Send the SOCKS5 success reply. We always bind to 0.0.0.0:0 — clients
/// don't typically inspect the bind-addr and it leaks less information.
pub async fn send_success<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    // VER(1) REP(1) RSV(1) ATYP(1=IPv4) BND.ADDR(4) BND.PORT(2)
    writer
        .write_all(&[SOCKS5_VERSION, REP_SUCCESS, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    writer.flush().await
}

pub async fn send_failure<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer
        .write_all(&[SOCKS5_VERSION, REP_FAILURE, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    writer.flush().await
}
