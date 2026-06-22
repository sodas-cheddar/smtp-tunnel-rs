//! Binary multiplexed tunnel protocol.
//!
//! Wire format (inside the TLS session, after the SMTP "BINARY" handshake):
//!
//! ```text
//! ┌─────────┬────────────┬────────────┬──────────────┬─────────────┐
//! │  Type   │ Channel ID │ Payload Len│   Payload    │             │
//! │ 1 byte  │  2 bytes   │  2 bytes   │  variable    │             │
//! │  (BE)   │   (BE)     │   (BE)     │              │             │
//! └─────────┴────────────┴────────────┴──────────────┴─────────────┘
//! ```
//!
//! Frame types:
//!   * `DATA`         (0x01) — tunneled application bytes
//!   * `CONNECT`      (0x02) — request to open a new channel
//!   * `CONNECT_OK`   (0x03) — channel opened successfully
//!   * `CONNECT_FAIL` (0x04) — channel open failed (payload = reason)
//!   * `CLOSE`        (0x05) — close channel
//!
//! CONNECT payload layout:
//!   `host_len(1) + host_utf8 + port(2 BE)`

use std::io;

use bytes::{Buf, BufMut, BytesMut};
use thiserror::Error;

pub const FRAME_HEADER_SIZE: usize = 5;
pub const MAX_PAYLOAD_SIZE: usize = 65535;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x01,
    Connect = 0x02,
    ConnectOk = 0x03,
    ConnectFail = 0x04,
    Close = 0x05,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Data),
            0x02 => Some(Self::Connect),
            0x03 => Some(Self::ConnectOk),
            0x04 => Some(Self::ConnectFail),
            0x05 => Some(Self::Close),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub frame_type: FrameType,
    pub channel_id: u16,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(frame_type: FrameType, channel_id: u16, payload: Vec<u8>) -> Self {
        Self { frame_type, channel_id, payload }
    }

    pub fn data(channel_id: u16, payload: Vec<u8>) -> Self {
        Self::new(FrameType::Data, channel_id, payload)
    }

    pub fn connect(channel_id: u16, host: &str, port: u16) -> Self {
        Self::new(FrameType::Connect, channel_id, make_connect_payload(host, port))
    }

    pub fn connect_ok(channel_id: u16) -> Self {
        Self::new(FrameType::ConnectOk, channel_id, Vec::new())
    }

    pub fn connect_fail(channel_id: u16, reason: impl Into<Vec<u8>>) -> Self {
        Self::new(FrameType::ConnectFail, channel_id, reason.into())
    }

    pub fn close(channel_id: u16) -> Self {
        Self::new(FrameType::Close, channel_id, Vec::new())
    }

    /// Encode into the provided `BytesMut` (no allocation beyond the
    /// reservation). Returns the number of bytes written.
    ///
    /// **Panics** if `payload.len() > MAX_PAYLOAD_SIZE` (65535) — the wire
    /// format's length field is `u16`, so a larger payload would silently
    /// truncate and desync the decoder. Callers must enforce the limit
    /// at the read site (see `CHANNEL_READ_BUF`).
    pub fn encode_into(&self, dst: &mut BytesMut) {
        assert!(
            self.payload.len() <= MAX_PAYLOAD_SIZE,
            "payload too large for wire format: {} > {}",
            self.payload.len(),
            MAX_PAYLOAD_SIZE
        );
        dst.put_u8(self.frame_type as u8);
        dst.put_u16(self.channel_id);
        dst.put_u16(self.payload.len() as u16);
        dst.put_slice(&self.payload);
    }

    /// Convenience: encode to a fresh `Vec<u8>`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(FRAME_HEADER_SIZE + self.payload.len());
        v.push(self.frame_type as u8);
        v.extend_from_slice(&self.channel_id.to_be_bytes());
        v.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.payload);
        v
    }

    /// Parse a CONNECT payload into (host, port).
    pub fn parse_connect_payload(payload: &[u8]) -> io::Result<(String, u16)> {
        if payload.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty CONNECT payload"));
        }
        let host_len = payload[0] as usize;
        if payload.len() < 1 + host_len + 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated CONNECT payload"));
        }
        let host = std::str::from_utf8(&payload[1..1 + host_len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 host"))?
            .to_string();
        let port = u16::from_be_bytes([
            payload[1 + host_len],
            payload[2 + host_len],
        ]);
        Ok((host, port))
    }
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("incomplete frame (need {needed} bytes, have {have})")]
    Incomplete { needed: usize, have: usize },
    #[error("invalid frame type: {0:#x}")]
    InvalidType(u8),
    #[error("payload too large: {0} bytes")]
    PayloadTooLarge(usize),
}

/// Build a CONNECT payload: `host_len(1) + host_utf8 + port(2 BE)`.
pub fn make_connect_payload(host: &str, port: u16) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    assert!(host_bytes.len() <= 255, "hostname too long for CONNECT payload");
    let mut p = Vec::with_capacity(1 + host_bytes.len() + 2);
    p.push(host_bytes.len() as u8);
    p.extend_from_slice(host_bytes);
    p.extend_from_slice(&port.to_be_bytes());
    p
}

/// A streaming decoder that accumulates bytes from `read` calls and yields
/// fully received frames. Allocates one `BytesMut` for its internal buffer
/// and reuses it across reads.
pub struct FrameDecoder {
    buf: BytesMut,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self { buf: BytesMut::with_capacity(64 * 1024) }
    }

    /// Returns a mutable reference to the internal buffer so the caller can
    /// `read` directly into it without an extra copy.
    pub fn buffer_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Pop the next complete frame from the buffer, if one is available.
    /// Returns `Ok(None)` when more bytes are needed (the partial bytes
    /// are *kept* in the buffer for the next read). Returns `Err(...)` only
    /// for genuinely unrecoverable corruption (invalid frame type or a
    /// payload length larger than `MAX_PAYLOAD_SIZE`) — in that case the
    /// caller should clear the buffer to resync.
    pub fn next(&mut self) -> Result<Option<Frame>, FrameError> {
        if self.buf.remaining() < FRAME_HEADER_SIZE {
            return Ok(None);
        }
        let mut tmp = self.buf.as_ref();
        let frame_type = tmp.get_u8();
        let channel_id = tmp.get_u16();
        let payload_len = tmp.get_u16() as usize;

        if payload_len > MAX_PAYLOAD_SIZE {
            return Err(FrameError::PayloadTooLarge(payload_len));
        }

        let total = FRAME_HEADER_SIZE + payload_len;
        if self.buf.remaining() < total {
            // Not enough data yet — keep what we have and wait for more.
            return Ok(None);
        }

        let ft = FrameType::from_u8(frame_type)
            .ok_or(FrameError::InvalidType(frame_type))?;

        // advance past the header
        self.buf.advance(FRAME_HEADER_SIZE);
        let payload = self.buf.split_to(payload_len).to_vec();

        Ok(Some(Frame {
            frame_type: ft,
            channel_id,
            payload,
        }))
    }
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}
