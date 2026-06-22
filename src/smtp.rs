//! Minimal SMTP-line IO used during the disguised handshake.
//!
//! Both sides speak line-based SMTP up to the `BINARY` switch marker; after
//! that, all subsequent IO is raw frames handled by the server/client code
//! path. These helpers centralize the CRLF line discipline.

use std::io;

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Read one CRLF-terminated SMTP line. Strips the trailing `\r\n`. Returns
/// `Ok(None)` on EOF.
pub async fn read_smtp_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<String>> {
    loop {
        // Try to find a `\n` in the current buffer.
        if let Some(pos) = buf.as_ref().iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = buf.split_to(pos + 1).iter().copied().collect();
            // strip trailing \n and optional \r
            let mut end = line_bytes.len();
            if end > 0 && line_bytes[end - 1] == b'\n' {
                end -= 1;
            }
            if end > 0 && line_bytes[end - 1] == b'\r' {
                end -= 1;
            }
            return Ok(Some(String::from_utf8_lossy(&line_bytes[..end]).into_owned()));
        }

        // Need more data.
        let mut tmp = [0u8; 4096];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.put_slice(&tmp[..n]);
    }
}

/// Write an SMTP line, appending CRLF.
pub async fn write_smtp_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> io::Result<()> {
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await?;
    Ok(())
}

/// Read SMTP reply lines, returning once we see a final line (one whose 4th
/// character is a space, not `-`). Continuation lines (with `-`) are
/// consumed but discarded. Returns the final line.
pub async fn read_smtp_reply<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<String>> {
    loop {
        let line = match read_smtp_line(reader, buf).await? {
            Some(l) => l,
            None => return Ok(None),
        };
        // SMTP multiline:  "250-STARTTLS"  (continuation)  vs  "250 OK"  (final)
        if line.len() >= 4 {
            let sep = line.as_bytes()[3];
            if sep == b' ' {
                return Ok(Some(line));
            }
            // sep == '-' → continuation, keep reading
            continue;
        } else {
            // short / malformed line — treat as final
            return Ok(Some(line));
        }
    }
}

/// Peek helper: get the 3-digit SMTP code from a reply.
pub fn smtp_code(line: &str) -> Option<u16> {
    line.get(..3).and_then(|s| s.parse().ok())
}

/// Discard `n` bytes from `buf`, refilling from `reader` if needed. Used
/// when transitioning from line-based to frame-based IO mid-stream —
/// anything already buffered past the line boundary belongs to the binary
/// protocol and must be preserved, not discarded.
pub fn take_buffered(buf: &mut BytesMut, n: usize) -> BytesMut {
    let take = n.min(buf.remaining());
    buf.split_to(take)
}
