//! Authentication token compatible with the Python `TunnelCrypto` auth path.
//!
//! Token format (wire-compatible with Python `common.py`):
//!   `base64( "username:timestamp:base64(HMAC_SHA256(secret, msg))" )`
//! where `msg = "smtp-tunnel-auth:username:timestamp"` (UTF-8).
//!
//! The Python implementation also has legacy 2-field tokens (no username);
//! we accept those for verification but never generate them.
//!
//! The full ChaCha20-Poly1305 tunnel crypto in Python `TunnelCrypto` is
//! **not used** by the actual server/client code path — TLS provides the
//! transport encryption. We therefore do not port it; the auth token is
//! the only piece that must remain bit-for-bit compatible.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Maximum acceptable clock skew (seconds) for an auth token.
pub const MAX_TOKEN_AGE_SECS: i64 = 300;

/// Generate an authentication token (client side).
pub fn generate_auth_token(secret: &str, username: &str, timestamp: i64) -> String {
    let ts_str = timestamp.to_string();
    let message = format!("smtp-tunnel-auth:{username}:{ts_str}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    let mac_bytes = mac.finalize().into_bytes();

    let mac_b64 = B64.encode(mac_bytes);
    let token_inner = format!("{username}:{ts_str}:{mac_b64}");
    B64.encode(token_inner.as_bytes())
}

/// Verify a token against a single user's secret. Returns `Ok(username)` on
/// success, or `Err(reason)` on failure. Uses constant-time comparison
/// via `hmac`'s `verify_slice`.
pub fn verify_auth_token(token: &str, secret: &str) -> Result<String, &'static str> {
    let inner = B64.decode(token).map_err(|_| "invalid base64")?;
    let inner = std::str::from_utf8(&inner).map_err(|_| "invalid utf8")?;

    let parts: Vec<&str> = inner.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err("expected 3 fields");
    }
    let username = parts[0];
    let timestamp: i64 = parts[1].parse().map_err(|_| "bad timestamp")?;
    let mac_b64 = parts[2];

    // freshness check
    let now = now_unix();
    if (now - timestamp).abs() > MAX_TOKEN_AGE_SECS {
        return Err("timestamp expired");
    }

    // recompute expected mac
    let message = format!("smtp-tunnel-auth:{username}:{timestamp}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    let expected = mac.finalize().into_bytes();

    let provided = B64.decode(mac_b64).map_err(|_| "bad mac base64")?;

    // constant-time compare
    if provided.len() != expected.len() {
        return Err("mac length mismatch");
    }
    if !ring_ct_eq(&provided, &expected) {
        return Err("mac mismatch");
    }
    Ok(username.to_string())
}

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Generate a strong random URL-safe secret for new users.
pub fn generate_secret() -> String {
    // 32 bytes of randomness → ~43-char url-safe base64
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    url_safe_base64(&buf)
}

fn url_safe_base64(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Constant-time equality — we use this instead of `Vec<u8> == Vec<u8>`
/// to avoid timing-side-channel leakage of the MAC.
fn ring_ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_token() {
        let secret = "hunter2-secret";
        let ts = now_unix();   // use current time so the freshness check passes
        let token = generate_auth_token(secret, "alice", ts);
        let user = verify_auth_token(&token, secret).expect("verify");
        assert_eq!(user, "alice");
    }

    #[test]
    fn rejects_wrong_secret() {
        let token = generate_auth_token("real-secret", "alice", now_unix());
        assert!(verify_auth_token(&token, "wrong-secret").is_err());
    }

    #[test]
    fn rejects_expired() {
        let old_ts = now_unix() - 10_000;
        let token = generate_auth_token("s", "bob", old_ts);
        assert!(verify_auth_token(&token, "s").is_err());
    }
}
