use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Lock a mutex, recovering from poisoning: one panicking request must not stop the server.
/// Serde default for a path argument: the current project.
pub fn dot() -> String {
    ".".into()
}

pub fn mtime(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Cryptographically random URL-safe token (`bytes` of entropy).
pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Ids people read and type (connectors, sessions, memory books): 8
/// characters without look-alikes (0/o, 1/l).
const ID_CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
pub const ID_LEN: usize = 8;

/// An id from the first 8 of `bytes` (32 symbols, so no modulo bias).
pub fn short_id(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(ID_LEN)
        .map(|b| ID_CHARS[usize::from(*b) % ID_CHARS.len()] as char)
        .collect()
}

pub fn new_id() -> String {
    short_id(&random_bytes(ID_LEN))
}

pub fn is_id(s: &str) -> bool {
    s.len() == ID_LEN && s.bytes().all(|b| ID_CHARS.contains(&b))
}

/// An id from before 8-character ids, mapped to one: the same in every
/// process, so files moved at different times still agree.
pub fn upgrade_id(old: &str) -> String {
    use sha2::Digest;
    if is_id(old) {
        old.to_string()
    } else {
        short_id(&sha2::Sha256::digest(old.as_bytes()))
    }
}

/// `name@id` with an old workspace id upgraded.
pub fn upgrade_grant(key: &str) -> String {
    match key.rsplit_once('@') {
        Some((name, id)) if !is_id(id) => format!("{name}@{}", upgrade_id(id)),
        _ => key.to_string(),
    }
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
}

/// Lowercase hex of the first `n` bytes of SHA-256(data).
pub fn sha256_hex(data: &[u8], n: usize) -> String {
    use std::fmt::Write as _;
    Sha256::digest(data)
        .iter()
        .take(n)
        .fold(String::with_capacity(n * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// base64url(SHA-256(input)) – used for PKCE and for storing token hashes.
pub fn sha256_b64(input: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes()))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Largest index <= `i` that is a char boundary.
pub fn floor_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Smallest index >= `i` that is a char boundary.
pub fn ceil_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Shorten one line for display.
pub fn clip_line(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let end = floor_boundary(s, max);
        format!("{}…[+{}B]", &s[..end], s.len() - end)
    }
}

pub fn human_size(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f < K {
        format!("{n}B")
    } else if f < K * K {
        format!("{:.1}K", f / K)
    } else if f < K * K * K {
        format!("{:.1}M", f / K / K)
    } else {
        format!("{:.1}G", f / K / K / K)
    }
}

/// Write a file atomically (temp file in the same dir + rename) with mode 0600.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
        random_token(6)
    ));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Refuse secrets files readable by group/other.
pub fn check_private_file(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "{} has mode {:o}; run `chmod 600 {}`",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clip_respects_utf8() {
        let s = "Xin chào thế giới";
        let c = clip_line(s, 6);
        assert!(c.starts_with("Xin ch"));
        assert_eq!(floor_boundary("é", 1), 0);
    }

    #[test]
    fn pkce_vector() {
        // RFC 7636 appendix B
        assert_eq!(
            sha256_b64("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
