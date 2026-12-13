//! Owner credentials in `data_dir/auth.toml`: Argon2id hash and TOTP secret.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthFile {
    pub password_hash: String,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

pub struct Secrets {
    file: AuthFile,
    totp_key: Option<Vec<u8>>,
    last_totp_step: Mutex<u64>,
}

impl Secrets {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            anyhow::bail!(
                "no owner login at {}; run `workbench-mcp init`",
                path.display()
            );
        }
        crate::util::check_private_file(path)?;
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let file: AuthFile = toml::from_str(&text)?;
        PasswordHash::new(&file.password_hash)
            .map_err(|e| anyhow::anyhow!("bad password_hash in {}: {e}", path.display()))?;
        let totp_key = match &file.totp_secret {
            Some(s) => Some(base32_decode(s).context("totp_secret is not valid base32")?),
            None => None,
        };
        Ok(Self {
            file,
            totp_key,
            last_totp_step: Mutex::new(0),
        })
    }

    pub fn from_parts(file: AuthFile) -> Result<Self> {
        let totp_key = match &file.totp_secret {
            Some(s) => Some(base32_decode(s).context("bad base32")?),
            None => None,
        };
        Ok(Self {
            file,
            totp_key,
            last_totp_step: Mutex::new(0),
        })
    }

    pub fn totp_enabled(&self) -> bool {
        self.totp_key.is_some()
    }

    /// Slow (Argon2); call from a blocking thread.
    pub fn verify_password(&self, password: &str) -> bool {
        match PasswordHash::new(&self.file.password_hash) {
            Ok(h) => Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok(),
            Err(_) => false,
        }
    }

    /// Verify a 6-digit code within ±1 step; a code is never accepted twice.
    #[cfg(test)]
    pub fn verify_totp(&self, code: &str, now: u64) -> bool {
        self.totp_step(code, now)
            .is_some_and(|step| self.commit_totp(step))
    }

    /// The time step a correct, unused code belongs to (0 when TOTP is off).
    /// Nothing is consumed: call [`Secrets::commit_totp`] once the password
    /// has been checked too, so a wrong password does not burn the owner's
    /// code for the rest of its window.
    pub fn totp_step(&self, code: &str, now: u64) -> Option<u64> {
        let Some(key) = &self.totp_key else {
            return Some(0);
        };
        let code = code.trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let given = code.parse::<u32>().ok()?;
        let step = now / 30;
        let last = *crate::util::lock(&self.last_totp_step);
        [step.saturating_sub(1), step, step + 1]
            .into_iter()
            .find(|&s| s > last && totp_code(key, s) == given)
    }

    /// Mark a step as used. False if it (or a later one) was used meanwhile.
    pub fn commit_totp(&self, step: u64) -> bool {
        if self.totp_key.is_none() {
            return true;
        }
        let mut last = crate::util::lock(&self.last_totp_step);
        if step > *last {
            *last = step;
            true
        } else {
            false
        }
    }
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_string())
}

/// RFC 6238 TOTP, HMAC-SHA1, 6 digits.
pub fn totp_code(key: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("hmac key");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[19] & 0x0f) as usize;
    let bin = ((u32::from(h[off]) & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    bin % 1_000_000
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(B32[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = B32
            .iter()
            .position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push(((buf >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn otpauth_url(secret_b32: &str, account: &str) -> String {
    format!(
        "otpauth://totp/workbench-mcp:{}?secret={}&issuer=workbench-mcp&algorithm=SHA1&digits=6&period=30",
        url::form_urlencoded::byte_serialize(account.as_bytes()).collect::<String>(),
        secret_b32
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vector() {
        let key = b"12345678901234567890";
        assert_eq!(totp_code(key, 59 / 30), 287082);
        assert_eq!(totp_code(key, 1111111109 / 30), 81804);
    }

    #[test]
    fn base32_roundtrip() {
        let data = crate::util::random_bytes(20);
        assert_eq!(base32_decode(&base32_encode(&data)).unwrap(), data);
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn password_and_totp() {
        let key = crate::util::random_bytes(20);
        let s = Secrets::from_parts(AuthFile {
            password_hash: hash_password("correct horse battery").unwrap(),
            totp_secret: Some(base32_encode(&key)),
        })
        .unwrap();
        assert!(s.verify_password("correct horse battery"));
        assert!(!s.verify_password("wrong"));
        let now = 1_700_000_000;
        let code = format!("{:06}", totp_code(&key, now / 30));
        assert!(s.verify_totp(&code, now));
        assert!(!s.verify_totp(&code, now), "replay must fail");
        assert!(!s.verify_totp("12345", now));
        // A correct code is not used up until it is committed.
        let next = now + 30;
        let code = format!("{:06}", totp_code(&key, next / 30));
        let step = s.totp_step(&code, next).unwrap();
        assert_eq!(s.totp_step(&code, next), Some(step));
        assert!(s.commit_totp(step));
        assert!(!s.commit_totp(step));
    }
}
