use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::io;
use std::path::{Path, PathBuf};

type HmacSha256 = Hmac<Sha256>;

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex_encode(&buf)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hash_password(password: &str, salt_hex: &str, iterations: u32) -> String {
    // Standard PBKDF2-HMAC-SHA256 for a single 32-byte block (dkLen = 32).
    let salt = hex_decode(salt_hex).unwrap_or_else(|| salt_hex.as_bytes().to_vec());
    let mut mac =
        HmacSha256::new_from_slice(password.as_bytes()).expect("hmac accepts any key length");
    mac.update(&salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: Vec<u8> = mac.finalize().into_bytes().to_vec();
    let mut out = u.clone();
    for _ in 1..iterations {
        let mut m = HmacSha256::new_from_slice(password.as_bytes()).expect("hmac");
        m.update(&u);
        u = m.finalize().into_bytes().to_vec();
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    hex_encode(&out)
}

pub fn verify_password(
    password: &str,
    salt_hex: &str,
    expected_hex: &str,
    iterations: u32,
) -> bool {
    let actual = hash_password(password, salt_hex, iterations);
    constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
}

pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = unique_tmp_path(path);
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    }
    std::fs::rename(&tmp, path).inspect_err(|_e| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let rnd = random_hex(4);
    match path.parent() {
        Some(p) => p.join(format!(".{name}.{rnd}.tmp")),
        None => PathBuf::from(format!(".{name}.{rnd}.tmp")),
    }
}

pub fn write_private_text(path: &Path, text: &str) -> Result<()> {
    atomic_write(path, text.as_bytes(), 0o600)
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn pbkdf2_matches_node_crypto_vector() {
        let salt_hex = hex_encode(&[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        assert_eq!(
            hash_password("password-123", &salt_hex, 10_000),
            "3e46840282a88877db1fbdda88bc44541f2bbffe6e6b84277f9cc0254036e3e3"
        );
    }
    use super::*;

    #[test]
    fn password_hash_roundtrip_and_tamper() {
        let salt = random_hex(16);
        let h = hash_password("correct horse", &salt, 1000);
        assert!(verify_password("correct horse", &salt, &h, 1000));
        assert!(!verify_password("wrong", &salt, &h, 1000));
        assert!(!verify_password(
            "correct horse",
            &salt,
            &(h.clone() + "00"),
            1000
        ));
    }

    #[test]
    fn atomic_write_creates_and_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nested/config.json");
        write_private_text(&p, "{\"a\":1}").unwrap();
        write_private_text(&p, "{\"a\":2}").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{\"a\":2}");
    }
}
