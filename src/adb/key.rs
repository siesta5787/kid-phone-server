//! This server's own adb identity: a 2048-bit RSA key (PKCS#8 PEM, the format `adb_client` reads),
//! a self-signed certificate for the pairing TLS connection, and the adb-format public key line
//! (AOSP libcrypto_utils `android_pubkey_encode`, base64 + " name") that pairing hands the phone.
//! Created on first use and kept in `data/adb/`, so a phone paired once trusts every later
//! connection from this server.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPrivateKey};

const KEY_DIR: &str = "data/adb";
const KEY_FILE: &str = "adbkey";
const MODULUS_BYTES: usize = 256;
/// Shown on the phone under Wireless debugging → Paired devices.
const KEY_NAME: &str = "kids-mdm-server";

pub struct AdbKey {
    pub path: PathBuf,
    pub pkcs8_der: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub public_key_line: String,
}

impl AdbKey {
    /// Loads `data/adb/adbkey`, creating it the first time. Blocking (RSA key generation takes a
    /// few seconds on a Pi Zero) - call from `spawn_blocking`.
    pub fn load_or_create() -> Result<Self, String> {
        Self::load_or_create_in(Path::new(KEY_DIR))
    }

    fn load_or_create_in(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("can't create {}: {e}", dir.display()))?;
        let path = dir.join(KEY_FILE);
        let key = if path.exists() {
            let pem = fs::read_to_string(&path).map_err(|e| format!("can't read adb key: {e}"))?;
            RsaPrivateKey::from_pkcs8_pem(&pem).map_err(|e| format!("bad adb key file: {e}"))?
        } else {
            let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
                .map_err(|e| format!("can't generate adb key: {e}"))?;
            let pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| format!("can't encode adb key: {e}"))?;
            fs::write(&path, pem.as_bytes()).map_err(|e| format!("can't save adb key: {e}"))?;
            key
        };
        let pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("can't encode adb key: {e}"))?;
        let key_pair = rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(&pem, &rcgen::PKCS_RSA_SHA256)
            .map_err(|e| format!("can't load adb key for TLS: {e}"))?;
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key_pair)
            .map_err(|e| format!("can't make adb certificate: {e}"))?;
        Ok(Self {
            path,
            pkcs8_der: key
                .to_pkcs8_der()
                .map_err(|e| format!("can't encode adb key: {e}"))?
                .as_bytes()
                .to_vec(),
            cert_der: cert.der().to_vec(),
            public_key_line: format!(
                "{} {KEY_NAME}",
                base64::engine::general_purpose::STANDARD.encode(android_pubkey(&key))
            ),
        })
    }
}

/// AOSP `android_pubkey_encode`: { u32 modulus_size_words; u32 n0inv; u8 modulus[256];
/// u8 rr[256]; u32 exponent }, every field little-endian.
fn android_pubkey(key: &RsaPrivateKey) -> Vec<u8> {
    let n = key.n();
    let n_le = n.to_bytes_le();
    let n0 = u32::from_le_bytes([n_le[0], n_le[1], n_le[2], n_le[3]]);
    // n0inv = -(n mod 2³²)⁻¹ mod 2³², by Newton's iteration (n is odd, so the inverse exists;
    // each round doubles the number of correct low bits: 1 → 2 → 4 → 8 → 16 → 32).
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    let n0inv = inv.wrapping_neg();
    // rr = (2²⁰⁴⁸)² mod n
    let rr: BigUint = (BigUint::from(1u8) << (MODULUS_BYTES * 8 * 2)) % n;
    let exponent = key
        .e()
        .to_bytes_le()
        .iter()
        .rev()
        .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));

    let mut out = Vec::with_capacity(4 + 4 + MODULUS_BYTES * 2 + 4);
    out.extend_from_slice(&((MODULUS_BYTES / 4) as u32).to_le_bytes());
    out.extend_from_slice(&n0inv.to_le_bytes());
    out.extend_from_slice(&padded_le(&n_le));
    out.extend_from_slice(&padded_le(&rr.to_bytes_le()));
    out.extend_from_slice(&exponent.to_le_bytes());
    out
}

fn padded_le(bytes: &[u8]) -> [u8; MODULUS_BYTES] {
    let mut out = [0u8; MODULUS_BYTES];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_then_reloads_the_same_key() {
        let dir = std::env::temp_dir().join(format!("adbkey-test-{}", std::process::id()));
        let first = AdbKey::load_or_create_in(&dir).unwrap();
        let second = AdbKey::load_or_create_in(&dir).unwrap();
        assert_eq!(first.public_key_line, second.public_key_line);
        assert!(first.public_key_line.ends_with(" kids-mdm-server"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n0inv_is_the_negated_inverse() {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let encoded = android_pubkey(&key);
        assert_eq!(encoded.len(), 524);
        let n0inv = u32::from_le_bytes(encoded[4..8].try_into().unwrap());
        let n0 = u32::from_le_bytes(encoded[8..12].try_into().unwrap());
        assert_eq!(n0.wrapping_mul(n0inv), u32::MAX); // n0 · n0inv ≡ -1 (mod 2³²)
    }
}
