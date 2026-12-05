//! BoringSSL-compatible SPAKE2 over edwards25519 (`crypto/curve25519/spake25519.cc`),
//! the variant Android's adb wireless pairing uses (`pairing_auth.cpp`). Only the parts adb
//! needs: no `disable_password_scalar_hack`, names passed in by the caller.
//!
//! BoringSSL multiplies its secret scalars by the cofactor (8) as integers and adds multiples of
//! the group order to the password scalar so it is also a multiple of 8. Both are reproduced here
//! by working with the prime-order components of M/N and multiplying the peer's point by the
//! cofactor, which gives bit-identical points (see the comments at each step).

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rand::RngCore;
use sha2::{Digest, Sha512};

/// BoringSSL's encoded M point ("edwards25519 point generation seed (M)").
const M_ENCODED: [u8; 32] =
    hex32("5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e");
/// BoringSSL's encoded N point ("edwards25519 point generation seed (N)").
const N_ENCODED: [u8; 32] =
    hex32("10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778");

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// The side that masks with M (adb's pairing client).
    Alice,
    /// The side that masks with N (the phone). Only the tests play this side.
    #[cfg_attr(not(test), allow(dead_code))]
    Bob,
}

pub struct Spake2 {
    role: Role,
    my_name: Vec<u8>,
    their_name: Vec<u8>,
    /// `s` in BoringSSL's `private_key = 8·s` (s already reduced mod ℓ).
    private_scalar: Scalar,
    /// SHA-512 of the password, hashed into the transcript as-is.
    password_hash: [u8; 64],
    /// The password hash reduced mod ℓ.
    password_scalar: Scalar,
    my_msg: [u8; 32],
}

/// The prime-order-subgroup component of a point: (8⁻¹ mod ℓ)·(8·P).
fn prime_component(p: &EdwardsPoint) -> EdwardsPoint {
    Scalar::from(8u8).invert() * p.mul_by_cofactor()
}

fn decode(bytes: &[u8; 32]) -> EdwardsPoint {
    CompressedEdwardsY(*bytes)
        .decompress()
        .expect("BoringSSL's M/N constants are valid points")
}

impl Spake2 {
    /// `SPAKE2_CTX_new` + `SPAKE2_generate_msg`. Returns the context and our 32-byte message.
    pub fn start(role: Role, my_name: &[u8], their_name: &[u8], password: &[u8]) -> Self {
        let mut random = [0u8; 64];
        rand::rngs::OsRng.fill_bytes(&mut random);
        Self::start_with_random(role, my_name, their_name, password, &random)
    }

    fn start_with_random(
        role: Role,
        my_name: &[u8],
        their_name: &[u8],
        password: &[u8],
        random: &[u8; 64],
    ) -> Self {
        // private_key = 8·(random mod ℓ). P = private_key·B; B has prime order, so reducing
        // 8·s mod ℓ first gives the same point.
        let private_scalar = Scalar::from_bytes_mod_order_wide(random);
        let p = EdwardsPoint::mul_base(&(Scalar::from(8u8) * private_scalar));

        let password_hash: [u8; 64] = Sha512::digest(password).into();
        let password_scalar = Scalar::from_bytes_mod_order_wide(&password_hash);

        // BoringSSL's mask is p·M where p ≡ password_scalar (mod ℓ) and p ≡ 0 (mod 8), which
        // kills M's small-order part: p·M = password_scalar·prime_component(M).
        let my_point = decode(if role == Role::Alice {
            &M_ENCODED
        } else {
            &N_ENCODED
        });
        let mask = password_scalar * prime_component(&my_point);
        let my_msg = (p + mask).compress().to_bytes();

        Self {
            role,
            my_name: my_name.to_vec(),
            their_name: their_name.to_vec(),
            private_scalar,
            password_hash,
            password_scalar,
            my_msg,
        }
    }

    pub fn msg(&self) -> &[u8; 32] {
        &self.my_msg
    }

    /// `SPAKE2_process_msg`: returns the 64-byte shared key, or None if their message isn't a
    /// valid point.
    pub fn finish(&self, their_msg: &[u8]) -> Option<[u8; 64]> {
        let their_msg: [u8; 32] = their_msg.try_into().ok()?;
        let q_star = CompressedEdwardsY(their_msg).decompress()?;

        let their_point = decode(if self.role == Role::Alice {
            &N_ENCODED
        } else {
            &M_ENCODED
        });
        let peers_mask = self.password_scalar * prime_component(&their_point);
        let q = q_star - peers_mask;

        // dh = (8·s)·Q with 8·s as an integer = s·(8·Q).
        let dh = (self.private_scalar * q.mul_by_cofactor())
            .compress()
            .to_bytes();

        let mut sha = Sha512::new();
        let mut update = |data: &[u8]| {
            sha.update((data.len() as u64).to_le_bytes());
            sha.update(data);
        };
        if self.role == Role::Alice {
            update(&self.my_name);
            update(&self.their_name);
            update(&self.my_msg);
            update(&their_msg);
        } else {
            update(&self.their_name);
            update(&self.my_name);
            update(&their_msg);
            update(&self.my_msg);
        }
        update(&dh);
        update(&self.password_hash);
        Some(sha.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        let a = Spake2::start(
            Role::Alice,
            b"adb pair client\0",
            b"adb pair server\0",
            b"123456",
        );
        let b = Spake2::start(
            Role::Bob,
            b"adb pair server\0",
            b"adb pair client\0",
            b"123456",
        );
        assert_eq!(a.finish(b.msg()), b.finish(a.msg()));
    }

    #[test]
    fn wrong_password_disagrees() {
        let a = Spake2::start(
            Role::Alice,
            b"adb pair client\0",
            b"adb pair server\0",
            b"123456",
        );
        let b = Spake2::start(
            Role::Bob,
            b"adb pair server\0",
            b"adb pair client\0",
            b"654321",
        );
        assert_ne!(a.finish(b.msg()), b.finish(a.msg()));
    }
}
