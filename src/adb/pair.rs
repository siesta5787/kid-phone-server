//! adb wireless-debugging pairing client ("Pair device with pairing code"), ported from AOSP
//! `packages/modules/adb/pairing_connection/pairing_connection.cpp` + `pairing_auth/`.
//!
//! Flow: TLS 1.3 to the pairing port (any server cert, our self-signed client cert) → export
//! 64 bytes of keying material with label "adb-label\0" → SPAKE2 (we are Alice) with
//! password = pairing code ‖ exported key → AES-128-GCM keyed by HKDF-SHA256 of the SPAKE2 key →
//! swap encrypted PeerInfo structs (ours carries our adb RSA public key; theirs the device GUID).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

use super::spake2::{Role, Spake2};

const CLIENT_NAME: &[u8] = b"adb pair client\0";
const SERVER_NAME: &[u8] = b"adb pair server\0";
const EXPORTED_KEY_LABEL: &[u8] = b"adb-label\0";
const HKDF_INFO: &[u8] = b"adb pairing_auth aes-128-gcm key";
const HEADER_VERSION: u8 = 1;
const TYPE_SPAKE2_MSG: u8 = 0;
const TYPE_PEER_INFO: u8 = 1;
const PEER_INFO_SIZE: usize = 8192;
const MAX_PAYLOAD: u32 = (PEER_INFO_SIZE * 2) as u32;
const PEER_INFO_RSA_PUB_KEY: u8 = 0;

#[derive(Debug)]
pub struct PairError(pub String);

impl std::fmt::Display for PairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PairError {}

fn err<E: std::fmt::Display>(context: &str) -> impl FnOnce(E) -> PairError + '_ {
    move |e| PairError(format!("{context}: {e}"))
}

/// What the phone sent back: normally its GUID (type 1).
#[derive(Debug)]
pub struct DevicePeerInfo {
    pub kind: u8,
    pub data: String,
}

/// Pairs with the phone at `addr` using the 6-digit `code`. `key_pkcs8_der` is our adb RSA key;
/// `public_key_line` its adb-format public key ("<base64> name"), which the phone stores so later
/// TLS connections with this key are trusted.
pub fn pair(
    addr: SocketAddr,
    code: &str,
    key_pkcs8_der: &[u8],
    cert_der: &[u8],
    public_key_line: &str,
) -> Result<DevicePeerInfo, PairError> {
    // Same ring provider main() installs process-wide (deprecated in rustls 0.23.48 only for
    // lacking post-quantum key exchange, which adb's pairing doesn't use anyway).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err("TLS config"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
        .with_client_auth_cert(
            vec![CertificateDer::from(cert_der.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der.to_vec())),
        )
        .map_err(err("client certificate"))?;

    let sock =
        TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(err("connect"))?;
    sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let conn = ClientConnection::new(Arc::new(config), ServerName::IpAddress(addr.ip().into()))
        .map_err(err("TLS client"))?;
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(err("TLS handshake"))?;
    }

    let mut exported = [0u8; 64];
    tls.conn
        .export_keying_material(&mut exported, EXPORTED_KEY_LABEL, None)
        .map_err(err("export keying material"))?;

    let mut password = code.trim().as_bytes().to_vec();
    password.extend_from_slice(&exported);
    let spake = Spake2::start(Role::Alice, CLIENT_NAME, SERVER_NAME, &password);

    write_packet(&mut tls, TYPE_SPAKE2_MSG, spake.msg())?;
    let their_msg = read_packet(&mut tls, TYPE_SPAKE2_MSG)?;
    let key_material = spake
        .finish(&their_msg)
        .ok_or_else(|| PairError("phone's SPAKE2 message isn't a valid point".into()))?;

    let okm_key: UnboundKey = hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(&key_material)
        .expand(&[HKDF_INFO], &AES_128_GCM)
        .map_err(|_| PairError("HKDF expand failed".into()))?
        .into();
    let cipher = LessSafeKey::new(okm_key);

    let mut peer_info = vec![0u8; PEER_INFO_SIZE];
    peer_info[0] = PEER_INFO_RSA_PUB_KEY;
    let key_bytes = public_key_line.as_bytes();
    if key_bytes.len() > PEER_INFO_SIZE - 2 {
        return Err(PairError("public key too long for PeerInfo".into()));
    }
    peer_info[1..1 + key_bytes.len()].copy_from_slice(key_bytes);
    cipher
        .seal_in_place_append_tag(nonce(0), Aad::empty(), &mut peer_info)
        .map_err(|_| PairError("encrypt PeerInfo".into()))?;
    write_packet(&mut tls, TYPE_PEER_INFO, &peer_info)?;

    // A wrong code shows up here: the phone can't decrypt ours and closes the connection, or we
    // can't decrypt theirs.
    let mut theirs = read_packet(&mut tls, TYPE_PEER_INFO)
        .map_err(|e| PairError(format!("{e} (wrong pairing code?)")))?;
    let plain = cipher
        .open_in_place(nonce(0), Aad::empty(), &mut theirs)
        .map_err(|_| {
            PairError("couldn't decrypt the phone's reply (wrong pairing code?)".into())
        })?;
    if plain.len() != PEER_INFO_SIZE {
        return Err(PairError(format!(
            "phone's PeerInfo is {} bytes",
            plain.len()
        )));
    }
    let end = plain[1..]
        .iter()
        .position(|&b| b == 0)
        .map_or(plain.len(), |p| p + 1);
    Ok(DevicePeerInfo {
        kind: plain[0],
        data: String::from_utf8_lossy(&plain[1..end]).into_owned(),
    })
}

/// adb's AES-GCM nonce: a little-endian u64 sequence number, zero-padded to 12 bytes. Each side
/// counts its own messages; pairing only ever sends one, so it's always 0.
fn nonce(sequence: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&sequence.to_le_bytes());
    Nonce::assume_unique_for_key(n)
}

fn write_packet(tls: &mut impl Write, kind: u8, payload: &[u8]) -> Result<(), PairError> {
    let mut header = [0u8; 6];
    header[0] = HEADER_VERSION;
    header[1] = kind;
    header[2..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    tls.write_all(&header).map_err(err("write"))?;
    tls.write_all(payload).map_err(err("write"))?;
    tls.flush().map_err(err("write"))
}

fn read_packet(tls: &mut impl Read, expected_kind: u8) -> Result<Vec<u8>, PairError> {
    let mut header = [0u8; 6];
    tls.read_exact(&mut header)
        .map_err(err("phone closed the connection"))?;
    if header[0] != HEADER_VERSION {
        return Err(PairError(format!(
            "unsupported pairing version {}",
            header[0]
        )));
    }
    if header[1] != expected_kind {
        return Err(PairError(format!(
            "expected packet type {expected_kind}, got {}",
            header[1]
        )));
    }
    let len = u32::from_be_bytes(header[2..].try_into().unwrap());
    if len == 0 || len > MAX_PAYLOAD {
        return Err(PairError(format!("bad payload size {len}")));
    }
    let mut payload = vec![0u8; len as usize];
    tls.read_exact(&mut payload).map_err(err("read"))?;
    Ok(payload)
}

/// adb pairing deliberately accepts any server certificate (the phone's is self-signed); the
/// pairing code is what authenticates the phone, via SPAKE2.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
