// SPDX-License-Identifier: GPL-2.0-only
//! Read-only Apple Rapport (`_companion-link._tcp`) TCP framing, HAP/CoreUtils TLV8 codec,
//! and Same-Account Pair-Verify M1/M2 cryptographic verifier.
//!
//! Verified against iOS 26.1 `Rapport.framework/RPConnection.mm`, `RPIdentity.mm`, and
//! `CoreUtils.framework/CoreUtils_09.mm` (`_VerifyClientM1`, `_VerifyServerM2`, `_VerifyClientM2`).
//!
//! Security & non-destructive guarantees:
//! - Performs ONLY Pair-Verify M1 -> M2 and closes the TCP socket cleanly.
//! - Zero iCloud/Octagon/CKKS/IDS writes, zero identity spoofing, never logs secret key material.

use crate::opack::{OpackValue, opack_decode, opack_encode};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha512;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Rapport 4-byte TCP frame types (1-byte type + 3-byte big-endian payload length).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FrameType {
    NoOp = 1,
    PsStart = 3,
    PsNext = 4,
    PvStart = 5,
    PvNext = 6,
    UOpack = 7,
    EOpack = 8,
    POpack = 9,
}

impl FrameType {
    #[allow(dead_code)]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::NoOp),
            3 => Some(Self::PsStart),
            4 => Some(Self::PsNext),
            5 => Some(Self::PvStart),
            6 => Some(Self::PvNext),
            7 => Some(Self::UOpack),
            8 => Some(Self::EOpack),
            9 => Some(Self::POpack),
            _ => None,
        }
    }
}

/// CoreUtils / HAP TLV8 tags used in Pair-Verify.
#[allow(dead_code)]
pub mod tlv {
    pub const METHOD: u8 = 0x00;
    pub const IDENTIFIER: u8 = 0x01;
    pub const SALT: u8 = 0x02;
    pub const PUBLIC_KEY: u8 = 0x03;
    pub const PROOF: u8 = 0x04;
    pub const ENCRYPTED_DATA: u8 = 0x05;
    pub const STATE: u8 = 0x06;
    pub const ERROR: u8 = 0x07;
    pub const RETRY_DELAY: u8 = 0x08;
    pub const CERTIFICATE: u8 = 0x09;
    pub const SIGNATURE: u8 = 0x0A;
    pub const PERMISSIONS: u8 = 0x0B;
    pub const FLAGS: u8 = 0x19; // CoreUtils selfAppFlags / peerAppFlags (bit 0 = RPIdentity)
}

const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
const PV_ENCRYPT_SALT: &[u8] = b"Pair-Verify-Encrypt-Salt";
const PV_ENCRYPT_INFO: &[u8] = b"Pair-Verify-Encrypt-Info";
const PV_NONCE_M2: [u8; 12] = [0, 0, 0, 0, b'P', b'V', b'-', b'M', b's', b'g', b'0', b'2'];

/// Encode an ordered slice of `(tag, value)` items as HAP/CoreUtils TLV8,
/// automatically fragmenting values longer than 255 bytes into consecutive chunks.
pub fn encode_tlv8(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(tag, val) in items {
        if val.is_empty() {
            out.push(tag);
            out.push(0);
            continue;
        }
        for chunk in val.chunks(255) {
            out.push(tag);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Decode HAP/CoreUtils TLV8, coalescing consecutive fragments with the same tag.
pub fn decode_tlv8(data: &[u8]) -> Result<BTreeMap<u8, Vec<u8>>, String> {
    let mut map: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let mut i = 0;
    while i < data.len() {
        if i + 2 > data.len() {
            return Err(format!("truncated TLV8 header at offset {i}"));
        }
        let tag = data[i];
        let len = data[i + 1] as usize;
        i += 2;
        if i + len > data.len() {
            return Err(format!(
                "truncated TLV8 value for tag 0x{tag:02x}: need {len}, have {}",
                data.len() - i
            ));
        }
        map.entry(tag).or_default().extend_from_slice(&data[i..i + len]);
        i += len;
    }
    Ok(map)
}

pub fn write_frame(stream: &mut TcpStream, frame_type: FrameType, payload: &[u8]) -> Result<(), String> {
    if payload.len() > 0x00FF_FFFF {
        return Err(format!("Rapport frame too large: {} bytes", payload.len()));
    }
    let len = payload.len() as u32;
    let header = [
        frame_type as u8,
        ((len >> 16) & 0xFF) as u8,
        ((len >> 8) & 0xFF) as u8,
        (len & 0xFF) as u8,
    ];
    stream
        .write_all(&header)
        .and_then(|_| stream.write_all(payload))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Rapport TCP write failed: {e}"))
}

pub fn read_frame(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("Rapport TCP header read failed: {e}"))?;
    let ftype = header[0];
    let len = ((header[1] as usize) << 16) | ((header[2] as usize) << 8) | (header[3] as usize);
    if len > MAX_FRAME_LEN {
        return Err(format!("Rapport frame length {len} exceeds cap {MAX_FRAME_LEN}"));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        stream
            .read_exact(&mut body)
            .map_err(|e| format!("Rapport TCP body read ({len}B) failed: {e}"))?;
    }
    Ok((ftype, body))
}

#[derive(Debug, Clone)]
pub struct KnownRapportPeer {
    pub label: String,
    pub acct_uuid: String,
    pub ed_pk: [u8; 32],
    pub dirk: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct PairVerifyM2Report {
    pub remote_addr: SocketAddr,
    pub reply_frame_type: u8,
    pub outer_opack_keys: Vec<String>,
    pub m2_tlv_tags: Vec<(u8, usize)>,
    pub inner_tlv_tags: Vec<(u8, usize)>,
    pub server_app_flags: Option<u64>,
    pub server_identifier: Option<String>,
    pub matched_peer_label: Option<String>,
    pub matched_peer_acct_prefix: Option<String>,
    pub signature_verified: bool,
}

fn derive_pv_encrypt_key(shared_secret: &[u8; 32]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha512>::new(Some(PV_ENCRYPT_SALT), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(PV_ENCRYPT_INFO, &mut key)
        .map_err(|e| format!("HKDF-SHA512 Pair-Verify key expand failed: {e}"))?;
    Ok(key)
}

fn decode_u64_le(bytes: &[u8]) -> u64 {
    let mut out = 0u64;
    for (idx, &b) in bytes.iter().take(8).enumerate() {
        out |= (b as u64) << (idx * 8);
    }
    out
}

/// Core pure-crypto verification of a received Pair-Verify M2 TLV8 payload against known
/// `RPIdentity-SameAccountDevice` Ed25519 public keys.
pub fn verify_m2_tlv8(
    client_esk: &X25519StaticSecret,
    client_epk: &[u8; 32],
    m2_tlv_bytes: &[u8],
    peers: &[KnownRapportPeer],
) -> Result<PairVerifyM2Report, String> {
    let m2_tlv = decode_tlv8(m2_tlv_bytes)?;
    let m2_tlv_tags: Vec<(u8, usize)> = m2_tlv.iter().map(|(&k, v)| (k, v.len())).collect();

    if let Some(err_bytes) = m2_tlv.get(&tlv::ERROR) {
        let code = err_bytes.first().copied().unwrap_or(0);
        return Err(format!("server returned Pair-Verify TLV error code 0x{code:02x}"));
    }
    let state = m2_tlv
        .get(&tlv::STATE)
        .and_then(|v| v.first().copied())
        .ok_or_else(|| "Pair-Verify M2 missing TLV State (0x06)".to_string())?;
    if state != 2 {
        return Err(format!("expected Pair-Verify State=2 (M2), got {state}"));
    }
    let server_epk_vec = m2_tlv
        .get(&tlv::PUBLIC_KEY)
        .ok_or_else(|| "Pair-Verify M2 missing server X25519 PublicKey (0x03)".to_string())?;
    let server_epk: [u8; 32] = server_epk_vec
        .as_slice()
        .try_into()
        .map_err(|_| format!("invalid server X25519 pubkey len {}", server_epk_vec.len()))?;
    let encrypted = m2_tlv
        .get(&tlv::ENCRYPTED_DATA)
        .ok_or_else(|| "Pair-Verify M2 missing EncryptedData (0x05)".to_string())?;

    let shared = client_esk.diffie_hellman(&X25519PublicKey::from(server_epk));
    let shared_bytes: [u8; 32] = *shared.as_bytes();
    if shared_bytes.iter().all(|&b| b == 0) {
        return Err("X25519 shared secret is all-zero".into());
    }
    let enc_key = derive_pv_encrypt_key(&shared_bytes)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&enc_key)
        .map_err(|e| format!("ChaCha20Poly1305 init failed: {e}"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&PV_NONCE_M2), encrypted.as_slice())
        .map_err(|_| "ChaCha20-Poly1305 decryption of Pair-Verify M2 failed (bad tag)".to_string())?;

    let inner = decode_tlv8(&plaintext)?;
    let inner_tlv_tags: Vec<(u8, usize)> = inner.iter().map(|(&k, v)| (k, v.len())).collect();
    let server_app_flags = inner.get(&tlv::FLAGS).map(|v| decode_u64_le(v));
    let server_identifier = inner
        .get(&tlv::IDENTIFIER)
        .map(|v| String::from_utf8_lossy(v).into_owned());

    let sig_vec = inner
        .get(&tlv::SIGNATURE)
        .ok_or_else(|| format!("decrypted M2 inner TLV missing Signature (0x0A); tags={inner_tlv_tags:?}"))?;
    let sig_arr: [u8; 64] = sig_vec
        .as_slice()
        .try_into()
        .map_err(|_| format!("unexpected M2 signature len {}", sig_vec.len()))?;
    let sig = Signature::from_bytes(&sig_arr);

    // CoreUtils `_VerifyServerM2`:
    // - When `signDataHandler` (RPIdentity) is used (no TLV Identifier 0x01): signs `server_epk || client_epk` (64B).
    // - When standard HAP identity is used (TLV Identifier 0x01 present): signs `server_epk || id || client_epk`.
    let mut signed_msg = Vec::with_capacity(64 + inner.get(&tlv::IDENTIFIER).map_or(0, Vec::len));
    signed_msg.extend_from_slice(&server_epk);
    if let Some(id_bytes) = inner.get(&tlv::IDENTIFIER) {
        signed_msg.extend_from_slice(id_bytes);
    }
    signed_msg.extend_from_slice(client_epk);

    let mut matched_peer_label = None;
    let mut matched_peer_acct_prefix = None;
    let mut signature_verified = false;
    for peer in peers {
        if let Ok(vk) = VerifyingKey::from_bytes(&peer.ed_pk)
            && vk.verify_strict(&signed_msg, &sig).is_ok()
        {
            matched_peer_label = Some(peer.label.clone());
            matched_peer_acct_prefix = Some(peer.acct_uuid.chars().take(8).collect());
            signature_verified = true;
            break;
        }
    }

    Ok(PairVerifyM2Report {
        remote_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
        reply_frame_type: FrameType::PvNext as u8,
        outer_opack_keys: Vec::new(),
        m2_tlv_tags,
        inner_tlv_tags,
        server_app_flags,
        server_identifier,
        matched_peer_label,
        matched_peer_acct_prefix,
        signature_verified,
    })
}

/// Live read-only Rapport TCP probe: connects to `addr`, sends Same-Account Pair-Verify M1
/// (`PV_Start`, `AppFlags=1`), decrypts M2 (`PV_Next`), verifies the remote iPhone/iPad's
/// Ed25519 signature against cached `RPIdentity-SameAccountDevice` keys, and closes cleanly.
pub fn probe_pair_verify_m1_m2(
    addr: SocketAddr,
    timeout: Duration,
    peers: &[KnownRapportPeer],
) -> Result<PairVerifyM2Report, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("TCP connect to {addr} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_nodelay(true);

    let client_esk = X25519StaticSecret::random_from_rng(OsRng);
    let client_epk: [u8; 32] = *X25519PublicKey::from(&client_esk).as_bytes();

    // Build M1 TLV8: State=1, PublicKey=client_epk(32B), Flags=1 (RPIdentity signDataHandler).
    let m1_tlv = encode_tlv8(&[
        (tlv::STATE, &[1u8]),
        (tlv::PUBLIC_KEY, &client_epk),
        (tlv::FLAGS, &[1u8]),
    ]);

    // Unencrypted OPACK wrapper: {"_pd": m1_tlv} (omitting `_auTy` selects RPIdentity authType=0).
    let m1_opack = opack_encode(&OpackValue::Dict(vec![(
        OpackValue::String("_pd".into()),
        OpackValue::Bytes(m1_tlv),
    )]));

    write_frame(&mut stream, FrameType::PvStart, &m1_opack)?;

    let (ftype, reply_bytes) = read_frame(&mut stream)?;
    let opack_val = opack_decode(&reply_bytes)
        .map_err(|e| format!("failed to decode M2 OPACK (frame_type={ftype}, len={}): {e}", reply_bytes.len()))?;
    let mut outer_opack_keys = Vec::new();
    let mut pd_bytes: Option<Vec<u8>> = None;
    let mut err_msg: Option<String> = None;

    if let OpackValue::Dict(pairs) = opack_val {
        for (k, v) in pairs {
            if let Some(ks) = k.as_str() {
                outer_opack_keys.push(ks.to_string());
                if ks == "_pd"
                    && let OpackValue::Bytes(b) = v
                {
                    pd_bytes = Some(b);
                } else if ks == "_em"
                    && let Some(s) = v.as_str()
                {
                    err_msg = Some(s.to_string());
                }
            }
        }
    } else {
        return Err(format!("unexpected M2 OPACK root type (frame_type={ftype})"));
    }

    if let Some(em) = err_msg {
        return Err(format!("Rapport server error (_em): {em}"));
    }
    let m2_tlv_bytes = pd_bytes.ok_or_else(|| {
        format!(
            "Rapport M2 reply missing `_pd` (frame_type={ftype}, keys={outer_opack_keys:?})"
        )
    })?;

    let mut report = verify_m2_tlv8(&client_esk, &client_epk, &m2_tlv_bytes, peers)?;
    report.remote_addr = addr;
    report.reply_frame_type = ftype;
    report.outer_opack_keys = outer_opack_keys;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn tlv8_roundtrips_and_coalesces_long_values() {
        let big = vec![0xABu8; 600];
        let enc = encode_tlv8(&[
            (tlv::STATE, &[1]),
            (tlv::ENCRYPTED_DATA, &big),
            (tlv::FLAGS, &[1]),
        ]);
        // 600B splits into 255 + 255 + 90 -> 3 chunks
        assert_eq!(enc.len(), (2 + 1) + (2 + 255) + (2 + 255) + (2 + 90) + (2 + 1));
        let dec = decode_tlv8(&enc).unwrap();
        assert_eq!(dec.get(&tlv::STATE).unwrap(), &[1]);
        assert_eq!(dec.get(&tlv::ENCRYPTED_DATA).unwrap(), &big);
        assert_eq!(dec.get(&tlv::FLAGS).unwrap(), &[1]);
    }

    #[test]
    fn verifies_synthetic_rpidentity_pair_verify_m2() {
        let client_esk = X25519StaticSecret::from([0x11u8; 32]);
        let client_epk: [u8; 32] = *X25519PublicKey::from(&client_esk).as_bytes();

        let server_esk = X25519StaticSecret::from([0x22u8; 32]);
        let server_epk: [u8; 32] = *X25519PublicKey::from(&server_esk).as_bytes();

        let server_ed_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let server_ed_pk: [u8; 32] = server_ed_sk.verifying_key().to_bytes();

        // RPIdentity signs `server_epk || client_epk` (64 bytes).
        let mut msg = Vec::with_capacity(64);
        msg.extend_from_slice(&server_epk);
        msg.extend_from_slice(&client_epk);
        let sig = server_ed_sk.sign(&msg);

        let inner_tlv = encode_tlv8(&[
            (tlv::SIGNATURE, &sig.to_bytes()),
            (tlv::FLAGS, &[1u8]),
        ]);
        let shared = server_esk.diffie_hellman(&X25519PublicKey::from(client_epk));
        let enc_key = derive_pv_encrypt_key(shared.as_bytes()).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(&enc_key).unwrap();
        let ct = cipher
            .encrypt(Nonce::from_slice(&PV_NONCE_M2), inner_tlv.as_slice())
            .unwrap();

        let m2_tlv = encode_tlv8(&[
            (tlv::STATE, &[2u8]),
            (tlv::PUBLIC_KEY, &server_epk),
            (tlv::ENCRYPTED_DATA, &ct),
        ]);

        let peers = vec![
            KnownRapportPeer {
                label: "OtherDevice".into(),
                acct_uuid: "00000000-0000-0000-0000-000000000000".into(),
                ed_pk: SigningKey::from_bytes(&[0x44u8; 32]).verifying_key().to_bytes(),
                dirk: [0u8; 16],
            },
            KnownRapportPeer {
                label: "TestiPad".into(),
                acct_uuid: "AABBCCDD-1111-2222-3333-444444444444".into(),
                ed_pk: server_ed_pk,
                dirk: [0x55u8; 16],
            },
        ];

        let rep = verify_m2_tlv8(&client_esk, &client_epk, &m2_tlv, &peers).unwrap();
        assert!(rep.signature_verified);
        assert_eq!(rep.matched_peer_label.as_deref(), Some("TestiPad"));
        assert_eq!(rep.matched_peer_acct_prefix.as_deref(), Some("AABBCCDD"));
        assert_eq!(rep.server_app_flags, Some(1));
    }
}
