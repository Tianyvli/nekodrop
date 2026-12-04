// SPDX-License-Identifier: GPL-2.0-only
//! AES-256-GCM decryption for Apple BLE Continuity Type `0x0C` (Handoff / Universal Clipboard).
//!
//! Wire format (per `seemoo-lab/handoff-ble-viewer` and NIST SP 800-38D §7.1):
//! - Key: 256-bit symmetric AES key from `com.apple.continuity.encryption` (`keyData`)
//! - AAD: 1 byte = `[clipboard_byte]` (`value[0]`, e.g. `0x08` or `0x00`)
//! - IV:  2 bytes = `value[1..3]` (non-96-bit IV -> J0 derived via GHASH per SP 800-38D)
//! - Tag: 1 byte  = `value[3]` (truncated MSB of the 16-byte GCM authentication tag)
//! - CT:  10 bytes = `value[4..14]`

use crate::continuity_tlv::{HandoffFrame, hex_encode};
use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit};
use ghash::GHash;
use ghash::universal_hash::UniversalHash;
use serde::Serialize;

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DecryptedHandoff {
    pub status_byte: u8,
    pub activity_hash_hex: String,
    pub flag_byte: u8,
    pub unknown_byte: u8,
    pub has_url: bool,
    pub has_file_provider_url: bool,
    pub has_cloud_docs: bool,
    pub pasteboard_available: bool,
    pub pasteboard_version_bit: bool,
    pub auto_pull_on_receiver: bool,
    pub plaintext_hex: String,
}

#[allow(dead_code)]
fn inc32(counter: &[u8; 16]) -> [u8; 16] {
    let mut out = *counter;
    let c = u32::from_be_bytes([out[12], out[13], out[14], out[15]]).wrapping_add(1);
    out[12..16].copy_from_slice(&c.to_be_bytes());
    out
}

#[allow(dead_code)]
fn ghash_padded(ghash: &mut GHash, data: &[u8]) {
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        ghash.update(&[block.into()]);
    }
}

/// Standard NIST SP 800-38D AES-256-GCM supporting arbitrary IV lengths (including Apple's 2-byte IV)
/// and returning `(plaintext, full_16byte_tag)`.
#[allow(dead_code)]
pub fn aes256_gcm_decrypt_arbitrary_iv(
    key: &[u8; 32],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let cipher = Aes256::new(key.into());

    // H = E_K(0^128)
    let mut h_block = [0u8; 16];
    cipher.encrypt_block((&mut h_block).into());

    // J0 per NIST SP 800-38D §7.1
    let j0: [u8; 16] = if iv.len() == 12 {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(iv);
        b[15] = 1;
        b
    } else {
        let mut g = GHash::new(&h_block.into());
        ghash_padded(&mut g, iv);
        let mut len_block = [0u8; 16];
        let iv_bits = (iv.len() as u64) * 8;
        len_block[8..16].copy_from_slice(&iv_bits.to_be_bytes());
        g.update(&[len_block.into()]);
        g.finalize().into()
    };

    // GCTR decryption starting from inc32(J0)
    let mut ctr = inc32(&j0);
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        let mut keystream = ctr;
        cipher.encrypt_block((&mut keystream).into());
        for (i, &c) in chunk.iter().enumerate() {
            plaintext.push(c ^ keystream[i]);
        }
        ctr = inc32(&ctr);
    }

    // GHASH(AAD || pad || CT || pad || len64(AAD) || len64(CT))
    let mut g = GHash::new(&h_block.into());
    ghash_padded(&mut g, aad);
    ghash_padded(&mut g, ciphertext);
    let mut len_block = [0u8; 16];
    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (ciphertext.len() as u64) * 8;
    len_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_block[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    g.update(&[len_block.into()]);
    let s: [u8; 16] = g.finalize().into();

    // T = S XOR E_K(J0)
    let mut ej0 = j0;
    cipher.encrypt_block((&mut ej0).into());
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }

    (plaintext, tag)
}

/// Decrypts an Apple BLE `0x0C` Handoff frame with a 32-byte Continuity encryption key.
/// Returns `Some(DecryptedHandoff)` iff the 1-byte truncated GCM tag matches and payload has 10 bytes.
#[allow(dead_code)]
pub fn decrypt_handoff_frame(key: &[u8; 32], frame: &HandoffFrame) -> Option<DecryptedHandoff> {
    let iv = decode_hex(&frame.iv_hex)?;
    let ct = decode_hex(&frame.encrypted_payload_hex)?;
    if iv.len() != 2 || ct.len() < 10 {
        return None;
    }
    let aad = [frame.clipboard_byte];
    let (plain, tag) = aes256_gcm_decrypt_arbitrary_iv(key, &iv, &aad, &ct);
    if tag[0] != frame.auth_tag {
        return None;
    }
    let flag_byte = plain[8];
    Some(DecryptedHandoff {
        status_byte: plain[0],
        activity_hash_hex: hex_encode(&plain[1..8]),
        flag_byte,
        unknown_byte: plain[9],
        has_url: (flag_byte & 0x01) != 0,
        has_file_provider_url: (flag_byte & 0x02) != 0,
        has_cloud_docs: (flag_byte & 0x04) != 0,
        pasteboard_available: (flag_byte & 0x08) != 0,
        pasteboard_version_bit: (flag_byte & 0x10) != 0,
        auto_pull_on_receiver: (flag_byte & 0x20) != 0,
        plaintext_hex: hex_encode(&plain),
    })
}

#[allow(dead_code)]
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)? as u8;
        let lo = (b[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    #[test]
    fn matches_standard_aes256_gcm_for_96bit_iv() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let aad = [0x08u8];
        let pt = b"0123456789";

        let std_cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = std_cipher
            .encrypt(Nonce::from_slice(&iv), Payload { msg: pt, aad: &aad })
            .unwrap();
        let (ct, expected_tag) = sealed.split_at(pt.len());

        let (dec, tag) = aes256_gcm_decrypt_arbitrary_iv(&key, &iv, &aad, ct);
        assert_eq!(dec, pt);
        assert_eq!(tag, expected_tag);
    }

    #[test]
    fn nist_sp800_38d_non_96bit_iv_vector_case17() {
        // NIST GCM Test Case 17 (AES-256, 64-bit IV = 8 bytes):
        // Key = feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308
        // IV  = cafebabefacedbad
        // PT  = d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
        //       1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39
        // AAD = feedfacedeadbeeffeedfacedeadbeefabaddad2
        // CT  = c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0
        //       feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f
        // Tag = 3a337dbf46a792c45e454913fe2ea8f2
        let key: [u8; 32] = decode_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
            .unwrap()
            .try_into()
            .unwrap();
        let iv = decode_hex("cafebabefacedbad").unwrap();
        let aad = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2").unwrap();
        let expected_pt = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        )
        .unwrap();
        let ct = decode_hex(
            "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0\
             feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f",
        )
        .unwrap();
        let expected_tag = decode_hex("3a337dbf46a792c45e454913fe2ea8f2").unwrap();

        let (pt, tag) = aes256_gcm_decrypt_arbitrary_iv(&key, &iv, &aad, &ct);
        assert_eq!(pt, expected_pt);
        assert_eq!(tag.as_slice(), expected_tag.as_slice());
    }

    #[test]
    fn roundtrips_2byte_iv_handoff_clipboard_frame() {
        let key = [0x7Au8; 32];
        let iv = [0xF6u8, 0x62u8];
        let aad = [0x08u8];
        let plain = [0x01, 0x88, 0x08, 0x5c, 0x34, 0x2d, 0xc9, 0xed, 0x18, 0x00]; // pasteboardAvailable + versionBit

        // Encrypt using CTR/GHASH (symmetric decryption of plain gives ct, wait: GHASH uses ciphertext!).
        // Compute CT via GCTR then tag via decrypt_arbitrary_iv on CT:
        let (ct, _) = aes256_gcm_decrypt_arbitrary_iv(&key, &iv, &aad, &plain);
        let (pt_back, tag) = aes256_gcm_decrypt_arbitrary_iv(&key, &iv, &aad, &ct);
        assert_eq!(pt_back, plain);

        let frame = HandoffFrame {
            clipboard_byte: 0x08,
            clipboard_flag_set: true,
            iv_le: u16::from_le_bytes(iv),
            iv_hex: hex_encode(&iv),
            auth_tag: tag[0],
            encrypted_payload_hex: hex_encode(&ct),
            raw_len: 14,
        };
        let dec = decrypt_handoff_frame(&key, &frame).unwrap();
        assert_eq!(dec.status_byte, 0x01);
        assert_eq!(dec.activity_hash_hex, "88085c342dc9ed");
        assert!(dec.pasteboard_available);
        assert!(dec.pasteboard_version_bit);
    }
}
