// SPDX-License-Identifier: GPL-2.0-only
//! RFC 5054 2048-bit SRP-6a implementations for Apple GrandSlam (GSA) and EscrowProxy,
//! plus Apple's KeyVaultMessage binary section framing.

use hmac::Hmac;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

/// RFC 5054 2048-bit group modulus N (g = 2).
const N_HEX: &str = concat!(
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E075",
    "7767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE8",
    "2918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A",
    "23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA",
    "032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8",
    "E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73",
);
const G: u32 = 2;

fn group_n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).expect("RFC 5054 N")
}

fn sha256_parts(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}

/// Apple GSA password KDF: PBKDF2-HMAC-SHA256 over SHA256(password) ("s2k") or hex(SHA256(password)) ("s2k_fo").
pub fn gsa_password_key(password: &str, protocol: &str, salt: &[u8], rounds: u32) -> Vec<u8> {
    let digest = Sha256::digest(password.as_bytes());
    let input: Vec<u8> = if protocol == "s2k_fo" {
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into_bytes()
    } else {
        digest.to_vec()
    };
    let mut key = vec![0u8; 32];
    let _ = pbkdf2::pbkdf2::<Hmac<Sha256>>(&input, salt, rounds, &mut key);
    key
}

pub struct SrpProof {
    pub m1: Vec<u8>,
    pub m2: Vec<u8>,
    pub key: Vec<u8>,
}

impl SrpProof {
    pub fn server_proved(&self, server_m2: &[u8]) -> bool {
        self.m2 == server_m2
    }
}

pub struct SrpClient2048 {
    a: BigUint,
    a_pub: Vec<u8>, // minimal big-endian (trimmed)
}

impl SrpClient2048 {
    pub fn new() -> Self {
        Self::with_secret(&rand::random::<[u8; 32]>())
    }

    pub fn with_secret(a_bytes: &[u8]) -> Self {
        let a = BigUint::from_bytes_be(a_bytes);
        let a_pub = BigUint::from(G).modpow(&a, &group_n()).to_bytes_be();
        Self { a, a_pub }
    }

    pub fn public_a(&self) -> &[u8] {
        &self.a_pub
    }

    /// Apple GSA SRP-6a: `x = H(salt || H(":" || key))` (no username in x).
    pub fn prove_gsa(
        &self,
        account: &str,
        key: &[u8],
        salt: &[u8],
        b_pub: &[u8],
    ) -> Result<SrpProof, String> {
        let inner = sha256_parts(&[b":", key]);
        self.prove_with_inner(account.as_bytes(), &inner, salt, b_pub)
    }

    /// Apple EscrowProxy SRP-6a: `x = H(salt || H(dsid || ":" || passcode))` (trimmed A & B).
    pub fn prove_escrow(
        &self,
        dsid: &[u8],
        passcode: &[u8],
        salt: &[u8],
        b_pub: &[u8],
    ) -> Result<SrpProof, String> {
        let inner = sha256_parts(&[dsid, b":", passcode]);
        self.prove_with_inner(dsid, &inner, salt, b_pub)
    }

    fn prove_with_inner(
        &self,
        username: &[u8],
        inner_hash: &[u8],
        salt: &[u8],
        b_pub: &[u8],
    ) -> Result<SrpProof, String> {
        let n = group_n();
        let b = BigUint::from_bytes_be(b_pub);
        if (&b % &n) == BigUint::ZERO {
            return Err("server B is zero mod N".into());
        }
        let n_bytes = n.to_bytes_be();
        let mut g_padded = vec![0u8; n_bytes.len()];
        *g_padded.last_mut().unwrap() = G as u8;

        let b_norm = b.to_bytes_be();
        let k = BigUint::from_bytes_be(&sha256_parts(&[&n_bytes, &g_padded]));
        let u = BigUint::from_bytes_be(&sha256_parts(&[&self.a_pub, &b_norm]));
        let x = BigUint::from_bytes_be(&sha256_parts(&[salt, inner_hash]));

        let g = BigUint::from(G);
        let kgx = (&k * g.modpow(&x, &n)) % &n;
        let base = ((&b + &n) - kgx) % &n;
        let s = base.modpow(&(&self.a + &u * &x), &n);
        let key = sha256_parts(&[&s.to_bytes_be()]);

        let mut hn_xor_hg = sha256_parts(&[&n_bytes]);
        for (p, q) in hn_xor_hg.iter_mut().zip(sha256_parts(&[&g_padded])) {
            *p ^= q;
        }
        let m1 = sha256_parts(&[
            &hn_xor_hg,
            &sha256_parts(&[username]),
            salt,
            &self.a_pub,
            &b_norm,
            &key,
        ]);
        let m2 = sha256_parts(&[&self.a_pub, &m1, &key]);
        Ok(SrpProof { m1, m2, key })
    }
}

/// Apple KeyVault binary container used by EscrowProxy (`srp_init`, `recover`, inner blob):
/// `total_len:u32be | header | (section_count+1)*u32be offsets | body(len:u32be || data)...`
pub struct KeyVaultMessage {
    header: Vec<u8>,
    sections: Vec<Vec<u8>>,
}

impl KeyVaultMessage {
    pub fn new(header: Vec<u8>) -> Self {
        Self {
            header,
            sections: Vec::new(),
        }
    }

    pub fn section(&mut self, data: &[u8]) {
        let mut s = Vec::with_capacity(4 + data.len());
        s.extend_from_slice(&(data.len() as u32).to_be_bytes());
        s.extend_from_slice(data);
        self.sections.push(s);
    }

    pub fn section_sized(&mut self, data: &[u8], slot_size: usize) -> Result<(), String> {
        let total = 4 + data.len();
        if total > slot_size {
            return Err(format!("section slot {slot_size} < actual {total}"));
        }
        let mut s = Vec::with_capacity(slot_size);
        s.extend_from_slice(&(data.len() as u32).to_be_bytes());
        s.extend_from_slice(data);
        s.resize(slot_size, 0);
        self.sections.push(s);
        Ok(())
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mut offsets = Vec::with_capacity(self.sections.len() + 1);
        for s in &self.sections {
            offsets.push(body.len() as u32);
            body.extend_from_slice(s);
        }
        offsets.push(body.len() as u32);

        let total_len = 4 + self.header.len() + offsets.len() * 4 + body.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&(total_len as u32).to_be_bytes());
        out.extend_from_slice(&self.header);
        for off in offsets {
            out.extend_from_slice(&off.to_be_bytes());
        }
        out.extend_from_slice(&body);
        out
    }
}

pub fn unpack_keyvault_message(
    bin: &[u8],
    header_len: usize,
    section_count: usize,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let total_hdr = 4 + header_len + (section_count + 1) * 4;
    if bin.len() < total_hdr {
        return Err(format!(
            "KeyVaultMessage too short: {} < {}",
            bin.len(),
            total_hdr
        ));
    }
    let header = bin[4..4 + header_len].to_vec();
    let offsets_start = 4 + header_len;
    let mut sections = Vec::with_capacity(section_count);
    for i in 0..section_count {
        let off_pos = offsets_start + i * 4;
        let off = u32::from_be_bytes(bin[off_pos..off_pos + 4].try_into().unwrap()) as usize;
        let start = total_hdr + off;
        if start + 4 > bin.len() {
            return Err(format!("KeyVaultMessage section {i} length out of bounds"));
        }
        let size = u32::from_be_bytes(bin[start..start + 4].try_into().unwrap()) as usize;
        if start + 4 + size > bin.len() {
            return Err(format!("KeyVaultMessage section {i} data out of bounds"));
        }
        sections.push(bin[start + 4..start + 4 + size].to_vec());
    }
    Ok((header, sections))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuity_tlv::hex_encode;

    #[test]
    fn keyvault_pack_matches_exact_wire_vector() {
        let mut m = KeyVaultMessage::new(b"HHHH".to_vec());
        m.section(b"AB");
        m.section(b"CDE");
        let packed = m.pack();
        assert_eq!(
            hex_encode(&packed),
            "000000214848484800000000000000060000000d00000002414200000003434445"
        );
        let (hdr, secs) = unpack_keyvault_message(&packed, 4, 2).unwrap();
        assert_eq!(hdr, b"HHHH");
        assert_eq!(secs, vec![b"AB".to_vec(), b"CDE".to_vec()]);
    }

    #[test]
    fn keyvault_section_sized_roundtrips() {
        let mut m = KeyVaultMessage::new(vec![0u8; 24]);
        m.section_sized(b"id", 20).unwrap();
        m.section(b"proof");
        let packed = m.pack();
        let (_, secs) = unpack_keyvault_message(&packed, 24, 2).unwrap();
        assert_eq!(secs[0], b"id");
        assert_eq!(secs[1], b"proof");
    }

    #[test]
    fn escrow_srp_roundtrips_with_padded_server_b() {
        let n = group_n();
        let n_bytes = n.to_bytes_be();
        let mut g_padded = vec![0u8; n_bytes.len()];
        *g_padded.last_mut().unwrap() = G as u8;
        let g = BigUint::from(G);
        let k = BigUint::from_bytes_be(&sha256_parts(&[&n_bytes, &g_padded]));

        let dsid = b"1234567890";
        let passcode = b"123456";
        let salt = b"0123456789abcdef";
        let x = BigUint::from_bytes_be(&sha256_parts(&[salt, &sha256_parts(&[dsid, b":", passcode])]));
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[7u8; 32]);
        let b_val = ((&k * &v) + g.modpow(&b, &n)) % &n;
        // Pad B to 256 bytes like escrowproxy does.
        let mut b_padded = vec![0u8; n_bytes.len()];
        let b_raw = b_val.to_bytes_be();
        b_padded[n_bytes.len() - b_raw.len()..].copy_from_slice(&b_raw);

        let client = SrpClient2048::with_secret(&[5u8; 32]);
        let proof = client.prove_escrow(dsid, passcode, salt, &b_padded).unwrap();

        let a_int = BigUint::from_bytes_be(client.public_a());
        let u = BigUint::from_bytes_be(&sha256_parts(&[client.public_a(), &b_raw]));
        let s = (a_int * v.modpow(&u, &n)).modpow(&b, &n);
        let server_k = sha256_parts(&[&s.to_bytes_be()]);
        assert_eq!(proof.key, server_k);
        let server_m2 = sha256_parts(&[client.public_a(), &proof.m1, &server_k]);
        assert!(proof.server_proved(&server_m2));
    }

    #[test]
    fn gsa_srp_roundtrips() {
        let n = group_n();
        let n_bytes = n.to_bytes_be();
        let mut g_padded = vec![0u8; n_bytes.len()];
        *g_padded.last_mut().unwrap() = G as u8;
        let g = BigUint::from(G);
        let k = BigUint::from_bytes_be(&sha256_parts(&[&n_bytes, &g_padded]));

        let salt = b"saltsalt12345678";
        let pw_key = gsa_password_key("hunter2", "s2k", salt, 100);
        let x = BigUint::from_bytes_be(&sha256_parts(&[salt, &sha256_parts(&[b":", &pw_key])]));
        let v = g.modpow(&x, &n);
        let b = BigUint::from_bytes_be(&[9u8; 32]);
        let b_val = ((&k * &v) + g.modpow(&b, &n)) % &n;

        let client = SrpClient2048::with_secret(&[3u8; 32]);
        let proof = client
            .prove_gsa("user@example.com", &pw_key, salt, &b_val.to_bytes_be())
            .unwrap();
        let u = BigUint::from_bytes_be(&sha256_parts(&[client.public_a(), &b_val.to_bytes_be()]));
        let s = (BigUint::from_bytes_be(client.public_a()) * v.modpow(&u, &n)).modpow(&b, &n);
        let server_k = sha256_parts(&[&s.to_bytes_be()]);
        assert_eq!(proof.key, server_k);
    }
}
