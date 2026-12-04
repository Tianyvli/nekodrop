// SPDX-License-Identifier: GPL-2.0-only
//! Apple OPACK binary encoder/decoder and SipHash-2-4 `RPIdentity` AuthTag verifier.
//!
//! Used in:
//! - Gate 2: decoding 61-byte `RPIdentity-SameAccountDevice` OPACK blobs from the `Home` CKKS zone
//!   and offline-verifying `rpAD` (mDNS `_companion-link._tcp`) and BLE `0x10` NearbyInfo `auth_tag`
//!   via `SipHash-2-4(dIRK, data)` per `RPIdentity.mm`.
//! - Gate 3: encoding/decoding `rapportd` control frames and `com.apple.handoff.payload-request`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum OpackValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Uuid([u8; 16]),
    String(String),
    Bytes(Vec<u8>),
    Array(Vec<OpackValue>),
    Dict(Vec<(OpackValue, OpackValue)>),
}

impl OpackValue {
    pub fn as_dict(&self) -> Option<&[(OpackValue, OpackValue)]> {
        match self {
            OpackValue::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &str) -> Option<&OpackValue> {
        for (k, v) in self.as_dict()? {
            if let OpackValue::String(s) = k
                && s == key
            {
                return Some(v);
            }
        }
        None
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            OpackValue::Bytes(b) => Some(b),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            OpackValue::String(s) => Some(s),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            OpackValue::Int(v) => Some(*v),
            _ => None,
        }
    }
}

pub fn opack_decode(data: &[u8]) -> Result<OpackValue, String> {
    let mut table = Vec::new();
    let (val, _rest) = unpack_one(data, &mut table)?;
    Ok(val)
}

fn unpack_one<'a>(
    data: &'a [u8],
    table: &mut Vec<OpackValue>,
) -> Result<(OpackValue, &'a [u8]), String> {
    if data.is_empty() {
        return Err("OPACK: unexpected EOF".into());
    }
    let tag = data[0];
    let mut add_to_table = true;
    let (val, rest) = match tag {
        0x01 => {
            add_to_table = false;
            (OpackValue::Bool(true), &data[1..])
        }
        0x02 => {
            add_to_table = false;
            (OpackValue::Bool(false), &data[1..])
        }
        0x04 => {
            add_to_table = false;
            (OpackValue::Null, &data[1..])
        }
        0x05 => {
            if data.len() < 17 {
                return Err("OPACK: truncated UUID".into());
            }
            let mut u = [0u8; 16];
            u.copy_from_slice(&data[1..17]);
            (OpackValue::Uuid(u), &data[17..])
        }
        0x06 => {
            if data.len() < 9 {
                return Err("OPACK: truncated absolute time".into());
            }
            let raw = u64::from_le_bytes(data[1..9].try_into().unwrap());
            (OpackValue::Int(raw as i64), &data[9..])
        }
        0x08..=0x2F => {
            add_to_table = false;
            (OpackValue::Int((tag - 0x08) as i64), &data[1..])
        }
        0x30..=0x33 => {
            let n = 1usize << (tag & 0x0F);
            if data.len() < 1 + n {
                return Err("OPACK: truncated integer".into());
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&data[1..1 + n]);
            let v = u64::from_le_bytes(buf) as i64;
            (OpackValue::Int(v), &data[1 + n..])
        }
        0x35 => {
            if data.len() < 5 {
                return Err("OPACK: truncated f32".into());
            }
            let f = f32::from_le_bytes(data[1..5].try_into().unwrap()) as f64;
            (OpackValue::Float(f), &data[5..])
        }
        0x36 => {
            if data.len() < 9 {
                return Err("OPACK: truncated f64".into());
            }
            let f = f64::from_le_bytes(data[1..9].try_into().unwrap());
            (OpackValue::Float(f), &data[9..])
        }
        0x40..=0x60 => {
            let len = (tag - 0x40) as usize;
            if data.len() < 1 + len {
                return Err("OPACK: truncated short string".into());
            }
            let s = String::from_utf8_lossy(&data[1..1 + len]).into_owned();
            (OpackValue::String(s), &data[1 + len..])
        }
        0x61..=0x64 => {
            let n = (tag & 0x0F) as usize;
            if data.len() < 1 + n {
                return Err("OPACK: truncated string length".into());
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&data[1..1 + n]);
            let len = u64::from_le_bytes(buf) as usize;
            if data.len() < 1 + n + len {
                return Err("OPACK: truncated string payload".into());
            }
            let s = String::from_utf8_lossy(&data[1 + n..1 + n + len]).into_owned();
            (OpackValue::String(s), &data[1 + n + len..])
        }
        0x70..=0x90 => {
            let len = (tag - 0x70) as usize;
            if data.len() < 1 + len {
                return Err("OPACK: truncated short bytes".into());
            }
            (OpackValue::Bytes(data[1..1 + len].to_vec()), &data[1 + len..])
        }
        0x91..=0x94 => {
            let n = 1usize << ((tag & 0x0F) - 1);
            if data.len() < 1 + n {
                return Err("OPACK: truncated bytes length".into());
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&data[1..1 + n]);
            let len = u64::from_le_bytes(buf) as usize;
            if data.len() < 1 + n + len {
                return Err("OPACK: truncated bytes payload".into());
            }
            (
                OpackValue::Bytes(data[1 + n..1 + n + len].to_vec()),
                &data[1 + n + len..],
            )
        }
        0xA0..=0xC0 => {
            add_to_table = false;
            let idx = (tag - 0xA0) as usize;
            let v = table
                .get(idx)
                .cloned()
                .ok_or_else(|| format!("OPACK: invalid backref {idx}"))?;
            (v, &data[1..])
        }
        0xC1..=0xC4 => {
            add_to_table = false;
            let n = (tag - 0xC0) as usize;
            if data.len() < 1 + n {
                return Err("OPACK: truncated extended backref".into());
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&data[1..1 + n]);
            let idx = u64::from_le_bytes(buf) as usize;
            let v = table
                .get(idx)
                .cloned()
                .ok_or_else(|| format!("OPACK: invalid ext backref {idx}"))?;
            (v, &data[1 + n..])
        }
        0xD0..=0xDF => {
            add_to_table = false;
            let count = (tag & 0x0F) as usize;
            let mut ptr = &data[1..];
            let mut items = Vec::new();
            if count == 0x0F {
                while !ptr.is_empty() && ptr[0] != 0x03 {
                    let (v, next) = unpack_one(ptr, table)?;
                    items.push(v);
                    ptr = next;
                }
                if ptr.is_empty() {
                    return Err("OPACK: unterminated array".into());
                }
                ptr = &ptr[1..];
            } else {
                for _ in 0..count {
                    let (v, next) = unpack_one(ptr, table)?;
                    items.push(v);
                    ptr = next;
                }
            }
            (OpackValue::Array(items), ptr)
        }
        0xE0..=0xEF => {
            add_to_table = false;
            let count = (tag & 0x0F) as usize;
            let mut ptr = &data[1..];
            let mut entries = Vec::new();
            if count == 0x0F {
                while !ptr.is_empty() && ptr[0] != 0x03 {
                    let (k, next1) = unpack_one(ptr, table)?;
                    let (v, next2) = unpack_one(next1, table)?;
                    entries.push((k, v));
                    ptr = next2;
                }
                if ptr.is_empty() {
                    return Err("OPACK: unterminated dict".into());
                }
                ptr = &ptr[1..];
            } else {
                for _ in 0..count {
                    let (k, next1) = unpack_one(ptr, table)?;
                    let (v, next2) = unpack_one(next1, table)?;
                    entries.push((k, v));
                    ptr = next2;
                }
            }
            (OpackValue::Dict(entries), ptr)
        }
        other => return Err(format!("OPACK: unsupported tag 0x{other:02x}")),
    };

    if add_to_table && !table.contains(&val) {
        table.push(val.clone());
    }
    Ok((val, rest))
}

#[allow(dead_code)]
pub fn opack_encode(val: &OpackValue) -> Vec<u8> {
    let mut table = Vec::new();
    pack_one(val, &mut table)
}

#[allow(dead_code)]
fn pack_one(val: &OpackValue, table: &mut Vec<Vec<u8>>) -> Vec<u8> {
    let mut raw = Vec::new();
    match val {
        OpackValue::Null => raw.push(0x04),
        OpackValue::Bool(true) => raw.push(0x01),
        OpackValue::Bool(false) => raw.push(0x02),
        OpackValue::Uuid(u) => {
            raw.push(0x05);
            raw.extend_from_slice(u);
        }
        OpackValue::Int(v) => {
            let u = *v as u64;
            if *v >= 0 && u < 0x28 {
                raw.push((u as u8) + 0x08);
            } else if *v >= 0 && u <= 0xFF {
                raw.push(0x30);
                raw.push(u as u8);
            } else if *v >= 0 && u <= 0xFFFF {
                raw.push(0x31);
                raw.extend_from_slice(&(u as u16).to_le_bytes());
            } else if *v >= 0 && u <= 0xFFFF_FFFF {
                raw.push(0x32);
                raw.extend_from_slice(&(u as u32).to_le_bytes());
            } else {
                raw.push(0x33);
                raw.extend_from_slice(&u.to_le_bytes());
            }
        }
        OpackValue::Float(f) => {
            raw.push(0x36);
            raw.extend_from_slice(&f.to_le_bytes());
        }
        OpackValue::String(s) => {
            let b = s.as_bytes();
            if b.len() <= 0x20 {
                raw.push(0x40 + b.len() as u8);
            } else if b.len() <= 0xFF {
                raw.push(0x61);
                raw.push(b.len() as u8);
            } else if b.len() <= 0xFFFF {
                raw.push(0x62);
                raw.extend_from_slice(&(b.len() as u16).to_le_bytes());
            } else {
                raw.push(0x64);
                raw.extend_from_slice(&(b.len() as u32).to_le_bytes());
            }
            raw.extend_from_slice(b);
        }
        OpackValue::Bytes(b) => {
            if b.len() <= 0x20 {
                raw.push(0x70 + b.len() as u8);
            } else if b.len() <= 0xFF {
                raw.push(0x91);
                raw.push(b.len() as u8);
            } else if b.len() <= 0xFFFF {
                raw.push(0x92);
                raw.extend_from_slice(&(b.len() as u16).to_le_bytes());
            } else {
                raw.push(0x93);
                raw.extend_from_slice(&(b.len() as u32).to_le_bytes());
            }
            raw.extend_from_slice(b);
        }
        OpackValue::Array(items) => {
            let count = items.len().min(0x0F);
            raw.push(0xD0 + count as u8);
            for it in items {
                raw.extend_from_slice(&pack_one(it, table));
            }
            if items.len() >= 0x0F {
                raw.push(0x03);
            }
        }
        OpackValue::Dict(entries) => {
            let count = entries.len().min(0x0F);
            raw.push(0xE0 + count as u8);
            for (k, v) in entries {
                raw.extend_from_slice(&pack_one(k, table));
                raw.extend_from_slice(&pack_one(v, table));
            }
            if entries.len() >= 0x0F {
                raw.push(0x03);
            }
        }
    }

    if raw.len() > 1 {
        if let Some(idx) = table.iter().position(|existing| existing == &raw) {
            if idx < 0x21 {
                return vec![0xA0 + idx as u8];
            } else if idx <= 0xFF {
                return vec![0xC1, idx as u8];
            }
        } else {
            table.push(raw.clone());
        }
    }
    raw
}

/// Standard SipHash-2-4 (used by Apple `RPIdentity.mm` `authTagForData:` / `verifyAuthTagPtr:`).
pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;

    #[inline(always)]
    fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let full_blocks = data.len() / 8;
    for i in 0..full_blocks {
        let m = u64::from_le_bytes(data[i * 8..(i + 1) * 8].try_into().unwrap());
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b: u64 = ((data.len() as u64) & 0xFF) << 56;
    let tail = &data[full_blocks * 8..];
    for (idx, &byte) in tail.iter().enumerate() {
        b |= (byte as u64) << (idx * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xFF;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// Apple `RPIdentity.mm` 6-byte AuthTag (`rpAD` / NearbyInfo AuthTag):
/// `v44[0..6] = [BYTE5(h), BYTE4(h), BYTE3(h), BYTE2(h), BYTE1(h), BYTE0(h)]` where `h = SipHash-2-4(dIRK, data)`.
pub fn rp_auth_tag6(dirk: &[u8; 16], data: &[u8]) -> [u8; 6] {
    let h = siphash24(dirk, data);
    [
        ((h >> 40) & 0xFF) as u8,
        ((h >> 32) & 0xFF) as u8,
        ((h >> 24) & 0xFF) as u8,
        ((h >> 16) & 0xFF) as u8,
        ((h >> 8) & 0xFF) as u8,
        (h & 0xFF) as u8,
    ]
}

/// Summarizes an OPACK dict safely (key names + type/lengths only; never raw secret bytes).
pub fn opack_schema_summary(val: &OpackValue) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(entries) = val.as_dict() {
        for (k, v) in entries {
            let ks = match k {
                OpackValue::String(s) => s.clone(),
                other => format!("{other:?}"),
            };
            let vs = match v {
                OpackValue::Bytes(b) => format!("bytes({}B)", b.len()),
                OpackValue::String(s) => format!("str({}B)", s.len()),
                OpackValue::Int(n) => format!("int({n})"),
                OpackValue::Bool(b) => format!("bool({b})"),
                OpackValue::Uuid(_) => "uuid(16B)".into(),
                OpackValue::Float(f) => format!("float({f})"),
                OpackValue::Array(a) => format!("array({})", a.len()),
                OpackValue::Dict(d) => format!("dict({})", d.len()),
                OpackValue::Null => "null".into(),
            };
            out.insert(ks, vs);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuity_tlv::hex_encode;

    #[test]
    fn siphash24_matches_official_reference_vector() {
        // Official SipHash-2-4 test vector (Aumasson & Bernstein):
        // k = 00 01 02 ... 0f, msg = 00 01 ... 0e (15 bytes) -> 0xa129ca6149be45e5
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0..15u8).collect();
        assert_eq!(siphash24(&key, &msg), 0xa129ca6149be45e5);
    }

    #[test]
    fn opack_roundtrips_rpidentity_61byte_shape() {
        let dict = OpackValue::Dict(vec![
            (
                OpackValue::String("edPK".into()),
                OpackValue::Bytes(vec![0xAA; 32]),
            ),
            (
                OpackValue::String("dIRK".into()),
                OpackValue::Bytes(vec![0xBB; 16]),
            ),
        ]);
        let enc = opack_encode(&dict);
        // 1 (0xE2) + 5 ("edPK") + 33 (0x90 + 32B) + 5 ("dIRK") + 17 (0x80 + 16B) = 61 bytes!
        assert_eq!(enc.len(), 61);
        let dec = opack_decode(&enc).unwrap();
        assert_eq!(dec.dict_get("edPK").and_then(OpackValue::as_bytes), Some(&[0xAA; 32][..]));
        assert_eq!(dec.dict_get("dIRK").and_then(OpackValue::as_bytes), Some(&[0xBB; 16][..]));
        let tag6 = rp_auth_tag6(&[0xBB; 16], &[0x29, 0xE6, 0xA3, 0xAB, 0xB0, 0x7C]);
        assert_eq!(hex_encode(&tag6).len(), 12);
    }
}
