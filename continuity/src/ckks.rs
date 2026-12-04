// SPDX-License-Identifier: GPL-2.0-only
//! Read-only CKKS iCloud Keychain decryption pipeline:
//!   TLKShare (NSKeyedArchiver IESCiphertext -> P-384 ECDH + X9.63-KDF + AES-256-GCM)
//!   -> TLK (64B) -> synckey (AES-256-SIV) -> class key (64B)
//!   -> item key (AES-256-SIV) -> item plist (AES-256-SIV + authenticated_data_v2 + ISO-7816-4 unpad)
//!
//! Privacy invariant: ONLY extracts Continuity / Handoff / Rapport items
//! (`com.apple.continuity.encryption`, `com.apple.rapport`, `RPIdentity`, `handoff`).
//! Never prints or persists website passwords, passkeys, Wi-Fi keys, or payment items.

use crate::handoff_crypto::aes256_gcm_decrypt_arbitrary_iv;
use crate::proto::{all_bytes, decode_fields, first_bytes, first_str, first_u64};
use aes_siv::KeyInit;
use aes_siv::siv::Aes256Siv;
use base64::Engine;
use p384::ecdh::diffie_hellman;
use p384::{PublicKey, SecretKey};
use plist::{Dictionary, Value};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub enum CkFieldValue {
    Bytes(Vec<u8>),
    String(String),
    Signed(i64),
    Double(f64),
    DateSecs(f64),
    Reference(String),
}

#[derive(Debug, Clone)]
pub struct CkRecord {
    pub record_name: String,
    pub record_type: String,
    pub fields: BTreeMap<String, CkFieldValue>,
}

impl CkRecord {
    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.fields.get(key)? {
            CkFieldValue::String(s) | CkFieldValue::Reference(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_bytes(&self, key: &str) -> Option<&[u8]> {
        match self.fields.get(key)? {
            CkFieldValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        match self.fields.get(key)? {
            CkFieldValue::Signed(v) => Some(*v),
            _ => None,
        }
    }
}

fn parse_ck_field_value(raw: &[u8]) -> Option<CkFieldValue> {
    let v = decode_fields(raw).ok()?;
    if let Some(b) = first_bytes(&v, 2) {
        return Some(CkFieldValue::Bytes(b.to_vec()));
    }
    if let Some(s) = first_str(&v, 7) {
        return Some(CkFieldValue::String(s));
    }
    if let Some(u) = first_u64(&v, 4) {
        return Some(CkFieldValue::Signed(u as i64));
    }
    if let Some(u) = first_u64(&v, 5) {
        return Some(CkFieldValue::Double(f64::from_bits(u)));
    }
    if let Some(date_raw) = first_bytes(&v, 6) {
        let df = decode_fields(date_raw).ok()?;
        let bits = first_u64(&df, 1)?;
        return Some(CkFieldValue::DateSecs(f64::from_bits(bits)));
    }
    if let Some(ref_raw) = first_bytes(&v, 9) {
        let rf = decode_fields(ref_raw).ok()?;
        let rid = first_bytes(&rf, 2)?;
        let rid_f = decode_fields(rid).ok()?;
        let idval = first_bytes(&rid_f, 1)?;
        let idval_f = decode_fields(idval).ok()?;
        let target = first_str(&idval_f, 1)?;
        return Some(CkFieldValue::Reference(target));
    }
    None
}

pub fn parse_ck_record(raw: &[u8]) -> Result<CkRecord, String> {
    let f = decode_fields(raw)?;
    let record_name = first_bytes(&f, 2)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|m| first_bytes(&m, 1).map(|v| v.to_vec()))
        .and_then(|b| decode_fields(&b).ok())
        .and_then(|m| first_str(&m, 1))
        .unwrap_or_default();
    let record_type = first_bytes(&f, 3)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|m| first_str(&m, 1))
        .unwrap_or_default();

    let mut fields = BTreeMap::new();
    for fld_raw in all_bytes(&f, 7) {
        let Ok(ff) = decode_fields(fld_raw) else {
            continue;
        };
        let fname = first_bytes(&ff, 1)
            .and_then(|b| decode_fields(b).ok())
            .and_then(|m| first_str(&m, 1));
        let val = first_bytes(&ff, 2).and_then(parse_ck_field_value);
        if let (Some(k), Some(v)) = (fname, val) {
            fields.insert(k, v);
        }
    }
    Ok(CkRecord {
        record_name,
        record_type,
        fields,
    })
}

/// Parses `Cuttlefish/fetchRecoverableTLKShares` response -> `(share_records, synckey_records)`.
pub fn parse_recoverable_tlkshares_response(
    raw: &[u8],
) -> Result<(Vec<CkRecord>, Vec<CkRecord>), String> {
    let f = decode_fields(raw)?;
    let mut shares = Vec::new();
    let mut synckeys = Vec::new();

    let extract_inner = |cf_rec: &[u8]| -> Option<CkRecord> {
        let m = decode_fields(cf_rec).ok()?;
        let inner = first_bytes(&m, 2)?;
        parse_ck_record(inner).ok()
    };

    for grp_raw in all_bytes(&f, 1) {
        let Ok(g) = decode_fields(grp_raw) else {
            continue;
        };
        if let Some(sh) = first_bytes(&g, 3).and_then(extract_inner) {
            shares.push(sh);
        }
        if let Some(vk_raw) = first_bytes(&g, 2)
            && let Ok(vf) = decode_fields(vk_raw)
        {
            for fn_num in [1u32, 2, 3] {
                if let Some(rec) = first_bytes(&vf, fn_num).and_then(extract_inner) {
                    synckeys.push(rec);
                }
            }
        }
    }
    Ok((shares, synckeys))
}

/// ANSI X9.63 KDF with SHA-256.
pub fn x963_kdf_sha256(secret: &[u8], shared_info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + 32);
    let mut counter: u32 = 1;
    while out.len() < out_len {
        let mut h = Sha256::new();
        h.update(secret);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// Minimal NSKeyedArchiver expander for Apple `IESCiphertext` binary plists.
pub fn nska_expand(data: &[u8]) -> Result<Value, String> {
    let root: Value = plist::from_bytes(data).map_err(|e| format!("nska bplist: {e}"))?;
    let dict = root.as_dictionary().ok_or("nska root not dict")?;
    let objects = dict
        .get("$objects")
        .and_then(Value::as_array)
        .ok_or("nska missing $objects")?;
    let top = dict.get("$top").ok_or("nska missing $top")?;
    let start = top
        .as_dictionary()
        .and_then(|d| d.get("root"))
        .unwrap_or(top);
    Ok(resolve_nska(start, objects, 0))
}

fn resolve_nska(node: &Value, objects: &[Value], depth: usize) -> Value {
    if depth > 32 {
        return Value::String("$depth_limit".into());
    }
    match node {
        Value::Uid(uid) => {
            let idx = uid.get() as usize;
            objects
                .get(idx)
                .map(|target| resolve_nska(target, objects, depth + 1))
                .unwrap_or_else(|| Value::String("$null".into()))
        }
        Value::Dictionary(d) => {
            let is_object = d.contains_key("$class");
            let mut out = Dictionary::new();
            for (k, v) in d {
                if !k.starts_with('$') {
                    out.insert(k.clone(), resolve_nska(v, objects, depth + 1));
                }
            }
            if is_object {
                if let Some(data) = out.get("NS.data") {
                    return data.clone();
                }
                if let Some(s) = out.get("NS.string") {
                    return s.clone();
                }
                if let Some(objs) = out.get("NS.objects") {
                    return objs.clone();
                }
            }
            Value::Dictionary(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| resolve_nska(v, objects, depth + 1))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Decrypts an Apple SecurityFoundation `IESCiphertext` using a P-384 X9.63 private key.
pub fn ecies_decrypt_sf(encryption_x963: &[u8], wrapped_bplist: &[u8]) -> Result<Vec<u8>, String> {
    let scalar_bytes = if encryption_x963.len() == 145 && encryption_x963[0] == 0x04 {
        &encryption_x963[97..145]
    } else if encryption_x963.len() == 48 {
        encryption_x963
    } else {
        return Err(format!(
            "unexpected P-384 private key length {}",
            encryption_x963.len()
        ));
    };
    let secret = SecretKey::from_slice(scalar_bytes)
        .map_err(|e| format!("invalid P-384 private scalar: {e}"))?;

    let expanded = nska_expand(wrapped_bplist)?;
    let ies = expanded
        .as_dictionary()
        .ok_or("IESCiphertext did not expand to dict")?;
    let eph = ies
        .get("SFEphemeralSenderPublicKeyExternaRepresentation")
        .and_then(Value::as_data)
        .ok_or("IESCiphertext missing ephemeral pubkey")?;
    let ct = ies
        .get("SFCiphertext")
        .and_then(Value::as_data)
        .ok_or("IESCiphertext missing SFCiphertext")?;
    let tag = ies
        .get("SFIESAuthenticationCode")
        .and_then(Value::as_data)
        .ok_or("IESCiphertext missing SFIESAuthenticationCode")?;

    let eph_pub = PublicKey::from_sec1_bytes(eph)
        .map_err(|e| format!("invalid P-384 ephemeral pubkey: {e}"))?;
    let shared = diffie_hellman(secret.to_nonzero_scalar(), eph_pub.as_affine());
    let derived = x963_kdf_sha256(shared.raw_secret_bytes(), eph, 48);
    let key: [u8; 32] = derived[..32].try_into().unwrap();
    let iv = &derived[32..48];

    // SecurityFoundation appends 97 + 16 = 113 trailing bytes to SFCiphertext.
    let real_ct = if ct.len() > 113 {
        &ct[..ct.len() - 113]
    } else {
        ct
    };

    let (plain, computed_tag) = aes256_gcm_decrypt_arbitrary_iv(&key, iv, &[], real_ct);
    if computed_tag.as_slice() != tag {
        return Err("SF-ECIES AES-256-GCM tag mismatch".into());
    }
    Ok(plain)
}

pub fn siv_unwrap(key64: &[u8], wrapped: &[u8], aad: &[&[u8]]) -> Result<Vec<u8>, String> {
    let mut cipher =
        Aes256Siv::new_from_slice(key64).map_err(|e| format!("AES-256-SIV key init: {e}"))?;
    cipher
        .decrypt(aad, wrapped)
        .map_err(|_| "AES-256-SIV decrypt/auth failed".to_string())
}

fn strip_iso7816_padding(data: &[u8]) -> Result<&[u8], String> {
    for i in (0..data.len()).rev() {
        if data[i] == 0x00 {
            continue;
        }
        if data[i] == 0x80 {
            return Ok(&data[..i]);
        }
        return Err("bad ISO-7816-4 padding".into());
    }
    Ok(data)
}

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rest = unix_secs.rem_euclid(86_400) as u64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn authenticated_data_v2(
    uuid: &str,
    fields: &BTreeMap<String, CkFieldValue>,
    encver: i64,
    gen_val: i64,
    parent_key_id: &str,
) -> Vec<Vec<u8>> {
    const EXCLUDED: &[&str] = &[
        "gen",
        "pcspublickey",
        "UUID",
        "data",
        "pcsservice",
        "pcspublicidentity",
        "parentkeyref",
        "uploadver",
        "wrappedkey",
        "encver",
    ];
    let mut aad: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    aad.insert("UUID".into(), uuid.as_bytes().to_vec());
    aad.insert("encver".into(), encver.to_le_bytes().to_vec());
    aad.insert("gen".into(), gen_val.to_le_bytes().to_vec());
    aad.insert("wrappedkey".into(), parent_key_id.as_bytes().to_vec());

    if let Some(CkFieldValue::Signed(v)) = fields.get("pcsservice") {
        aad.insert("pcsservice".into(), v.to_le_bytes().to_vec());
    }
    for pcs in ["pcspublicidentity", "pcspublickey"] {
        if let Some(CkFieldValue::Bytes(b)) = fields.get(pcs) {
            aad.insert(pcs.into(), b.clone());
        }
    }
    for (name, val) in fields {
        if EXCLUDED.contains(&name.as_str()) || name.starts_with("server_") {
            continue;
        }
        match val {
            CkFieldValue::String(s) | CkFieldValue::Reference(s) => {
                aad.insert(name.clone(), s.as_bytes().to_vec());
            }
            CkFieldValue::Bytes(b) => {
                aad.insert(name.clone(), b.clone());
            }
            CkFieldValue::DateSecs(secs) => {
                aad.insert(name.clone(), format_rfc3339_utc(*secs as i64).into_bytes());
            }
            CkFieldValue::Double(d) => {
                aad.insert(name.clone(), (*d as i64).to_le_bytes().to_vec());
            }
            CkFieldValue::Signed(v) => {
                aad.insert(name.clone(), v.to_le_bytes().to_vec());
            }
        }
    }
    aad.into_values().collect()
}

pub fn unwrap_tlkshares(
    tlkshares: &[CkRecord],
    peer_id: &str,
    encryption_x963: &[u8],
) -> BTreeMap<String, Vec<u8>> {
    let mut tlks = BTreeMap::new();
    for sh in tlkshares {
        if sh.get_str("receiver") != Some(peer_id) {
            continue;
        }
        let Some(wrapped_b64) = sh.get_str("wrappedkey") else {
            continue;
        };
        let Ok(wrapped) = base64::engine::general_purpose::STANDARD.decode(wrapped_b64) else {
            continue;
        };
        let Ok(serialized) = ecies_decrypt_sf(encryption_x963, &wrapped) else {
            continue;
        };
        if let Ok(f) = decode_fields(&serialized)
            && let (Some(key_id), Some(tlk)) = (first_str(&f, 1), first_bytes(&f, 4))
        {
            tlks.insert(key_id, tlk.to_vec());
        }
    }
    tlks
}

pub fn unwrap_class_keys(
    synckeys: &[CkRecord],
    tlks: &BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, Vec<u8>> {
    let mut keys = BTreeMap::new();
    for sk in synckeys {
        let Some(parent) = sk.get_str("parentkeyref") else {
            continue;
        };
        let Some(tlk) = tlks.get(parent) else {
            continue;
        };
        let Some(wrapped_b64) = sk.get_str("wrappedkey") else {
            continue;
        };
        let Ok(wrapped) = base64::engine::general_purpose::STANDARD.decode(wrapped_b64) else {
            continue;
        };
        if let Ok(key) = siv_unwrap(tlk, &wrapped, &[]) {
            keys.insert(sk.record_name.clone(), key);
        }
    }
    keys
}

pub fn decrypt_ckks_item(item: &CkRecord, class_keys: &BTreeMap<String, Vec<u8>>) -> Option<Dictionary> {
    let parent = item.get_str("parentkeyref")?;
    let ck = class_keys.get(parent)?;
    let data = item.get_bytes("data")?;
    if data.len() <= 16 {
        return None;
    }
    let wrapped_b64 = item.get_str("wrappedkey")?;
    let wrapped = base64::engine::general_purpose::STANDARD.decode(wrapped_b64).ok()?;
    let item_key = siv_unwrap(ck, &wrapped, &[]).ok()?;

    let encver = item.get_i64("encver").unwrap_or(2);
    let gen_val = item.get_i64("gen").unwrap_or(0);
    let aad_vecs = authenticated_data_v2(&item.record_name, &item.fields, encver, gen_val, parent);

    let iv = &data[..16];
    let mut headers: Vec<&[u8]> = Vec::with_capacity(1 + aad_vecs.len());
    headers.push(iv);
    for a in &aad_vecs {
        headers.push(a.as_slice());
    }
    let raw_plain = siv_unwrap(&item_key, &data[16..], &headers).ok()?;
    let unpadded = strip_iso7816_padding(&raw_plain).ok()?;
    plist::from_bytes::<Value>(unpadded).ok()?.into_dictionary()
}

/// Sanitized metadata summary of a Continuity/Rapport Keychain item (never exposes non-Continuity items).
#[derive(Debug, Clone, Serialize)]
pub struct ContinuityItemMeta {
    pub zone: String,
    pub agrp: String,
    pub svce: String,
    pub labl: String,
    pub class: String,
    pub v_data_len: usize,
    pub inner_plist_keys: Vec<String>,
    pub key_identifier: Option<String>,
    pub has_32byte_aes_key: bool,
    pub is_wrapped_key: Option<bool>,
    pub last_used_counter: Option<i64>,
}

pub struct ExtractedContinuityMaterial {
    pub total_decrypted_items: usize,
    pub counts_by_agrp_svce: BTreeMap<String, usize>,
    pub continuity_items: Vec<ContinuityItemMeta>,
    /// Candidate 32-byte symmetric keys (in-memory only, from Continuity/Rapport items).
    pub candidate_aes_keys: Vec<(String, [u8; 32])>,
}

fn plist_str(d: &Dictionary, key: &str) -> String {
    d.get(key)
        .and_then(|v| {
            v.as_string()
                .map(str::to_string)
                .or_else(|| v.as_data().map(|b| String::from_utf8_lossy(b).into_owned()))
        })
        .unwrap_or_default()
}

fn is_continuity_related(agrp: &str, svce: &str, labl: &str) -> bool {
    let agrp_l = agrp.to_ascii_lowercase();
    let svce_l = svce.to_ascii_lowercase();
    let labl_l = labl.to_ascii_lowercase();
    // Skip bulk PCS history blobs (counted separately in buckets) so real Continuity/Rapport items stand out.
    if agrp_l.starts_with("com.apple.protectedcloudstorage") {
        return false;
    }
    let hay = format!("{agrp_l} {svce_l} {labl_l}");
    [
        "continuity",
        "handoff",
        "rapport",
        "rpidentity",
        "sharing",
        "companion",
        "pasteboard",
        "useractivity",
        "autounlock",
        "devicepairing",
    ]
    .iter()
    .any(|kw| hay.contains(kw))
        || agrp_l == "apple"
}

fn collect_32byte_keys_from_value(
    prefix: &str,
    val: &Value,
    out: &mut Vec<(String, [u8; 32])>,
) {
    match val {
        Value::Data(b) if b.len() == 32 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(b);
            out.push((prefix.to_string(), k));
        }
        Value::Dictionary(d) => {
            for (k, v) in d {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_32byte_keys_from_value(&path, v, out);
            }
        }
        Value::Array(arr) => {
            for (idx, v) in arr.iter().enumerate() {
                collect_32byte_keys_from_value(&format!("{prefix}[{idx}]"), v, out);
            }
        }
        _ => {}
    }
}

pub fn extract_continuity_material(
    zone_items: &[(String, Vec<Dictionary>)],
) -> ExtractedContinuityMaterial {
    let mut total_decrypted_items = 0usize;
    let mut counts_by_agrp_svce: BTreeMap<String, usize> = BTreeMap::new();
    let mut continuity_items = Vec::new();
    let mut candidate_aes_keys = Vec::new();

    for (zone, items) in zone_items {
        for item in items {
            total_decrypted_items += 1;
            let agrp = plist_str(item, "agrp");
            let svce = plist_str(item, "svce");
            let labl = plist_str(item, "labl");
            let class = plist_str(item, "class");

            // Aggregate only non-sensitive group/service bucket counts; mask website/user labels.
            let bucket = if class == "inet" || svce.is_empty() {
                format!("{zone} | agrp={agrp} | class={class}")
            } else if is_continuity_related(&agrp, &svce, &labl) {
                format!("{zone} | agrp={agrp} | svce={svce}")
            } else {
                format!("{zone} | agrp={agrp} | class={class} (non-continuity)")
            };
            *counts_by_agrp_svce.entry(bucket).or_insert(0) += 1;

            if !is_continuity_related(&agrp, &svce, &labl) {
                continue;
            }

            let v_data = item.get("v_Data").and_then(Value::as_data).unwrap_or(&[]);
            let mut inner_plist_keys = Vec::new();
            let mut key_identifier = None;
            let mut is_wrapped_key = None;
            let mut last_used_counter = None;
            let before = candidate_aes_keys.len();

            if v_data.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(v_data);
                candidate_aes_keys.push((format!("{zone}:{svce}:{labl}:v_Data"), k));
            } else if let Ok(inner_val) = plist::from_bytes::<Value>(v_data) {
                if let Some(d) = inner_val.as_dictionary() {
                    inner_plist_keys = d.keys().cloned().collect();
                    key_identifier = d
                        .get("keyIdentifier")
                        .and_then(Value::as_string)
                        .map(str::to_string);
                    is_wrapped_key = d.get("isWrappedKey").and_then(Value::as_boolean);
                    last_used_counter = d.get("lastUsedCounter").and_then(Value::as_signed_integer);
                }
                let label_tag = format!("{zone}:{svce}:{}", key_identifier.as_deref().unwrap_or(&labl));
                collect_32byte_keys_from_value(&label_tag, &inner_val, &mut candidate_aes_keys);
            } else if let Ok(expanded) = nska_expand(v_data) {
                if let Some(d) = expanded.as_dictionary() {
                    inner_plist_keys = d.keys().cloned().collect();
                }
                let label_tag = format!("{zone}:{svce}:{labl}(nska)");
                collect_32byte_keys_from_value(&label_tag, &expanded, &mut candidate_aes_keys);
            }

            continuity_items.push(ContinuityItemMeta {
                zone: zone.clone(),
                agrp,
                svce,
                labl,
                class,
                v_data_len: v_data.len(),
                inner_plist_keys,
                key_identifier,
                has_32byte_aes_key: candidate_aes_keys.len() > before,
                is_wrapped_key,
                last_used_counter,
            });
        }
    }

    ExtractedContinuityMaterial {
        total_decrypted_items,
        counts_by_agrp_svce,
        continuity_items,
        candidate_aes_keys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::continuity_tlv::hex_encode;
    use crate::handoff_crypto::decode_hex;

    #[test]
    fn x963_kdf_matches_sec1_vector() {
        let z = decode_hex("96c05619d56c328ab95fe84b18264b08725b85e33fd34f08").unwrap();
        let out = x963_kdf_sha256(&z, b"", 16);
        assert_eq!(hex_encode(&out), "443024c3dae66b95e6f5670601558f71");
    }

    #[test]
    fn aes_siv_and_iso7816_roundtrip() {
        let key = [0x22u8; 64];
        let mut cipher = Aes256Siv::new_from_slice(&key).unwrap();
        let plain = b"hello continuity\x80\x00\x00";
        let aad: &[&[u8]] = &[b"iv12345678901234", b"UUID-1"];
        let sealed = cipher.encrypt(aad, plain).unwrap();
        let out = siv_unwrap(&key, &sealed, aad).unwrap();
        assert_eq!(strip_iso7816_padding(&out).unwrap(), b"hello continuity");
    }

    #[test]
    fn formats_rfc3339_utc_correctly() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
