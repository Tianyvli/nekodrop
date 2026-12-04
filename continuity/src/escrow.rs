// SPDX-License-Identifier: GPL-2.0-only
//! Apple EscrowProxy client (non-destructive GETRECORDS + gated SRP_INIT/RECOVER)
//! and offline OTBottle recovery into the sponsor peer's P-384 encryption private key.

use crate::apple_auth::{ReadOnlyAnisette, http_client};
use crate::handoff_crypto::aes256_gcm_decrypt_arbitrary_iv;
use crate::proto::{decode_fields, first_bytes, first_str};
use crate::srp::{KeyVaultMessage, SrpClient2048, unpack_keyvault_message};
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use hkdf::Hkdf;
use hmac::Hmac;
use plist::{Dictionary, Value};
use serde::Serialize;
use sha2::{Sha256, Sha384};
use uuid::Uuid;

const ESCROW_USER_AGENT: &str = "com.apple.sbd/638.100.48 com.apple.iCloudHelper/282";
const ESCROW_SERVICE_IDENTITY: &str = "com.apple.AuthKit/1 (com.apple.sbd/638.100.48)";
const USER_ACTION_LABEL: &str = "com.apple.sbd: escrow recovery";
const HKDF_INFO_SYM: &[u8] = b"Escrow Symmetric Key";

#[derive(Debug, Clone, Serialize)]
pub struct EscrowRecordSummary {
    pub label: String,
    pub bottle_id: Option<String>,
    pub serial: Option<String>,
    pub build: Option<String>,
    pub device_name: Option<String>,
    pub passcode_generation: Option<i64>,
    pub timestamp: Option<String>,
}

pub struct EscrowClient<'a> {
    host: String,
    email: &'a str,
    pet: &'a str,
}

impl<'a> EscrowClient<'a> {
    pub fn new(host: &str, email: &'a str, pet: &'a str) -> Self {
        Self {
            host: host.trim_end_matches('/').to_string(),
            email,
            pet,
        }
    }

    fn invoke(
        &self,
        url_slug: &str,
        body_dict: Dictionary,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Dictionary, String> {
        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &Value::Dictionary(body_dict))
            .map_err(|e| format!("encode escrow plist: {e}"))?;

        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", self.email, self.pet))
        );
        let url = format!("{}/escrowproxy/api/{url_slug}", self.host);
        let client = http_client()?;
        let mut req = client
            .post(&url)
            .header("Authorization", auth)
            .header("User-Agent", ESCROW_USER_AGENT)
            .header("Accept", "*/*")
            .header("Accept-Language", "en-US,en;q=0.9")
            .header("X-Apple-I-Locale", "en_US")
            .header("x-apple-i-device-type", "1")
            .header("Content-Type", "application/x-apple-plst")
            .header(
                "X-Mme-Client-Info",
                anisette.service_client_info(ESCROW_SERVICE_IDENTITY),
            )
            .body(xml);
        for (k, v) in anisette.headers()? {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .map_err(|e| format!("escrowproxy/{url_slug} send: {e}"))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .map_err(|e| format!("escrowproxy/{url_slug} body: {e}"))?;
        let parsed = plist::from_bytes::<Value>(&bytes).ok();
        if !(200..300).contains(&status) {
            return Err(format!("escrowproxy/{url_slug} HTTP {status}: {parsed:?}"));
        }
        let dict = parsed
            .and_then(|v| v.into_dictionary())
            .ok_or_else(|| format!("escrowproxy/{url_slug}: non-dictionary plist"))?;
        if let Some(ec) = dict.get("errorCode").and_then(Value::as_signed_integer)
            && ec != 0
        {
            let msg = dict
                .get("message")
                .and_then(Value::as_string)
                .unwrap_or("unknown");
            return Err(format!("escrowproxy/{url_slug} errorCode={ec}: {msg}"));
        }
        Ok(dict)
    }

    fn base_req(cmd: &str, label: &str, txn: &str) -> Dictionary {
        let mut d = Dictionary::new();
        d.insert("command".into(), Value::String(cmd.into()));
        d.insert("label".into(), Value::String(label.into()));
        d.insert("transactionUUID".into(), Value::String(txn.into()));
        d.insert("userActionLabel".into(), Value::String(USER_ACTION_LABEL.into()));
        d.insert("version".into(), Value::Integer(1.into()));
        d
    }

    /// Non-destructive `GETRECORDS` — lists backed-up escrow device metadata; spends 0 attempts.
    pub fn list_records(&self, anisette: &mut ReadOnlyAnisette) -> Result<Vec<EscrowRecordSummary>, String> {
        let txn = Uuid::new_v4().to_string().to_ascii_uppercase();
        let req = Self::base_req("GETRECORDS", "com.apple.securebackup.record", &txn);
        let resp = self.invoke("get_records", req, anisette)?;
        let entries = resp
            .get("metadataList")
            .or_else(|| resp.get("metadata_list"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut out = Vec::new();
        for item in entries {
            let Some(d) = item.as_dictionary() else {
                continue;
            };
            let label = d
                .get("label")
                .and_then(Value::as_string)
                .unwrap_or_default()
                .to_string();
            let meta = d
                .get("metadata")
                .and_then(Value::as_string)
                .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
                .and_then(|raw| plist::from_bytes::<Value>(&raw).ok())
                .and_then(|v| v.into_dictionary())
                .unwrap_or_default();

            let client_meta = meta
                .get("ClientMetadata")
                .and_then(Value::as_dictionary);
            let device_name = client_meta
                .and_then(|cm| cm.get("SecureBackupMetadataDeviceName").or_else(|| cm.get("device_name")))
                .and_then(Value::as_string)
                .map(str::to_string);
            let build = meta
                .get("build")
                .or_else(|| client_meta.and_then(|cm| cm.get("build")))
                .and_then(Value::as_string)
                .map(str::to_string);
            let serial = meta
                .get("serial")
                .and_then(Value::as_string)
                .map(str::to_string);
            let bottle_id = meta
                .get("bottleID")
                .and_then(Value::as_string)
                .map(str::to_string);
            let passcode_generation = meta
                .get("passcode_generation")
                .and_then(Value::as_signed_integer);
            let timestamp = meta
                .get("com.apple.securebackup.timestamp")
                .and_then(Value::as_string)
                .map(str::to_string);

            out.push(EscrowRecordSummary {
                label,
                bottle_id,
                serial,
                build,
                device_name,
                passcode_generation,
                timestamp,
            });
        }
        Ok(out)
    }

    /// IRREVERSIBLE: Spends 1 of 10 escrow attempts on Apple's HSM to recover `BottledPeerEntropy`.
    /// Refuses unless `confirm_irreversible == true`.
    pub fn try_recover_escrow(
        &self,
        label: &str,
        passcode: &[u8],
        confirm_irreversible: bool,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Vec<u8>, String> {
        if !confirm_irreversible {
            return Err(
                "REFUSED: try_recover_escrow spends 1 of 10 irreversible escrow attempts; pass --confirm-irreversible".into(),
            );
        }

        let txn = Uuid::new_v4().to_string().to_ascii_uppercase();
        let srp = SrpClient2048::new();

        // 1) srp_init
        let mut init_req = Self::base_req("SRP_INIT", label, &txn);
        init_req.insert(
            "blob".into(),
            Value::String(base64::engine::general_purpose::STANDARD.encode(srp.public_a())),
        );
        let init_resp = self.invoke("srp_init", init_req, anisette)?;
        let dsid = init_resp
            .get("dsid")
            .and_then(|v| {
                v.as_string()
                    .map(str::to_string)
                    .or_else(|| v.as_unsigned_integer().map(|n| n.to_string()))
                    .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
            })
            .ok_or("escrow srp_init missing dsid")?;
        let club_type_id = init_resp
            .get("clubTypeID")
            .and_then(|v| {
                v.as_unsigned_integer()
                    .or_else(|| v.as_signed_integer().and_then(|n| u64::try_from(n).ok()))
            });
        let resp_blob_b64 = init_resp
            .get("respBlob")
            .and_then(Value::as_string)
            .ok_or("escrow srp_init missing respBlob")?;
        let resp_blob = base64::engine::general_purpose::STANDARD
            .decode(resp_blob_b64)
            .map_err(|e| format!("decode srp_init respBlob: {e}"))?;

        let (mut header, sections) = unpack_keyvault_message(&resp_blob, 24, 3)?;
        let (id_section, salt, b_pub) = (&sections[0], &sections[1], &sections[2]);

        // 2) SRP-6a proof
        let proof = srp.prove_escrow(dsid.as_bytes(), passcode, salt, b_pub)?;

        // 3) recover
        let ver: u32 = if club_type_id == Some(1) { 2 } else { 0 };
        header[0..4].copy_from_slice(&165u32.to_be_bytes());
        header[4..8].copy_from_slice(&ver.to_be_bytes());
        let mut payload = KeyVaultMessage::new(header);
        payload.section_sized(id_section, 20)?;
        payload.section(&proof.m1);

        let mut rec_req = Self::base_req("RECOVER", label, &txn);
        rec_req.insert(
            "blob".into(),
            Value::String(base64::engine::general_purpose::STANDARD.encode(payload.pack())),
        );
        let rec_resp = self.invoke("recover", rec_req, anisette)?;
        let rec_blob_b64 = rec_resp
            .get("respBlob")
            .and_then(Value::as_string)
            .ok_or("escrow recover missing respBlob (wrong passcode?)")?;
        let rec_blob = base64::engine::general_purpose::STANDARD
            .decode(rec_blob_b64)
            .map_err(|e| format!("decode recover respBlob: {e}"))?;

        let hdr_len = if club_type_id == Some(1) { 40 } else { 24 };
        let (h, payloads) = unpack_keyvault_message(&rec_blob, hdr_len, 3)?;
        if !proof.server_proved(&payloads[0]) {
            return Err("escrowproxy server proof M2 mismatch — aborting".into());
        }

        let k_arr: [u8; 32] = proof
            .key
            .as_slice()
            .try_into()
            .map_err(|_| "SRP key is not 32 bytes")?;
        let resp_ver = u32::from_be_bytes(h[4..8].try_into().unwrap());
        let inner = match resp_ver {
            0 => cbc::Decryptor::<aes::Aes256>::new_from_slices(&k_arr, &payloads[1])
                .map_err(|e| format!("escrow cbc init: {e}"))?
                .decrypt_padded_vec_mut::<Pkcs7>(&payloads[2])
                .map_err(|_| "escrow v0 AES-256-CBC decrypt failed".to_string())?,
            2 => {
                if payloads[2].len() < 16 {
                    return Err("escrow v2 ciphertext too short for GCM tag".into());
                }
                let (ct, expected_tag) = payloads[2].split_at(payloads[2].len() - 16);
                let (pt, tag) = aes256_gcm_decrypt_arbitrary_iv(&k_arr, &payloads[1], &[], ct);
                if tag.as_slice() != expected_tag {
                    return Err("escrow v2 AES-256-GCM tag verification failed".into());
                }
                pt
            }
            other => return Err(format!("unsupported escrow response version {other}")),
        };

        // 4) inner blob -> PBKDF2-HMAC-SHA256(passcode, salt2, rounds, 16) -> AES-128-CBC -> EscrowBottle plist
        let (ih, ipayloads) = unpack_keyvault_message(&inner, 16, 6)?;
        let rounds = u32::from_be_bytes(ih[8..12].try_into().unwrap());
        let salt2 = &ipayloads[1];
        if salt2.len() < 16 {
            return Err("escrow inner salt2 shorter than 16 bytes".into());
        }
        let mut derived = [0u8; 16];
        let _ = pbkdf2::pbkdf2::<Hmac<Sha256>>(passcode, salt2, rounds, &mut derived);
        let bottle_plist = cbc::Decryptor::<aes::Aes128>::new_from_slices(&derived, &salt2[..16])
            .map_err(|e| format!("escrow inner aes128 init: {e}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(&ipayloads[3])
            .map_err(|_| "escrow inner AES-128-CBC decrypt failed".to_string())?;
        let val: Value = plist::from_bytes(&bottle_plist)
            .map_err(|e| format!("parse EscrowBottle plist: {e}"))?;
        let entropy = val
            .as_dictionary()
            .and_then(|d| d.get("BottledPeerEntropy"))
            .and_then(Value::as_data)
            .ok_or("EscrowBottle plist missing BottledPeerEntropy")?;
        Ok(entropy.to_vec())
    }
}

pub struct RecoveredSponsor {
    pub peer_id: String,
    pub encryption_x963: Vec<u8>, // 145 bytes: 0x04 || X(48) || Y(48) || D(48)
    pub signing_x963: Vec<u8>,
}

/// Offline OTBottle decryption: HKDF-SHA384(entropy, salt=adsid, "Escrow Symmetric Key") -> AES-256-GCM -> OTInternalBottle.
pub fn recover_otbottle_identity(
    otbottle_bytes: &[u8],
    entropy: &[u8],
    adsid: &str,
) -> Result<RecoveredSponsor, String> {
    let f = decode_fields(otbottle_bytes)?;
    let peer_id = first_str(&f, 1).unwrap_or_default();
    let cipher_raw = first_bytes(&f, 12).ok_or("OTBottle missing ciphertext field 12")?;
    let cf = decode_fields(cipher_raw)?;
    let ct = first_bytes(&cf, 1).ok_or("OTBottle ciphertext missing ct (1)")?;
    let auth_code = first_bytes(&cf, 2).ok_or("OTBottle ciphertext missing auth_code (2)")?;
    let iv = first_bytes(&cf, 3).ok_or("OTBottle ciphertext missing iv (3)")?;

    let hk = Hkdf::<Sha384>::new(Some(adsid.as_bytes()), entropy);
    let mut sym_key = [0u8; 32];
    hk.expand(HKDF_INFO_SYM, &mut sym_key)
        .map_err(|_| "HKDF-SHA384 expand failed")?;

    let (plain, tag) = aes256_gcm_decrypt_arbitrary_iv(&sym_key, iv, &[], ct);
    if tag.as_slice() != auth_code {
        return Err("OTBottle AES-256-GCM authentication tag mismatch (wrong entropy or adsid)".into());
    }

    let internal = decode_fields(&plain)?;
    let signing_x963 = first_bytes(&internal, 3)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|kf| first_bytes(&kf, 2).map(|v| v.to_vec()))
        .ok_or("OTInternalBottle missing signingKey (3)")?;
    let encryption_x963 = first_bytes(&internal, 4)
        .and_then(|b| decode_fields(b).ok())
        .and_then(|kf| first_bytes(&kf, 2).map(|v| v.to_vec()))
        .ok_or("OTInternalBottle missing encryptionKey (4)")?;

    Ok(RecoveredSponsor {
        peer_id,
        encryption_x963,
        signing_x963,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ProtoWriter;

    #[test]
    fn recovers_otbottle_with_32byte_iv_offline() {
        let entropy = [0x33u8; 32];
        let adsid = "000123-00-abcd-ef01";
        let hk = Hkdf::<Sha384>::new(Some(adsid.as_bytes()), &entropy);
        let mut sym_key = [0u8; 32];
        hk.expand(HKDF_INFO_SYM, &mut sym_key).unwrap();

        let sign_priv = ProtoWriter::new().uint64(1, 1).bytes(2, &[0x04; 145]).finish();
        let enc_priv = ProtoWriter::new().uint64(1, 1).bytes(2, &[0x05; 145]).finish();
        let internal = ProtoWriter::new()
            .message(3, &sign_priv)
            .message(4, &enc_priv)
            .finish();

        let iv = [0x99u8; 32];
        // Encrypt with GCTR + compute GCM tag via our SP 800-38D routine:
        let (ct, _) = aes256_gcm_decrypt_arbitrary_iv(&sym_key, &iv, &[], &internal);
        let (pt_check, tag) = aes256_gcm_decrypt_arbitrary_iv(&sym_key, &iv, &[], &ct);
        assert_eq!(pt_check, internal);

        let cipher_msg = ProtoWriter::new()
            .bytes(1, &ct)
            .bytes(2, &tag)
            .bytes(3, &iv)
            .finish();
        let otbottle = ProtoWriter::new()
            .string(1, "SHA256:TESTPEER=")
            .string(2, "BOTTLE-1")
            .message(12, &cipher_msg)
            .finish();

        let rec = recover_otbottle_identity(&otbottle, &entropy, adsid).unwrap();
        assert_eq!(rec.peer_id, "SHA256:TESTPEER=");
        assert_eq!(rec.signing_x963, vec![0x04; 145]);
        assert_eq!(rec.encryption_x963, vec![0x05; 145]);
    }
}
