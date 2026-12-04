// SPDX-License-Identifier: GPL-2.0-only
//! Strictly read-only CloudKit CKCode (Cuttlefish) and CKKS zone/record metadata client.
//!
//! Used in Gate 2a to inspect:
//! - `ckAppInit` -> per-container `cloudKitUserId`
//! - `Cuttlefish/fetchViableBottles` -> available escrow bottles (without spending any attempt)
//! - `Cuttlefish/fetchChanges` -> existing Octagon peers (peer IDs, models, OS versions)
//! - `CKDatabase zone/sync` -> all CKKS zones present in `com.apple.security.keychain`

use crate::apple_auth::{CK_SERVICE_IDENTITY, ReadOnlyAnisette, SavedMmeToken, http_client};
use crate::ckks::{CkRecord, parse_ck_record, parse_recoverable_tlkshares_response};
use crate::continuity_tlv::hex_encode;
use crate::proto::{
    ProtoWriter, all_bytes, decode_fields, delimit, first_bytes, first_str, first_u64, undelimit,
};
use base64::Engine;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::Serialize;
use sha1::{Digest as _, Sha1};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use uuid::Uuid;

pub const CK_APP_INIT_URL: &str = "https://gateway.icloud.com/setup/setup/ck/v1/ckAppInit";
pub const CKCODE_INVOKE_URL: &str = "https://gateway.icloud.com/ckcoderouter/api/client/code/invoke";
pub const CKDATABASE_SYNC_URL: &str = "https://gateway.icloud.com/ckdatabase/api/client/record/sync";
pub const CKDATABASE_ZONE_SYNC_URL: &str = "https://gateway.icloud.com/ckdatabase/api/client/zone/sync";

pub const CUTTLEFISH_CONTAINER: &str = "com.apple.security.keychain";
pub const CUTTLEFISH_BUNDLE: &str = "com.apple.security.cuttlefish";
pub const SECURITYD_BUNDLE: &str = "com.apple.securityd";
const CUTTLEFISH_SERVICE: &str = "Cuttlefish";

const ENV_PRODUCTION: u64 = 1;
const DB_PRIVATE: u64 = 1;
const ISOLATION_ZONE: u64 = 1;
const ID_TYPE_DEVICE: u64 = 2;
const ID_TYPE_RECORD_ZONE: u64 = 6;
const ID_TYPE_USER: u64 = 7;
const OP_TYPE_ZONE_RETRIEVE_CHANGES: u64 = 203;
const FIELD_ZONE_RETRIEVE_CHANGES: u32 = 203;
const OP_TYPE_RECORD_RETRIEVE_CHANGES: u64 = 213;
const FIELD_RECORD_RETRIEVE_CHANGES: u32 = 213;
const OP_TYPE_FUNCTION_INVOKE: u64 = 1101;
const FIELD_FUNCTION_INVOKE: u32 = 1101;
const RESULT_SUCCESS: u64 = 1;

fn random_op_id() -> String {
    let b: [u8; 8] = rand::random();
    hex_encode(&b).to_ascii_uppercase()
}

fn container_headers(bundle: &str, container: &str, client_info: String) -> Vec<(String, String)> {
    vec![
        ("accept".into(), "application/x-protobuf".into()),
        ("accept-encoding".into(), "gzip".into()),
        ("accept-language".into(), "en-US,en;q=0.9".into()),
        ("cache-control".into(), "no-transform".into()),
        ("content-encoding".into(), "gzip".into()),
        (
            "content-type".into(),
            "application/x-protobuf; desc=\"https://gateway.icloud.com:443/static/protobuf/CloudDB/CloudDBClient.desc\"; messageType=RequestOperation; delimited=true".into(),
        ),
        ("user-agent".into(), "CloudKit/1970 (19H384)".into()),
        ("x-apple-c2-metric-triggers".into(), "0".into()),
        ("x-apple-operation-group-id".into(), random_op_id()),
        ("x-apple-operation-id".into(), random_op_id()),
        ("x-apple-request-uuid".into(), Uuid::new_v4().to_string().to_ascii_uppercase()),
        ("x-cloudkit-bundleid".into(), bundle.into()),
        ("x-cloudkit-containerid".into(), container.into()),
        ("x-cloudkit-databasescope".into(), "Private".into()),
        ("x-cloudkit-duetpreclearedmode".into(), "None".into()),
        ("x-cloudkit-environment".into(), "Production".into()),
        ("x-mme-client-info".into(), client_info),
    ]
}

fn maybe_gunzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        let mut dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .map_err(|e| format!("gunzip response: {e}"))?;
        Ok(out)
    } else {
        Ok(bytes.to_vec())
    }
}

fn gzip_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).map_err(|e| format!("gzip write: {e}"))?;
    enc.finish().map_err(|e| format!("gzip finish: {e}"))
}

fn identifier(name: &str, id_type: u64) -> Vec<u8> {
    ProtoWriter::new()
        .string(1, name)
        .uint64(2, id_type)
        .finish()
}

/// Calls `ckAppInit` with `Basic(dsid:mmeAuthToken)` to obtain the per-container `cloudKitUserId`.
pub fn ck_app_init(
    container: &str,
    bundle: &str,
    mme: &SavedMmeToken,
    anisette: &mut ReadOnlyAnisette,
) -> Result<String, String> {
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            mme.dsid, mme.mme_auth_token
        ))
    );
    let client = http_client()?;
    let mut req = client
        .post(format!("{CK_APP_INIT_URL}?container={container}"))
        .header("Authorization", auth)
        .body("");
    for (k, v) in container_headers(bundle, container, anisette.service_client_info(CK_SERVICE_IDENTITY)) {
        req = req.header(k, v);
    }
    for (k, v) in anisette.headers()? {
        req = req.header(k, v);
    }
    let resp = req.send().map_err(|e| format!("ckAppInit send: {e}"))?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().map_err(|e| format!("ckAppInit body: {e}"))?;
    if status != 200 {
        let snippet = String::from_utf8_lossy(&bytes);
        let short: String = snippet.chars().take(160).collect();
        return Err(format!("ckAppInit HTTP {status}: {short}"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("ckAppInit json: {e}"))?;
    v["cloudKitUserId"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "ckAppInit json missing cloudKitUserId".into())
}

#[derive(Debug, Clone, Serialize)]
pub struct ViableBottleInfo {
    pub bottle_id: String,
    pub peer_id: Option<String>,
    pub has_otbottle: bool,
    pub otbottle_bytes: usize,
    #[serde(skip_serializing)]
    pub otbottle_raw: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OctagonPeerSummary {
    pub peer_id: String,
    pub model_id: Option<String>,
    pub os_version: Option<String>,
    pub epoch: Option<u64>,
    pub stable_clock: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZoneRecordCounts {
    pub zone: String,
    pub by_type: BTreeMap<String, usize>,
    pub pages: usize,
    pub error: Option<String>,
}

pub struct CloudKitClient {
    ck_token: String,
    user_id: String,
    device_uuid: String,
    serial: String,
    ckcode_invoke_url: String,
    ckdatabase_sync_url: String,
    ckdatabase_zone_sync_url: String,
}

impl CloudKitClient {
    pub fn new(
        ck_token: String,
        user_id: String,
        device_uuid: String,
        _ckdatabase_base: Option<&str>,
        _ckcode_base: Option<&str>,
    ) -> Self {
        Self {
            ck_token,
            user_id,
            device_uuid,
            serial: "0000000000".to_string(),
            ckcode_invoke_url: CKCODE_INVOKE_URL.to_string(),
            ckdatabase_sync_url: CKDATABASE_SYNC_URL.to_string(),
            ckdatabase_zone_sync_url: CKDATABASE_ZONE_SYNC_URL.to_string(),
        }
    }

    fn build_header(&self, bundle: &str) -> Vec<u8> {
        let sha1_hex = hex_encode(&Sha1::digest(self.device_uuid.as_bytes()));
        ProtoWriter::new()
            .string(2, CUTTLEFISH_CONTAINER)
            .string(3, bundle)
            .message(7, &identifier(&self.device_uuid, ID_TYPE_DEVICE))
            .string(8, "Mac OS X;13.4.1;22F8")
            .string(9, "MacBookPro18,3")
            .string(10, "com.apple.cloudkit.CloudKitDaemon")
            .string(11, "1970")
            .string(18, "5.0")
            .uint64(19, ENV_PRODUCTION)
            .string(21, "Mac")
            .string(22, &self.device_uuid)
            .uint64(23, DB_PRIVATE)
            .uint64(25, ISOLATION_ZONE)
            .uint64(29, 0)
            .string(32, &sha1_hex)
            .string(33, &self.serial)
            .uint64(34, 0)
            .uint64(35, 1)
            .finish()
    }

    fn perform(
        &self,
        url: &str,
        op_type: u64,
        request_field: u32,
        request_bytes: &[u8],
        bundle: &str,
        routing_hint: Option<&str>,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<crate::proto::FieldMap, String> {
        let header = self.build_header(bundle);
        let op_uuid = Uuid::new_v4().to_string().to_ascii_uppercase();
        let operation = ProtoWriter::new()
            .string(1, &op_uuid)
            .uint64(2, op_type)
            .bool(4, true)
            .finish();
        let req_op = ProtoWriter::new()
            .message(1, &header)
            .message(2, &operation)
            .message(request_field, request_bytes)
            .finish();
        let body = gzip_bytes(&delimit(&req_op))?;

        let client = http_client()?;
        let mut req = client.post(url).body(body);
        for (k, v) in container_headers(
            bundle,
            CUTTLEFISH_CONTAINER,
            anisette.service_client_info(CK_SERVICE_IDENTITY),
        ) {
            req = req.header(k, v);
        }
        req = req
            .header("x-cloudkit-userid", &self.user_id)
            .header("x-cloudkit-authtoken", &self.ck_token);
        if let Some(hint) = routing_hint {
            req = req.header("x-cloudkit-functionroutinghint", hint);
        }
        for (k, v) in anisette.headers()? {
            req = req.header(k, v);
        }

        let resp = req.send().map_err(|e| format!("CloudKit POST {url}: {e}"))?;
        let status = resp.status().as_u16();
        let raw = resp.bytes().map_err(|e| format!("CloudKit body: {e}"))?;
        if status != 200 {
            if url.starts_with("https://gateway.icloud.com/") {
                let cn_url = url.replacen("https://gateway.icloud.com/", "https://gateway.icloud.com.cn/", 1);
                if let Ok(fields) = self.perform(
                    &cn_url,
                    op_type,
                    request_field,
                    request_bytes,
                    bundle,
                    routing_hint,
                    anisette,
                ) {
                    return Ok(fields);
                }
            }
            let txt = String::from_utf8_lossy(&raw);
            let short: String = txt.chars().take(180).collect();
            return Err(format!("CloudKit HTTP {status} on {url}: {short}"));
        }
        let plain = maybe_gunzip(&raw)?;
        let msgs = undelimit(&plain)?;
        let first_msg = msgs.first().ok_or("empty CloudKit response")?;
        let fields = decode_fields(first_msg)?;

        if let Some(res_blob) = first_bytes(&fields, 3) {
            let rf = decode_fields(res_blob)?;
            let code = first_u64(&rf, 1).unwrap_or(RESULT_SUCCESS);
            if code != RESULT_SUCCESS {
                let err_desc = first_bytes(&rf, 2)
                    .and_then(|b| decode_fields(b).ok())
                    .and_then(|ef| first_str(&ef, 4))
                    .unwrap_or_else(|| "unknown error".into());
                return Err(format!("CloudKit op error code={code}: {err_desc}"));
            }
        }
        Ok(fields)
    }

    pub fn invoke_cuttlefish(
        &self,
        op_name: &str,
        params: &[u8],
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Vec<u8>, String> {
        let fir = ProtoWriter::new()
            .string(1, CUTTLEFISH_SERVICE)
            .string(2, op_name)
            .bytes(3, params)
            .finish();
        let hint = format!("{CUTTLEFISH_SERVICE}/{op_name}");
        let fields = self.perform(
            &self.ckcode_invoke_url,
            OP_TYPE_FUNCTION_INVOKE,
            FIELD_FUNCTION_INVOKE,
            &fir,
            CUTTLEFISH_BUNDLE,
            Some(&hint),
            anisette,
        )?;
        let fir_resp = first_bytes(&fields, FIELD_FUNCTION_INVOKE)
            .ok_or("Cuttlefish response missing field 1101")?;
        let fir_f = decode_fields(fir_resp)?;
        Ok(first_bytes(&fir_f, 1).unwrap_or_default().to_vec())
    }

    /// Read-only `Cuttlefish/fetchViableBottles` — lists backed-up peer bottles without spending escrow attempts.
    pub fn fetch_viable_bottles(
        &self,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Vec<ViableBottleInfo>, String> {
        let params = ProtoWriter::new().uint64(1, 1).bytes(2, &[]).finish();
        let raw = self.invoke_cuttlefish("fetchViableBottles", &params, anisette)?;
        let f = decode_fields(&raw)?;
        let mut out = Vec::new();
        for ed in all_bytes(&f, 1) {
            let edf = decode_fields(ed)?;
            let bottle_id = first_str(&edf, 1).unwrap_or_default();
            let otbottle = first_bytes(&edf, 2)
                .and_then(|bm| decode_fields(bm).ok())
                .and_then(|bf| first_bytes(&bf, 2).map(|b| b.to_vec()));
            let peer_id = otbottle
                .as_deref()
                .and_then(|b| decode_fields(b).ok())
                .and_then(|ob| first_str(&ob, 1));
            out.push(ViableBottleInfo {
                bottle_id,
                peer_id,
                has_otbottle: otbottle.is_some(),
                otbottle_bytes: otbottle.as_ref().map(|b| b.len()).unwrap_or(0),
                otbottle_raw: otbottle,
            });
        }
        Ok(out)
    }

    /// Read-only `Cuttlefish/fetchChanges` — summarizes current Octagon trust circle peers.
    pub fn fetch_octagon_peers(
        &self,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Vec<OctagonPeerSummary>, String> {
        let params = ProtoWriter::new().finish();
        let raw = self.invoke_cuttlefish("fetchChanges", &params, anisette)?;
        let f = decode_fields(&raw)?;
        let Some(changes_blob) = first_bytes(&f, 1) else {
            return Ok(Vec::new());
        };
        let cf = decode_fields(changes_blob)?;
        let mut out = Vec::new();
        for chg_raw in all_bytes(&cf, 2) {
            let chg = decode_fields(chg_raw)?;
            let Some(add_raw) = first_bytes(&chg, 3) else {
                continue;
            };
            let peer_f = decode_fields(add_raw)?;
            let peer_id = first_str(&peer_f, 1).unwrap_or_default();
            let (epoch, model_id) = first_bytes(&peer_f, 2)
                .and_then(|sb| decode_fields(sb).ok())
                .and_then(|sf| first_bytes(&sf, 1).map(|b| b.to_vec()))
                .and_then(|info| decode_fields(&info).ok())
                .map(|pi| (first_u64(&pi, 1), first_str(&pi, 5)))
                .unwrap_or((None, None));
            let (stable_clock, os_version) = first_bytes(&peer_f, 3)
                .and_then(|sb| decode_fields(sb).ok())
                .and_then(|sf| first_bytes(&sf, 1).map(|b| b.to_vec()))
                .and_then(|info| decode_fields(&info).ok())
                .map(|si| (first_u64(&si, 1), first_str(&si, 5)))
                .unwrap_or((None, None));
            out.push(OctagonPeerSummary {
                peer_id,
                model_id,
                os_version,
                epoch,
                stable_clock,
            });
        }
        Ok(out)
    }

    /// Read-only `zone/sync` — lists every CKKS zone present in `com.apple.security.keychain`.
    pub fn list_ckks_zones(&self, anisette: &mut ReadOnlyAnisette) -> Result<Vec<String>, String> {
        let mut zones = Vec::new();
        let mut continuation: Option<Vec<u8>> = None;

        for _ in 0..10 {
            let req = ProtoWriter::new()
                .opt_bytes(1, continuation.as_deref())
                .finish();
            let fields = self.perform(
                &self.ckdatabase_zone_sync_url,
                OP_TYPE_ZONE_RETRIEVE_CHANGES,
                FIELD_ZONE_RETRIEVE_CHANGES,
                &req,
                SECURITYD_BUNDLE,
                None,
                anisette,
            )?;
            let Some(resp_raw) = first_bytes(&fields, FIELD_ZONE_RETRIEVE_CHANGES) else {
                break;
            };
            let rf = decode_fields(resp_raw)?;
            for chg_raw in all_bytes(&rf, 1) {
                if let Ok(cf) = decode_fields(chg_raw)
                    && let Some(zid_raw) = first_bytes(&cf, 1)
                    && let Ok(zidf) = decode_fields(zid_raw)
                    && let Some(val_raw) = first_bytes(&zidf, 1)
                    && let Ok(vf) = decode_fields(val_raw)
                    && let Some(zname) = first_str(&vf, 1)
                    && !zones.contains(&zname)
                {
                    zones.push(zname);
                }
            }
            continuation = first_bytes(&rf, 2).map(|b| b.to_vec());
            let status = first_u64(&rf, 3).or_else(|| first_u64(&rf, 4)).unwrap_or(0);
            if status != 1 || continuation.is_none() {
                break;
            }
        }
        zones.sort();
        Ok(zones)
    }

    /// Read-only record-type count for one CKKS zone (does not decrypt or print any record payload).
    pub fn count_zone_records(
        &self,
        zone: &str,
        max_pages: usize,
        anisette: &mut ReadOnlyAnisette,
    ) -> ZoneRecordCounts {
        let zone_id = ProtoWriter::new()
            .message(1, &identifier(zone, ID_TYPE_RECORD_ZONE))
            .message(2, &identifier(&self.user_id, ID_TYPE_USER))
            .finish();
        let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
        let mut continuation: Option<Vec<u8>> = None;
        let mut pages = 0usize;

        for _ in 0..max_pages {
            let req = ProtoWriter::new()
                .opt_bytes(1, continuation.as_deref())
                .message(2, &zone_id)
                .uint64(4, 200)
                .finish();
            let fields = match self.perform(
                &self.ckdatabase_sync_url,
                OP_TYPE_RECORD_RETRIEVE_CHANGES,
                FIELD_RECORD_RETRIEVE_CHANGES,
                &req,
                SECURITYD_BUNDLE,
                None,
                anisette,
            ) {
                Ok(f) => f,
                Err(e) => {
                    return ZoneRecordCounts {
                        zone: zone.to_string(),
                        by_type,
                        pages,
                        error: Some(e),
                    };
                }
            };
            pages += 1;
            let Some(resp_raw) = first_bytes(&fields, FIELD_RECORD_RETRIEVE_CHANGES) else {
                break;
            };
            let Ok(rf) = decode_fields(resp_raw) else {
                break;
            };
            for chg_raw in all_bytes(&rf, 1) {
                if let Ok(cf) = decode_fields(chg_raw)
                    && let Some(rec_raw) = first_bytes(&cf, 5)
                    && let Ok(rec_f) = decode_fields(rec_raw)
                    && let Some(tb) = first_bytes(&rec_f, 3)
                    && let Ok(tbf) = decode_fields(tb)
                    && let Some(rtype) = first_str(&tbf, 1)
                {
                    *by_type.entry(rtype).or_insert(0) += 1;
                }
            }
            continuation = first_bytes(&rf, 2).map(|b| b.to_vec());
            let status = first_u64(&rf, 4).unwrap_or(0);
            if status != 1 || continuation.is_none() {
                break;
            }
        }
        ZoneRecordCounts {
            zone: zone.to_string(),
            by_type,
            pages,
            error: None,
        }
    }

    /// Read-only `Cuttlefish/fetchRecoverableTLKShares(forPeer=peer_id)`.
    pub fn fetch_recoverable_tlkshares(
        &self,
        for_peer_id: &str,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<(Vec<CkRecord>, Vec<CkRecord>), String> {
        let params = ProtoWriter::new().string(1, for_peer_id).finish();
        let raw = self.invoke_cuttlefish("fetchRecoverableTLKShares", &params, anisette)?;
        parse_recoverable_tlkshares_response(&raw)
    }

    /// Read-only full CKKS record fetch for one zone, returning parsed `CkRecord`s.
    pub fn fetch_zone_records(
        &self,
        zone: &str,
        max_pages: usize,
        anisette: &mut ReadOnlyAnisette,
    ) -> Result<Vec<CkRecord>, String> {
        let zone_id = ProtoWriter::new()
            .message(1, &identifier(zone, ID_TYPE_RECORD_ZONE))
            .message(2, &identifier(&self.user_id, ID_TYPE_USER))
            .finish();
        let mut records = Vec::new();
        let mut continuation: Option<Vec<u8>> = None;

        for _ in 0..max_pages {
            let req = ProtoWriter::new()
                .opt_bytes(1, continuation.as_deref())
                .message(2, &zone_id)
                .uint64(4, 500)
                .finish();
            let fields = self.perform(
                &self.ckdatabase_sync_url,
                OP_TYPE_RECORD_RETRIEVE_CHANGES,
                FIELD_RECORD_RETRIEVE_CHANGES,
                &req,
                SECURITYD_BUNDLE,
                None,
                anisette,
            )?;
            let Some(resp_raw) = first_bytes(&fields, FIELD_RECORD_RETRIEVE_CHANGES) else {
                break;
            };
            let rf = decode_fields(resp_raw)?;
            for chg_raw in all_bytes(&rf, 1) {
                if let Ok(cf) = decode_fields(chg_raw)
                    && let Some(rec_raw) = first_bytes(&cf, 5)
                    && let Ok(rec) = parse_ck_record(rec_raw)
                {
                    records.push(rec);
                }
            }
            continuation = first_bytes(&rf, 2).map(|b| b.to_vec());
            let status = first_u64(&rf, 4).unwrap_or(0);
            if status != 1 || continuation.is_none() {
                break;
            }
        }
        Ok(records)
    }
}
