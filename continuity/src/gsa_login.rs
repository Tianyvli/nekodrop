// SPDX-License-Identifier: GPL-2.0-only
//! Isolated interactive Apple GSA SRP-6a login + `iosbuddy/loginDelegates` for Gate 2.
//!
//! Stores continuity's own tokens (DPAPI-protected) in `%LocalAppData%\nekodrop\continuity\session.dpapi`
//! without ever modifying `%LocalAppData%\nekodrop\appleid\` or re-provisioning Anisette.

use crate::apple_auth::{
    ICLOUD_SERVICE_IDENTITY, ICLOUD_USER_AGENT, ReadOnlyAnisette, SavedMmeToken, dpapi_read,
    fetch_account_settings, http_client, local_app_data,
};
use crate::srp::{SrpClient2048, gsa_password_key};
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use hmac::{Hmac, Mac};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const DPAPI_MAGIC: &[u8] = b"WINID-DPAPI-1\n";
const GSA_SERVICE: &str = "https://gsa.apple.com/grandslam/GsService2";
const GSA_AUTH: &str = "https://gsa.apple.com/auth";
const GSA_AGENT: &str = "akd/1.0 CFNetwork/3860.100.1 Darwin/25.7.0";

pub fn continuity_state_dir() -> Result<PathBuf, String> {
    Ok(local_app_data()?.join("nekodrop").join("continuity"))
}

#[cfg(windows)]
pub fn dpapi_write(path: &Path, data: &[u8]) -> Result<(), String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        CryptProtectData(&input, None, None, None, None, 0, &mut output)
            .map_err(|e| format!("CryptProtectData failed: {e}"))?;
        if output.pbData.is_null() {
            return Err("CryptProtectData returned null buffer".into());
        }
        let mut out = DPAPI_MAGIC.to_vec();
        out.extend_from_slice(std::slice::from_raw_parts(
            output.pbData,
            output.cbData as usize,
        ));
        let _ = LocalFree(Some(HLOCAL(output.pbData as _)));
        let tmp = path.with_extension("dpapi.new");
        std::fs::write(&tmp, out).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn dpapi_write(_path: &Path, _data: &[u8]) -> Result<(), String> {
    Err("DPAPI is only supported on Windows".into())
}

/// Reads a secret line from the local Windows console with echo disabled (never printed or logged).
#[cfg(windows)]
pub fn read_hidden_line(prompt: &str) -> Result<String, String> {
    use windows::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE,
        SetConsoleMode,
    };

    print!("{prompt}");
    let _ = io::stdout().flush();

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) }
        .map_err(|e| format!("GetStdHandle: {e}"))?;
    let mut orig_mode = CONSOLE_MODE(0);
    let has_console = unsafe { GetConsoleMode(handle, &mut orig_mode) }.is_ok();
    if has_console {
        let masked = CONSOLE_MODE(orig_mode.0 & !ENABLE_ECHO_INPUT.0);
        let _ = unsafe { SetConsoleMode(handle, masked) };
    }

    let mut line = String::new();
    let read_res = io::stdin().read_line(&mut line);

    if has_console {
        let _ = unsafe { SetConsoleMode(handle, orig_mode) };
        println!();
    }
    read_res.map_err(|e| format!("read input: {e}"))?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[cfg(not(windows))]
pub fn read_hidden_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("read input: {e}"))?;
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

pub fn read_plain_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("read input: {e}"))?;
    Ok(line.trim().to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContinuitySession {
    pub email: String,
    pub adsid: String,
    pub dsid: String,
    pub mme_auth_token: String,
    pub cloudkit_token: String,
    pub cloudkit_user_id: Option<String>,
    pub escrow_proxy_url: Option<String>,
    pub ckdatabase_url: Option<String>,
    pub ckcode_url: Option<String>,
    #[serde(default)]
    pub gsa_client_info: Option<String>,
    pub token_names: Vec<String>,
    pub dataclass_urls: BTreeMap<String, String>,
    pub sponsor_peer_id: Option<String>,
    pub sponsor_enc_x963_hex: Option<String>,
    #[serde(default)]
    pub sponsor_sign_x963_hex: Option<String>,
}

impl ContinuitySession {
    pub fn save(&self) -> Result<PathBuf, String> {
        let path = continuity_state_dir()?.join("session.dpapi");
        let bytes = serde_json::to_vec(self).map_err(|e| format!("serialize session: {e}"))?;
        dpapi_write(&path, &bytes)?;
        Ok(path)
    }

    pub fn load() -> Result<Self, String> {
        let path = continuity_state_dir()?.join("session.dpapi");
        let raw = dpapi_read(&path)?;
        serde_json::from_slice(&raw).map_err(|e| format!("parse continuity session: {e}"))
    }
}

pub struct GsaSignInOutput {
    pub adsid: String,
    pub pet: String,
    pub acname: Option<String>,
}

fn gsa_call(request: Dictionary, client_info: &str, user_agent: &str) -> Result<Dictionary, String> {
    let mut header = Dictionary::new();
    header.insert("Version".into(), Value::String("1.0.1".into()));
    let mut envelope = Dictionary::new();
    envelope.insert("Header".into(), Value::Dictionary(header));
    envelope.insert("Request".into(), Value::Dictionary(request));

    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &Value::Dictionary(envelope))
        .map_err(|e| format!("encode gsa plist: {e}"))?;

    let resp = http_client()?
        .post(GSA_SERVICE)
        .header("Content-Type", "text/x-xml-plist")
        .header("Accept", "*/*")
        .header("User-Agent", user_agent)
        .header("X-MMe-Client-Info", client_info)
        .body(body)
        .send()
        .map_err(|e| format!("gsa send: {e}"))?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().map_err(|e| format!("gsa body: {e}"))?;
    let val: Value =
        plist::from_bytes(&bytes).map_err(|_| format!("gsa non-plist response (HTTP {status})"))?;
    let response = val
        .as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(Value::as_dictionary)
        .cloned()
        .ok_or_else(|| format!("gsa missing Response (HTTP {status})"))?;
    check_gsa_status(&response)?;
    Ok(response)
}

fn check_gsa_status(reply: &Dictionary) -> Result<(), String> {
    let st = reply
        .get("Status")
        .and_then(Value::as_dictionary)
        .unwrap_or(reply);
    if let Some(ec) = st.get("ec").and_then(Value::as_signed_integer)
        && ec != 0
    {
        let em = st.get("em").and_then(Value::as_string).unwrap_or("");
        return Err(format!("GSA error {ec}: {em}"));
    }
    Ok(())
}

fn open_spd(srp_key: &[u8], sealed: &[u8]) -> Result<Dictionary, String> {
    let derive = |label: &[u8]| {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(srp_key).unwrap();
        mac.update(label);
        mac.finalize().into_bytes()
    };
    let key = derive(b"extra data key:");
    let iv = derive(b"extra data iv:");
    let plain = cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, &iv[..16])
        .map_err(|e| format!("spd cbc init: {e}"))?
        .decrypt_padded_vec_mut::<Pkcs7>(sealed)
        .map_err(|_| "failed to decrypt GSA spd".to_string())?;
    plist::from_bytes::<Value>(&plain)
        .ok()
        .and_then(|v| v.into_dictionary())
        .ok_or_else(|| "GSA spd is not a dictionary".into())
}

#[derive(Debug, PartialEq, Eq)]
enum AuthNext {
    Done,
    DeviceCode { already_pushed: bool },
    SmsCode,
}

fn password_round(
    account: &str,
    password: &str,
    user_agent: &str,
    anisette: &mut ReadOnlyAnisette,
) -> Result<(Dictionary, AuthNext), String> {
    let client = SrpClient2048::new();
    let mut init = Dictionary::new();
    init.insert("A2k".into(), Value::Data(client.public_a().to_vec()));
    init.insert("cpd".into(), Value::Dictionary(anisette.client_data()?));
    init.insert("o".into(), Value::String("init".into()));
    init.insert(
        "ps".into(),
        Value::Array(vec![
            Value::String("s2k".into()),
            Value::String("s2k_fo".into()),
        ]),
    );
    init.insert("u".into(), Value::String(account.into()));

    let challenge = gsa_call(init, &anisette.gsa_client_info, user_agent)?;
    let salt = challenge
        .get("s")
        .and_then(Value::as_data)
        .ok_or("GSA challenge missing s")?;
    let b_pub = challenge
        .get("B")
        .and_then(Value::as_data)
        .ok_or("GSA challenge missing B")?;
    let rounds = challenge
        .get("i")
        .and_then(Value::as_signed_integer)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("GSA challenge missing i")?;
    let c = challenge
        .get("c")
        .and_then(Value::as_string)
        .ok_or("GSA challenge missing c")?;
    let proto = challenge
        .get("sp")
        .and_then(Value::as_string)
        .unwrap_or("s2k");

    let key = gsa_password_key(password, proto, salt, rounds);
    let proof = client.prove_gsa(account, &key, salt, b_pub)?;

    let mut complete = Dictionary::new();
    complete.insert("M1".into(), Value::Data(proof.m1.clone()));
    complete.insert("c".into(), Value::String(c.into()));
    complete.insert("cpd".into(), Value::Dictionary(anisette.client_data()?));
    complete.insert("o".into(), Value::String("complete".into()));
    complete.insert("u".into(), Value::String(account.into()));

    let done = gsa_call(complete, &anisette.gsa_client_info, user_agent)?;
    let m2 = done
        .get("M2")
        .and_then(Value::as_data)
        .ok_or("GSA complete missing M2")?;
    if !proof.server_proved(m2) {
        return Err("GSA server proof M2 mismatch".into());
    }
    let spd_raw = done
        .get("spd")
        .and_then(Value::as_data)
        .ok_or("GSA complete missing spd")?;
    let spd = open_spd(&proof.key, spd_raw)?;

    let status = done
        .get("Status")
        .and_then(Value::as_dictionary)
        .cloned()
        .unwrap_or_default();
    let au = status.get("au").and_then(Value::as_string);
    let hsc = status.get("hsc").and_then(Value::as_signed_integer);
    let next = match au {
        Some("secondaryAuth") => AuthNext::SmsCode,
        Some(_) => AuthNext::DeviceCode {
            already_pushed: false,
        },
        None if hsc == Some(409) => AuthNext::DeviceCode {
            already_pushed: true,
        },
        None => AuthNext::Done,
    };
    Ok((spd, next))
}

fn twofa_headers(spd: &Dictionary, anisette: &mut ReadOnlyAnisette) -> Result<Vec<(String, String)>, String> {
    let adsid = spd
        .get("adsid")
        .and_then(Value::as_string)
        .ok_or("spd missing adsid")?;
    let idms = spd
        .get("GsIdmsToken")
        .and_then(Value::as_string)
        .ok_or("spd missing GsIdmsToken")?;
    let id_tok = base64::engine::general_purpose::STANDARD.encode(format!("{adsid}:{idms}"));
    let mut h = anisette.headers()?;
    h.push(("User-Agent".into(), GSA_AGENT.into()));
    h.push(("X-MMe-Client-Info".into(), anisette.gsa_client_info.clone()));
    h.push(("Accept-Language".into(), "en-us".into()));
    h.push(("X-Apple-Identity-Token".into(), id_tok));
    h.push(("Loc".into(), anisette.locale.clone()));
    Ok(h)
}

pub const WIN62_ICLOUD15_PROFILE: &str =
    "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/7.3 (com.apple.iCloud/15.10.0.39)>";

const GSA_FALLBACK_PROFILES: [(&str, &str, &str); 4] = [
    (
        "win62-icloud15",
        WIN62_ICLOUD15_PROFILE,
        "com.apple.AuthKitWin/7.3",
    ),
    (
        "win62-icloud15-akd",
        WIN62_ICLOUD15_PROFILE,
        GSA_AGENT,
    ),
    (
        "win62-itunes",
        "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
        GSA_AGENT,
    ),
    (
        "win10-icloud15",
        "<PC> <Windows;10.0.26100;> <com.apple.AuthKitWin/1 (com.apple.iCloud/15.3.149)>",
        GSA_AGENT,
    ),
];

fn validate_device_code(spd: &Dictionary, code: &str, anisette: &mut ReadOnlyAnisette) -> Result<(), String> {
    let trimmed = code.trim();
    let headers = twofa_headers(spd, anisette)?;
    let client = http_client()?;
    let mut req = client
        .get(format!("{GSA_SERVICE}/validate"))
        .header("Content-Type", "text/x-xml-plist")
        .header("Accept", "text/x-xml-plist")
        .header("security-code", trimmed);
    for (k, v) in &headers {
        req = req.header(k, v);
    }
    let resp = req.send().map_err(|e| format!("2fa validate send: {e}"))?;
    let status = resp.status().as_u16();
    if matches!(status, 502 | 503 | 504)
        && let Ok(fb_headers) = twofa_headers(spd, anisette)
    {
        let mut fb = client
            .post(format!("{GSA_AUTH}/verify/trusteddevice/securitycode"))
            .header("Accept", "application/json")
            .json(&serde_json::json!({ "securityCode": { "code": trimmed } }));
        for (k, v) in &fb_headers {
            fb = fb.header(k, v);
        }
        if let Ok(r) = fb.send()
            && r.status().is_success()
        {
            return Ok(());
        }
    }
    let bytes = resp.bytes().map_err(|e| format!("2fa validate body: {e}"))?;
    if let Ok(Value::Dictionary(d)) = plist::from_bytes::<Value>(&bytes) {
        return check_gsa_status(&d);
    }
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("2FA verification failed (HTTP {status})"))
    }
}

/// Interactive GSA sign-in returning `(adsid, fresh PET)`. Does NOT touch `nekodrop/appleid`.
pub fn gsa_sign_in_for_pet(
    email: &str,
    password: &str,
    anisette: &mut ReadOnlyAnisette,
) -> Result<GsaSignInOutput, String> {
    let mut active_ua = GSA_FALLBACK_PROFILES[0].2;
    anisette.set_client_profile(GSA_FALLBACK_PROFILES[0].1);

    let (mut spd, next) = {
        let mut last = String::from("no GSA profile attempted");
        let mut found = None;
        for (idx, (name, ci, ua)) in GSA_FALLBACK_PROFILES.iter().enumerate() {
            anisette.set_client_profile(ci);
            active_ua = ua;
            if idx > 0 {
                eprintln!("  [gsa] retrying with fallback profile `{name}`...");
            }
            match password_round(email, password, ua, anisette) {
                Ok(res) => {
                    eprintln!("  [gsa] accepted profile `{name}`");
                    found = Some(res);
                    break;
                }
                Err(e) => {
                    eprintln!("  [gsa] profile `{name}` failed: {e}");
                    let retryable = [
                        "-27952", "-23782", "-22410", "-22406", "-80045", "-80009", "HTTP 503",
                        "HTTP 403", "HTTP 401",
                    ]
                    .iter()
                    .any(|k| e.contains(k));
                    last = e;
                    if !retryable {
                        return Err(last);
                    }
                }
            }
        }
        match found {
            Some(res) => res,
            None => return Err(last),
        }
    };
    match next {
        AuthNext::Done => {}
        AuthNext::DeviceCode { already_pushed } => {
            if !already_pushed {
                let headers = twofa_headers(&spd, anisette)?;
                let mut req = http_client()?
                    .get(format!("{GSA_AUTH}/verify/trusteddevice"))
                    .header("Content-Type", "text/x-xml-plist")
                    .header("Accept", "text/x-xml-plist");
                for (k, v) in &headers {
                    req = req.header(k, v);
                }
                let _ = req.send();
            }
            let code = read_plain_line("Enter 6-digit Apple ID 2FA code from your iPhone: ")?;
            validate_device_code(&spd, &code, anisette)?;
            let (spd2, _) = password_round(email, password, active_ua, anisette)?;
            spd = spd2;
        }
        AuthNext::SmsCode => {
            let headers = twofa_headers(&spd, anisette)?;
            let mut req = http_client()?
                .put(format!("{GSA_AUTH}/verify/phone/"))
                .json(&serde_json::json!({ "phoneNumber": { "id": 1 }, "mode": "sms" }));
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            let _ = req.send();
            let code = read_plain_line("Enter 6-digit SMS 2FA code: ")?;
            let headers2 = twofa_headers(&spd, anisette)?;
            let mut vreq = http_client()?
                .post(format!("{GSA_AUTH}/verify/phone/securitycode"))
                .header("Accept", "application/json")
                .json(&serde_json::json!({ "phoneNumber": { "id": 1 }, "mode": "sms", "securityCode": { "code": code.trim() } }));
            for (k, v) in &headers2 {
                vreq = vreq.header(k, v);
            }
            let r = vreq.send().map_err(|e| format!("sms verify: {e}"))?;
            if !r.status().is_success() {
                return Err(format!("SMS 2FA refused (HTTP {})", r.status()));
            }
            let (spd2, _) = password_round(email, password, active_ua, anisette)?;
            spd = spd2;
        }
    }

    let adsid = spd
        .get("adsid")
        .and_then(Value::as_string)
        .ok_or("GSA spd missing adsid")?
        .to_string();
    let pet = spd
        .get("t")
        .and_then(Value::as_dictionary)
        .and_then(|t| t.get("com.apple.gs.idms.pet"))
        .and_then(Value::as_dictionary)
        .and_then(|e| e.get("token"))
        .and_then(Value::as_string)
        .ok_or("GSA spd did not include com.apple.gs.idms.pet")?
        .to_string();

    let acname = spd
        .get("acname")
        .and_then(Value::as_string)
        .map(str::to_string);

    Ok(GsaSignInOutput { adsid, pet, acname })
}

fn extract_dsid(root: &Dictionary, svc_data: Option<&Dictionary>) -> Option<String> {
    let as_text = |v: &Value| {
        v.as_string()
            .map(str::to_string)
            .or_else(|| v.as_unsigned_integer().map(|n| n.to_string()))
            .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
    };
    root.get("dsid")
        .and_then(as_text)
        .or_else(|| svc_data.and_then(|s| s.get("dsid")).and_then(as_text))
        .or_else(|| {
            svc_data
                .and_then(|s| s.get("appleAccountInfo"))
                .and_then(Value::as_dictionary)
                .and_then(|a| a.get("dsid"))
                .and_then(as_text)
        })
}

/// Calls `loginDelegates` with the fresh PET to capture `dsid`, `mmeAuthToken`, `cloudKitToken`,
/// `escrowProxyUrl`, `CKDatabaseService`, and `CKCodeService`.
pub fn login_mobileme_full(
    email: &str,
    pet: &str,
    adsid: &str,
    acname: Option<&str>,
    anisette: &mut ReadOnlyAnisette,
) -> Result<ContinuitySession, String> {
    let mut id_candidates: Vec<&str> = vec![email];
    if let Some(ac) = acname
        && !ac.is_empty()
        && !ac.eq_ignore_ascii_case(email)
    {
        id_candidates.push(ac);
    }

    let client = http_client()?;
    let mut errors: Vec<String> = Vec::new();
    let mut partial_no_ck: Option<ContinuitySession> = None;

    for login_id in id_candidates {
        let mut mobileme = Dictionary::new();
        mobileme.insert("com.apple.mobileme".into(), Value::Dictionary(Dictionary::new()));
        let mut body_dict = Dictionary::new();
        body_dict.insert("apple-id".into(), Value::String(login_id.into()));
        body_dict.insert(
            "client-id".into(),
            Value::String(Uuid::new_v4().to_string().to_ascii_uppercase()),
        );
        body_dict.insert("delegates".into(), Value::Dictionary(mobileme));
        body_dict.insert("password".into(), Value::String(pet.into()));

        let mut xml = Vec::new();
        plist::to_writer_xml(&mut xml, &Value::Dictionary(body_dict))
            .map_err(|e| format!("encode loginDelegates plist: {e}"))?;

        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{login_id}:{pet}"))
        );

        let matched_aoskit = anisette.service_client_info(ICLOUD_SERVICE_IDENTITY);
        let matched_gsa = anisette.gsa_client_info.clone();

        // (tag, url, client_info, user_agent, send_adsid, full_sank6_headers)
        let attempts: [(&str, &str, &str, Option<&str>, bool, bool); 4] = [
            (
                "iosbuddy/matched-aoskit",
                "https://setup.icloud.com/setup/iosbuddy/loginDelegates",
                &matched_aoskit,
                Some(ICLOUD_USER_AGENT),
                true,
                true,
            ),
            (
                "iosbuddy/matched-gsa",
                "https://setup.icloud.com/setup/iosbuddy/loginDelegates",
                &matched_gsa,
                None,
                false,
                false,
            ),
            (
                "prefpane/matched-aoskit",
                "https://setup.icloud.com/setup/prefpane/loginDelegates",
                &matched_aoskit,
                Some(ICLOUD_USER_AGENT),
                true,
                true,
            ),
            (
                "prefpane/matched-gsa",
                "https://setup.icloud.com/setup/prefpane/loginDelegates",
                &matched_gsa,
                None,
                false,
                false,
            ),
        ];

        for (tag, url, ci, ua, send_adsid, full_headers) in attempts {
            let mut req = client
                .post(url)
                .header("Authorization", &auth)
                .header("Accept", "*/*")
                .header("X-Mme-Client-Info", ci)
                .body(xml.clone());
            if !full_headers {
                req = req
                    .header("Content-Type", "text/plist")
                    .header("X-Apple-I-Locale", &anisette.locale);
            }
            if send_adsid {
                req = req.header("X-Apple-ADSID", adsid);
            }
            if let Some(u) = ua {
                req = req.header("User-Agent", u);
            }
            for (k, v) in anisette.headers()? {
                if !full_headers && (k == "X-Apple-I-SRL-NO" || k == "X-Apple-Locale") {
                    continue;
                }
                req = req.header(k, v);
            }
            let resp = match req.send() {
                Ok(r) => r,
                Err(e) => {
                    let msg = format!("{tag}: transport err: {e}");
                    eprintln!("  [loginDelegates] {msg}");
                    errors.push(msg);
                    continue;
                }
            };
            let status = resp.status().as_u16();
            let bytes = resp.bytes().map_err(|e| format!("loginDelegates body: {e}"))?;
            let Ok(val) = plist::from_bytes::<Value>(&bytes) else {
                let snippet: String = String::from_utf8_lossy(&bytes)
                    .chars()
                    .map(|c| if c.is_ascii_control() { ' ' } else { c })
                    .take(120)
                    .collect();
                let msg = format!("{tag}: HTTP {status} non-plist ({})", snippet.trim());
                eprintln!("  [loginDelegates] {msg}");
                errors.push(msg);
                continue;
            };
            let Some(root) = val.as_dictionary() else {
                let msg = format!("{tag}: HTTP {status} root not dict");
                eprintln!("  [loginDelegates] {msg}");
                errors.push(msg);
                continue;
            };
            let mm = root
                .get("delegates")
                .and_then(Value::as_dictionary)
                .and_then(|d| d.get("com.apple.mobileme"))
                .and_then(Value::as_dictionary);
            let svc_data = mm
                .and_then(|m| m.get("service-data"))
                .and_then(Value::as_dictionary);
            let tokens = svc_data
                .and_then(|s| s.get("tokens"))
                .and_then(Value::as_dictionary);

            let dsid = extract_dsid(root, svc_data);
            let mme_auth_token = tokens
                .and_then(|t| t.get("mmeAuthToken"))
                .and_then(Value::as_string)
                .map(str::to_string);
            let cloudkit_token = tokens
                .and_then(|t| t.get("cloudKitToken"))
                .and_then(Value::as_string)
                .map(str::to_string);
            let token_names: Vec<String> = tokens
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();

            if let (Some(dsid), Some(mme_auth_token)) = (dsid, mme_auth_token) {
                let mut dataclass_urls = BTreeMap::new();
                let mut escrow_proxy_url = None;
                let mut ckdatabase_url = None;
                let mut ckcode_url = None;

                let mut scan_map = |dict: &Dictionary| {
                    for (k, v) in dict {
                        if let Some(ed) = v.as_dictionary() {
                            if let Some(u) = ed.get("escrowProxyUrl").and_then(Value::as_string) {
                                escrow_proxy_url = Some(u.to_string());
                                dataclass_urls.insert(format!("{k}.escrowProxyUrl"), u.to_string());
                            }
                            if let Some(u) = ed.get("url").and_then(Value::as_string) {
                                dataclass_urls.insert(k.clone(), u.to_string());
                                if k.contains("CKDatabaseService")
                                    || k.eq_ignore_ascii_case("ckdatabasews")
                                {
                                    ckdatabase_url = Some(u.to_string());
                                } else if k.contains("CKCodeService")
                                    || k.eq_ignore_ascii_case("ckcode")
                                {
                                    ckcode_url = Some(u.to_string());
                                } else if k.eq_ignore_ascii_case("escrowproxy")
                                    && escrow_proxy_url.is_none()
                                {
                                    escrow_proxy_url = Some(u.to_string());
                                }
                            }
                        }
                    }
                };
                if let Some(sd) = svc_data {
                    scan_map(sd);
                    if let Some(ws) = sd.get("webservices").and_then(Value::as_dictionary) {
                        scan_map(ws);
                    }
                    if let Some(cm) = sd.get("com.apple.mobileme").and_then(Value::as_dictionary) {
                        scan_map(cm);
                    }
                }
                if let Some(ws) = root.get("webservices").and_then(Value::as_dictionary) {
                    scan_map(ws);
                }

                let svc_keys: Vec<String> = svc_data
                    .map(|s| s.keys().cloned().collect())
                    .unwrap_or_default();
                eprintln!(
                    "  [loginDelegates] {tag}: HTTP {status} OK! tokens={token_names:?}, svc_keys={svc_keys:?}, escrow={:?}, dataclasses={}",
                    escrow_proxy_url,
                    dataclass_urls.len()
                );

                // If loginDelegates did not include escrowProxyUrl or cloudKitToken, probe get_account_settings.
                let mut final_ck_tok = cloudkit_token;
                if escrow_proxy_url.is_none() || final_ck_tok.is_none() {
                    let fresh_mme = SavedMmeToken {
                        dsid: dsid.clone(),
                        mme_auth_token: mme_auth_token.clone(),
                    };
                    if let Ok(settings) = fetch_account_settings(&fresh_mme, anisette) {
                        if final_ck_tok.is_none() {
                            final_ck_tok = settings.cloudkit_token;
                        }
                        if escrow_proxy_url.is_none() {
                            escrow_proxy_url = settings.summary.escrow_proxy_url;
                        }
                        if ckdatabase_url.is_none() {
                            ckdatabase_url = settings.summary.ckdatabase_url;
                        }
                        if ckcode_url.is_none() {
                            ckcode_url = settings.summary.ckcode_url;
                        }
                    }
                }

                let sess = ContinuitySession {
                    email: login_id.to_string(),
                    adsid: adsid.to_string(),
                    dsid,
                    mme_auth_token,
                    cloudkit_token: final_ck_tok.clone().unwrap_or_default(),
                    cloudkit_user_id: None,
                    escrow_proxy_url,
                    ckdatabase_url,
                    ckcode_url,
                    gsa_client_info: Some(anisette.gsa_client_info.clone()),
                    token_names: token_names.clone(),
                    dataclass_urls,
                    sponsor_peer_id: None,
                    sponsor_enc_x963_hex: None,
                    sponsor_sign_x963_hex: None,
                };

                if final_ck_tok.is_some() {
                    return Ok(sess);
                }
                let msg = format!("{tag}: got mmeAuthToken but no cloudKitToken (tokens={token_names:?})");
                errors.push(msg);
                if partial_no_ck.is_none() {
                    partial_no_ck = Some(sess);
                }
                continue;
            }

            let mm_status = mm.and_then(|m| m.get("status")).and_then(Value::as_signed_integer);
            let err_id = root.get("ErrorID").and_then(Value::as_string).unwrap_or("-");
            let loc_err = root
                .get("localizedError")
                .and_then(Value::as_string)
                .unwrap_or("-");
            let desc = root
                .get("description")
                .and_then(Value::as_string)
                .unwrap_or("-");
            let st_msg = mm
                .and_then(|m| m.get("status-message"))
                .and_then(Value::as_string)
                .or_else(|| root.get("status-message").and_then(Value::as_string))
                .unwrap_or("-");
            let msg = format!(
                "{tag}: HTTP {status} mm_status={mm_status:?} err={err_id}/{loc_err} desc={desc} msg={st_msg}"
            );
            eprintln!("  [loginDelegates] {msg}");
            errors.push(msg);
        }
    }

    if let Some(partial) = partial_no_ck {
        eprintln!("  [loginDelegates] returning partial session (mmeAuthToken OK, cloudKitToken missing) for diagnostics");
        return Ok(partial);
    }
    Err(errors.join(" | "))
}
