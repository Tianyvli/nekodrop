// SPDX-License-Identifier: GPL-2.0-only
//! Strictly read-only reuse of nekodrop's local Apple ID session (`contacts.token`,
//! `session.plist`, and `appleid-anisette.exe`) for Gate 2 probing.
//!
//! Security & safety invariants:
//! - Never prints or writes raw secrets (`mmeAuthToken`, `cloudKitToken`, `GsIdmsToken`,
//!   `sk`, `c`, PET, OTP, or email addresses).
//! - Never calls `provision-start` on `appleid-anisette.exe` (read-only `"otp"` only)
//!   and never modifies `%LocalAppData%\nekodrop\appleid` or `%LocalAppData%\WirDrop`.

use aes::Aes256;
use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine;
use hmac::{Hmac, Mac};
use plist::{Dictionary, Value};
use serde::Serialize;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DPAPI_MAGIC: &[u8] = b"WINID-DPAPI-1\n";
const SUPPORT_REL: &str = r"a\AAS32\Common Files\Apple\Apple Application Support";
const SERVICES_REL: &str = r"a\iCloud64\Common Files\Apple\Internet Services";
const RUNTIME_2010_REL: &str = r"a\AAS32\Win\System";
const RUNTIME_2015_REL: &str = r"a\AAS32\System";

const GSA_SERVICE_URL: &str = "https://gsa.apple.com/grandslam/GsService2";
const GSA_USER_AGENT: &str = "akd/1.0 CFNetwork/3860.100.1 Darwin/25.7.0";
const ACCOUNT_SETTINGS_URL: &str = "https://setup.icloud.com/setup/get_account_settings";
pub const ICLOUD_USER_AGENT: &str = "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0";
pub const ICLOUD_SERVICE_IDENTITY: &str = "com.apple.AOSKit/282 (com.apple.accountsd/113)";
pub const CK_SERVICE_IDENTITY: &str = "com.apple.cloudkit.CloudKitDaemon/1970 (com.apple.cloudd/1970)";

pub fn local_app_data() -> Result<PathBuf, String> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set".into())
}

pub fn nekodrop_appleid_dir() -> Result<PathBuf, String> {
    if let Some(v) = std::env::var_os("APPLEID_OUT") {
        return Ok(PathBuf::from(v));
    }
    Ok(local_app_data()?.join("nekodrop").join("appleid"))
}

#[cfg(windows)]
pub fn dpapi_read(path: &Path) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let blob = bytes
        .strip_prefix(DPAPI_MAGIC)
        .ok_or_else(|| format!("{}: missing WINID-DPAPI-1 header", path.display()))?;

    let input = CRYPT_INTEGER_BLOB {
        cbData: blob.len() as u32,
        pbData: blob.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 0, &mut output)
            .map_err(|e| format!("CryptUnprotectData failed: {e}"))?;
        if output.pbData.is_null() {
            return Err("CryptUnprotectData returned null buffer".into());
        }
        let plain = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as _)));
        Ok(plain)
    }
}

#[cfg(not(windows))]
pub fn dpapi_read(_path: &Path) -> Result<Vec<u8>, String> {
    Err("DPAPI is only supported on Windows".into())
}

pub struct SavedMmeToken {
    pub dsid: String,
    pub mme_auth_token: String,
}

pub struct SavedGsaSession {
    pub adsid: String,
    pub gs_idms_token: String,
    pub sk: Vec<u8>,
    pub c: Vec<u8>,
}

pub fn load_mme_token(dir: &Path) -> Result<SavedMmeToken, String> {
    let raw = dpapi_read(&dir.join("contacts.token"))?;
    let v: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("parse contacts.token json: {e}"))?;
    let dsid = v["dsid"]
        .as_str()
        .ok_or("contacts.token missing dsid")?
        .to_string();
    let token = v["token"]
        .as_str()
        .ok_or("contacts.token missing token")?
        .to_string();
    Ok(SavedMmeToken {
        dsid,
        mme_auth_token: token,
    })
}

pub fn load_gsa_session(dir: &Path) -> Result<SavedGsaSession, String> {
    let raw = dpapi_read(&dir.join("session.plist"))?;
    let val: Value =
        plist::from_bytes(&raw).map_err(|e| format!("parse session.plist: {e}"))?;
    let dict = val
        .as_dictionary()
        .ok_or("session.plist root is not a dictionary")?;
    let adsid = dict
        .get("adsid")
        .and_then(Value::as_string)
        .ok_or("session.plist missing adsid")?
        .to_string();
    let gs_idms_token = dict
        .get("GsIdmsToken")
        .and_then(Value::as_string)
        .ok_or("session.plist missing GsIdmsToken")?
        .to_string();
    let sk = dict
        .get("sk")
        .and_then(Value::as_data)
        .ok_or("session.plist missing sk")?
        .to_vec();
    let c = dict
        .get("c")
        .and_then(Value::as_data)
        .ok_or("session.plist missing c")?
        .to_vec();
    Ok(SavedGsaSession {
        adsid,
        gs_idms_token,
        sk,
        c,
    })
}

/// Resolves the GSA client-info profile that nekodrop used when signing in (`client.txt`),
/// returning `(full_gsa_client_info, platform_prefix_for_services)`.
pub fn load_client_profile(dir: &Path) -> (String, String) {
    let name = std::fs::read_to_string(dir.join("client.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "7.21".to_string());
    let full = match name.as_str() {
        "icloud-15" | "15.10" => "<PC> <Windows;10.0.26100;> <com.apple.AuthKitWin/1 (com.apple.iCloud/15.3.149)>",
        "itunes" => "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
        "macos-akd" => "<MacPro7,1> <Mac OS X;15.3.1;24D70> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        "macos-akd-27" => "<MacBookPro13,3> <Mac OS X;27.2;26B118> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        _ => "<PC> <Windows;10.0.26100;> <com.apple.AuthKit/1 (com.apple.iCloud/7.21)>",
    };
    // Platform prefix is the first two `<...>` groups (hardware + OS).
    let prefix = if let Some(idx) = full.rfind(" <") {
        full[..idx].to_string()
    } else {
        "<PC> <Windows;10.0.26100;>".to_string()
    };
    (full.to_string(), prefix)
}

fn find_anisette_exe() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os("NEKODROP_ANISETTE_EXE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        candidates.push(exe.with_file_name("appleid-anisette.exe"));
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join(r"nekodrop\appleid\appleid-anisette.exe"));
    }
    if let Some(la) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(la).join(r"Programs\nekodrop\appleid\appleid-anisette.exe"));
    }
    for drive in ['C', 'D', 'E', 'F'] {
        candidates.push(PathBuf::from(format!(
            r"{drive}:\Program Files\nekodrop\appleid\appleid-anisette.exe"
        )));
    }
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    Err("appleid-anisette.exe not found (set NEKODROP_ANISETTE_EXE or install nekodrop)".into())
}

fn read_device_file(path: &Path) -> Option<(String, String)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fields = text.split_whitespace();
    let device = fields.next()?;
    let user = fields.next()?;
    if device.len() == 36 && user.len() >= 32 {
        Some((device.to_string(), user.to_string()))
    } else {
        None
    }
}

fn load_readonly_device(appleid_dir: &Path) -> Result<(String, String), String> {
    let sign_in_dev = appleid_dir.join("anisette").join("device.txt");
    let pc_dev = local_app_data()?.join("WirDrop").join("device.txt");
    let (device, pc_user) = read_device_file(&sign_in_dev)
        .or_else(|| read_device_file(&pc_dev))
        .ok_or("no existing WirDrop/nekodrop device.txt found (refusing to synthesize in read-only mode)")?;
    let local_user = std::fs::read_to_string(appleid_dir.join("anisette").join("local-user.txt"))
        .ok()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() >= 32)
        .unwrap_or(pc_user);
    Ok((device, local_user))
}

pub fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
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

#[cfg(windows)]
fn windows_locale() -> String {
    use windows::Win32::Globalization::GetUserDefaultLocaleName;
    let mut name = [0u16; 85];
    let n = unsafe { GetUserDefaultLocaleName(&mut name) };
    let s = String::from_utf16_lossy(&name[..(n.max(1) - 1) as usize]).replace('-', "_");
    if s.is_empty() { "en_US".into() } else { s }
}

#[cfg(not(windows))]
fn windows_locale() -> String {
    "en_US".into()
}

#[cfg(windows)]
fn windows_timezone() -> String {
    use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut info = TIME_ZONE_INFORMATION::default();
    unsafe {
        let _ = GetTimeZoneInformation(&mut info);
    }
    match info.Bias {
        -540 => "KST".into(),
        0 => "UTC".into(),
        b => format!(
            "GMT{}{:02}:{:02}",
            if b <= 0 { '+' } else { '-' },
            b.abs() / 60,
            b.abs() % 60
        ),
    }
}

#[cfg(not(windows))]
fn windows_timezone() -> String {
    "UTC".into()
}

/// Read-only wrapper around `appleid-anisette.exe` (strictly `"otp"` requests only).
pub struct ReadOnlyAnisette {
    helper: Child,
    input: ChildStdin,
    answers: Receiver<String>,
    pub device_id: String,
    pub local_user: String,
    pub locale: String,
    pub gsa_client_info: String,
    pub platform_prefix: String,
}

impl Drop for ReadOnlyAnisette {
    fn drop(&mut self) {
        let _ = self.helper.kill();
        let _ = self.helper.wait();
    }
}

impl ReadOnlyAnisette {
    pub fn start(appleid_dir: &Path) -> Result<Self, String> {
        let exe = find_anisette_exe()?;
        let icloud_home = std::env::var_os("APPLEID_ICLOUD")
            .map(PathBuf::from)
            .unwrap_or_else(|| local_app_data().unwrap_or_default().join(r"WirDrop\icloud"));
        let support = icloud_home.join(SUPPORT_REL);
        let services = icloud_home.join(SERVICES_REL);
        if !services.join("AOSKit.dll").is_file() {
            return Err(format!(
                "unpacked iCloud AOSKit not found at {}",
                services.display()
            ));
        }

        let path_env = [
            support.display().to_string(),
            services.display().to_string(),
            icloud_home.join(RUNTIME_2010_REL).display().to_string(),
            icloud_home.join(RUNTIME_2015_REL).display().to_string(),
            std::env::var("PATH").unwrap_or_default(),
        ]
        .join(";");

        let mut cmd = Command::new(&exe);
        cmd.env("PATH", path_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut helper = cmd
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
        let input = helper.stdin.take().ok_or("anisette helper missing stdin")?;
        let stdout = BufReader::new(helper.stdout.take().ok_or("anisette helper missing stdout")?);
        let (tx, answers) = mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let (device_id, local_user) = load_readonly_device(appleid_dir)?;
        let (gsa_client_info, platform_prefix) = load_client_profile(appleid_dir);
        let mut me = Self {
            helper,
            input,
            answers,
            device_id,
            local_user,
            locale: windows_locale(),
            gsa_client_info,
            platform_prefix,
        };
        // Smoke-check OTP without ever provisioning.
        let _ = me.otp()?;
        Ok(me)
    }

    pub fn otp(&mut self) -> Result<(String, String), String> {
        writeln!(self.input, "otp")
            .and_then(|()| self.input.flush())
            .map_err(|e| format!("write to anisette helper: {e}"))?;
        let line = match self.answers.recv_timeout(Duration::from_secs(30)) {
            Ok(l) => l,
            Err(RecvTimeoutError::Timeout) => return Err("anisette helper timed out".into()),
            Err(RecvTimeoutError::Disconnected) => return Err("anisette helper exited".into()),
        };
        let v: serde_json::Value =
            serde_json::from_str(line.trim()).map_err(|e| format!("parse anisette json: {e}"))?;
        match (v["md"].as_str(), v["mdm"].as_str()) {
            (Some(md), Some(mdm)) => Ok((md.to_string(), mdm.to_string())),
            _ => Err(format!(
                "anisette refused otp (unregistered={:?}, error={:?})",
                v["unregistered"], v["error"]
            )),
        }
    }

    pub fn set_client_profile(&mut self, gsa_client_info: &str) {
        self.gsa_client_info = gsa_client_info.to_string();
        if let Some(idx) = gsa_client_info.rfind(" <") {
            self.platform_prefix = gsa_client_info[..idx].to_string();
        }
    }

    pub fn service_client_info(&self, service_identity: &str) -> String {
        format!("{} <{service_identity}>", self.platform_prefix)
    }

    pub fn headers(&mut self) -> Result<Vec<(String, String)>, String> {
        let (md, mdm) = self.otp()?;
        Ok(vec![
            ("X-Apple-I-Client-Time".into(), utc_now()),
            ("X-Apple-I-MD".into(), md),
            ("X-Apple-I-MD-M".into(), mdm),
            ("X-Apple-I-MD-LU".into(), self.local_user.clone()),
            ("X-Apple-I-MD-RINFO".into(), "17106176".into()),
            ("X-Apple-I-SRL-NO".into(), "0".into()),
            ("X-Apple-I-TimeZone".into(), windows_timezone()),
            ("X-Apple-Locale".into(), self.locale.clone()),
            ("X-Mme-Device-Id".into(), self.device_id.clone()),
        ])
    }

    pub fn client_data(&mut self) -> Result<Dictionary, String> {
        let mut cpd: Dictionary = self
            .headers()?
            .into_iter()
            .map(|(k, v)| (k, Value::String(v)))
            .collect();
        for (k, v) in [
            ("bootstrap", "true"),
            ("icscrec", "true"),
            ("loc", "en_GB"),
            ("pbe", "false"),
            ("prkgen", "true"),
            ("svct", "iCloud"),
        ] {
            cpd.insert(k.into(), Value::String(v.into()));
        }
        Ok(cpd)
    }
}

const APPLE_ROOT_CA: &[u8] = include_bytes!("../certs/apple_root_ca.der");

pub fn http_client() -> Result<reqwest::blocking::Client, String> {
    let cert = reqwest::Certificate::from_der(APPLE_ROOT_CA)
        .map_err(|e| format!("apple root ca der: {e}"))?;
    reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .http1_title_case_headers()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("http client: {e}"))
}

fn fmt_reqwest_err(ctx: &str, e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut s = format!("{ctx}: {e}");
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(&format!(" | caused by: {inner}"));
        src = inner.source();
    }
    s
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountSettingsSummary {
    pub http_status: u16,
    pub top_level_keys: Vec<String>,
    pub mobileme_keys: Vec<String>,
    pub mobileme_dataclass_subkeys: BTreeMap<String, Vec<String>>,
    pub account_status_code: Option<String>,
    pub icloud_env: Option<String>,
    pub aps_env: Option<String>,
    pub available_features: Vec<String>,
    pub has_cloudkit_token: bool,
    pub token_names: Vec<String>,
    pub icdp_enabled: Option<bool>,
    pub escrow_proxy_url: Option<String>,
    pub ckdatabase_url: Option<String>,
    pub ckcode_url: Option<String>,
    pub webservices_hosts: BTreeMap<String, String>,
}

pub struct AccountSettingsResult {
    pub summary: AccountSettingsSummary,
    pub cloudkit_token: Option<String>,
    #[allow(dead_code)]
    pub account_redirect_url: Option<String>,
}

fn find_token_map(root: &Dictionary) -> Option<&Dictionary> {
    if let Some(t) = root.get("tokens").and_then(Value::as_dictionary) {
        return Some(t);
    }
    if let Some(mm) = root.get("com.apple.mobileme").and_then(Value::as_dictionary)
        && let Some(t) = mm.get("tokens").and_then(Value::as_dictionary)
    {
        return Some(t);
    }
    None
}

fn extract_host(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

pub fn fetch_account_settings(
    mme: &SavedMmeToken,
    anisette: &mut ReadOnlyAnisette,
) -> Result<AccountSettingsResult, String> {
    let primary_aoskit = anisette.service_client_info(ICLOUD_SERVICE_IDENTITY);
    let primary_gsa = anisette.gsa_client_info.clone();

    let candidates: [(&str, &str, String); 2] = [
        (
            ACCOUNT_SETTINGS_URL,
            "setup.icloud.com/get_account_settings(aoskit)",
            primary_aoskit,
        ),
        (
            ACCOUNT_SETTINGS_URL,
            "setup.icloud.com/get_account_settings(gsa)",
            primary_gsa,
        ),
    ];

    let mut best: Option<AccountSettingsResult> = None;
    for (url, label, ci) in candidates {
        match fetch_account_settings_at(url, &ci, mme, anisette) {
            Ok(res) => {
                eprintln!(
                    "  [settings ok] {label} -> status={}, tokens={:?}, escrow={:?}, ckdb={:?}, hosts={:?}",
                    res.summary.http_status,
                    res.summary.token_names,
                    res.summary.escrow_proxy_url,
                    res.summary.ckdatabase_url,
                    res.summary.webservices_hosts,
                );
                let good = res.cloudkit_token.is_some() || res.summary.escrow_proxy_url.is_some();
                if good {
                    return Ok(res);
                }
                if best.is_none() {
                    best = Some(res);
                }
            }
            Err(e) => {
                eprintln!("  [settings probe] {label} -> {e}");
            }
        }
    }
    best.ok_or_else(|| "all get_account_settings attempts failed".into())
}

fn fetch_account_settings_at(
    url: &str,
    client_info: &str,
    mme: &SavedMmeToken,
    anisette: &mut ReadOnlyAnisette,
) -> Result<AccountSettingsResult, String> {
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            mme.dsid, mme.mme_auth_token
        ))
    );
    let client = http_client()?;
    let mut req = client
        .post(url)
        .header("Authorization", auth)
        .header("X-Mme-Client-Info", client_info)
        .header("User-Agent", ICLOUD_USER_AGENT)
        .header("Accept", "*/*")
        .body("");
    for (k, v) in anisette.headers()? {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .map_err(|e| fmt_reqwest_err(&format!("get_account_settings ({url})"), &e))?;
    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .map_err(|e| format!("get_account_settings body: {e}"))?;
    if status != 200 {
        if let Ok(Value::Dictionary(d)) = plist::from_bytes::<Value>(&bytes) {
            let err_id = d.get("ErrorID").and_then(Value::as_string).unwrap_or("-");
            let loc_err = d.get("localizedError").and_then(Value::as_string).unwrap_or("-");
            let desc = d.get("description").and_then(Value::as_string).unwrap_or("-");
            let msg = d.get("status-message").and_then(Value::as_string).unwrap_or("-");
            return Err(format!(
                "HTTP {status} ErrorID={err_id} localizedError={loc_err} desc={desc} msg={msg} keys={:?}",
                d.keys().collect::<Vec<_>>()
            ));
        }
        let snippet: String = String::from_utf8_lossy(&bytes)
            .chars()
            .map(|c| if c.is_ascii_control() { ' ' } else { c })
            .take(160)
            .collect();
        return Err(format!("HTTP {status} body={}", snippet.trim()));
    }
    let val: Value =
        plist::from_bytes(&bytes).map_err(|e| format!("parse account settings plist: {e}"))?;
    let dict = val
        .as_dictionary()
        .ok_or("account settings root is not a dictionary")?;

    let top_level_keys: Vec<String> = dict.keys().cloned().collect();
    if let Some(aai) = dict.get("appleAccountInfo").and_then(Value::as_dictionary) {
        let safe_flags: Vec<String> = aai
            .iter()
            .filter_map(|(k, v)| match v {
                Value::Boolean(b) => Some(format!("{k}={b}")),
                Value::Integer(n) => Some(format!("{k}={}", n.as_signed().unwrap_or(0))),
                Value::String(s)
                    if matches!(
                        k.as_str(),
                        "status"
                            | "accountStatusCode"
                            | "accountType"
                            | "cloudRegion"
                            | "iCloudEnv"
                            | "language"
                    ) =>
                {
                    Some(format!("{k}={s}"))
                }
                _ => None,
            })
            .collect();
        let aai_keys: Vec<String> = aai.keys().cloned().collect();
        eprintln!(
            "  [aai meta] top={top_level_keys:?} aai_keys={aai_keys:?} safe_flags={safe_flags:?}"
        );
    } else {
        eprintln!("  [plist meta] top={top_level_keys:?}");
    }
    let tokens = find_token_map(dict);
    let token_names: Vec<String> = tokens
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default();
    let cloudkit_token = tokens
        .and_then(|t| t.get("cloudKitToken"))
        .and_then(Value::as_string)
        .map(str::to_string);

    let icdp_enabled = dict
        .get("appleAccountInfo")
        .and_then(Value::as_dictionary)
        .and_then(|a| a.get("iCDPEnabled"))
        .and_then(Value::as_boolean);

    let mut escrow_proxy_url = None;
    let mut ckdatabase_url = None;
    let mut ckcode_url = None;
    let mut account_redirect_url = None;
    let mut webservices_hosts = BTreeMap::new();
    let mut mobileme_keys = Vec::new();
    let mut mobileme_dataclass_subkeys = BTreeMap::new();
    let mut account_status_code = None;
    let mut icloud_env = None;
    let mut aps_env = None;
    let mut available_features = Vec::new();

    if let Some(ws) = dict.get("webservices").and_then(Value::as_dictionary) {
        for (name, entry) in ws {
            if let Some(ed) = entry.as_dictionary()
                && let Some(u) = ed.get("url").and_then(Value::as_string)
            {
                webservices_hosts.insert(name.clone(), extract_host(u));
                if name.eq_ignore_ascii_case("ckdatabasews") || name == "CKDatabaseService" {
                    ckdatabase_url = Some(u.to_string());
                } else if name.eq_ignore_ascii_case("ckcode") || name == "CKCodeService" {
                    ckcode_url = Some(u.to_string());
                } else if name.eq_ignore_ascii_case("escrowproxy") {
                    escrow_proxy_url = Some(u.to_string());
                }
            }
        }
    }
    if let Some(mm) = dict.get("com.apple.mobileme").and_then(Value::as_dictionary) {
        mobileme_keys = mm.keys().cloned().collect();
        if let Some(arr) = mm.get("availableFeatures").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_string() {
                    available_features.push(s.to_string());
                }
            }
        }
        for (name, entry) in mm {
            if let Some(ed) = entry.as_dictionary() {
                mobileme_dataclass_subkeys.insert(name.clone(), ed.keys().cloned().collect());
                if name == "com.apple.Dataclass.Account" {
                    account_status_code = ed.get("accountStatusCode").map(|v| {
                        v.as_string()
                            .map(str::to_string)
                            .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
                            .unwrap_or_else(|| format!("{v:?}"))
                    });
                    icloud_env = ed.get("iCloudEnv").and_then(Value::as_string).map(str::to_string);
                    aps_env = ed.get("apsEnv").and_then(Value::as_string).map(str::to_string);
                }
                if let Some(u) = ed.get("escrowProxyUrl").and_then(Value::as_string) {
                    escrow_proxy_url = Some(u.to_string());
                    webservices_hosts.insert("KeychainSync.escrowProxyUrl".into(), extract_host(u));
                }
                if let Some(u) = ed.get("url").and_then(Value::as_string) {
                    webservices_hosts.insert(name.clone(), extract_host(u));
                    if name == "com.apple.Dataclass.Account" {
                        account_redirect_url = Some(u.to_string());
                    }
                    let short = name.rsplit('.').next().unwrap_or(name);
                    if short.eq_ignore_ascii_case("CKDatabaseService") && ckdatabase_url.is_none() {
                        ckdatabase_url = Some(u.to_string());
                    }
                    if short.eq_ignore_ascii_case("CKCodeService") && ckcode_url.is_none() {
                        ckcode_url = Some(u.to_string());
                    }
                }
                if let Some(h) = ed.get("hostname").and_then(Value::as_string) {
                    webservices_hosts.insert(format!("{name}.hostname"), h.to_string());
                }
            }
        }
    }

    Ok(AccountSettingsResult {
        summary: AccountSettingsSummary {
            http_status: status,
            top_level_keys,
            mobileme_keys,
            mobileme_dataclass_subkeys,
            account_status_code,
            icloud_env,
            aps_env,
            available_features,
            has_cloudkit_token: cloudkit_token.is_some(),
            token_names,
            icdp_enabled,
            escrow_proxy_url,
            ckdatabase_url,
            ckcode_url,
            webservices_hosts,
        },
        cloudkit_token,
        account_redirect_url,
    })
}

/// Exchanges a fresh PET (`com.apple.gs.idms.pet`) at `loginDelegates` for `(dsid, mmeAuthToken, cloudKitToken, token_names)`.
pub struct MobileMeLoginResult {
    pub dsid: String,
    pub mme_auth_token: String,
    pub cloudkit_token: Option<String>,
    pub token_names: Vec<String>,
}

pub fn load_account_email(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("identity").join("account.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn exchange_pet_for_mobileme(
    email: &str,
    pet: &str,
    adsid: &str,
    anisette: &mut ReadOnlyAnisette,
) -> Result<MobileMeLoginResult, String> {
    let mut mobileme = Dictionary::new();
    mobileme.insert("com.apple.mobileme".into(), Value::Dictionary(Dictionary::new()));
    let mut body_dict = Dictionary::new();
    body_dict.insert("apple-id".into(), Value::String(email.into()));
    body_dict.insert(
        "client-id".into(),
        Value::String(uuid::Uuid::new_v4().to_string().to_ascii_uppercase()),
    );
    body_dict.insert("delegates".into(), Value::Dictionary(mobileme));
    body_dict.insert("password".into(), Value::String(pet.into()));

    let mut xml = Vec::new();
    plist::to_writer_xml(&mut xml, &Value::Dictionary(body_dict))
        .map_err(|e| format!("encode loginDelegates plist: {e}"))?;

    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{email}:{pet}"))
    );
    let client = http_client()?;
    let mut last_err = String::from("no endpoint succeeded");

    for url in [
        "https://setup.icloud.com/setup/iosbuddy/loginDelegates",
        "https://setup.icloud.com/setup/prefpane/loginDelegates",
    ] {
        let mut req = client
            .post(url)
            .header("Authorization", &auth)
            .header("X-Apple-ADSID", adsid)
            .header("Content-Type", "text/plist")
            .header("Accept", "*/*")
            .header("User-Agent", ICLOUD_USER_AGENT)
            .header(
                "X-Mme-Client-Info",
                anisette.service_client_info(ICLOUD_SERVICE_IDENTITY),
            )
            .body(xml.clone());
        for (k, v) in anisette.headers()? {
            req = req.header(k, v);
        }
        let resp = match req.send() {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("{url}: {e}");
                continue;
            }
        };
        let status = resp.status().as_u16();
        let bytes = resp.bytes().map_err(|e| format!("loginDelegates body: {e}"))?;
        let Ok(val) = plist::from_bytes::<Value>(&bytes) else {
            last_err = format!("{url}: HTTP {status} non-plist");
            continue;
        };
        let Some(root) = val.as_dictionary() else {
            last_err = format!("{url}: HTTP {status} root not dict");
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
        let dsid = root
            .get("dsid")
            .and_then(|v| {
                v.as_string()
                    .map(str::to_string)
                    .or_else(|| v.as_unsigned_integer().map(|n| n.to_string()))
                    .or_else(|| v.as_signed_integer().map(|n| n.to_string()))
            })
            .or_else(|| {
                svc_data
                    .and_then(|s| s.get("dsid"))
                    .and_then(Value::as_string)
                    .map(str::to_string)
            });
        let mme_tok = tokens
            .and_then(|t| t.get("mmeAuthToken"))
            .and_then(Value::as_string)
            .map(str::to_string);
        let ck_tok = tokens
            .and_then(|t| t.get("cloudKitToken"))
            .and_then(Value::as_string)
            .map(str::to_string);
        let token_names: Vec<String> = tokens
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default();

        if let (Some(dsid), Some(mme_auth_token)) = (dsid, mme_tok) {
            return Ok(MobileMeLoginResult {
                dsid,
                mme_auth_token,
                cloudkit_token: ck_tok,
                token_names,
            });
        }
        let st_msg = mm
            .and_then(|m| m.get("status-message"))
            .and_then(Value::as_string)
            .or_else(|| root.get("status-message").and_then(Value::as_string))
            .unwrap_or("unknown");
        let st_code = mm
            .and_then(|m| m.get("status"))
            .and_then(Value::as_signed_integer)
            .or_else(|| root.get("status").and_then(Value::as_signed_integer));
        last_err = format!("{url}: HTTP {status} status={st_code:?} msg={st_msg}");
    }
    Err(last_err)
}

/// Tests minting a GS App Token (e.g. `com.apple.gs.idms.pet` or `com.apple.gs.icloud.auth`)
/// using the saved GSA `session.plist` without password or 2FA. Returns token length on success
/// (and token value only in memory).
pub fn buy_gs_apptoken(
    session: &SavedGsaSession,
    app_id: &str,
    anisette: &mut ReadOnlyAnisette,
) -> Result<String, String> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&session.sk)
        .map_err(|e| format!("hmac init: {e}"))?;
    mac.update(b"apptokens");
    mac.update(session.adsid.as_bytes());
    mac.update(app_id.as_bytes());
    let checksum = mac.finalize().into_bytes().to_vec();

    let mut req_dict = Dictionary::new();
    req_dict.insert("app".into(), Value::Array(vec![Value::String(app_id.into())]));
    req_dict.insert("c".into(), Value::Data(session.c.clone()));
    req_dict.insert("checksum".into(), Value::Data(checksum));
    req_dict.insert("cpd".into(), Value::Dictionary(anisette.client_data()?));
    req_dict.insert("o".into(), Value::String("apptokens".into()));
    req_dict.insert("t".into(), Value::String(session.gs_idms_token.clone()));
    req_dict.insert("u".into(), Value::String(session.adsid.clone()));

    let mut header = Dictionary::new();
    header.insert("Version".into(), Value::String("1.0.1".into()));
    let mut envelope = Dictionary::new();
    envelope.insert("Header".into(), Value::Dictionary(header));
    envelope.insert("Request".into(), Value::Dictionary(req_dict));

    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &Value::Dictionary(envelope))
        .map_err(|e| format!("encode gsa plist: {e}"))?;

    let client = http_client()?;
    let resp = client
        .post(GSA_SERVICE_URL)
        .header("Content-Type", "text/x-xml-plist")
        .header("Accept", "*/*")
        .header("User-Agent", GSA_USER_AGENT)
        .header("X-MMe-Client-Info", &anisette.gsa_client_info)
        .body(body)
        .send()
        .map_err(|e| fmt_reqwest_err("gsa apptokens send", &e))?;
    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .map_err(|e| format!("gsa apptokens body: {e}"))?;
    let reply_val: Value = plist::from_bytes(&bytes)
        .map_err(|_| format!("gsa apptokens non-plist reply (HTTP {status})"))?;
    let response = reply_val
        .as_dictionary()
        .and_then(|d| d.get("Response"))
        .and_then(Value::as_dictionary)
        .ok_or_else(|| format!("gsa apptokens missing Response (HTTP {status})"))?;

    let st = response
        .get("Status")
        .and_then(Value::as_dictionary)
        .unwrap_or(response);
    if let Some(ec) = st.get("ec").and_then(Value::as_signed_integer)
        && ec != 0
    {
        let em = st.get("em").and_then(Value::as_string).unwrap_or("");
        return Err(format!("gsa refused {app_id}: ec={ec} em={em}"));
    }

    let sealed = response
        .get("et")
        .and_then(Value::as_data)
        .ok_or("gsa apptokens missing et")?;
    if sealed.len() < 3 + 16 + 16 {
        return Err("gsa apptokens et too short".into());
    }
    let cipher = aes_gcm::AesGcm::<Aes256, U16>::new_from_slice(&session.sk)
        .map_err(|e| format!("aes-gcm init: {e}"))?;
    let plain = cipher
        .decrypt(
            sealed[3..19].into(),
            Payload {
                msg: &sealed[19..],
                aad: &sealed[..3],
            },
        )
        .map_err(|_| "gsa apptokens decrypt failed".to_string())?;
    let tokens_val: Value =
        plist::from_bytes(&plain).map_err(|e| format!("parse decrypted apptokens: {e}"))?;
    let token = tokens_val
        .as_dictionary()
        .and_then(|d| d.get("t"))
        .and_then(Value::as_dictionary)
        .and_then(|t| t.get(app_id))
        .and_then(Value::as_dictionary)
        .and_then(|a| a.get("token"))
        .and_then(Value::as_string)
        .ok_or_else(|| format!("gsa apptokens did not include {app_id}"))?;
    Ok(token.to_string())
}
