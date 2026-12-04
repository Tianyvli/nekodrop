// SPDX-License-Identifier: GPL-2.0-only
//! Experimental Apple Continuity / Universal Clipboard CLI & future JSON-lines worker for nekodrop.
//!
//! Gate 1 commands (read-only wireless observation, zero Apple ID / Keychain writes):
//!   - `interfaces`      List active LAN IPv4/IPv6 and `awdl0` network interfaces.
//!   - `appleid-status`  Read-only metadata check of `%LocalAppData%\nekodrop\appleid`.
//!   - `ble-sniff`       Listen for Apple `0x004C` Continuity BLE frames (highlights Type `0x0C`).
//!   - `mdns-scan`       Browse `_companion-link._tcp.local` (or custom service) on LAN & `awdl0`.
//!   - `gate1`           Run `ble-sniff` and `mdns-scan` together and summarize findings.

mod apple_auth;
mod ble;
mod ckks;
mod cloudkit;
mod continuity_tlv;
mod escrow;
mod gsa_login;
mod handoff_crypto;
mod mdns;
mod netif;
mod opack;
mod proto;
mod rapport;
mod srp;

use ble::{BleContinuityEvent, BleSniffOptions, run_ble_sniff};
use continuity_tlv::ContinuityType;
use mdns::{COMPANION_LINK_SERVICE, DiscoveredService, MdnsEvent, scan_services};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Privacy-minimized subset of CKKS zones relevant to Continuity / Rapport / Handoff / device identities.
/// Explicitly excludes Passwords, CreditCards, ApplePay, Photos, Health, WiFi, Home, Mail, Contacts unless `--all-zones` is passed.
const CONTINUITY_CKKS_ZONES: &[&str] = &[
    "Backstop",
    "LimitedPeersAllowed",
    "Manatee",
    "Engram",
    "Home",
    "AutoUnlock",
    "DevicePairing",
    "Groups",
    "Contacts",
    "FindMy",
    "Mail",
    "MFi",
    "SecureObjectSync",
    "ProtectedCloudStorage",
    "SE-PTC",
];

const KNOWN_CKKS_ZONES: &[&str] = &[
    "Backstop",
    "LimitedPeersAllowed",
    "Manatee",
    "Engram",
    "AutoUnlock",
    "DevicePairing",
    "Applications",
    "SecureObjectSync",
    "ProtectedCloudStorage",
    "Passwords",
    "WiFi",
    "Home",
    "ApplePay",
    "CreditCards",
    "Health",
    "MFi",
    "Mail",
    "Contacts",
    "Photos",
    "Groups",
    "FindMy",
    "SE-PTC",
];

fn usage() {
    eprintln!(
        "nekodrop-continuity (Gate 1-3a diagnostic CLI)\n\n\
         USAGE:\n\
           nekodrop-continuity interfaces [--json]\n\
           nekodrop-continuity appleid-status [--json]\n\
           nekodrop-continuity ble-sniff [--seconds N] [--only-handoff] [--active] [--all-frames] [--json] [--save PATH]\n\
           nekodrop-continuity mdns-scan [--service NAME] [--seconds N] [--json] [--save PATH]\n\
           nekodrop-continuity gate1 [--seconds N] [--only-handoff] [--active] [--json] [--save PATH]\n\
           nekodrop-continuity gate2-probe [--test-pet] [--count-zones] [--json]\n\
           nekodrop-continuity gate2-login\n\
           nekodrop-continuity gate2-zones\n\
           nekodrop-continuity gate2-verify-rapport [--rpba MAC] [--rpad HEX] [--capture PATH]\n\
           nekodrop-continuity gate2-decrypt [--bottle ID] [--capture PATH] [--confirm-irreversible]\n\
           nekodrop-continuity gate3-probe [--seconds N] [--addr IP:PORT]\n"
    );
}

#[derive(Default)]
struct CliOpts {
    seconds: u64,
    only_handoff: bool,
    active_scan: bool,
    emit_duplicates: bool,
    json: bool,
    service: String,
    save: Option<PathBuf>,
}

fn parse_opts(args: &[String], default_secs: u64) -> Result<CliOpts, String> {
    let mut o = CliOpts {
        seconds: default_secs,
        service: COMPANION_LINK_SERVICE.to_string(),
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" | "-s" => {
                i += 1;
                let v = args.get(i).ok_or("--seconds requires a value")?;
                o.seconds = v.parse::<u64>().map_err(|_| format!("invalid --seconds: {v}"))?;
            }
            "--service" => {
                i += 1;
                let v = args.get(i).ok_or("--service requires a value")?;
                o.service = v.clone();
            }
            "--save" => {
                i += 1;
                let v = args.get(i).ok_or("--save requires a path")?;
                o.save = Some(PathBuf::from(v));
            }
            "--only-handoff" => o.only_handoff = true,
            "--active" => o.active_scan = true,
            "--all-frames" => o.emit_duplicates = true,
            "--json" => o.json = true,
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

struct JsonlSink {
    file: Option<std::fs::File>,
}

impl JsonlSink {
    fn open(path: Option<&PathBuf>) -> Result<Self, String> {
        let Some(p) = path else {
            return Ok(Self { file: None });
        };
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| format!("create capture dir: {e}"))?;
        }
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(p)
            .map_err(|e| format!("open {}: {e}", p.display()))?;
        Ok(Self { file: Some(f) })
    }

    fn write_json(&mut self, value: &serde_json::Value) {
        if let Some(ref mut f) = self.file {
            let _ = writeln!(f, "{value}");
        }
    }
}

fn cmd_interfaces(json_out: bool) -> i32 {
    match netif::enumerate_interfaces() {
        Ok(ifaces) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&ifaces).unwrap_or_default());
            } else {
                for iface in &ifaces {
                    println!(
                        "- {} ({}) | awdl={} tun={} | lan_v4={} v6_mdns={}",
                        iface.friendly_name,
                        iface.description,
                        iface.is_awdl,
                        iface.is_virtual_tun,
                        iface.usable_for_lan_ipv4(),
                        iface.usable_for_ipv6_mdns(),
                    );
                    println!(
                        "    v4(if={}): {:?} | v6-ll(if={}): {:?}",
                        iface.ipv4_if_index, iface.ipv4_addrs, iface.ipv6_if_index, iface.ipv6_link_local
                    );
                }
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Read-only presence & non-secret metadata check of `%LocalAppData%\nekodrop\appleid`.
/// Never reads or prints private keys, tokens, email addresses, or `session.plist` contents.
fn cmd_appleid_status(json_out: bool) -> i32 {
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let Some(base) = local else {
        eprintln!("error: LOCALAPPDATA is not set");
        return 1;
    };
    let root = base.join("nekodrop").join("appleid");
    let id_dir = root.join("identity");
    let check = |p: PathBuf| p.is_file();

    let status = json!({
        "appleid_dir_exists": root.is_dir(),
        "has_gsa_session": check(root.join("session.plist")),
        "has_airdrop_gs_token": check(root.join("gs-token.txt")),
        "has_contacts_token": check(root.join("contacts.token")),
        "has_identity_cert": check(id_dir.join("certificate.der")),
        "has_identity_key": check(id_dir.join("key.pk8.der")),
        "has_validation_record": check(id_dir.join("validation_record.cms")),
        "has_status_json": check(id_dir.join("status.json")),
        "note": "Read-only file presence check; no secret files were opened."
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&status).unwrap_or_default());
    } else {
        println!("nekodrop Apple ID local state (read-only metadata check):");
        println!("  appleid dir exists : {}", status["appleid_dir_exists"]);
        println!("  GSA session.plist  : {} (candidate input for Gate 2 Octagon)", status["has_gsa_session"]);
        println!("  AirDrop gs-token   : {}", status["has_airdrop_gs_token"]);
        println!("  AirDrop identity   : cert={} key={} record={}",
            status["has_identity_cert"], status["has_identity_key"], status["has_validation_record"]);
    }
    0
}

fn format_ble_line(ev: &BleContinuityEvent) -> String {
    let mut tags = Vec::new();
    for r in &ev.parsed.records {
        if let Some(ref ho) = r.handoff {
            tags.push(format!(
                "0x0C[Handoff/Clipboard clip_byte=0x{:02x}(flag={}) iv_le={} (0x{}) tag=0x{:02x} enc={}]",
                ho.clipboard_byte,
                ho.clipboard_flag_set,
                ho.iv_le,
                ho.iv_hex,
                ho.auth_tag,
                ho.encrypted_payload_hex
            ));
        } else if let Some(ref ni) = r.nearby_info {
            tags.push(format!(
                "0x10[NearbyInfo act=0x{:x} flags=0x{:x} data=0x{:02x} auth={}]",
                ni.activity_level,
                ni.action_flags,
                ni.data_flags,
                ni.auth_tag_hex.as_deref().unwrap_or("-")
            ));
        } else {
            tags.push(format!("0x{:02X}[{} len={}]", r.tag, r.kind.label(), r.length));
        }
    }
    let marker = if ev.has_handoff {
        if ev.is_change { "★ 0x0C CHANGED" } else { "  0x0C" }
    } else {
        "  BLE "
    };
    format!(
        "[{:>6}ms] {} addr={} ({}) rssi={}dBm | {}",
        ev.elapsed_ms,
        marker,
        ev.ble_addr,
        ev.ad_type,
        ev.rssi_dbm,
        tags.join(" + ")
    )
}

fn format_mdns_line(svc: &DiscoveredService) -> String {
    let model = svc.txt.get("rpMd").map(String::as_str).unwrap_or("-");
    let flags = svc.txt.get("rpFl").map(String::as_str).unwrap_or("-");
    let ver = svc.txt.get("rpVr").map(String::as_str).unwrap_or("-");
    format!(
        "[{:>6}ms] mDNS [{} / {}] {} -> {:?}:{:?} | rpMd={} rpFl={} rpVr={} | txt={:?}",
        svc.last_seen_ms,
        svc.transport,
        svc.interface_name,
        svc.instance,
        svc.addresses,
        svc.port,
        model,
        flags,
        ver,
        svc.txt
    )
}

fn cmd_ble_sniff(opts: CliOpts) -> i32 {
    let mut sink = match JsonlSink::open(opts.save.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if !opts.json {
        println!(
            "BLE sniffing Apple 0x004C for {}s (mode={}, only_handoff={})...",
            opts.seconds,
            if opts.active_scan { "active" } else { "passive" },
            opts.only_handoff
        );
    }

    let (tx, rx) = mpsc::channel();
    let sniff_opts = BleSniffOptions {
        duration: Duration::from_secs(opts.seconds),
        active_scan: opts.active_scan,
        only_handoff: opts.only_handoff,
        emit_duplicates: opts.emit_duplicates,
    };
    let handle = thread::spawn(move || run_ble_sniff(sniff_opts, tx));

    let mut total = 0usize;
    let mut handoff_events = 0usize;
    let mut handoff_addrs = BTreeSet::new();
    let mut handoff_ivs: BTreeMap<String, Vec<(u8, u16)>> = BTreeMap::new();

    for ev in rx {
        total += 1;
        if ev.has_handoff {
            handoff_events += 1;
            handoff_addrs.insert(ev.ble_addr.clone());
            for r in &ev.parsed.records {
                if r.kind == ContinuityType::Handoff
                    && let Some(ref ho) = r.handoff
                {
                    handoff_ivs
                        .entry(ev.ble_addr.clone())
                        .or_default()
                        .push((ho.clipboard_byte, ho.iv_le));
                }
            }
        }
        let j = json!({ "ev": "ble", "data": ev });
        sink.write_json(&j);
        if opts.json {
            println!("{j}");
        } else {
            println!("{}", format_ble_line(&ev));
        }
    }

    let res = handle.join().unwrap_or_else(|_| Err("BLE thread panicked".into()));
    if let Err(e) = res {
        eprintln!("BLE error: {e}");
        return 1;
    }

    if !opts.json {
        println!(
            "\nBLE summary: {} emitted events, {} Handoff/Clipboard (0x0C) events across {} BLE addresses.",
            total,
            handoff_events,
            handoff_addrs.len()
        );
        for (addr, seq) in &handoff_ivs {
            println!("  {addr}: observed (clip_byte, iv_le) transitions = {seq:?}");
        }
    }
    0
}

fn cmd_mdns_scan(opts: CliOpts) -> i32 {
    let mut sink = match JsonlSink::open(opts.save.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if !opts.json {
        println!(
            "Scanning mDNS service `{}` across LAN + AWDL for {}s...",
            opts.service, opts.seconds
        );
    }

    let (tx, rx) = mpsc::channel();
    let service = opts.service.clone();
    let dur = Duration::from_secs(opts.seconds);
    let handle = thread::spawn(move || scan_services(&service, dur, tx));

    for ev in rx {
        match ev {
            MdnsEvent::WorkerStarted {
                transport,
                interface_name,
                detail,
            } => {
                let j = json!({ "ev": "mdns_worker", "transport": transport, "interface": interface_name, "detail": detail });
                sink.write_json(&j);
                if opts.json {
                    println!("{j}");
                } else {
                    println!("  [worker] {transport} on `{interface_name}` ({detail})");
                }
            }
            MdnsEvent::WorkerWarning {
                transport,
                interface_name,
                message,
            } => {
                let j = json!({ "ev": "mdns_warn", "transport": transport, "interface": interface_name, "msg": message });
                sink.write_json(&j);
                if opts.json {
                    println!("{j}");
                } else {
                    eprintln!("  [warn] {transport} on `{interface_name}`: {message}");
                }
            }
            MdnsEvent::WorkerStats {
                transport,
                interface_name,
                rx_packets,
                rx_response_records,
                seen_service_types,
            } => {
                let j = json!({
                    "ev": "mdns_stats",
                    "transport": transport,
                    "interface": interface_name,
                    "rx_packets": rx_packets,
                    "rx_response_records": rx_response_records,
                    "seen_service_types": seen_service_types,
                });
                sink.write_json(&j);
                if opts.json {
                    println!("{j}");
                } else {
                    println!(
                        "  [stats] {transport} on `{interface_name}`: rx_packets={rx_packets}, response_records={rx_response_records}, dns-sd types={seen_service_types:?}"
                    );
                }
            }
            MdnsEvent::ServiceUpdate(svc) => {
                let j = json!({ "ev": "mdns_service", "data": svc });
                sink.write_json(&j);
                if opts.json {
                    println!("{j}");
                } else {
                    println!("{}", format_mdns_line(&svc));
                }
            }
        }
    }

    match handle.join().unwrap_or_else(|_| Err("mDNS thread panicked".into())) {
        Ok(final_list) => {
            if !opts.json {
                println!("\nmDNS summary: {} service instance(s) observed.", final_list.len());
            }
            0
        }
        Err(e) => {
            eprintln!("mDNS error: {e}");
            1
        }
    }
}

fn cmd_gate1(opts: CliOpts) -> i32 {
    let mut sink = match JsonlSink::open(opts.save.as_ref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if !opts.json {
        println!(
            "=== Gate 1 Combined Observation ({}s) ===\n\
             Listening for Apple BLE 0x004C (highlighting Type 0x0C Handoff/Clipboard)\n\
             + scanning mDNS `{}` on LAN and awdl0...\n",
            opts.seconds, opts.service
        );
    }

    enum Combined {
        Ble(BleContinuityEvent),
        Mdns(MdnsEvent),
    }

    let (tx, rx) = mpsc::channel::<Combined>();

    // BLE worker
    let (ble_tx, ble_rx) = mpsc::channel();
    let tx_ble_fwd = tx.clone();
    let ble_fwd = thread::spawn(move || {
        for ev in ble_rx {
            let _ = tx_ble_fwd.send(Combined::Ble(ev));
        }
    });
    let ble_opts = BleSniffOptions {
        duration: Duration::from_secs(opts.seconds),
        active_scan: opts.active_scan,
        only_handoff: opts.only_handoff,
        emit_duplicates: opts.emit_duplicates,
    };
    let ble_handle = thread::spawn(move || run_ble_sniff(ble_opts, ble_tx));

    // mDNS worker
    let (mdns_tx, mdns_rx) = mpsc::channel();
    let tx_mdns_fwd = tx.clone();
    let mdns_fwd = thread::spawn(move || {
        for ev in mdns_rx {
            let _ = tx_mdns_fwd.send(Combined::Mdns(ev));
        }
    });
    let svc_name = opts.service.clone();
    let dur = Duration::from_secs(opts.seconds);
    let mdns_handle = thread::spawn(move || scan_services(&svc_name, dur, mdns_tx));

    drop(tx);

    let mut ble_total = 0usize;
    let mut handoff_count = 0usize;
    let mut handoff_seq: BTreeMap<String, Vec<(u8, u16)>> = BTreeMap::new();
    let mut mdns_count = 0usize;

    for item in rx {
        match item {
            Combined::Ble(ev) => {
                ble_total += 1;
                if ev.has_handoff {
                    handoff_count += 1;
                    for r in &ev.parsed.records {
                        if r.kind == ContinuityType::Handoff
                            && let Some(ref ho) = r.handoff
                        {
                            handoff_seq
                                .entry(ev.ble_addr.clone())
                                .or_default()
                                .push((ho.clipboard_byte, ho.iv_le));
                        }
                    }
                }
                let j = json!({ "ev": "ble", "data": ev });
                sink.write_json(&j);
                if opts.json {
                    println!("{j}");
                } else {
                    println!("{}", format_ble_line(&ev));
                }
            }
            Combined::Mdns(ev) => match ev {
                MdnsEvent::WorkerStarted {
                    transport,
                    interface_name,
                    detail,
                } => {
                    let j = json!({ "ev": "mdns_worker", "transport": transport, "interface": interface_name, "detail": detail });
                    sink.write_json(&j);
                    if opts.json {
                        println!("{j}");
                    } else {
                        println!("  [mDNS worker] {transport} on `{interface_name}` ({detail})");
                    }
                }
                MdnsEvent::WorkerWarning {
                    transport,
                    interface_name,
                    message,
                } => {
                    let j = json!({ "ev": "mdns_warn", "transport": transport, "interface": interface_name, "msg": message });
                    sink.write_json(&j);
                    if opts.json {
                        println!("{j}");
                    } else {
                        eprintln!("  [mDNS warn] {transport} on `{interface_name}`: {message}");
                    }
                }
                MdnsEvent::WorkerStats {
                    transport,
                    interface_name,
                    rx_packets,
                    rx_response_records,
                    seen_service_types,
                } => {
                    let j = json!({
                        "ev": "mdns_stats",
                        "transport": transport,
                        "interface": interface_name,
                        "rx_packets": rx_packets,
                        "rx_response_records": rx_response_records,
                        "seen_service_types": seen_service_types,
                    });
                    sink.write_json(&j);
                    if opts.json {
                        println!("{j}");
                    } else {
                        println!(
                            "  [mDNS stats] {transport} on `{interface_name}`: rx_packets={rx_packets}, response_records={rx_response_records}, dns-sd types={seen_service_types:?}"
                        );
                    }
                }
                MdnsEvent::ServiceUpdate(svc) => {
                    mdns_count += 1;
                    let j = json!({ "ev": "mdns_service", "data": svc });
                    sink.write_json(&j);
                    if opts.json {
                        println!("{j}");
                    } else {
                        println!("{}", format_mdns_line(&svc));
                    }
                }
            },
        }
    }

    let ble_res = ble_handle.join().unwrap_or_else(|_| Err("BLE thread panicked".into()));
    let mdns_res = mdns_handle.join().unwrap_or_else(|_| Err("mDNS thread panicked".into()));
    let _ = ble_fwd.join();
    let _ = mdns_fwd.join();

    if let Err(ref e) = ble_res {
        eprintln!("BLE error: {e}");
    }
    if let Err(ref e) = mdns_res {
        eprintln!("mDNS error: {e}");
    }

    let final_services = mdns_res.as_ref().map(|v| v.len()).unwrap_or(0);
    if !opts.json {
        println!("\n=== Gate 1 Summary ===");
        println!("  BLE Apple 0x004C events : {ble_total} (Handoff/Clipboard 0x0C: {handoff_count})");
        for (addr, seq) in &handoff_seq {
            println!("    0x0C addr {addr}: (clip_byte, iv_le) = {seq:?}");
        }
        println!("  mDNS `{}` updates: {} (unique transport/instance snapshots: {})", opts.service, mdns_count, final_services);
        if let Ok(list) = &mdns_res {
            for s in list {
                println!(
                    "    [{} / {}] {} {:?}:{:?} rpMd={} rpFl={}",
                    s.transport,
                    s.interface_name,
                    s.instance,
                    s.addresses,
                    s.port,
                    s.txt.get("rpMd").map(String::as_str).unwrap_or("-"),
                    s.txt.get("rpFl").map(String::as_str).unwrap_or("-"),
                );
            }
        }
    }

    if ble_res.is_ok() && mdns_res.is_ok() { 0 } else { 1 }
}

fn cmd_gate2_probe(args: &[String]) -> i32 {
    let json_out = args.iter().any(|a| a == "--json");
    let test_pet = args.iter().any(|a| a == "--test-pet");
    let count_zones = args.iter().any(|a| a == "--count-zones");

    let dir = match apple_auth::nekodrop_appleid_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let mme = match apple_auth::load_mme_token(&dir) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error loading contacts.token (DPAPI): {e}");
            return 1;
        }
    };
    let gsa = apple_auth::load_gsa_session(&dir).ok();
    let email = apple_auth::load_account_email(&dir);

    let mut anisette = match apple_auth::ReadOnlyAnisette::start(&dir) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error starting read-only anisette helper: {e}");
            return 1;
        }
    };

    if !json_out {
        println!("=== Gate 2a Read-Only CloudKit / Octagon Probe ===");
        println!("  Anisette OTP       : ok (profile prefix: {})", anisette.platform_prefix);
        println!("  DPAPI contacts.tok : loaded (dsid len={})", mme.dsid.len());
        println!("  DPAPI session.plist: {}", if gsa.is_some() { "loaded" } else { "missing" });
    }

    let settings_res = apple_auth::fetch_account_settings(&mme, &mut anisette);
    let mut cloudkit_token = None;
    let mut active_mme = mme;

    let settings_summary = match settings_res {
        Ok(r) => {
            if !json_out {
                println!(
                    "  get_account_settings: HTTP {}, iCDPEnabled={:?}, has_cloudKitToken={}, tokens={:?}",
                    r.summary.http_status,
                    r.summary.icdp_enabled,
                    r.summary.has_cloudkit_token,
                    r.summary.token_names
                );
                println!("  escrowProxyUrl     : {:?}", r.summary.escrow_proxy_url);
                println!("  ckdatabase_url     : {:?}", r.summary.ckdatabase_url);
                println!("  ckcode_url         : {:?}", r.summary.ckcode_url);
            }
            cloudkit_token = r.cloudkit_token;
            Some(r.summary)
        }
        Err(e) => {
            if !json_out {
                eprintln!("  get_account_settings failed: {e}");
            }
            None
        }
    };

    let mut pet_status = String::from("skipped");
    let mut app_token_probe: BTreeMap<String, String> = BTreeMap::new();
    if (test_pet || cloudkit_token.is_none())
        && let Some(ref sess) = gsa
    {
        for app_id in [
            "com.apple.gs.idms.pet",
            "com.apple.gs.icloud.cloudkit.auth",
            "com.apple.gs.icloud.auth",
        ] {
            match apple_auth::buy_gs_apptoken(sess, app_id, &mut anisette) {
                Ok(tok) => {
                    let msg = format!("ok (len={})", tok.len());
                    if !json_out {
                        println!("  GSA apptoken `{app_id}`: {msg}");
                    }
                    app_token_probe.insert(app_id.to_string(), msg);
                    if app_id == "com.apple.gs.idms.pet" {
                        pet_status = format!("minted (len={})", tok.len());
                        if cloudkit_token.is_none()
                            && let Some(ref em) = email
                        {
                            match apple_auth::exchange_pet_for_mobileme(em, &tok, &sess.adsid, &mut anisette) {
                                Ok(mm) => {
                                    if !json_out {
                                        println!(
                                            "  loginDelegates (via fresh PET): ok, has_cloudKitToken={}, tokens={:?}",
                                            mm.cloudkit_token.is_some(),
                                            mm.token_names
                                        );
                                    }
                                    active_mme = apple_auth::SavedMmeToken {
                                        dsid: mm.dsid,
                                        mme_auth_token: mm.mme_auth_token,
                                    };
                                    cloudkit_token = mm.cloudkit_token;
                                }
                                Err(e) => {
                                    if !json_out {
                                        eprintln!("  loginDelegates (via fresh PET) failed: {e}");
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    if !json_out {
                        println!("  GSA apptoken `{app_id}`: {e}");
                    }
                    app_token_probe.insert(app_id.to_string(), e);
                    if app_id == "com.apple.gs.idms.pet" {
                        pet_status = "refused".into();
                    }
                }
            }
        }
    }

    let ck_user_id = cloudkit::ck_app_init(
        cloudkit::CUTTLEFISH_CONTAINER,
        cloudkit::CUTTLEFISH_BUNDLE,
        &active_mme,
        &mut anisette,
    );
    match &ck_user_id {
        Ok(uid) if !json_out => println!("  ckAppInit (keychain): ok (cloudKitUserId len={})", uid.len()),
        Err(e) if !json_out => eprintln!("  ckAppInit failed: {e}"),
        _ => {}
    }

    let mut bottles = None;
    let mut peers = None;
    let mut zones = None;
    let mut zone_counts = Vec::new();

    if let (Some(ck_tok), Ok(uid)) = (cloudkit_token, ck_user_id) {
        let ckdb_base = settings_summary
            .as_ref()
            .and_then(|s| s.ckdatabase_url.as_deref());
        let ckcode_base = settings_summary
            .as_ref()
            .and_then(|s| s.ckcode_url.as_deref());
        let ck = cloudkit::CloudKitClient::new(
            ck_tok,
            uid,
            anisette.device_id.clone(),
            ckdb_base,
            ckcode_base,
        );
        match ck.fetch_viable_bottles(&mut anisette) {
            Ok(b) => {
                if !json_out {
                    println!("  Cuttlefish/fetchViableBottles: {} bottle(s)", b.len());
                    for item in &b {
                        println!(
                            "    - bottle_id={} peer_id={:?} otbottle={} ({} bytes)",
                            item.bottle_id, item.peer_id, item.has_otbottle, item.otbottle_bytes
                        );
                    }
                }
                bottles = Some(b);
            }
            Err(e) if !json_out => eprintln!("  Cuttlefish/fetchViableBottles failed: {e}"),
            Err(_) => {}
        }

        match ck.fetch_octagon_peers(&mut anisette) {
            Ok(p) => {
                if !json_out {
                    println!("  Cuttlefish/fetchChanges: {} peer(s)", p.len());
                    for peer in &p {
                        println!(
                            "    - peer_id={} model={:?} os={:?} epoch={:?} clock={:?}",
                            peer.peer_id, peer.model_id, peer.os_version, peer.epoch, peer.stable_clock
                        );
                    }
                }
                peers = Some(p);
            }
            Err(e) if !json_out => eprintln!("  Cuttlefish/fetchChanges failed: {e}"),
            Err(_) => {}
        }

        match ck.list_ckks_zones(&mut anisette) {
            Ok(z) => {
                if !json_out {
                    println!("  CKKS zones ({}): {:?}", z.len(), z);
                }
                if count_zones {
                    for zn in &z {
                        let c = ck.count_zone_records(zn, 2, &mut anisette);
                        if !json_out {
                            println!("    zone `{}` -> {:?} (pages={}, err={:?})", c.zone, c.by_type, c.pages, c.error);
                        }
                        zone_counts.push(c);
                    }
                }
                zones = Some(z);
            }
            Err(e) if !json_out => eprintln!("  CKKS zone/sync failed: {e}"),
            Err(_) => {}
        }
    } else if !json_out {
        println!("  [info] skipping Cuttlefish/CKKS calls because cloudKitToken or cloudKitUserId was not obtained.");
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "account_settings": settings_summary,
                "pet_status": pet_status,
                "app_token_probe": app_token_probe,
                "bottles": bottles,
                "octagon_peers": peers,
                "ckks_zones": zones,
                "zone_counts": zone_counts,
            }))
            .unwrap_or_default()
        );
    }
    0
}

fn cmd_gate2_login() -> i32 {
    let aid_dir = match apple_auth::nekodrop_appleid_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut anisette = match apple_auth::ReadOnlyAnisette::start(&aid_dir) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error starting read-only anisette: {e}");
            return 1;
        }
    };
    // Use Windows iCloud 15.10 (`Windows;6.2(0,0);9200`) profile matching Sank6/anisette-rs
    // (isolated from nekodrop's AirDrop client.txt).
    anisette.set_client_profile(gsa_login::WIN62_ICLOUD15_PROFILE);
    println!("Using isolated Continuity profile: {}", anisette.platform_prefix);

    let email = match apple_auth::load_account_email(&aid_dir) {
        Some(em) => {
            println!("Using nekodrop Apple ID account from local identity (email redacted).");
            em
        }
        None => match gsa_login::read_plain_line("Apple ID email: ") {
            Ok(em) if !em.is_empty() => em,
            _ => {
                eprintln!("error: Apple ID email required");
                return 1;
            }
        },
    };
    let password = match gsa_login::read_hidden_line("Apple ID password (hidden, local only): ") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            eprintln!("error: password required");
            return 1;
        }
    };

    println!("Signing in to Apple GSA (read-only Anisette, zero changes to nekodrop AirDrop)...");
    let gsa_out = match gsa_login::gsa_sign_in_for_pet(&email, &password, &mut anisette) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("GSA sign-in failed: {e}");
            return 1;
        }
    };
    drop(password);
    println!("  GSA sign-in ok: fresh PET obtained (len={})", gsa_out.pet.len());

    let mut session = match gsa_login::login_mobileme_full(
        &email,
        &gsa_out.pet,
        &gsa_out.adsid,
        gsa_out.acname.as_deref(),
        &mut anisette,
    ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("loginDelegates failed: {e}");
                return 1;
            }
        };
    println!(
        "  loginDelegates ok: tokens={:?}, escrowProxyUrl={:?}, ckdatabase={:?}, ckcode={:?}",
        session.token_names, session.escrow_proxy_url, session.ckdatabase_url, session.ckcode_url
    );

    // Preserve any previously recovered sponsor keys if re-logging in.
    if let Ok(prev) = gsa_login::ContinuitySession::load() {
        session.sponsor_peer_id = prev.sponsor_peer_id;
        session.sponsor_enc_x963_hex = prev.sponsor_enc_x963_hex;
        session.sponsor_sign_x963_hex = prev.sponsor_sign_x963_hex;
    }

    let mme = apple_auth::SavedMmeToken {
        dsid: session.dsid.clone(),
        mme_auth_token: session.mme_auth_token.clone(),
    };
    match cloudkit::ck_app_init(
        cloudkit::CUTTLEFISH_CONTAINER,
        cloudkit::CUTTLEFISH_BUNDLE,
        &mme,
        &mut anisette,
    ) {
        Ok(uid) => {
            println!("  ckAppInit ok (cloudKitUserId len={})", uid.len());
            session.cloudkit_user_id = Some(uid);
        }
        Err(e) => {
            eprintln!("  ckAppInit failed: {e}");
        }
    }

    match session.save() {
        Ok(p) => println!("  Saved isolated DPAPI session to {}", p.display()),
        Err(e) => eprintln!("  Warning: failed to save session: {e}"),
    }

    // Strictly non-destructive read-only inspection (0 escrow attempts spent, 0 Octagon writes).
    if let Some(ref escrow_host) = session.escrow_proxy_url {
        let esc = escrow::EscrowClient::new(escrow_host, &email, &gsa_out.pet);
        match esc.list_records(&mut anisette) {
            Ok(recs) => {
                println!("\n=== EscrowProxy GETRECORDS (0 attempts spent): {} record(s) ===", recs.len());
                for r in &recs {
                    println!(
                        "  - label={} bottle_id={:?} device={:?} build={:?} passcode_gen={:?} ts={:?}",
                        r.label, r.bottle_id, r.device_name, r.build, r.passcode_generation, r.timestamp
                    );
                }
            }
            Err(e) => eprintln!("  EscrowProxy GETRECORDS failed: {e}"),
        }
    } else {
        println!("  [note] loginDelegates did not include escrowProxyUrl; dataclasses={:?}", session.dataclass_urls.keys().collect::<Vec<_>>());
    }

    if let Some(ref uid) = session.cloudkit_user_id
        && !session.cloudkit_token.is_empty()
    {
        let ck = cloudkit::CloudKitClient::new(
            session.cloudkit_token.clone(),
            uid.clone(),
            anisette.device_id.clone(),
            session.ckdatabase_url.as_deref(),
            session.ckcode_url.as_deref(),
        );
        match ck.fetch_viable_bottles(&mut anisette) {
            Ok(bottles) => {
                println!("\n=== Cuttlefish/fetchViableBottles: {} bottle(s) ===", bottles.len());
                for b in &bottles {
                    println!(
                        "  - bottle_id={} peer_id={:?} otbottle={} ({} bytes)",
                        b.bottle_id, b.peer_id, b.has_otbottle, b.otbottle_bytes
                    );
                }
            }
            Err(e) => eprintln!("  fetchViableBottles failed: {e}"),
        }
        match ck.fetch_octagon_peers(&mut anisette) {
            Ok(peers) => {
                println!("\n=== Cuttlefish/fetchChanges: {} Octagon peer(s) ===", peers.len());
                for p in &peers {
                    println!(
                        "  - peer_id={} model={:?} os={:?} epoch={:?} clock={:?}",
                        p.peer_id, p.model_id, p.os_version, p.epoch, p.stable_clock
                    );
                }
            }
            Err(e) => eprintln!("  fetchChanges failed: {e}"),
        }
        match ck.list_ckks_zones(&mut anisette) {
            Ok(zones) => {
                println!("\n=== CKKS Zones ({}) ===", zones.len());
                println!("  {zones:?}");
            }
            Err(e) => eprintln!("  CKKS zone/sync failed: {e}"),
        }
    }
    0
}

fn load_handoff_frames_from_jsonl(path: &std::path::Path) -> Vec<(String, continuity_tlv::HandoffFrame)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v["ev"].as_str() != Some("ble") {
            continue;
        }
        let addr = v["data"]["ble_addr"].as_str().unwrap_or("?").to_string();
        let Some(records) = v["data"]["parsed"]["records"].as_array() else {
            continue;
        };
        for rec in records {
            let Some(ho) = rec.get("handoff").filter(|h| h.is_object()) else {
                continue;
            };
            let Some(clip) = ho["clipboard_byte"].as_u64() else { continue };
            let Some(iv_le) = ho["iv_le"].as_u64() else { continue };
            let Some(iv_hex) = ho["iv_hex"].as_str() else { continue };
            let Some(tag) = ho["auth_tag"].as_u64() else { continue };
            let Some(enc) = ho["encrypted_payload_hex"].as_str() else { continue };
            let raw_len = ho["raw_len"].as_u64().unwrap_or(14) as usize;
            out.push((
                addr.clone(),
                continuity_tlv::HandoffFrame {
                    clipboard_byte: clip as u8,
                    clipboard_flag_set: (clip & 0x08) != 0,
                    iv_le: iv_le as u16,
                    iv_hex: iv_hex.to_string(),
                    auth_tag: tag as u8,
                    encrypted_payload_hex: enc.to_string(),
                    raw_len,
                },
            ));
        }
    }
    out
}

fn cmd_gate2_decrypt(args: &[String]) -> i32 {
    let mut bottle_arg: Option<String> = None;
    let mut capture_path = PathBuf::from("continuity/captures/gate1-copy.jsonl");
    let mut confirm_irreversible = false;
    let mut all_zones = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bottle" => {
                i += 1;
                bottle_arg = args.get(i).cloned();
            }
            "--capture" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    capture_path = PathBuf::from(p);
                }
            }
            "--confirm-irreversible" => confirm_irreversible = true,
            "--all-zones" => all_zones = true,
            other => {
                eprintln!("unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let aid_dir = match apple_auth::nekodrop_appleid_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut anisette = match apple_auth::ReadOnlyAnisette::start(&aid_dir) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error starting read-only anisette: {e}");
            return 1;
        }
    };
    let mut session = match gsa_login::ContinuitySession::load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error loading continuity session ({e}); run `gate2-login` first");
            return 1;
        }
    };
    if let Some(ref ci) = session.gsa_client_info {
        anisette.set_client_profile(ci);
    } else {
        anisette.set_client_profile(gsa_login::WIN62_ICLOUD15_PROFILE);
    }
    let Some(uid) = session.cloudkit_user_id.clone() else {
        eprintln!("error: continuity session has no cloudKitUserId; run `gate2-login` first");
        return 1;
    };

    let ck = cloudkit::CloudKitClient::new(
        session.cloudkit_token.clone(),
        uid,
        anisette.device_id.clone(),
        session.ckdatabase_url.as_deref(),
        session.ckcode_url.as_deref(),
    );

    // Step 1: Obtain sponsor (peer_id, P-384 encryption_x963) — reuse cached if already recovered!
    let (sponsor_peer_id, sponsor_enc_x963) = if let (Some(pid), Some(hex_key)) = (
        session.sponsor_peer_id.clone(),
        session.sponsor_enc_x963_hex.clone(),
    ) && let Some(bytes) = handoff_crypto::decode_hex(&hex_key)
    {
        println!("Reusing DPAPI-cached sponsor key for peer {pid} (0 escrow attempts spent).");
        (pid, bytes)
    } else {
        if !confirm_irreversible {
            eprintln!(
                "REFUSED: Recovering an escrow bottle spends 1 of 10 irreversible attempts on Apple's HSM.\n\
                 Run `gate2-login` first to verify the exact bottle ID, then re-run:\n\
                   nekodrop-continuity gate2-decrypt --bottle <BOTTLE_ID> --confirm-irreversible"
            );
            return 2;
        }
        let Some(ref escrow_host) = session.escrow_proxy_url else {
            eprintln!("error: no escrowProxyUrl in continuity session");
            return 1;
        };
        let bottles = match ck.fetch_viable_bottles(&mut anisette) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("fetchViableBottles failed: {e}");
                return 1;
            }
        };
        let chosen = if let Some(ref wanted) = bottle_arg {
            bottles
                .into_iter()
                .find(|b| b.bottle_id == *wanted && b.otbottle_raw.is_some())
        } else {
            bottles.into_iter().find(|b| b.otbottle_raw.is_some())
        };
        let Some(chosen) = chosen else {
            eprintln!("error: no matching viable bottle with OTBottle payload found");
            return 1;
        };
        println!(
            "Selected bottle_id={} (peer_id={:?}, {} bytes).",
            chosen.bottle_id, chosen.peer_id, chosen.otbottle_bytes
        );

        let password = match gsa_login::read_hidden_line(
            "Apple ID password (for fresh 5-min EscrowProxy PET, hidden): ",
        ) {
            Ok(p) if !p.is_empty() => p,
            _ => {
                eprintln!("error: Apple ID password required");
                return 1;
            }
        };
        let gsa_out = match gsa_login::gsa_sign_in_for_pet(&session.email, &password, &mut anisette) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("GSA sign-in for PET failed: {e}");
                return 1;
            }
        };
        drop(password);

        let passcode = match gsa_login::read_hidden_line(
            "iPhone/iPad device passcode for this bottle (hidden, 1 of 10 attempts): ",
        ) {
            Ok(p) if !p.is_empty() => p,
            _ => {
                eprintln!("error: device passcode required");
                return 1;
            }
        };

        let esc = escrow::EscrowClient::new(escrow_host, &session.email, &gsa_out.pet);
        let entropy = match esc.try_recover_escrow(
            &chosen.bottle_id,
            passcode.as_bytes(),
            true,
            &mut anisette,
        ) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("Escrow recovery failed: {e}");
                return 1;
            }
        };
        drop(passcode);
        println!("  Escrow SRP recovery succeeded (entropy={} bytes)!", entropy.len());

        let sponsor = match escrow::recover_otbottle_identity(
            chosen.otbottle_raw.as_deref().unwrap(),
            &entropy,
            &session.adsid,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("OTBottle offline decrypt failed: {e}");
                return 1;
            }
        };
        println!("  Recovered sponsor peer_id={} (P-384 key verified)!", sponsor.peer_id);
        session.sponsor_peer_id = Some(sponsor.peer_id.clone());
        session.sponsor_enc_x963_hex = Some(continuity_tlv::hex_encode(&sponsor.encryption_x963));
        session.sponsor_sign_x963_hex = Some(continuity_tlv::hex_encode(&sponsor.signing_x963));
        let _ = session.save();
        (sponsor.peer_id, sponsor.encryption_x963)
    };

    // Step 2: 100% READ-ONLY fetchRecoverableTLKShares + CKKS zone sync
    let (rec_shares, rec_synckeys) = match ck.fetch_recoverable_tlkshares(&sponsor_peer_id, &mut anisette) {
        Ok(pair) => {
            println!(
                "  Cuttlefish/fetchRecoverableTLKShares: {} share(s), {} synckey(s)",
                pair.0.len(),
                pair.1.len()
            );
            pair
        }
        Err(e) => {
            eprintln!("  fetchRecoverableTLKShares failed: {e}");
            (Vec::new(), Vec::new())
        }
    };

    let mut tlks = ckks::unwrap_tlkshares(&rec_shares, &sponsor_peer_id, &sponsor_enc_x963);
    println!("  Unwrapped {} recoverable TLK(s) from Cuttlefish.", tlks.len());

    let zone_slice = if all_zones {
        KNOWN_CKKS_ZONES
    } else {
        CONTINUITY_CKKS_ZONES
    };
    let zones: Vec<String> = zone_slice.iter().map(|s| s.to_string()).collect();
    println!(
        "  Scanning {} CKKS zone(s) (read-only; Passwords/CreditCards/WiFi/Photos skipped={})...",
        zones.len(),
        !all_zones
    );

    // Unwrap Cuttlefish recoverable TLKs + synckeys first so we can stream-decrypt huge zones page by page.
    let mut all_synckeys = rec_synckeys;
    let mut plain_shares = Vec::new();
    let mut zone_deferred_items: Vec<(String, Vec<ckks::CkRecord>)> = Vec::new();

    let mut total_decrypted_items = 0usize;
    let mut counts_by_agrp_svce: BTreeMap<String, usize> = BTreeMap::new();
    let mut continuity_items: Vec<ckks::ContinuityItemMeta> = Vec::new();
    let mut candidate_aes_keys: Vec<(String, [u8; 32])> = Vec::new();
    let mut class_keys = ckks::unwrap_class_keys(&all_synckeys, &tlks);

    for z in &zones {
        match ck.fetch_zone_records(z, 300, &mut anisette) {
            Ok(recs) => {
                let mut z_items = Vec::new();
                let mut z_shares = 0usize;
                let mut z_skeys = 0usize;
                for r in recs {
                    match r.record_type.as_str() {
                        "tlkshare" => {
                            z_shares += 1;
                            plain_shares.push(r);
                        }
                        "synckey" => {
                            z_skeys += 1;
                            all_synckeys.push(r);
                        }
                        "item" => z_items.push(r),
                        _ => {}
                    }
                }
                // Refresh TLKs + class keys with any newly seen shares/synckeys.
                if z_shares > 0 {
                    let pt = ckks::unwrap_tlkshares(&plain_shares, &sponsor_peer_id, &sponsor_enc_x963);
                    for (k, v) in pt {
                        tlks.entry(k).or_insert(v);
                    }
                }
                if z_shares > 0 || z_skeys > 0 {
                    class_keys = ckks::unwrap_class_keys(&all_synckeys, &tlks);
                }

                let mut dec_now = Vec::new();
                let mut undecrypted = Vec::new();
                for it in z_items {
                    if let Some(d) = ckks::decrypt_ckks_item(&it, &class_keys) {
                        dec_now.push(d);
                    } else {
                        undecrypted.push(it);
                    }
                }
                if !dec_now.is_empty() || z_shares > 0 || !undecrypted.is_empty() {
                    println!(
                        "    zone `{z}`: decrypted={} undecrypted={} synckey={} tlkshare={}",
                        dec_now.len(),
                        undecrypted.len(),
                        z_skeys,
                        z_shares
                    );
                }
                if !dec_now.is_empty() {
                    let ext = ckks::extract_continuity_material(&[(z.clone(), dec_now)]);
                    total_decrypted_items += ext.total_decrypted_items;
                    for (k, v) in ext.counts_by_agrp_svce {
                        *counts_by_agrp_svce.entry(k).or_insert(0) += v;
                    }
                    continuity_items.extend(ext.continuity_items);
                    candidate_aes_keys.extend(ext.candidate_aes_keys);
                }
                if !undecrypted.is_empty() {
                    zone_deferred_items.push((z.clone(), undecrypted));
                }
            }
            Err(e) => {
                eprintln!("    zone `{z}`: skipped ({e})");
            }
        }
    }

    // Retry any deferred items after all zones' shares/synckeys were gathered.
    let plain_tlks = ckks::unwrap_tlkshares(&plain_shares, &sponsor_peer_id, &sponsor_enc_x963);
    for (k, v) in plain_tlks {
        tlks.entry(k).or_insert(v);
    }
    class_keys = ckks::unwrap_class_keys(&all_synckeys, &tlks);
    for (z, items) in &zone_deferred_items {
        let dec: Vec<plist::Dictionary> = items
            .iter()
            .filter_map(|it| ckks::decrypt_ckks_item(it, &class_keys))
            .collect();
        if !dec.is_empty() {
            let ext = ckks::extract_continuity_material(&[(z.clone(), dec)]);
            total_decrypted_items += ext.total_decrypted_items;
            for (k, v) in ext.counts_by_agrp_svce {
                *counts_by_agrp_svce.entry(k).or_insert(0) += v;
            }
            continuity_items.extend(ext.continuity_items);
            candidate_aes_keys.extend(ext.candidate_aes_keys);
        }
    }

    println!(
        "  Total unwrapped: {} TLK(s), {} class key(s).",
        tlks.len(),
        class_keys.len()
    );

    let extracted = ckks::ExtractedContinuityMaterial {
        total_decrypted_items,
        counts_by_agrp_svce,
        continuity_items,
        candidate_aes_keys,
    };
    println!(
        "\n=== Read-Only Keychain Summary (Non-Continuity Secrets Masked) ===\n\
         Total decrypted items : {}\n\
         Continuity/Rapport hit: {}\n\
         32-byte AES candidates: {}",
        extracted.total_decrypted_items,
        extracted.continuity_items.len(),
        extracted.candidate_aes_keys.len()
    );
    println!("\nBucket counts (agrp / class):");
    for (bucket, count) in &extracted.counts_by_agrp_svce {
        println!("  {count:>4}x  {bucket}");
    }
    if !extracted.continuity_items.is_empty() {
        println!("\nMatched Continuity / Rapport items:");
        for item in &extracted.continuity_items {
            println!(
                "  - [{}] agrp={} svce={} labl={} v_Data={}B aes32={} wrapped={:?} counter={:?} keys={:?}",
                item.zone,
                item.agrp,
                item.svce,
                item.labl,
                item.v_data_len,
                item.has_32byte_aes_key,
                item.is_wrapped_key,
                item.last_used_counter,
                item.inner_plist_keys
            );
        }
    }

    // Step 3: Gate 2 Offline Decryption Acceptance Test against gate1-copy.jsonl
    let frames = load_handoff_frames_from_jsonl(&capture_path);
    println!(
        "\n=== Gate 2 Offline BLE 0x0C Decryption Verification ({} frames from {}) ===",
        frames.len(),
        capture_path.display()
    );
    let mut matched_frames = 0usize;
    for (addr, frame) in &frames {
        let mut hits = Vec::new();
        for (label, key) in &extracted.candidate_aes_keys {
            if let Some(dec) = handoff_crypto::decrypt_handoff_frame(key, frame) {
                hits.push((label.clone(), dec));
            }
        }
        if !hits.is_empty() {
            matched_frames += 1;
            println!(
                "  MATCH addr={addr} clip_byte=0x{:02x} iv_le={} tag=0x{:02x} ({} candidate hit(s)):",
                frame.clipboard_byte, frame.iv_le, frame.auth_tag, hits.len()
            );
            for (label, dec) in hits {
                println!(
                    "    key={label} -> status=0x{:02x} activity_hash={} flag=0x{:02x} pasteboard_available={} version_bit={} plain={}",
                    dec.status_byte,
                    dec.activity_hash_hex,
                    dec.flag_byte,
                    dec.pasteboard_available,
                    dec.pasteboard_version_bit,
                    dec.plaintext_hex
                );
            }
        } else {
            println!(
                "  no match: addr={addr} clip_byte=0x{:02x} iv_le={} tag=0x{:02x}",
                frame.clipboard_byte, frame.iv_le, frame.auth_tag
            );
        }
    }
    println!(
        "\nGate 2 offline decryption score: {matched_frames}/{} captured 0x0C frames matched.",
        frames.len()
    );
    0
}

fn cmd_gate2_zones() -> i32 {
    let aid_dir = match apple_auth::nekodrop_appleid_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut anisette = match apple_auth::ReadOnlyAnisette::start(&aid_dir) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error starting read-only anisette: {e}");
            return 1;
        }
    };
    let session = match gsa_login::ContinuitySession::load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error loading continuity session ({e}); run `gate2-login` first");
            return 1;
        }
    };
    if let Some(ref ci) = session.gsa_client_info {
        anisette.set_client_profile(ci);
    }
    let Some(uid) = session.cloudkit_user_id.clone() else {
        eprintln!("error: continuity session has no cloudKitUserId");
        return 1;
    };
    if session.cloudkit_token.is_empty() {
        eprintln!("error: continuity session has no cloudKitToken");
        return 1;
    }
    let ck = cloudkit::CloudKitClient::new(
        session.cloudkit_token,
        uid,
        anisette.device_id.clone(),
        session.ckdatabase_url.as_deref(),
        session.ckcode_url.as_deref(),
    );
    println!("=== Read-Only CKKS Zone Record Counts (0 escrow attempts, 0 decryption) ===");
    for z in KNOWN_CKKS_ZONES {
        let c = ck.count_zone_records(z, 3, &mut anisette);
        if !c.by_type.is_empty() || c.error.is_none() {
            println!("  {:<24} -> {:?} (pages={})", c.zone, c.by_type, c.pages);
        } else if let Some(err) = c.error {
            println!("  {:<24} -> [absent/err] {}", c.zone, err);
        }
    }
    0
}

fn parse_mac6(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CachedRapportPeer {
    label: String,
    acct_uuid: String,
    ed_pk_hex: String,
    dirk_hex: String,
    metadata_keys: Vec<String>,
}

/// Fast (~2s), 100% read-only Home-zone Rapport RPIdentity decoder & offline Gate 1 AuthTag verifier.
/// Reuses the DPAPI-cached sponsor key (0 escrow attempts, 0 passwords, 0 Octagon writes).
fn cmd_gate2_verify_rapport(args: &[String]) -> i32 {
    let mut rpba_str: Option<String> = None;
    let mut rpad_str: Option<String> = None;
    let mut capture_paths = vec![
        PathBuf::from("continuity/captures/gate1-copy.jsonl"),
        PathBuf::from("continuity/captures/gate1-baseline.jsonl"),
    ];

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rpba" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    rpba_str = Some(v.clone());
                }
            }
            "--rpad" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    rpad_str = Some(v.to_ascii_lowercase());
                }
            }
            "--capture" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    capture_paths = vec![PathBuf::from(v)];
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let aid_dir = match apple_auth::nekodrop_appleid_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let mut anisette = match apple_auth::ReadOnlyAnisette::start(&aid_dir) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error starting read-only anisette: {e}");
            return 1;
        }
    };
    let session = match gsa_login::ContinuitySession::load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error loading continuity session ({e}); run `gate2-login` first");
            return 1;
        }
    };
    if let Some(ref ci) = session.gsa_client_info {
        anisette.set_client_profile(ci);
    }
    let (Some(uid), Some(pid), Some(enc_hex)) = (
        session.cloudkit_user_id.clone(),
        session.sponsor_peer_id.clone(),
        session.sponsor_enc_x963_hex.clone(),
    ) else {
        eprintln!("error: sponsor key not cached yet; run `gate2-decrypt` once first");
        return 1;
    };
    let Some(enc_x963) = handoff_crypto::decode_hex(&enc_hex) else {
        eprintln!("error: invalid cached sponsor key hex");
        return 1;
    };

    let ck = cloudkit::CloudKitClient::new(
        session.cloudkit_token.clone(),
        uid,
        anisette.device_id.clone(),
        session.ckdatabase_url.as_deref(),
        session.ckcode_url.as_deref(),
    );

    println!("=== Gate 2 Offline Rapport RPIdentity Verification (Home zone only, 0 escrow) ===");
    let (rec_shares, rec_synckeys) = ck
        .fetch_recoverable_tlkshares(&pid, &mut anisette)
        .unwrap_or_default();
    let mut tlks = ckks::unwrap_tlkshares(&rec_shares, &pid, &enc_x963);

    let recs = match ck.fetch_zone_records("Home", 30, &mut anisette) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("fetch Home zone failed: {e}");
            return 1;
        }
    };
    let mut shares = Vec::new();
    let mut synckeys = rec_synckeys;
    let mut items = Vec::new();
    for r in recs {
        match r.record_type.as_str() {
            "tlkshare" => shares.push(r),
            "synckey" => synckeys.push(r),
            "item" => items.push(r),
            _ => {}
        }
    }
    for (k, v) in ckks::unwrap_tlkshares(&shares, &pid, &enc_x963) {
        tlks.entry(k).or_insert(v);
    }
    let class_keys = ckks::unwrap_class_keys(&synckeys, &tlks);

    let mut peers: Vec<(String, String, [u8; 32], [u8; 16], Vec<String>)> = Vec::new();
    for it in &items {
        let Some(dict) = ckks::decrypt_ckks_item(it, &class_keys) else {
            continue;
        };
        let get_str = |k: &str| {
            dict.get(k)
                .and_then(|v| {
                    v.as_string()
                        .map(str::to_string)
                        .or_else(|| v.as_data().map(|b| String::from_utf8_lossy(b).into_owned()))
                })
                .unwrap_or_default()
        };
        if get_str("agrp") != "com.apple.rapport" {
            continue;
        }
        let svce = get_str("svce");
        let labl = get_str("labl");
        let acct = get_str("acct");
        let acct_short: String = acct.chars().take(8).collect();
        let v_data = dict.get("v_Data").and_then(plist::Value::as_data).unwrap_or(&[]);
        let gena_keys: Vec<String> = dict
            .get("gena")
            .and_then(plist::Value::as_data)
            .and_then(|b| opack::opack_decode(b).ok())
            .map(|v| opack::opack_schema_summary(&v).into_keys().collect())
            .unwrap_or_default();

        match opack::opack_decode(v_data) {
            Ok(op) => {
                let schema = opack::opack_schema_summary(&op);
                println!(
                    "  [RPIdentity] svce={svce} labl={labl} acct={acct_short}... v_Data={}B schema={schema:?} gena_keys={gena_keys:?}",
                    v_data.len()
                );
                if let (Some(edpk), Some(dirk)) = (
                    op.dict_get("edPK").and_then(opack::OpackValue::as_bytes),
                    op.dict_get("dIRK").and_then(opack::OpackValue::as_bytes),
                ) && edpk.len() == 32
                    && dirk.len() == 16
                {
                    let mut pk = [0u8; 32];
                    let mut ik = [0u8; 16];
                    pk.copy_from_slice(edpk);
                    ik.copy_from_slice(dirk);
                    peers.push((labl, acct, pk, ik, gena_keys));
                }
            }
            Err(e) => {
                println!(
                    "  [RPIdentity] svce={svce} labl={labl} acct={acct_short}... v_Data={}B opack_err={e}",
                    v_data.len()
                );
            }
        }
    }

    // Persist parsed peer public profiles (DPAPI-protected) for Gate 3.
    let cached: Vec<CachedRapportPeer> = peers
        .iter()
        .map(|(label, acct, pk, ik, mkeys)| CachedRapportPeer {
            label: label.clone(),
            acct_uuid: acct.clone(),
            ed_pk_hex: continuity_tlv::hex_encode(pk),
            dirk_hex: continuity_tlv::hex_encode(ik),
            metadata_keys: mkeys.clone(),
        })
        .collect();
    if let Ok(dir) = gsa_login::continuity_state_dir()
        && let Ok(bytes) = serde_json::to_vec(&cached)
        && let Ok(()) = gsa_login::dpapi_write(&dir.join("rapport_peers.dpapi"), &bytes)
    {
        println!(
            "  Cached {} RPIdentity peer(s) (DPAPI) to {}",
            cached.len(),
            dir.join("rapport_peers.dpapi").display()
        );
    }

    // 1) Verify optional mDNS rpAD / rpBA pair (48-bit SipHash-2-4 proof)
    if let (Some(rpba_s), Some(rpad_s)) = (rpba_str.as_deref(), rpad_str.as_deref()) {
        println!("\n=== Offline 48-bit mDNS rpAD Verification (rpBA={rpba_s}, rpAD={rpad_s}) ===");
        if let (Some(rpba), Some(expected_rpad)) = (parse_mac6(rpba_s), handoff_crypto::decode_hex(rpad_s)) {
            let mut rpba_rev = rpba;
            rpba_rev.reverse();
            let mut any_mdns_hit = false;
            for (label, _acct, _pk, dirk, _) in &peers {
                let t_fwd = opack::rp_auth_tag6(dirk, &rpba);
                let t_rev = opack::rp_auth_tag6(dirk, &rpba_rev);
                let t_str = opack::rp_auth_tag6(dirk, rpba_s.as_bytes());
                if t_fwd.as_slice() == expected_rpad.as_slice() {
                    println!("  *** EXACT 48-BIT MATCH *** peer=`{label}` via SipHash-2-4(dIRK, rpBA_bytes) == {rpad_s}!");
                    any_mdns_hit = true;
                } else if t_rev.as_slice() == expected_rpad.as_slice() {
                    println!("  *** EXACT 48-BIT MATCH *** peer=`{label}` via SipHash-2-4(dIRK, rpBA_rev) == {rpad_s}!");
                    any_mdns_hit = true;
                } else if t_str.as_slice() == expected_rpad.as_slice() {
                    println!("  *** EXACT 48-BIT MATCH *** peer=`{label}` via SipHash-2-4(dIRK, rpBA_ascii) == {rpad_s}!");
                    any_mdns_hit = true;
                } else {
                    println!(
                        "  peer=`{label}`: computed(fwd)={} (not matching {rpad_s})",
                        continuity_tlv::hex_encode(&t_fwd)
                    );
                }
            }
            if !any_mdns_hit {
                println!("  [note] No peer matched (rpBA={rpba_s}, rpAD={rpad_s}).");
            }
        }
    } else {
        println!("\n[note] Pass `--rpba <MAC> --rpad <12-hex>` to verify a specific mDNS TXT pair offline (or run `gate3-probe` for live discovery + verification).");
    }

    // 2) Verify Gate 1 BLE 0x10 (NearbyInfo) 3-byte auth_tag against each peer's dIRK!
    println!("\n=== Offline BLE 0x10 (NearbyInfo) AuthTag Verification ===");
    let mut ble_checked = 0usize;
    let mut ble_matched = 0usize;
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for path in &capture_paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if v["ev"].as_str() != Some("ble") {
                continue;
            }
            let Some(addr_s) = v["data"]["ble_addr"].as_str() else {
                continue;
            };
            let Some(addr) = parse_mac6(addr_s) else {
                continue;
            };
            let Some(records) = v["data"]["parsed"]["records"].as_array() else {
                continue;
            };
            for rec in records {
                let Some(ni) = rec.get("nearby_info").filter(|x| x.is_object()) else {
                    continue;
                };
                let Some(tag_hex) = ni["auth_tag_hex"].as_str() else {
                    continue;
                };
                let Some(tag_bytes) = handoff_crypto::decode_hex(tag_hex) else {
                    continue;
                };
                if tag_bytes.len() != 3 || !seen_pairs.insert((addr_s.to_string(), tag_hex.to_string())) {
                    continue;
                }
                ble_checked += 1;
                let mut addr_rev = addr;
                addr_rev.reverse();
                for (label, _acct, _pk, dirk, _) in &peers {
                    let t_fwd = opack::rp_auth_tag6(dirk, &addr);
                    let t_rev = opack::rp_auth_tag6(dirk, &addr_rev);
                    if &t_fwd[..3] == tag_bytes.as_slice()
                        || &t_fwd[3..6] == tag_bytes.as_slice()
                        || &t_rev[..3] == tag_bytes.as_slice()
                        || &t_rev[3..6] == tag_bytes.as_slice()
                    {
                        ble_matched += 1;
                        println!(
                            "  *** BLE 0x10 24-BIT MATCH *** peer=`{label}` addr={addr_s} auth_tag={tag_hex} (from {})",
                            path.display()
                        );
                    }
                }
            }
        }
    }
    println!("  Checked {ble_checked} unique BLE 0x10 (addr, auth_tag) pairs -> {ble_matched} match(es).");
    0
}

fn load_cached_rapport_peers() -> Result<Vec<rapport::KnownRapportPeer>, String> {
    let dir = gsa_login::continuity_state_dir()?;
    let path = dir.join("rapport_peers.dpapi");
    let raw = apple_auth::dpapi_read(&path)
        .map_err(|e| format!("failed to read {}: {e} (run `gate2-verify-rapport` first)", path.display()))?;
    let cached: Vec<CachedRapportPeer> =
        serde_json::from_slice(&raw).map_err(|e| format!("failed to parse cached peers: {e}"))?;
    let mut out = Vec::with_capacity(cached.len());
    for c in cached {
        let pk_vec = handoff_crypto::decode_hex(&c.ed_pk_hex)
            .ok_or_else(|| format!("bad ed_pk_hex for peer {}", c.label))?;
        let ik_vec = handoff_crypto::decode_hex(&c.dirk_hex)
            .ok_or_else(|| format!("bad dirk_hex for peer {}", c.label))?;
        let ed_pk: [u8; 32] = pk_vec
            .as_slice()
            .try_into()
            .map_err(|_| format!("ed_pk wrong len for peer {}", c.label))?;
        let dirk: [u8; 16] = ik_vec
            .as_slice()
            .try_into()
            .map_err(|_| format!("dirk wrong len for peer {}", c.label))?;
        out.push(rapport::KnownRapportPeer {
            label: c.label,
            acct_uuid: c.acct_uuid,
            ed_pk,
            dirk,
        });
    }
    Ok(out)
}

fn match_peer_by_mdns_txt<'a>(
    svc: &DiscoveredService,
    peers: &'a [rapport::KnownRapportPeer],
) -> Option<&'a rapport::KnownRapportPeer> {
    let rpba = svc.txt.get("rpBA").and_then(|s| parse_mac6(s))?;
    let rpad = svc
        .txt
        .get("rpAD")
        .and_then(|s| handoff_crypto::decode_hex(s))?;
    if rpad.len() != 6 {
        return None;
    }
    let mut rpba_rev = rpba;
    rpba_rev.reverse();
    peers.iter().find(|p| {
        opack::rp_auth_tag6(&p.dirk, &rpba).as_slice() == rpad.as_slice()
            || opack::rp_auth_tag6(&p.dirk, &rpba_rev).as_slice() == rpad.as_slice()
    })
}

fn print_pv_report(label: &str, rep: &rapport::PairVerifyM2Report) {
    println!(
        "  [PV M1->M2 ok] {label} ({}) frame_type={} outer_keys={:?} m2_tlv={:?} inner_tlv={:?} server_app_flags={:?} server_id={:?}",
        rep.remote_addr,
        rep.reply_frame_type,
        rep.outer_opack_keys,
        rep.m2_tlv_tags,
        rep.inner_tlv_tags,
        rep.server_app_flags,
        rep.server_identifier
    );
    if rep.signature_verified {
        println!(
            "  *** LIVE ED25519 PAIR-VERIFY M2 MATCH *** peer=`{}` (acct={}...) over live TCP!",
            rep.matched_peer_label.as_deref().unwrap_or("?"),
            rep.matched_peer_acct_prefix.as_deref().unwrap_or("?")
        );
    } else {
        println!("  [warn] M2 decrypted cleanly, but Ed25519 signature did not match any cached SameAccount peer");
    }
}

/// Gate 3a read-only live Rapport probe:
/// 1. Discovers `_companion-link._tcp.local` over Windows native `DnsServiceBrowse` (LAN) + `awdl0`.
/// 2. Matches mDNS `rpAD` (48-bit SipHash-2-4) against DPAPI-cached `RPIdentity-SameAccountDevice`.
/// 3. Performs read-only TCP Pair-Verify M1->M2 (`PV_Start` -> `PV_Next`), decrypts M2, and
///    verifies the live iPhone/iPad Ed25519 signature against `rapport_peers.dpapi` (0 cloud writes).
fn cmd_gate3_probe(args: &[String]) -> i32 {
    let mut seconds = 6u64;
    let mut explicit_addr: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seconds" | "-s" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    seconds = v.parse().unwrap_or(6);
                }
            }
            "--addr" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    explicit_addr = Some(v.clone());
                }
            }
            other => {
                eprintln!("unknown argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let peers = match load_cached_rapport_peers() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    println!(
        "=== Gate 3a Read-Only Rapport Live Handshake Probe (0 cloud writes, {} cached peer(s)) ===",
        peers.len()
    );
    for p in &peers {
        let short: String = p.acct_uuid.chars().take(8).collect();
        println!("  [cached peer] label=`{}` acct={short}... (edPK=32B, dIRK=16B)", p.label);
    }

    if let Some(addr_s) = explicit_addr {
        let addr: std::net::SocketAddr = match addr_s.parse() {
            Ok(a) => a,
            Err(e) => {
                eprintln!("invalid --addr {addr_s:?}: {e}");
                return 2;
            }
        };
        match rapport::probe_pair_verify_m1_m2(addr, Duration::from_secs(5), &peers) {
            Ok(rep) => {
                print_pv_report("explicit", &rep);
                return if rep.signature_verified { 0 } else { 1 };
            }
            Err(e) => {
                eprintln!("  [PV M1->M2 failed] {addr}: {e}");
                return 1;
            }
        }
    }

    println!("\nScanning `{COMPANION_LINK_SERVICE}` across win32-dnssd (LAN) + ipv4-lan + ipv6-awdl for {seconds}s...");
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        while let Ok(ev) = rx.recv() {
            if let MdnsEvent::WorkerWarning {
                transport,
                interface_name,
                message,
            } = ev
            {
                eprintln!("  [mdns warn] {transport}/{interface_name}: {message}");
            }
        }
    });
    let services = match scan_services(COMPANION_LINK_SERVICE, Duration::from_secs(seconds), tx) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mDNS scan failed: {e}");
            return 1;
        }
    };
    let _ = handle.join();

    if services.is_empty() {
        println!("No `_companion-link._tcp.local` services discovered.");
        return 1;
    }

    // Build deduplicated TCP probe targets (prefer LAN IPv4 first, plus AWDL IPv6 link-local).
    let mut targets: Vec<(std::net::SocketAddr, String)> = Vec::new();
    let mut seen_addrs: BTreeSet<std::net::SocketAddr> = BTreeSet::new();

    for svc in &services {
        let matched = match_peer_by_mdns_txt(svc, &peers);
        let peer_tag = matched
            .map(|p| format!("rpAD-matched=`{}`", p.label))
            .unwrap_or_else(|| "rpAD=unmatched".into());
        println!(
            "  [discovered] [{} / {} if={}] {} -> {:?}:{:?} ({peer_tag}, rpFl={}, rpVr={})",
            svc.transport,
            svc.interface_name,
            svc.interface_index,
            svc.instance,
            svc.addresses,
            svc.port,
            svc.txt.get("rpFl").map(String::as_str).unwrap_or("-"),
            svc.txt.get("rpVr").map(String::as_str).unwrap_or("-"),
        );

        let Some(port) = svc.port else { continue };
        for ip_s in &svc.addresses {
            let Ok(ip) = ip_s.parse::<std::net::IpAddr>() else {
                continue;
            };
            let sa = match ip {
                std::net::IpAddr::V4(v4) => std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, port)),
                std::net::IpAddr::V6(v6) => {
                    // For link-local fe80::, bind scope_id to the interface where it was observed.
                    let scope = if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                        svc.interface_index
                    } else {
                        0
                    };
                    std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope))
                }
            };
            if seen_addrs.insert(sa) {
                targets.push((sa, format!("{} [{} / {}]", svc.instance, svc.transport, svc.interface_name)));
            }
        }
    }

    // Sort IPv4 LAN targets before IPv6 link-local targets.
    targets.sort_by_key(|(sa, _)| if sa.is_ipv4() { 0u8 } else { 1u8 });

    println!("\n=== Running Read-Only Pair-Verify M1 -> M2 Handshakes ({} endpoint(s)) ===", targets.len());
    let mut verified_count = 0usize;
    for (sa, desc) in &targets {
        match rapport::probe_pair_verify_m1_m2(*sa, Duration::from_secs(5), &peers) {
            Ok(rep) => {
                if rep.signature_verified {
                    verified_count += 1;
                }
                print_pv_report(desc, &rep);
            }
            Err(e) => {
                println!("  [PV M1->M2 failed] {desc} ({sa}): {e}");
            }
        }
    }
    println!(
        "\nGate 3a probe summary: {verified_count}/{} endpoint(s) passed live Ed25519 Pair-Verify M2 verification.",
        targets.len()
    );
    if verified_count > 0 { 0 } else { 1 }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        std::process::exit(2);
    };
    let rest = &args[1..];
    let code = match cmd {
        "interfaces" => cmd_interfaces(rest.iter().any(|a| a == "--json")),
        "appleid-status" => cmd_appleid_status(rest.iter().any(|a| a == "--json")),
        "ble-sniff" => match parse_opts(rest, 15) {
            Ok(o) => cmd_ble_sniff(o),
            Err(e) => {
                eprintln!("error: {e}");
                2
            }
        },
        "mdns-scan" => match parse_opts(rest, 10) {
            Ok(o) => cmd_mdns_scan(o),
            Err(e) => {
                eprintln!("error: {e}");
                2
            }
        },
        "gate1" => match parse_opts(rest, 15) {
            Ok(o) => cmd_gate1(o),
            Err(e) => {
                eprintln!("error: {e}");
                2
            }
        },
        "gate2-probe" => cmd_gate2_probe(rest),
        "gate2-login" => cmd_gate2_login(),
        "gate2-zones" => cmd_gate2_zones(),
        "gate2-verify-rapport" => cmd_gate2_verify_rapport(rest),
        "gate2-decrypt" => cmd_gate2_decrypt(rest),
        "gate3-probe" => cmd_gate3_probe(rest),
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            usage();
            2
        }
    };
    std::process::exit(code);
}
