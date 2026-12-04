// SPDX-License-Identifier: GPL-2.0-only
//! Dual-stack mDNS browser for Apple Continuity services (`_companion-link._tcp.local`, etc.)
//! across both IPv4 LAN (`224.0.0.251:5353`) and IPv6 LAN/AWDL (`ff02::fb:5353`).

use crate::continuity_tlv::hex_encode;
use crate::netif::{NetInterface, enumerate_interfaces};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const MDNS_PORT: u16 = 5353;
pub const MDNS_V4_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_V6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
pub const COMPANION_LINK_SERVICE: &str = "_companion-link._tcp.local";

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
const FLAG_RESPONSE: u16 = 0x8000;
const MAX_NAME_STEPS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    Ptr(String),
    Srv { port: u16, target: String },
    Txt(Vec<(String, Option<String>, String)>), // (key, utf8_val, raw_hex)
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredService {
    pub service_type: String,
    pub instance: String,
    pub transport: String,
    pub interface_name: String,
    pub interface_index: u32,
    pub is_awdl: bool,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub addresses: Vec<String>,
    pub source_ip: String,
    pub txt: BTreeMap<String, String>,
    pub txt_raw_hex: BTreeMap<String, String>,
    pub last_seen_ms: u64,
}

pub fn encode_dns_name(name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() >= 64 {
            return Err(format!("invalid DNS label: {label:?}"));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(out)
}

pub fn decode_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut end_offset: Option<usize> = None;

    for _ in 0..MAX_NAME_STEPS {
        if offset >= packet.len() {
            return Err("DNS name out of bounds".into());
        }
        let len = packet[offset];
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err("truncated DNS pointer".into());
            }
            if end_offset.is_none() {
                end_offset = Some(offset + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            offset = ptr;
        } else if len == 0 {
            let next = end_offset.unwrap_or(offset + 1);
            return Ok((labels.join("."), next));
        } else {
            let l = len as usize;
            offset += 1;
            if offset + l > packet.len() {
                return Err("truncated DNS label".into());
            }
            labels.push(String::from_utf8_lossy(&packet[offset..offset + l]).into_owned());
            offset += l;
        }
    }
    Err("DNS compression pointer loop".into())
}

pub fn build_query(questions: &[(&str, u16)], unicast_reply: bool) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ID
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags (standard query)
    pkt.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    let qclass = if unicast_reply { CLASS_IN | 0x8000 } else { CLASS_IN };
    for (name, rtype) in questions {
        pkt.extend_from_slice(&encode_dns_name(name)?);
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
    }
    Ok(pkt)
}

fn parse_txt_bytes(raw: &[u8]) -> Vec<(String, Option<String>, String)> {
    let mut entries = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let len = raw[i] as usize;
        i += 1;
        if len == 0 {
            continue;
        }
        if i + len > raw.len() {
            break;
        }
        let item = &raw[i..i + len];
        i += len;
        if let Some(eq) = item.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&item[..eq]).into_owned();
            let val = &item[eq + 1..];
            let utf8 = std::str::from_utf8(val)
                .ok()
                .filter(|s| s.chars().all(|c| !c.is_control()))
                .map(|s| s.to_string());
            entries.push((key, utf8, hex_encode(val)));
        } else {
            let key = String::from_utf8_lossy(item).into_owned();
            entries.push((key, Some(String::new()), String::new()));
        }
    }
    entries
}

pub fn parse_response_records(packet: &[u8]) -> Vec<DnsRecord> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & FLAG_RESPONSE) == 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Ok((_, next)) = decode_dns_name(packet, offset) else {
            return Vec::new();
        };
        offset = next + 4;
        if offset > packet.len() {
            return Vec::new();
        }
    }

    let mut records = Vec::new();
    let total = ancount.saturating_add(nscount).saturating_add(arcount);
    for _ in 0..total {
        let Ok((name, next)) = decode_dns_name(packet, offset) else {
            break;
        };
        offset = next;
        if offset + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > packet.len() {
            break;
        }
        let rdata_slice = &packet[offset..offset + rdlen];
        let parsed = match rtype {
            TYPE_PTR => decode_dns_name(packet, offset)
                .ok()
                .map(|(target, _)| RData::Ptr(target)),
            TYPE_SRV if rdlen >= 6 => {
                let port = u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]);
                decode_dns_name(packet, offset + 6)
                    .ok()
                    .map(|(target, _)| RData::Srv { port, target })
            }
            TYPE_TXT => Some(RData::Txt(parse_txt_bytes(rdata_slice))),
            TYPE_A if rdlen == 4 => Some(RData::A(Ipv4Addr::new(
                rdata_slice[0],
                rdata_slice[1],
                rdata_slice[2],
                rdata_slice[3],
            ))),
            TYPE_AAAA if rdlen == 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata_slice);
                Some(RData::Aaaa(Ipv6Addr::from(arr)))
            }
            _ => None,
        };
        if let Some(data) = parsed {
            records.push(DnsRecord {
                name,
                rtype,
                ttl,
                data,
            });
        }
        offset += rdlen;
    }
    records
}

struct TransportState {
    service_type_lc: String,
    transport: String,
    interface_name: String,
    interface_index: u32,
    is_awdl: bool,
    instances: BTreeSet<String>,
    srvs: BTreeMap<String, (String, u16, IpAddr)>, // instance_lc -> (host_lc, port, src_ip)
    txts: BTreeMap<String, (BTreeMap<String, String>, BTreeMap<String, String>)>,
    addrs: BTreeMap<String, BTreeSet<String>>, // host_lc -> ip strings
    display_name: BTreeMap<String, String>,    // instance_lc -> original case instance
    seen_at: BTreeMap<String, u64>,
}

impl TransportState {
    fn new(
        service_type: &str,
        transport: String,
        interface_name: String,
        interface_index: u32,
        is_awdl: bool,
    ) -> Self {
        Self {
            service_type_lc: service_type.trim_end_matches('.').to_ascii_lowercase(),
            transport,
            interface_name,
            interface_index,
            is_awdl,
            instances: BTreeSet::new(),
            srvs: BTreeMap::new(),
            txts: BTreeMap::new(),
            addrs: BTreeMap::new(),
            display_name: BTreeMap::new(),
            seen_at: BTreeMap::new(),
        }
    }

    fn feed(&mut self, records: &[DnsRecord], source_ip: IpAddr, elapsed_ms: u64) -> Vec<String> {
        let mut touched = BTreeSet::new();
        let suffix = format!(".{}", self.service_type_lc);

        for rec in records {
            let name_lc = rec.name.trim_end_matches('.').to_ascii_lowercase();
            match &rec.data {
                RData::Ptr(target) if name_lc == self.service_type_lc && rec.ttl > 0 => {
                    let t_lc = target.trim_end_matches('.').to_ascii_lowercase();
                    self.instances.insert(t_lc.clone());
                    self.display_name
                        .entry(t_lc.clone())
                        .or_insert_with(|| target.trim_end_matches('.').to_string());
                    self.seen_at.insert(t_lc.clone(), elapsed_ms);
                    touched.insert(t_lc);
                }
                RData::Srv { port, target } if name_lc.ends_with(&suffix) && rec.ttl > 0 => {
                    let host_lc = target.trim_end_matches('.').to_ascii_lowercase();
                    self.instances.insert(name_lc.clone());
                    self.display_name
                        .entry(name_lc.clone())
                        .or_insert_with(|| rec.name.trim_end_matches('.').to_string());
                    self.srvs.insert(name_lc.clone(), (host_lc, *port, source_ip));
                    self.seen_at.insert(name_lc.clone(), elapsed_ms);
                    touched.insert(name_lc);
                }
                RData::Txt(entries) if name_lc.ends_with(&suffix) && rec.ttl > 0 => {
                    self.instances.insert(name_lc.clone());
                    self.display_name
                        .entry(name_lc.clone())
                        .or_insert_with(|| rec.name.trim_end_matches('.').to_string());
                    let entry = self.txts.entry(name_lc.clone()).or_default();
                    for (k, utf8, raw_hex) in entries {
                        let shown = utf8.clone().unwrap_or_else(|| format!("0x{raw_hex}"));
                        entry.0.insert(k.clone(), shown);
                        entry.1.insert(k.clone(), raw_hex.clone());
                    }
                    self.seen_at.insert(name_lc.clone(), elapsed_ms);
                    touched.insert(name_lc);
                }
                RData::A(ip) if rec.ttl > 0 => {
                    self.addrs.entry(name_lc).or_default().insert(ip.to_string());
                }
                RData::Aaaa(ip) if rec.ttl > 0 => {
                    self.addrs.entry(name_lc).or_default().insert(ip.to_string());
                }
                _ => {}
            }
        }
        touched.into_iter().collect()
    }

    fn pending_questions(&self) -> Vec<(String, u16)> {
        let mut qs = vec![(self.service_type_lc.clone(), TYPE_PTR)];
        for inst in &self.instances {
            if !self.srvs.contains_key(inst) {
                qs.push((inst.clone(), TYPE_SRV));
            }
            if !self.txts.contains_key(inst) {
                qs.push((inst.clone(), TYPE_TXT));
            }
        }
        qs
    }

    fn snapshot(&self, instance_lc: &str) -> Option<DiscoveredService> {
        let display = self.display_name.get(instance_lc)?.clone();
        let (host, port, source_ip) = match self.srvs.get(instance_lc) {
            Some((h, p, src)) => (Some(h.clone()), Some(*p), src.to_string()),
            None => (None, None, String::new()),
        };
        let mut addresses = Vec::new();
        if let Some(ref h) = host
            && let Some(set) = self.addrs.get(h)
        {
            addresses.extend(set.iter().cloned());
        }
        if addresses.is_empty() && !source_ip.is_empty() {
            addresses.push(source_ip.clone());
        }
        let (txt, txt_raw_hex) = self.txts.get(instance_lc).cloned().unwrap_or_default();
        Some(DiscoveredService {
            service_type: self.service_type_lc.clone(),
            instance: display,
            transport: self.transport.clone(),
            interface_name: self.interface_name.clone(),
            interface_index: self.interface_index,
            is_awdl: self.is_awdl,
            host,
            port,
            addresses,
            source_ip,
            txt,
            txt_raw_hex,
            last_seen_ms: self.seen_at.get(instance_lc).copied().unwrap_or(0),
        })
    }

    fn all_snapshots(&self) -> Vec<DiscoveredService> {
        self.instances
            .iter()
            .filter_map(|inst| self.snapshot(inst))
            .collect()
    }
}

fn open_ipv4_mdns_socket(local_ip: Ipv4Addr) -> Result<Socket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("ipv4 socket: {e}"))?;
    sock.set_reuse_address(true)
        .map_err(|e| format!("ipv4 reuseaddr: {e}"))?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into())
        .map_err(|e| format!("ipv4 bind :5353: {e}"))?;
    sock.join_multicast_v4(&MDNS_V4_GROUP, &local_ip)
        .map_err(|e| format!("ipv4 join multicast on {local_ip}: {e}"))?;
    sock.set_multicast_if_v4(&local_ip)
        .map_err(|e| format!("ipv4 multicast_if {local_ip}: {e}"))?;
    sock.set_multicast_ttl_v4(255)
        .map_err(|e| format!("ipv4 multicast_ttl: {e}"))?;
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| format!("ipv4 timeout: {e}"))?;
    Ok(sock)
}

/// Ephemeral-port UDP socket for RFC 6762 §6.7 legacy unicast mDNS queries.
/// Apple's mDNSResponder replies directly via unicast to the ephemeral source port,
/// which passes Windows Firewall's stateful outbound filter even on Public profiles.
fn open_ipv4_unicast_probe_socket(local_ip: Ipv4Addr) -> Result<Socket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("ipv4 probe socket: {e}"))?;
    sock.bind(&SocketAddrV4::new(local_ip, 0).into())
        .map_err(|e| format!("ipv4 probe bind {local_ip}:0: {e}"))?;
    sock.set_multicast_if_v4(&local_ip)
        .map_err(|e| format!("ipv4 probe multicast_if {local_ip}: {e}"))?;
    sock.set_multicast_ttl_v4(255)
        .map_err(|e| format!("ipv4 probe multicast_ttl: {e}"))?;
    let _ = sock.set_multicast_loop_v4(false);
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| format!("ipv4 probe timeout: {e}"))?;
    Ok(sock)
}

fn open_ipv6_mdns_socket(if_index: u32) -> Result<Socket, String> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("ipv6 socket: {e}"))?;
    sock.set_reuse_address(true)
        .map_err(|e| format!("ipv6 reuseaddr: {e}"))?;
    sock.set_only_v6(true)
        .map_err(|e| format!("ipv6 v6only: {e}"))?;
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, MDNS_PORT, 0, 0).into())
        .map_err(|e| format!("ipv6 bind [::]:5353: {e}"))?;
    sock.join_multicast_v6(&MDNS_V6_GROUP, if_index)
        .map_err(|e| format!("ipv6 join multicast if={if_index}: {e}"))?;
    sock.set_multicast_if_v6(if_index)
        .map_err(|e| format!("ipv6 multicast_if={if_index}: {e}"))?;
    sock.set_multicast_hops_v6(255)
        .map_err(|e| format!("ipv6 multicast_hops: {e}"))?;
    let _ = sock.set_multicast_loop_v6(false);
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| format!("ipv6 timeout: {e}"))?;
    Ok(sock)
}

fn open_ipv6_unicast_probe_socket(local_ip: Ipv6Addr, if_index: u32) -> Result<Socket, String> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("ipv6 probe socket: {e}"))?;
    sock.set_only_v6(true)
        .map_err(|e| format!("ipv6 probe v6only: {e}"))?;
    sock.bind(&SocketAddrV6::new(local_ip, 0, 0, if_index).into())
        .map_err(|e| format!("ipv6 probe bind {local_ip}%{if_index}:0: {e}"))?;
    sock.set_multicast_if_v6(if_index)
        .map_err(|e| format!("ipv6 probe multicast_if={if_index}: {e}"))?;
    sock.set_multicast_hops_v6(255)
        .map_err(|e| format!("ipv6 probe multicast_hops: {e}"))?;
    let _ = sock.set_multicast_loop_v6(false);
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| format!("ipv6 probe timeout: {e}"))?;
    Ok(sock)
}

pub enum MdnsEvent {
    WorkerStarted {
        transport: String,
        interface_name: String,
        detail: String,
    },
    WorkerWarning {
        transport: String,
        interface_name: String,
        message: String,
    },
    WorkerStats {
        transport: String,
        interface_name: String,
        rx_packets: usize,
        rx_response_records: usize,
        seen_service_types: Vec<String>,
    },
    ServiceUpdate(DiscoveredService),
}

fn spawn_v4_worker(
    service_type: String,
    iface: NetInterface,
    local_ip: Ipv4Addr,
    duration: Duration,
    tx: mpsc::Sender<MdnsEvent>,
) -> thread::JoinHandle<Vec<DiscoveredService>> {
    thread::spawn(move || {
        let mut state = TransportState::new(
            &service_type,
            "ipv4-lan".into(),
            iface.friendly_name.clone(),
            iface.ipv4_if_index,
            false,
        );
        let sock = open_ipv4_mdns_socket(local_ip).ok();
        let probe = open_ipv4_unicast_probe_socket(local_ip).ok();
        if sock.is_none() && probe.is_none() {
            let _ = tx.send(MdnsEvent::WorkerWarning {
                transport: "ipv4-lan".into(),
                interface_name: iface.friendly_name,
                message: format!("failed to open both multicast and unicast-probe sockets on {local_ip}"),
            });
            return Vec::new();
        }
        let _ = tx.send(MdnsEvent::WorkerStarted {
            transport: "ipv4-lan".into(),
            interface_name: iface.friendly_name.clone(),
            detail: format!(
                "{local_ip} (mcast={}, unicast_probe={})",
                sock.is_some(),
                probe.is_some()
            ),
        });

        let dest: SocketAddr = SocketAddrV4::new(MDNS_V4_GROUP, MDNS_PORT).into();
        let start = Instant::now();
        let mut last_query = Instant::now() - Duration::from_secs(10);
        let mut buf = [std::mem::MaybeUninit::new(0u8); 9000];
        let mut last_emitted: BTreeMap<String, String> = BTreeMap::new();
        let mut rx_packets = 0usize;
        let mut rx_response_records = 0usize;
        let mut seen_types = BTreeSet::new();

        while start.elapsed() < duration {
            if last_query.elapsed() >= Duration::from_millis(1000) {
                last_query = Instant::now();
                let mut qs = state.pending_questions();
                qs.push(("_services._dns-sd._udp.local".to_string(), TYPE_PTR));
                let qrefs: Vec<(&str, u16)> = qs.iter().map(|(n, t)| (n.as_str(), *t)).collect();
                if let Some(ref s) = sock
                    && let Ok(pkt) = build_query(&qrefs, true)
                {
                    let _ = s.send_to(&pkt, &dest.into());
                }
                if let Some(ref p) = probe
                    && let Ok(pkt) = build_query(&qrefs, false)
                {
                    let _ = p.send_to(&pkt, &dest.into());
                }
            }
            for maybe_s in [probe.as_ref(), sock.as_ref()] {
                let Some(s) = maybe_s else { continue };
                if let Ok((n, from)) = s.recv_from(&mut buf) {
                    rx_packets += 1;
                    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                    let src_ip = from
                        .as_socket_ipv4()
                        .map(|a| IpAddr::V4(*a.ip()))
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    let recs = parse_response_records(bytes);
                    rx_response_records += recs.len();
                    for r in &recs {
                        if let RData::Ptr(t) = &r.data
                            && r.name.eq_ignore_ascii_case("_services._dns-sd._udp.local")
                        {
                            seen_types.insert(t.clone());
                        }
                    }
                    let touched = state.feed(&recs, src_ip, start.elapsed().as_millis() as u64);
                    for inst in touched {
                        if let Some(snap) = state.snapshot(&inst) {
                            let sig = format!("{:?}|{:?}|{:?}", snap.port, snap.addresses, snap.txt);
                            if last_emitted.get(&inst).map(String::as_str) != Some(sig.as_str()) {
                                last_emitted.insert(inst, sig);
                                let _ = tx.send(MdnsEvent::ServiceUpdate(snap));
                            }
                        }
                    }
                }
            }
        }
        let _ = tx.send(MdnsEvent::WorkerStats {
            transport: "ipv4-lan".into(),
            interface_name: iface.friendly_name,
            rx_packets,
            rx_response_records,
            seen_service_types: seen_types.into_iter().collect(),
        });
        state.all_snapshots()
    })
}

fn spawn_v6_worker(
    service_type: String,
    iface: NetInterface,
    duration: Duration,
    tx: mpsc::Sender<MdnsEvent>,
) -> thread::JoinHandle<Vec<DiscoveredService>> {
    thread::spawn(move || {
        let transport = if iface.is_awdl {
            "ipv6-awdl".to_string()
        } else {
            "ipv6-lan".to_string()
        };
        let mut state = TransportState::new(
            &service_type,
            transport.clone(),
            iface.friendly_name.clone(),
            iface.ipv6_if_index,
            iface.is_awdl,
        );
        let sock = open_ipv6_mdns_socket(iface.ipv6_if_index).ok();
        let probe = iface
            .ipv6_link_local
            .first()
            .and_then(|&ll| open_ipv6_unicast_probe_socket(ll, iface.ipv6_if_index).ok());
        if sock.is_none() && probe.is_none() {
            let _ = tx.send(MdnsEvent::WorkerWarning {
                transport,
                interface_name: iface.friendly_name,
                message: format!("failed to open ipv6 sockets on ifindex={}", iface.ipv6_if_index),
            });
            return Vec::new();
        }
        let own_v6: BTreeSet<Ipv6Addr> = iface.ipv6_link_local.iter().copied().collect();
        let _ = tx.send(MdnsEvent::WorkerStarted {
            transport: transport.clone(),
            interface_name: iface.friendly_name.clone(),
            detail: format!(
                "ifindex={} ({:?}, mcast={}, unicast_probe={})",
                iface.ipv6_if_index,
                iface.ipv6_link_local,
                sock.is_some(),
                probe.is_some()
            ),
        });

        let dest: SocketAddr = SocketAddrV6::new(MDNS_V6_GROUP, MDNS_PORT, 0, iface.ipv6_if_index).into();
        let start = Instant::now();
        let mut last_query = Instant::now() - Duration::from_secs(10);
        let mut buf = [std::mem::MaybeUninit::new(0u8); 9000];
        let mut last_emitted: BTreeMap<String, String> = BTreeMap::new();
        let mut rx_packets = 0usize;
        let mut rx_response_records = 0usize;
        let mut seen_types = BTreeSet::new();

        while start.elapsed() < duration {
            let period = if iface.is_awdl { 600 } else { 1000 };
            if last_query.elapsed() >= Duration::from_millis(period) {
                last_query = Instant::now();
                let mut qs = state.pending_questions();
                qs.push(("_services._dns-sd._udp.local".to_string(), TYPE_PTR));
                let qrefs: Vec<(&str, u16)> = qs.iter().map(|(n, t)| (n.as_str(), *t)).collect();
                if let Some(ref s) = sock
                    && let Ok(pkt) = build_query(&qrefs, true)
                {
                    let _ = s.send_to(&pkt, &dest.into());
                }
                if let Some(ref p) = probe
                    && let Ok(pkt) = build_query(&qrefs, false)
                {
                    let _ = p.send_to(&pkt, &dest.into());
                }
            }
            for maybe_s in [probe.as_ref(), sock.as_ref()] {
                let Some(s) = maybe_s else { continue };
                if let Ok((n, from)) = s.recv_from(&mut buf) {
                    let Some(s6) = from.as_socket_ipv6() else {
                        continue;
                    };
                    if s6.scope_id() != 0 && s6.scope_id() != iface.ipv6_if_index {
                        continue;
                    }
                    if own_v6.contains(s6.ip()) {
                        continue;
                    }
                    rx_packets += 1;
                    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };
                    let recs = parse_response_records(bytes);
                    rx_response_records += recs.len();
                    for r in &recs {
                        if let RData::Ptr(t) = &r.data
                            && r.name.eq_ignore_ascii_case("_services._dns-sd._udp.local")
                        {
                            seen_types.insert(t.clone());
                        }
                    }
                    let touched = state.feed(&recs, IpAddr::V6(*s6.ip()), start.elapsed().as_millis() as u64);
                    for inst in touched {
                        if let Some(snap) = state.snapshot(&inst) {
                            let sig = format!("{:?}|{:?}|{:?}", snap.port, snap.addresses, snap.txt);
                            if last_emitted.get(&inst).map(String::as_str) != Some(sig.as_str()) {
                                last_emitted.insert(inst, sig);
                                let _ = tx.send(MdnsEvent::ServiceUpdate(snap));
                            }
                        }
                    }
                }
            }
        }
        let _ = tx.send(MdnsEvent::WorkerStats {
            transport,
            interface_name: iface.friendly_name,
            rx_packets,
            rx_response_records,
            seen_service_types: seen_types.into_iter().collect(),
        });
        state.all_snapshots()
    })
}

#[cfg(windows)]
fn spawn_win32_dnssd_worker(
    service_type: String,
    ifaces: Vec<NetInterface>,
    duration: Duration,
    tx: mpsc::Sender<MdnsEvent>,
) -> thread::JoinHandle<Vec<DiscoveredService>> {
    use std::ffi::c_void;
    use std::sync::Arc;
    use windows::Win32::Foundation::DNS_REQUEST_PENDING;
    use windows::Win32::NetworkManagement::Dns::{
        DNS_QUERY_REQUEST_VERSION1, DNS_RECORDW, DNS_SERVICE_BROWSE_REQUEST,
        DNS_SERVICE_BROWSE_REQUEST_0, DNS_SERVICE_CANCEL, DNS_SERVICE_INSTANCE,
        DNS_SERVICE_RESOLVE_REQUEST, DNS_TYPE_PTR, DnsFree, DnsFreeRecordList, DnsServiceBrowse,
        DnsServiceBrowseCancel, DnsServiceFreeInstance, DnsServiceResolve,
        DnsServiceResolveCancel,
    };
    use windows::core::{PCWSTR, PWSTR};

    struct BrowseCtx {
        inst_tx: mpsc::Sender<String>,
        rx_records: std::sync::atomic::AtomicUsize,
    }

    struct ResolvedInstance {
        instance_name: String,
        host_name: Option<String>,
        port: Option<u16>,
        addresses: Vec<String>,
        interface_index: u32,
        txt: BTreeMap<String, String>,
        txt_raw_hex: BTreeMap<String, String>,
    }

    struct ResolveCtx {
        res_tx: mpsc::Sender<ResolvedInstance>,
    }

    unsafe fn pwstr_to_string(p: PWSTR) -> Option<String> {
        if p.is_null() {
            return None;
        }
        unsafe { p.to_string().ok() }
    }

    unsafe extern "system" fn browse_cb(
        status: u32,
        pquerycontext: *const c_void,
        pdnsrecord: *const DNS_RECORDW,
    ) {
        if pquerycontext.is_null() {
            if !pdnsrecord.is_null() {
                unsafe { DnsFree(Some(pdnsrecord as *const c_void), DnsFreeRecordList) };
            }
            return;
        }
        let ctx = unsafe { &*(pquerycontext as *const BrowseCtx) };
        if status == 0 && !pdnsrecord.is_null() {
            let mut cur = pdnsrecord;
            while !cur.is_null() {
                let rec = unsafe { &*cur };
                ctx.rx_records
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if rec.wType == DNS_TYPE_PTR.0 {
                    let target_ptr = unsafe { rec.Data.PTR.pNameHost };
                    if let Some(target) = unsafe { pwstr_to_string(target_ptr) } {
                        let cleaned = target.trim_end_matches('.').to_string();
                        if !cleaned.is_empty() {
                            let _ = ctx.inst_tx.send(cleaned);
                        }
                    }
                }
                cur = rec.pNext as *const DNS_RECORDW;
            }
        }
        if !pdnsrecord.is_null() {
            unsafe { DnsFree(Some(pdnsrecord as *const c_void), DnsFreeRecordList) };
        }
    }

    unsafe extern "system" fn resolve_cb(
        status: u32,
        pquerycontext: *const c_void,
        pinstance: *const DNS_SERVICE_INSTANCE,
    ) {
        if !pquerycontext.is_null() && status == 0 && !pinstance.is_null() {
            let ctx = unsafe { &*(pquerycontext as *const ResolveCtx) };
            let inst = unsafe { &*pinstance };
            let instance_name = unsafe { pwstr_to_string(inst.pszInstanceName) }
                .unwrap_or_default()
                .trim_end_matches('.')
                .to_string();
            let host_name = unsafe { pwstr_to_string(inst.pszHostName) }
                .map(|s| s.trim_end_matches('.').to_string())
                .filter(|s| !s.is_empty());
            let mut addresses = Vec::new();
            if !inst.ip4Address.is_null() {
                let raw = unsafe { *inst.ip4Address };
                let ip4 = Ipv4Addr::from(raw.to_ne_bytes());
                if !ip4.is_unspecified() {
                    addresses.push(ip4.to_string());
                }
            }
            if !inst.ip6Address.is_null() {
                let bytes = unsafe { (*inst.ip6Address).IP6Byte };
                let ip6 = Ipv6Addr::from(bytes);
                if !ip6.is_unspecified() {
                    addresses.push(ip6.to_string());
                }
            }
            let mut txt = BTreeMap::new();
            let mut txt_raw_hex = BTreeMap::new();
            if inst.dwPropertyCount > 0 && !inst.keys.is_null() {
                let count = inst.dwPropertyCount as usize;
                let keys_slice = unsafe { std::slice::from_raw_parts(inst.keys, count) };
                let vals_slice = if !inst.values.is_null() {
                    Some(unsafe { std::slice::from_raw_parts(inst.values, count) })
                } else {
                    None
                };
                for idx in 0..count {
                    if let Some(k) = unsafe { pwstr_to_string(keys_slice[idx]) } {
                        if k.is_empty() {
                            continue;
                        }
                        let v = vals_slice
                            .and_then(|vs| unsafe { pwstr_to_string(vs[idx]) })
                            .unwrap_or_default();
                        txt_raw_hex.insert(k.clone(), hex_encode(v.as_bytes()));
                        txt.insert(k, v);
                    }
                }
            }
            if !instance_name.is_empty() {
                let _ = ctx.res_tx.send(ResolvedInstance {
                    instance_name,
                    host_name,
                    port: if inst.wPort > 0 { Some(inst.wPort) } else { None },
                    addresses,
                    interface_index: inst.dwInterfaceIndex,
                    txt,
                    txt_raw_hex,
                });
            }
        }
        if !pinstance.is_null() {
            unsafe { DnsServiceFreeInstance(pinstance) };
        }
    }

    thread::spawn(move || {
        let transport = "win32-dnssd".to_string();
        let if_map: BTreeMap<u32, (String, bool)> = ifaces
            .iter()
            .flat_map(|i| {
                let mut pairs = Vec::new();
                if i.ipv4_if_index != 0 {
                    pairs.push((i.ipv4_if_index, (i.friendly_name.clone(), i.is_awdl)));
                }
                if i.ipv6_if_index != 0 {
                    pairs.push((i.ipv6_if_index, (i.friendly_name.clone(), i.is_awdl)));
                }
                pairs
            })
            .collect();

        let (inst_tx, inst_rx) = mpsc::channel::<String>();
        let (res_tx, res_rx) = mpsc::channel::<ResolvedInstance>();
        let browse_ctx = Arc::new(BrowseCtx {
            inst_tx,
            rx_records: std::sync::atomic::AtomicUsize::new(0),
        });
        let resolve_ctx = Arc::new(ResolveCtx { res_tx });

        let query_utf16: Vec<u16> = service_type
            .trim_end_matches('.')
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let req = DNS_SERVICE_BROWSE_REQUEST {
            Version: DNS_QUERY_REQUEST_VERSION1.0,
            InterfaceIndex: 0,
            QueryName: PCWSTR(query_utf16.as_ptr()),
            Anonymous: DNS_SERVICE_BROWSE_REQUEST_0 {
                pBrowseCallback: Some(browse_cb),
            },
            pQueryContext: Arc::as_ptr(&browse_ctx) as *mut c_void,
        };
        let mut cancel = DNS_SERVICE_CANCEL::default();
        let rc = unsafe { DnsServiceBrowse(&req, &mut cancel) };
        if rc != DNS_REQUEST_PENDING && rc != 0 {
            let _ = tx.send(MdnsEvent::WorkerWarning {
                transport,
                interface_name: "dnscache".into(),
                message: format!("DnsServiceBrowse returned status={rc}"),
            });
            return Vec::new();
        }

        let _ = tx.send(MdnsEvent::WorkerStarted {
            transport: transport.clone(),
            interface_name: "dnscache".into(),
            detail: format!("Windows native DnsServiceBrowse on all interfaces ({service_type})"),
        });

        let start = Instant::now();
        let mut seen_instances = BTreeSet::<String>::new();
        let mut pending_resolves: Vec<(DNS_SERVICE_CANCEL, Vec<u16>)> = Vec::new();
        let mut resolved_map: BTreeMap<String, DiscoveredService> = BTreeMap::new();
        let mut last_emitted: BTreeMap<String, String> = BTreeMap::new();

        while start.elapsed() < duration {
            while let Ok(inst) = inst_rx.try_recv() {
                let lc = inst.to_ascii_lowercase();
                if seen_instances.insert(lc) {
                    let mut name_utf16: Vec<u16> = inst
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    let rreq = DNS_SERVICE_RESOLVE_REQUEST {
                        Version: DNS_QUERY_REQUEST_VERSION1.0,
                        InterfaceIndex: 0,
                        QueryName: PWSTR(name_utf16.as_mut_ptr()),
                        pResolveCompletionCallback: Some(resolve_cb),
                        pQueryContext: Arc::as_ptr(&resolve_ctx) as *mut c_void,
                    };
                    let mut rcancel = DNS_SERVICE_CANCEL::default();
                    let rrc = unsafe { DnsServiceResolve(&rreq, &mut rcancel) };
                    if rrc == DNS_REQUEST_PENDING {
                        pending_resolves.push((rcancel, name_utf16));
                    }
                }
            }
            while let Ok(r) = res_rx.try_recv() {
                let (if_name, is_awdl) = if_map
                    .get(&r.interface_index)
                    .cloned()
                    .unwrap_or_else(|| (format!("if{}", r.interface_index), false));
                let key = r.instance_name.to_ascii_lowercase();
                let source_ip = r.addresses.first().cloned().unwrap_or_default();
                let svc = DiscoveredService {
                    service_type: service_type.trim_end_matches('.').to_ascii_lowercase(),
                    instance: r.instance_name,
                    transport: transport.clone(),
                    interface_name: if_name,
                    interface_index: r.interface_index,
                    is_awdl,
                    host: r.host_name,
                    port: r.port,
                    addresses: r.addresses,
                    source_ip,
                    txt: r.txt,
                    txt_raw_hex: r.txt_raw_hex,
                    last_seen_ms: start.elapsed().as_millis() as u64,
                };
                let sig = format!("{:?}|{:?}|{:?}", svc.port, svc.addresses, svc.txt);
                if last_emitted.get(&key).map(String::as_str) != Some(sig.as_str()) {
                    last_emitted.insert(key.clone(), sig);
                    let _ = tx.send(MdnsEvent::ServiceUpdate(svc.clone()));
                }
                resolved_map.insert(key, svc);
            }
            thread::sleep(Duration::from_millis(50));
        }

        // Cancel browse & any unresolved requests BEFORE dropping context Arcs.
        let _ = unsafe { DnsServiceBrowseCancel(&cancel) };
        for (rcancel, _buf) in &pending_resolves {
            let _ = unsafe { DnsServiceResolveCancel(rcancel) };
        }
        // Drain any final callbacks delivered synchronously during cancel.
        while let Ok(r) = res_rx.try_recv() {
            let (if_name, is_awdl) = if_map
                .get(&r.interface_index)
                .cloned()
                .unwrap_or_else(|| (format!("if{}", r.interface_index), false));
            let key = r.instance_name.to_ascii_lowercase();
            let source_ip = r.addresses.first().cloned().unwrap_or_default();
            let svc = DiscoveredService {
                service_type: service_type.trim_end_matches('.').to_ascii_lowercase(),
                instance: r.instance_name,
                transport: transport.clone(),
                interface_name: if_name,
                interface_index: r.interface_index,
                is_awdl,
                host: r.host_name,
                port: r.port,
                addresses: r.addresses,
                source_ip,
                txt: r.txt,
                txt_raw_hex: r.txt_raw_hex,
                last_seen_ms: start.elapsed().as_millis() as u64,
            };
            resolved_map.insert(key, svc);
        }

        let rx_records = browse_ctx
            .rx_records
            .load(std::sync::atomic::Ordering::Relaxed);
        let _ = tx.send(MdnsEvent::WorkerStats {
            transport,
            interface_name: "dnscache".into(),
            rx_packets: seen_instances.len(),
            rx_response_records: rx_records,
            seen_service_types: if seen_instances.is_empty() {
                Vec::new()
            } else {
                vec![service_type]
            },
        });
        drop(pending_resolves);
        drop(browse_ctx);
        drop(resolve_ctx);
        resolved_map.into_values().collect()
    })
}

pub fn scan_services(
    service_type: &str,
    duration: Duration,
    tx: mpsc::Sender<MdnsEvent>,
) -> Result<Vec<DiscoveredService>, String> {
    let ifaces = enumerate_interfaces()?;
    let mut handles = Vec::new();

    #[cfg(windows)]
    {
        handles.push(spawn_win32_dnssd_worker(
            service_type.to_string(),
            ifaces.clone(),
            duration,
            tx.clone(),
        ));
    }

    for iface in ifaces {
        if iface.usable_for_lan_ipv4()
            && let Some(ip4) = iface.primary_lan_ipv4()
        {
            handles.push(spawn_v4_worker(
                service_type.to_string(),
                iface.clone(),
                ip4,
                duration,
                tx.clone(),
            ));
        }
        if iface.usable_for_ipv6_mdns() {
            handles.push(spawn_v6_worker(
                service_type.to_string(),
                iface,
                duration,
                tx.clone(),
            ));
        }
    }
    drop(tx);

    let mut all = Vec::new();
    for h in handles {
        if let Ok(list) = h.join() {
            all.extend(list);
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_decodes_dns_name_and_query() {
        let q = build_query(&[(COMPANION_LINK_SERVICE, TYPE_PTR)], false).unwrap();
        assert_eq!(&q[4..6], &[0, 1]); // 1 question
        let (name, off) = decode_dns_name(&q, 12).unwrap();
        assert_eq!(name, COMPANION_LINK_SERVICE);
        assert_eq!(u16::from_be_bytes([q[off], q[off + 1]]), TYPE_PTR);
    }

    #[test]
    fn parses_companion_link_response_packet() {
        // Synthetic mDNS response with PTR, SRV, TXT (rpMd=iPhone16,2, rpFl=0x2400), and A.
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // response
        pkt.extend_from_slice(&0u16.to_be_bytes()); // QD
        pkt.extend_from_slice(&4u16.to_be_bytes()); // AN = 4
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        let svc = encode_dns_name("_companion-link._tcp.local").unwrap();
        let inst = encode_dns_name("iPhone._companion-link._tcp.local").unwrap();
        let host = encode_dns_name("iPhone.local").unwrap();

        // PTR
        pkt.extend_from_slice(&svc);
        pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(inst.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&inst);

        // SRV
        let mut srv_rd = vec![0, 0, 0, 0];
        srv_rd.extend_from_slice(&49152u16.to_be_bytes());
        srv_rd.extend_from_slice(&host);
        pkt.extend_from_slice(&inst);
        pkt.extend_from_slice(&TYPE_SRV.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(srv_rd.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&srv_rd);

        // TXT
        let t1 = b"rpMd=iPhone16,2";
        let t2 = b"rpFl=0x2400";
        let mut txt_rd = Vec::new();
        txt_rd.push(t1.len() as u8);
        txt_rd.extend_from_slice(t1);
        txt_rd.push(t2.len() as u8);
        txt_rd.extend_from_slice(t2);
        pkt.extend_from_slice(&inst);
        pkt.extend_from_slice(&TYPE_TXT.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&(txt_rd.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&txt_rd);

        // A
        pkt.extend_from_slice(&host);
        pkt.extend_from_slice(&TYPE_A.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 168, 1, 88]);

        let recs = parse_response_records(&pkt);
        assert_eq!(recs.len(), 4);

        let mut st = TransportState::new(
            COMPANION_LINK_SERVICE,
            "ipv4-lan".into(),
            "eth0".into(),
            1,
            false,
        );
        let touched = st.feed(&recs, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)), 42);
        assert_eq!(touched.len(), 1);
        let snap = st.snapshot(&touched[0]).unwrap();
        assert_eq!(snap.port, Some(49152));
        assert_eq!(snap.addresses, vec!["192.168.1.88"]);
        assert_eq!(snap.txt.get("rpMd").map(String::as_str), Some("iPhone16,2"));
        assert_eq!(snap.txt.get("rpFl").map(String::as_str), Some("0x2400"));
    }
}
