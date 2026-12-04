// SPDX-License-Identifier: GPL-2.0-only
//! Windows network interface discovery for dual-stack mDNS (LAN IPv4/IPv6 + AWDL IPv6).

use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize)]
pub struct NetInterface {
    pub friendly_name: String,
    pub description: String,
    pub ipv4_if_index: u32,
    pub ipv6_if_index: u32,
    pub is_awdl: bool,
    pub is_loopback: bool,
    pub is_virtual_tun: bool,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_link_local: Vec<Ipv6Addr>,
}

impl NetInterface {
    /// True when this interface is suitable for IPv4 LAN mDNS (`224.0.0.251`).
    pub fn usable_for_lan_ipv4(&self) -> bool {
        !self.is_loopback
            && !self.is_awdl
            && !self.is_virtual_tun
            && self.ipv4_addrs.iter().any(|ip| !ip.is_link_local() && !ip.is_loopback() && !is_benchmark_tun(*ip))
    }

    /// Primary non-link-local IPv4 address for LAN mDNS multicast binding.
    pub fn primary_lan_ipv4(&self) -> Option<Ipv4Addr> {
        self.ipv4_addrs
            .iter()
            .copied()
            .find(|ip| !ip.is_link_local() && !ip.is_loopback() && !is_benchmark_tun(*ip))
    }

    /// True when this interface is suitable for IPv6 mDNS (`ff02::fb`), including `awdl0` and LAN.
    pub fn usable_for_ipv6_mdns(&self) -> bool {
        !self.is_loopback
            && self.ipv6_if_index != 0
            && !self.ipv6_link_local.is_empty()
            && (!self.is_virtual_tun || self.is_awdl)
    }
}

/// 198.18.0.0/15 is commonly used by local proxy TUN adapters (e.g. Mihomo/Clash Meta).
fn is_benchmark_tun(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

#[cfg(windows)]
pub fn enumerate_interfaces() -> Result<Vec<NetInterface>, String> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_OPER_STATUS_UP: i32 = 1;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;

    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];

    for _ in 0..4 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if rc == NO_ERROR.0 {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses failed with Win32 error {rc}"));
    }

    let mut out = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

    while !ptr.is_null() {
        let a = unsafe { &*ptr };
        if a.OperStatus.0 == IF_OPER_STATUS_UP {
            let friendly_name = unsafe { a.FriendlyName.to_string().unwrap_or_default() };
            let description = unsafe { a.Description.to_string().unwrap_or_default() };
            let ipv4_if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let ipv6_if_index = a.Ipv6IfIndex;
            let is_loopback = a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;

            let name_lc = friendly_name.to_ascii_lowercase();
            let desc_lc = description.to_ascii_lowercase();
            let is_awdl = name_lc == "awdl0" || desc_lc.contains("winawdl");
            let is_virtual_tun = !is_awdl
                && (desc_lc.contains("meta tunnel")
                    || desc_lc.contains("wintun")
                    || desc_lc.contains("wireguard")
                    || desc_lc.contains("tailscale")
                    || desc_lc.contains("zerotier"));

            let mut ipv4_addrs = Vec::new();
            let mut ipv6_link_local = Vec::new();

            let mut uptr = a.FirstUnicastAddress;
            while !uptr.is_null() {
                let ua = unsafe { &*uptr };
                let sa = ua.Address.lpSockaddr;
                if !sa.is_null() {
                    let family = unsafe { (*sa).sa_family };
                    if family == AF_INET {
                        let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                        let b = unsafe { sin.sin_addr.S_un.S_un_b };
                        ipv4_addrs.push(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4));
                    } else if family == AF_INET6 {
                        let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                        let bytes = unsafe { sin6.sin6_addr.u.Byte };
                        let ip = Ipv6Addr::from(bytes);
                        if (ip.segments()[0] & 0xffc0) == 0xfe80 {
                            ipv6_link_local.push(ip);
                        }
                    }
                }
                uptr = ua.Next;
            }

            out.push(NetInterface {
                friendly_name,
                description,
                ipv4_if_index,
                ipv6_if_index,
                is_awdl,
                is_loopback,
                is_virtual_tun,
                ipv4_addrs,
                ipv6_link_local,
            });
        }
        ptr = a.Next;
    }

    Ok(out)
}

#[cfg(not(windows))]
pub fn enumerate_interfaces() -> Result<Vec<NetInterface>, String> {
    Err("Windows interface enumeration is only supported on Windows".into())
}
