// SPDX-License-Identifier: GPL-2.0-only
//! Parser for Apple BLE Continuity Manufacturer Data (Company ID 0x004C).
//!
//! Apple embeds one or more TLV records (`[type: u8][length: u8][value: length bytes]`)
//! inside the BLE Manufacturer Specific Data payload for company ID `0x004C`.
//! For Universal Clipboard / Handoff, the key record is Type `0x0C`.

use serde::Serialize;

pub const APPLE_COMPANY_ID: u16 = 0x004C;

/// Known Apple Continuity TLV message types (per public BLE continuity research).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContinuityType {
    IBeacon,
    AirPrint,
    AirDrop,
    HomeKit,
    ProximityPairing,
    HeySiri,
    AirPlayTarget,
    AirPlaySource,
    MagicSwitch,
    Handoff,
    TetheringTarget,
    TetheringSource,
    NearbyAction,
    NearbyInfo,
    FindMy,
    Unknown(u8),
}

impl ContinuityType {
    pub fn from_byte(tag: u8) -> Self {
        match tag {
            0x02 => Self::IBeacon,
            0x03 => Self::AirPrint,
            0x05 => Self::AirDrop,
            0x06 => Self::HomeKit,
            0x07 => Self::ProximityPairing,
            0x08 => Self::HeySiri,
            0x09 => Self::AirPlayTarget,
            0x0A => Self::AirPlaySource,
            0x0B => Self::MagicSwitch,
            0x0C => Self::Handoff,
            0x0D => Self::TetheringTarget,
            0x0E => Self::TetheringSource,
            0x0F => Self::NearbyAction,
            0x10 => Self::NearbyInfo,
            0x12 => Self::FindMy,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::IBeacon => "iBeacon",
            Self::AirPrint => "AirPrint",
            Self::AirDrop => "AirDrop",
            Self::HomeKit => "HomeKit",
            Self::ProximityPairing => "ProximityPairing",
            Self::HeySiri => "HeySiri",
            Self::AirPlayTarget => "AirPlayTarget",
            Self::AirPlaySource => "AirPlaySource",
            Self::MagicSwitch => "MagicSwitch",
            Self::Handoff => "Handoff/Clipboard",
            Self::TetheringTarget => "InstantHotspotTarget",
            Self::TetheringSource => "InstantHotspotSource",
            Self::NearbyAction => "NearbyAction",
            Self::NearbyInfo => "NearbyInfo",
            Self::FindMy => "FindMy",
            Self::Unknown(_) => "Unknown",
        }
    }
}

/// Parsed fields of a Type `0x0C` (Handoff / Universal Clipboard) TLV value.
///
/// Standard 14-byte layout observed on iOS/macOS:
/// - `value[0]`: clipboard/version flags (e.g., `0x08` / bit `0x08` signals clipboard presence)
/// - `value[1..3]`: 16-bit sequence number / AES-GCM IV (little-endian)
/// - `value[3]`: 1-byte truncated auth tag
/// - `value[4..14]`: 10-byte AES-GCM encrypted payload
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandoffFrame {
    pub clipboard_byte: u8,
    pub clipboard_flag_set: bool,
    pub iv_le: u16,
    pub iv_hex: String,
    pub auth_tag: u8,
    pub encrypted_payload_hex: String,
    pub raw_len: usize,
}

/// Parsed fields of a Type `0x10` (Nearby Info) TLV value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NearbyInfoFrame {
    pub activity_level: u8,
    pub action_flags: u8,
    pub data_flags: u8,
    pub auth_tag_hex: Option<String>,
}

/// One TLV item inside an Apple `0x004C` Manufacturer Data blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContinuityRecord {
    pub tag: u8,
    pub kind: ContinuityType,
    pub length: u8,
    pub value_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandoffFrame>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nearby_info: Option<NearbyInfoFrame>,
}

/// Result of parsing an Apple `0x004C` Manufacturer Data buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParsedAppleAd {
    pub records: Vec<ContinuityRecord>,
    pub trailing_bytes: usize,
    pub raw_hex: String,
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn format_ble_addr(addr: u64) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        (addr >> 40) & 0xFF,
        (addr >> 32) & 0xFF,
        (addr >> 24) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 8) & 0xFF,
        addr & 0xFF,
    )
}

pub fn parse_apple_manufacturer_data(data: &[u8]) -> ParsedAppleAd {
    let mut records = Vec::new();
    let mut i = 0usize;
    let mut trailing_bytes = 0usize;

    while i < data.len() {
        if i + 2 > data.len() {
            trailing_bytes = data.len() - i;
            break;
        }
        let tag = data[i];
        let length = data[i + 1] as usize;
        i += 2;
        if i + length > data.len() {
            // Truncated TLV (rare malformed packet): preserve remainder as trailing.
            trailing_bytes = data.len() - (i - 2);
            break;
        }
        let value = &data[i..i + length];
        i += length;

        let kind = ContinuityType::from_byte(tag);
        let handoff = if tag == 0x0C && value.len() >= 4 {
            let clipboard_byte = value[0];
            let iv_le = u16::from_le_bytes([value[1], value[2]]);
            let auth_tag = value[3];
            let enc = &value[4..];
            Some(HandoffFrame {
                clipboard_byte,
                clipboard_flag_set: (clipboard_byte & 0x08) != 0,
                iv_le,
                iv_hex: hex_encode(&value[1..3]),
                auth_tag,
                encrypted_payload_hex: hex_encode(enc),
                raw_len: value.len(),
            })
        } else {
            None
        };

        let nearby_info = if tag == 0x10 && value.len() >= 2 {
            let activity_level = value[0] & 0x0F;
            let action_flags = (value[0] >> 4) & 0x0F;
            let data_flags = value[1];
            let auth_tag_hex = if value.len() > 2 {
                Some(hex_encode(&value[2..]))
            } else {
                None
            };
            Some(NearbyInfoFrame {
                activity_level,
                action_flags,
                data_flags,
                auth_tag_hex,
            })
        } else {
            None
        };

        records.push(ContinuityRecord {
            tag,
            kind,
            length: length as u8,
            value_hex: hex_encode(value),
            handoff,
            nearby_info,
        });
    }

    ParsedAppleAd {
        records,
        trailing_bytes,
        raw_hex: hex_encode(data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_handoff_clipboard_and_nearby_info_bundle() {
        // Real-world Apple frame often packs 0x10 (Nearby Info) + 0x0C (Handoff/Clipboard).
        let raw: [u8; 23] = [
            0x10, 0x05, 0x1B, 0x1C, 0xAA, 0xBB, 0xCC, // Nearby Info (len=5)
            0x0C, 0x0E, 0x08, 0x34, 0x12, 0xFE, // Handoff header: flag=0x08, iv_le=0x1234, tag=0xFE
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, // 10-byte encrypted payload
        ];
        let parsed = parse_apple_manufacturer_data(&raw);
        assert_eq!(parsed.trailing_bytes, 0);
        assert_eq!(parsed.records.len(), 2);

        let r0 = &parsed.records[0];
        assert_eq!(r0.kind, ContinuityType::NearbyInfo);
        let ni = r0.nearby_info.as_ref().unwrap();
        assert_eq!(ni.activity_level, 0x0B);
        assert_eq!(ni.action_flags, 0x01);
        assert_eq!(ni.data_flags, 0x1C);
        assert_eq!(ni.auth_tag_hex.as_deref(), Some("aabbcc"));

        let r1 = &parsed.records[1];
        assert_eq!(r1.kind, ContinuityType::Handoff);
        let ho = r1.handoff.as_ref().unwrap();
        assert_eq!(ho.clipboard_byte, 0x08);
        assert!(ho.clipboard_flag_set);
        assert_eq!(ho.iv_le, 0x1234);
        assert_eq!(ho.iv_hex, "3412");
        assert_eq!(ho.auth_tag, 0xFE);
        assert_eq!(ho.encrypted_payload_hex, "0102030405060708090a");
        assert_eq!(ho.raw_len, 14);
    }

    #[test]
    fn handles_truncated_tlv_safely() {
        let raw = [0x0C, 0x0E, 0x08, 0x01]; // claims 14 bytes, only 2 present
        let parsed = parse_apple_manufacturer_data(&raw);
        assert!(parsed.records.is_empty());
        assert_eq!(parsed.trailing_bytes, 4);
    }

    #[test]
    fn formats_ble_mac_address() {
        assert_eq!(format_ble_addr(0x6A_1B_2C_3D_4E_5F), "6A:1B:2C:3D:4E:5F");
    }
}
