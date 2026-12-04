// SPDX-License-Identifier: GPL-2.0-only
//! Windows WinRT BLE watcher for Apple Continuity Manufacturer Data (`0x004C`).

use crate::continuity_tlv::{
    APPLE_COMPANY_ID, ContinuityType, ParsedAppleAd, format_ble_addr,
    parse_apple_manufacturer_data,
};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct BleContinuityEvent {
    pub elapsed_ms: u64,
    pub ble_addr: String,
    pub addr_type: String,
    pub rssi_dbm: i16,
    pub ad_type: String,
    pub is_change: bool,
    pub has_handoff: bool,
    pub parsed: ParsedAppleAd,
}

#[derive(Debug, Clone, Copy)]
pub struct BleSniffOptions {
    pub duration: Duration,
    pub active_scan: bool,
    pub only_handoff: bool,
    pub emit_duplicates: bool,
}

#[cfg(windows)]
pub fn run_ble_sniff(
    opts: BleSniffOptions,
    tx: mpsc::Sender<BleContinuityEvent>,
) -> Result<(), String> {
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementType,
        BluetoothLEAdvertisementWatcher, BluetoothLEManufacturerData, BluetoothLEScanningMode,
    };
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::DataReader;

    let watcher = BluetoothLEAdvertisementWatcher::new()
        .map_err(|e| format!("create BLE watcher: {e}"))?;
    let mode = if opts.active_scan {
        BluetoothLEScanningMode::Active
    } else {
        BluetoothLEScanningMode::Passive
    };
    watcher
        .SetScanningMode(mode)
        .map_err(|e| format!("set scanning mode: {e}"))?;

    // Filter down to Apple Company ID (0x004C) in the OS stack when possible.
    if let Ok(filter) = watcher.AdvertisementFilter()
        && let Ok(ad) = filter.Advertisement()
        && let Ok(mdata) = ad.ManufacturerData()
        && let Ok(apple) = BluetoothLEManufacturerData::new()
    {
        let _ = apple.SetCompanyId(APPLE_COMPANY_ID);
        let _ = mdata.Append(&apple);
    }

    let start = Instant::now();
    let seen: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let seen_cb = Arc::clone(&seen);
    let tx_cb = tx.clone();

    let token = watcher
        .Received(&TypedEventHandler::<
            BluetoothLEAdvertisementWatcher,
            BluetoothLEAdvertisementReceivedEventArgs,
        >::new(move |_sender, args| {
            let Some(args) = args.as_ref() else {
                return Ok(());
            };
            let Ok(ad) = args.Advertisement() else {
                return Ok(());
            };
            let Ok(list) = ad.ManufacturerData() else {
                return Ok(());
            };
            let Ok(count) = list.Size() else {
                return Ok(());
            };

            let addr_u64 = args.BluetoothAddress().unwrap_or(0);
            let ble_addr = format_ble_addr(addr_u64);
            let addr_type = args
                .BluetoothAddressType()
                .map(|t| format!("{t:?}"))
                .unwrap_or_else(|_| "Unknown".into());
            let rssi_dbm = args.RawSignalStrengthInDBm().unwrap_or(0);
            let ad_type = args
                .AdvertisementType()
                .map(|t| match t {
                    BluetoothLEAdvertisementType::ConnectableUndirected => "ConnectableUndirected",
                    BluetoothLEAdvertisementType::ConnectableDirected => "ConnectableDirected",
                    BluetoothLEAdvertisementType::ScannableUndirected => "ScannableUndirected",
                    BluetoothLEAdvertisementType::NonConnectableUndirected => "NonConnectableUndirected",
                    BluetoothLEAdvertisementType::ScanResponse => "ScanResponse",
                    BluetoothLEAdvertisementType::Extended => "Extended",
                    _ => "Other",
                })
                .unwrap_or("Unknown")
                .to_string();

            for idx in 0..count {
                let Ok(item) = list.GetAt(idx) else {
                    continue;
                };
                if item.CompanyId().unwrap_or(0) != APPLE_COMPANY_ID {
                    continue;
                }
                let Ok(buf) = item.Data() else {
                    continue;
                };
                let Ok(len) = buf.Length() else {
                    continue;
                };
                if len == 0 {
                    continue;
                }
                let Ok(reader) = DataReader::FromBuffer(&buf) else {
                    continue;
                };
                let mut bytes = vec![0u8; len as usize];
                if reader.ReadBytes(&mut bytes).is_err() {
                    continue;
                }

                let parsed = parse_apple_manufacturer_data(&bytes);
                let has_handoff = parsed
                    .records
                    .iter()
                    .any(|r| r.kind == ContinuityType::Handoff);
                if opts.only_handoff && !has_handoff {
                    continue;
                }

                let is_change = {
                    let mut map = seen_cb.lock().unwrap_or_else(|e| e.into_inner());
                    let prev = map.insert(ble_addr.clone(), parsed.raw_hex.clone());
                    prev.as_deref() != Some(parsed.raw_hex.as_str())
                };
                if !is_change && !opts.emit_duplicates {
                    continue;
                }

                let _ = tx_cb.send(BleContinuityEvent {
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    ble_addr: ble_addr.clone(),
                    addr_type: addr_type.clone(),
                    rssi_dbm,
                    ad_type: ad_type.clone(),
                    is_change,
                    has_handoff,
                    parsed,
                });
            }
            Ok(())
        }))
        .map_err(|e| format!("register BLE Received handler: {e}"))?;

    watcher
        .Start()
        .map_err(|e| format!("start BLE watcher (is Bluetooth enabled?): {e}"))?;

    std::thread::sleep(opts.duration);

    let _ = watcher.Stop();
    let _ = watcher.RemoveReceived(token);
    Ok(())
}

#[cfg(not(windows))]
pub fn run_ble_sniff(
    _opts: BleSniffOptions,
    _tx: mpsc::Sender<BleContinuityEvent>,
) -> Result<(), String> {
    Err("Windows WinRT BLE sniffing is only supported on Windows".into())
}
