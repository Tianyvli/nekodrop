// SPDX-License-Identifier: GPL-2.0-only
//! Minimal byte-exact Protobuf wire codec for CloudKit CKCode (Cuttlefish) & CKKS messages.

use std::collections::BTreeMap;

const WT_VARINT: u64 = 0;
const WT_I64: u64 = 1;
const WT_LEN: u64 = 2;
const WT_I32: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoValue {
    Varint(u64),
    I64(u64),
    Bytes(Vec<u8>),
    I32(u32),
}

pub fn encode_varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

pub fn decode_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), String> {
    let mut shift = 0u32;
    let mut val = 0u64;
    loop {
        if pos >= buf.len() {
            return Err("truncated varint".into());
        }
        let b = buf[pos];
        pos += 1;
        if shift >= 64 {
            return Err("varint overflow".into());
        }
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
    }
}

#[derive(Default)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    pub fn new() -> Self {
        Self::default()
    }

    fn tag(&mut self, field: u32, wire: u64) {
        self.buf.extend_from_slice(&encode_varint(((field as u64) << 3) | wire));
    }

    pub fn uint64(mut self, field: u32, value: u64) -> Self {
        self.tag(field, WT_VARINT);
        self.buf.extend_from_slice(&encode_varint(value));
        self
    }

    pub fn bool(self, field: u32, value: bool) -> Self {
        self.uint64(field, u64::from(value))
    }

    pub fn bytes(mut self, field: u32, data: &[u8]) -> Self {
        self.tag(field, WT_LEN);
        self.buf.extend_from_slice(&encode_varint(data.len() as u64));
        self.buf.extend_from_slice(data);
        self
    }

    pub fn opt_bytes(self, field: u32, data: Option<&[u8]>) -> Self {
        match data {
            Some(d) => self.bytes(field, d),
            None => self,
        }
    }

    pub fn string(self, field: u32, s: &str) -> Self {
        self.bytes(field, s.as_bytes())
    }

    #[allow(dead_code)]
    pub fn opt_string(self, field: u32, s: Option<&str>) -> Self {
        match s {
            Some(v) => self.string(field, v),
            None => self,
        }
    }

    pub fn message(self, field: u32, msg: &[u8]) -> Self {
        self.bytes(field, msg)
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub type FieldMap = BTreeMap<u32, Vec<ProtoValue>>;

pub fn decode_fields(data: &[u8]) -> Result<FieldMap, String> {
    let mut pos = 0usize;
    let mut out: FieldMap = BTreeMap::new();
    while pos < data.len() {
        let (tag, next) = decode_varint(data, pos)?;
        pos = next;
        let field = (tag >> 3) as u32;
        let wire = tag & 7;
        let val = match wire {
            WT_VARINT => {
                let (v, p) = decode_varint(data, pos)?;
                pos = p;
                ProtoValue::Varint(v)
            }
            WT_LEN => {
                let (ln, p) = decode_varint(data, pos)?;
                let ln = ln as usize;
                if p + ln > data.len() {
                    return Err(format!("truncated len field {field}"));
                }
                let slice = data[p..p + ln].to_vec();
                pos = p + ln;
                ProtoValue::Bytes(slice)
            }
            WT_I64 => {
                if pos + 8 > data.len() {
                    return Err(format!("truncated i64 field {field}"));
                }
                let v = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                ProtoValue::I64(v)
            }
            WT_I32 => {
                if pos + 4 > data.len() {
                    return Err(format!("truncated i32 field {field}"));
                }
                let v = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
                ProtoValue::I32(v)
            }
            other => return Err(format!("unsupported wire type {other} on field {field}")),
        };
        out.entry(field).or_default().push(val);
    }
    Ok(out)
}

pub fn first_u64(map: &FieldMap, field: u32) -> Option<u64> {
    match map.get(&field)?.first()? {
        ProtoValue::Varint(v) | ProtoValue::I64(v) => Some(*v),
        ProtoValue::I32(v) => Some(*v as u64),
        ProtoValue::Bytes(_) => None,
    }
}

pub fn first_bytes(map: &FieldMap, field: u32) -> Option<&[u8]> {
    match map.get(&field)?.first()? {
        ProtoValue::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

pub fn first_str(map: &FieldMap, field: u32) -> Option<String> {
    let b = first_bytes(map, field)?;
    Some(String::from_utf8_lossy(b).into_owned())
}

pub fn all_bytes(map: &FieldMap, field: u32) -> Vec<&[u8]> {
    map.get(&field)
        .map(|list| {
            list.iter()
                .filter_map(|v| match v {
                    ProtoValue::Bytes(b) => Some(b.as_slice()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Length-delimited CloudKit framing: `uleb128(len) || payload`.
pub fn delimit(msg: &[u8]) -> Vec<u8> {
    let mut out = encode_varint(msg.len() as u64);
    out.extend_from_slice(msg);
    out
}

pub fn undelimit(buf: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let (ln, p) = decode_varint(buf, pos)?;
        let ln = ln as usize;
        if p + ln > buf.len() {
            return Err("truncated delimited protobuf message".into());
        }
        out.push(buf[p..p + ln].to_vec());
        pos = p + ln;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_proto_and_delimiting() {
        let raw = ProtoWriter::new()
            .string(1, "Cuttlefish")
            .uint64(2, 1101)
            .bytes(3, &[0xDE, 0xAD, 0xBE, 0xEF])
            .finish();
        let framed = delimit(&raw);
        let msgs = undelimit(&framed).unwrap();
        assert_eq!(msgs.len(), 1);
        let f = decode_fields(&msgs[0]).unwrap();
        assert_eq!(first_str(&f, 1).as_deref(), Some("Cuttlefish"));
        assert_eq!(first_u64(&f, 2), Some(1101));
        assert_eq!(first_bytes(&f, 3), Some([0xDE, 0xAD, 0xBE, 0xEF].as_slice()));
    }
}
