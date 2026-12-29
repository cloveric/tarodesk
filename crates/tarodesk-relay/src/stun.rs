#![allow(dead_code)]
//! STUN/TURN binary wire codec extracted directly from `cloveric/tarobird-relay`.

use ring::hmac;
use std::net::SocketAddrV4;
use subtle::ConstantTimeEq;

const COOKIE: u32 = 0x2112a442;
pub const BINDING: u16 = 1;
pub const ALLOCATE: u16 = 3;
pub const REFRESH: u16 = 4;
pub const PERMISSION: u16 = 8;
pub const CHANNEL_BIND: u16 = 9;
pub const SEND: u16 = 0x16;
pub const DATA_INDICATION: u16 = 0x17;
pub const USERNAME: u16 = 6;
const INTEGRITY: u16 = 8;
pub const ERROR: u16 = 9;
pub const CHANNEL: u16 = 0x0c;
pub const LIFETIME: u16 = 0x0d;
pub const PEER: u16 = 0x12;
pub const DATA: u16 = 0x13;
pub const REALM: u16 = 0x14;
pub const NONCE: u16 = 0x15;
pub const RELAYED: u16 = 0x16;
pub const TRANSPORT: u16 = 0x19;
pub const MAPPED: u16 = 0x20;

pub fn number(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

pub fn address(addr: SocketAddrV4) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[1] = 1;
    bytes[2..4].copy_from_slice(&(addr.port() ^ (COOKIE >> 16) as u16).to_be_bytes());
    bytes[4..].copy_from_slice(&(u32::from(*addr.ip()) ^ COOKIE).to_be_bytes());
    bytes
}

pub struct Request<'a> {
    pub kind: u16,
    pub tx: [u8; 12],
    attrs: Vec<(u16, &'a [u8])>,
    signed: Option<(&'a [u8], &'a [u8])>,
}

impl<'a> Request<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 20
            || data[0] & 0xc0 != 0
            || data[4..8] != COOKIE.to_be_bytes()
            || number(&data[2..]) as usize != data.len() - 20
            || !data.len().is_multiple_of(4)
        {
            return None;
        }
        let mut req = Self {
            kind: number(data),
            tx: data[8..20].try_into().ok()?,
            attrs: Vec::new(),
            signed: None,
        };
        let mut at = 20;
        while at < data.len() {
            let tag = number(&data[at..]);
            let size = number(&data[at + 2..]) as usize;
            let value = data.get(at + 4..at + 4 + size)?;
            if req.signed.is_none() {
                if req.attrs.len() >= 48 || req.get(tag).is_some() {
                    return None;
                }
                if tag == INTEGRITY {
                    if size != 20 {
                        return None;
                    }
                    req.signed = Some((&data[..at], value));
                } else {
                    req.attrs.push((tag, value));
                }
            }
            at += 4 + size.next_multiple_of(4);
        }
        Some(req)
    }

    pub fn get(&self, tag: u16) -> Option<&'a [u8]> {
        self.attrs.iter().find(|a| a.0 == tag).map(|a| a.1)
    }

    pub fn authenticated(&self, key: &hmac::Key) -> bool {
        let Some((body, signature)) = self.signed else {
            return false;
        };
        let mut ctx = hmac::Context::with_key(key);
        ctx.update(&body[..2]);
        ctx.update(&((body.len() + 4) as u16).to_be_bytes());
        ctx.update(&body[4..]);
        bool::from(ctx.sign().as_ref().ct_eq(signature))
    }

    pub fn reply(&self, attrs: &[(u16, &[u8])], key: Option<&hmac::Key>) -> Vec<u8> {
        encode(self.kind | 0x100, self.tx, attrs, key)
    }
}

pub fn encode(kind: u16, tx: [u8; 12], attrs: &[(u16, &[u8])], key: Option<&hmac::Key>) -> Vec<u8> {
    let n = attrs
        .iter()
        .map(|a| 4 + a.1.len().next_multiple_of(4))
        .sum::<usize>()
        + if key.is_some() { 24 } else { 0 };
    let mut out = Vec::with_capacity(20 + n);
    out.extend(kind.to_be_bytes());
    out.extend((n as u16).to_be_bytes());
    out.extend(COOKIE.to_be_bytes());
    out.extend(tx);
    for &(tag, bytes) in attrs {
        out.extend(tag.to_be_bytes());
        out.extend((bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    if let Some(key) = key {
        let tag = hmac::sign(key, &out);
        out.extend(INTEGRITY.to_be_bytes());
        out.extend(20u16.to_be_bytes());
        out.extend_from_slice(tag.as_ref());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_integrity_roundtrip() {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"tarodesk");
        let bytes = encode(ALLOCATE, [5; 12], &[(USERNAME, b"peer1")], Some(&key));
        let req = Request::parse(&bytes).unwrap();
        assert!(req.authenticated(&key));
        assert_eq!(req.get(USERNAME), Some(&b"peer1"[..]));
    }
}
