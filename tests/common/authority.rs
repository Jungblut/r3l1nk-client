//! Issues certificates while a test runs, for fleets of any size.
//!
//! `tests/fixtures` has certificates by OpenSSL, which show that we understand those of others.
#![allow(dead_code)]

use ml_dsa::{MlDsa44, Seed, SigningKey, VerifyingKey};
use r3l1nk_client::prelude::*;

/// ML-DSA-44, without parameters.
const ALGORITHM: [u8; 13] = [0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17];
const BASIC_CONSTRAINTS: u8 = 19;
const KEY_USAGE: u8 = 15;
const SUBJECT_ALT_NAME: u8 = 17;

/// Encode a value with its type and length.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let len = content.len();
    let mut out = match len {
        0..=127 => vec![tag, len as u8],
        128..=255 => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    out.extend(content);
    out
}

fn extension(id: u8, value: &[u8]) -> Vec<u8> {
    let critical = [1, 1, 0xFF];
    der(
        0x30,
        &[&[6, 3, 0x55, 0x1D, id], &critical, &der(4, &[value])],
    )
}

fn name(text: &str) -> Vec<u8> {
    let common_name = der(0x30, &[&[6, 3, 0x55, 4, 3], &der(12, &[text.as_bytes()])]);
    der(0x30, &[&der(0x31, &[&common_name])])
}

/// A certificate authority.
pub struct Authority {
    name: String,
    key: SigningKey<MlDsa44>,
    certificate: Vec<u8>,
}

impl Authority {
    pub fn new(common_name: &str) -> Self {
        let (key, _) = new_key();
        let extensions = [
            extension(BASIC_CONSTRAINTS, &der(0x30, &[&[1, 1, 0xFF]])),
            extension(KEY_USAGE, &[3, 2, 2, 4]), // keyCertSign
        ];
        let certificate = issue(
            &key,
            common_name,
            common_name,
            &key,
            1,
            &extensions.concat(),
        );
        Self {
            name: common_name.into(),
            key,
            certificate,
        }
    }

    pub fn anchor(&self) -> TrustAnchor {
        TrustAnchor::from_der(&self.certificate).unwrap()
    }

    /// Create a key and a certificate for a robot. Also use this to renew one.
    pub fn robot(&self, address: PeerAddress, serial: u32) -> NodeIdentity {
        let (key, private) = new_key();
        let hex: String = address
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let uri = der(0x86, &[b"r3l1nk:", hex.as_bytes()]);
        let extensions = [
            extension(KEY_USAGE, &[3, 2, 7, 0x80]), // digitalSignature
            extension(SUBJECT_ALT_NAME, &der(0x30, &[&uri])),
        ];
        let certificate = issue(
            &self.key,
            &self.name,
            &hex,
            &key,
            serial,
            &extensions.concat(),
        );
        NodeIdentity::from_der(&certificate, &private).unwrap()
    }

    /// Security of a robot that trusts only this authority.
    pub fn security(&self, address: PeerAddress, serial: u32) -> SecurityConfig {
        let identity = self.robot(address, serial);
        SecurityConfig::new(identity, self.anchor(), super::random, || Some(super::NOW))
    }
}

/// A new key, also as PKCS#8.
fn new_key() -> (SigningKey<MlDsa44>, Vec<u8>) {
    let mut seed = [0; 32];
    super::random(&mut seed);
    let private = der(
        0x30,
        &[&[2, 1, 0], &ALGORITHM, &der(4, &[&der(0x80, &[&seed])])],
    );
    (SigningKey::from_seed(&Seed::from(seed)), private)
}

fn issue(
    issuer_key: &SigningKey<MlDsa44>,
    issuer: &str,
    subject: &str,
    key: &SigningKey<MlDsa44>,
    serial: u32,
    extensions: &[u8],
) -> Vec<u8> {
    let public: &VerifyingKey<MlDsa44> = key.as_ref();
    let public = der(3, &[&[0], &public.encode()]);
    let time = |text: &[u8]| der(0x18, &[text]);
    let serial = [&[0][..], &serial.to_be_bytes()].concat();
    let serial = &serial[serial
        .windows(2)
        .take_while(|w| w[0] == 0 && w[1] < 128)
        .count()..];
    let signed = der(
        0x30,
        &[
            &der(0xA0, &[&[2, 1, 2]]), // Version 3
            &der(2, &[serial]),
            &ALGORITHM,
            &name(issuer),
            &der(
                0x30,
                &[&time(b"20260101000000Z"), &time(b"21000101000000Z")],
            ),
            &name(subject),
            &der(0x30, &[&ALGORITHM, &public]),
            &der(0xA3, &[&der(0x30, &[extensions])]),
        ],
    );
    let signature = issuer_key
        .expanded_key()
        .sign_deterministic(&signed, &[])
        .unwrap();
    der(
        0x30,
        &[&signed, &ALGORITHM, &der(3, &[&[0], &signature.encode()])],
    )
}
