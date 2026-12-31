//! Sealing and opening packets with the keys agreed in a handshake.

use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Rekey after this many packets, long before the counter runs out.
const REKEY_AFTER_PACKETS: u32 = 1 << 31;

/// Accepts every counter value once, tolerating reordering of up to 64 packets.
#[derive(Default)]
struct ReplayWindow {
    /// Highest counter seen; counters start at 1.
    highest: u32,
    /// Bit `n` is set if `highest - n` was seen.
    seen: u64,
}

impl ReplayWindow {
    fn is_fresh(&self, counter: u32) -> bool {
        if counter > self.highest {
            return true;
        }
        let age = self.highest - counter;
        counter != 0 && age < 64 && self.seen & (1 << age) == 0
    }

    fn mark(&mut self, counter: u32) {
        if counter > self.highest {
            let shift = counter - self.highest;
            self.seen = self.seen.checked_shl(shift).unwrap_or(0) | 1;
            self.highest = counter;
        } else {
            self.seen |= 1 << (self.highest - counter);
        }
    }
}

/// Keys shared with one authenticated peer.
pub(super) struct Session {
    /// Chosen by the initiator of the handshake.
    pub id: u32,
    pub established_at: u64,
    /// Unix time at which the peer's certificate expires.
    pub not_after: u64,
    /// Serial number of the peer's certificate.
    pub serial: Vec<u8>,
    send: ChaCha20Poly1305,
    receive: ChaCha20Poly1305,
    counter: u32,
    window: ReplayWindow,
}

fn nonce(counter: u32) -> Nonce {
    let mut nonce = [0; 12];
    nonce[8..].copy_from_slice(&counter.to_le_bytes());
    nonce.into()
}

impl Session {
    pub fn new(
        id: u32,
        shared_secret: &[u8],
        transcript: &[u8; 32],
        is_initiator: bool,
        established_at: u64,
        not_after: u64,
        serial: Vec<u8>,
    ) -> Self {
        let kdf = Hkdf::<Sha256>::new(Some(transcript), shared_secret);
        let cipher = |label: &[u8]| {
            let mut key = Zeroizing::new([0u8; 32]);
            kdf.expand(label, &mut *key)
                .expect("32 bytes is a valid HKDF output length");
            ChaCha20Poly1305::new(&(*key).into())
        };
        // Separate keys per direction, so nonces never repeat under one key
        let initiator = cipher(b"r3l1nk initiator to responder");
        let responder = cipher(b"r3l1nk responder to initiator");
        let (send, receive) = if is_initiator {
            (initiator, responder)
        } else {
            (responder, initiator)
        };
        Self {
            id,
            established_at,
            not_after,
            serial,
            send,
            receive,
            counter: 0,
            window: ReplayWindow::default(),
        }
    }

    /// Encrypt a packet. Returns its counter and ciphertext, or `None` if the keys are used up.
    pub fn seal(&mut self, aad: &[u8], msg: &[u8]) -> Option<(u32, Vec<u8>)> {
        self.counter = self.counter.checked_add(1)?;
        let sealed = self
            .send
            .encrypt(&nonce(self.counter), Payload { msg, aad })
            .ok()?;
        Some((self.counter, sealed))
    }

    /// Decrypt a packet, unless it is forged or was received before.
    pub fn open(&mut self, aad: &[u8], counter: u32, msg: &[u8]) -> Option<Vec<u8>> {
        if !self.window.is_fresh(counter) {
            return None;
        }
        let opened = self
            .receive
            .decrypt(&nonce(counter), Payload { msg, aad })
            .ok()?;
        self.window.mark(counter);
        Some(opened)
    }

    pub fn needs_rekey(&self) -> bool {
        self.counter >= REKEY_AFTER_PACKETS || self.window.highest >= REKEY_AFTER_PACKETS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Session, Session) {
        let new = |initiator| Session::new(1, &[7; 32], &[9; 32], initiator, 0, 0, Vec::new());
        (new(true), new(false))
    }

    #[test]
    fn replay_window_accepts_each_counter_once() {
        let mut window = ReplayWindow::default();
        assert!(!window.is_fresh(0));
        for counter in [1, 3, 2, 70, 7, 69, 200, 137, u32::MAX] {
            assert!(window.is_fresh(counter), "{counter}");
            window.mark(counter);
            assert!(!window.is_fresh(counter), "{counter} again");
        }
        assert!(!window.is_fresh(u32::MAX - 64), "too old to tell");
        assert!(window.is_fresh(u32::MAX - 63));
    }

    #[test]
    fn both_directions_work_with_different_keys() {
        let (mut a, mut b) = pair();
        let (n, from_a) = a.seal(b"aad", b"hello").unwrap();
        let (m, from_b) = b.seal(b"aad", b"hello").unwrap();
        assert_eq!(n, m);
        assert_ne!(from_a, from_b);
        assert!(a.open(b"aad", n, &from_a).is_none(), "reflected");
        assert_eq!(b.open(b"aad", n, &from_a).unwrap(), b"hello");
        assert_eq!(a.open(b"aad", m, &from_b).unwrap(), b"hello");
    }

    #[test]
    fn altered_packets_are_rejected_and_do_not_use_up_the_counter() {
        let (mut a, mut b) = pair();
        let (n, sealed) = a.seal(b"aad", b"hello").unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(b.open(b"aad", n, &bad).is_none());
        }
        assert!(b.open(b"other", n, &sealed).is_none());
        assert!(b.open(b"aad", n + 1, &sealed).is_none());
        assert_eq!(b.open(b"aad", n, &sealed).unwrap(), b"hello");
        assert!(b.open(b"aad", n, &sealed).is_none(), "replayed");
    }

    #[test]
    fn exhausted_counter_stops_sending() {
        let (mut a, _) = pair();
        a.counter = u32::MAX - 1;
        assert!(a.needs_rekey());
        assert!(a.seal(b"", b"").is_some());
        assert!(a.seal(b"", b"").is_none());
    }
}
