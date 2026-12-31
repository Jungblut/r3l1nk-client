//! Handshake messages, their signatures, and their reliable transfer in small packets.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ml_dsa::{MlDsa44, Signature, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{NodeIdentity, Random};
use crate::message::{EnvelopeContent, MAX_FRAGMENT_DATA};
use crate::transport::PeerAddress;

/// Fragments of one handshake message are tracked in a `u64`.
pub(super) const MAX_FRAGMENTS: usize = 64;
/// Upper bound for a handshake message: ciphertext, certificate and signature.
pub(super) const MAX_MESSAGE_LEN: usize = 8192;
/// Fragments sent ahead of acknowledgments.
const WINDOW: usize = 8;
/// Send a fragment again if it isn't acknowledged after this time (in milliseconds).
const RETRANSMIT_MS: u64 = 200;

const RESPONDER_CONTEXT: &[u8] = b"r3l1nk handshake v1 responder";
const INITIATOR_CONTEXT: &[u8] = b"r3l1nk handshake v1 initiator";

pub(super) type Transcript = [u8; 32];
pub(super) type SharedSecret = Zeroizing<[u8; 32]>;

/// Extend a transcript hash. Parts are length-prefixed, so they can't be shifted around.
fn extend(transcript: &Transcript, parts: &[&[u8]]) -> Transcript {
    let mut hash = Sha256::new();
    hash.update(transcript);
    for part in parts {
        hash.update((part.len() as u32).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Transcript after the first message. Includes both addresses and the handshake ID.
fn start_transcript(
    initiator: &PeerAddress,
    responder: &PeerAddress,
    id: u32,
    message1: &[u8],
) -> Transcript {
    let label = Sha256::digest(b"r3l1nk handshake v1 ML-KEM-768 ML-DSA-44 ChaCha20-Poly1305");
    extend(
        &label.into(),
        &[
            initiator.as_bytes(),
            responder.as_bytes(),
            &id.to_le_bytes(),
            message1,
        ],
    )
}

fn sign(
    identity: &NodeIdentity,
    transcript: &Transcript,
    context: &[u8],
    random: &mut Random,
) -> Option<Vec<u8>> {
    let signature = identity
        .signing_key()
        .expanded_key()
        .sign_randomized(transcript, context, random)
        .ok()?;
    Some(signature.encode().to_vec())
}

fn verify(
    key: &VerifyingKey<MlDsa44>,
    transcript: &Transcript,
    context: &[u8],
    signature: &[u8],
) -> bool {
    Signature::try_from(signature)
        .is_ok_and(|signature| key.verify_with_context(transcript, context, &signature))
}

/// Second message, from the responder. The first is just an ML-KEM key.
#[derive(Serialize, Deserialize)]
struct Message2<'a> {
    ciphertext: &'a [u8],
    certificate: &'a [u8],
    signature: &'a [u8],
}

/// Third message, from the initiator.
#[derive(Serialize, Deserialize)]
struct Message3<'a> {
    certificate: &'a [u8],
    signature: &'a [u8],
}

/// The initiator's state while waiting for the second message.
pub(super) struct Initiator {
    key: Box<DecapsulationKey768>,
    transcript: Transcript,
}

impl Initiator {
    /// Returns the state and the first message.
    pub fn start(
        local: &PeerAddress,
        peer: &PeerAddress,
        id: u32,
        random: &Random,
    ) -> (Self, Vec<u8>) {
        let mut seed = Zeroizing::new([0u8; 64]);
        (random.0)(&mut *seed);
        let key = Box::new(DecapsulationKey768::from_seed((*seed).into()));
        let message1 = key.encapsulation_key().to_bytes().to_vec();
        let transcript = start_transcript(local, peer, id, &message1);
        (Self { key, transcript }, message1)
    }

    /// Check the responder's message. `verify_certificate` returns the key to trust.
    ///
    /// On success, returns the third message, the shared secret and the final transcript.
    pub fn finish<E>(
        &self,
        message2: &[u8],
        identity: &NodeIdentity,
        random: &mut Random,
        verify_certificate: impl FnOnce(&[u8]) -> Result<VerifyingKey<MlDsa44>, E>,
    ) -> Result<(Vec<u8>, SharedSecret, Transcript), Failure<E>> {
        let msg: Message2 = postcard::from_bytes(message2).map_err(|_| Failure::Malformed)?;
        let key = verify_certificate(msg.certificate).map_err(Failure::Certificate)?;
        let signed = extend(&self.transcript, &[msg.ciphertext, msg.certificate]);
        if !verify(&key, &signed, RESPONDER_CONTEXT, msg.signature) {
            return Err(Failure::Signature);
        }
        let secret = self
            .key
            .decapsulate_slice(msg.ciphertext)
            .map_err(|_| Failure::Malformed)?;

        let answered = extend(&signed, &[msg.signature]);
        let to_sign = extend(&answered, &[&identity.certificate]);
        let signature =
            sign(identity, &to_sign, INITIATOR_CONTEXT, random).ok_or(Failure::Signature)?;
        let message3 = postcard::to_allocvec(&Message3 {
            certificate: &identity.certificate,
            signature: &signature,
        })
        .map_err(|_| Failure::Malformed)?;
        let transcript = extend(&to_sign, &[&signature]);
        Ok((message3, Zeroizing::new(secret.into()), transcript))
    }
}

/// The responder's state while waiting for the third message.
pub(super) struct Responder {
    secret: SharedSecret,
    transcript: Transcript,
}

impl Responder {
    /// Answer the first message. Returns the state and the second message.
    pub fn start(
        local: &PeerAddress,
        peer: &PeerAddress,
        id: u32,
        message1: &[u8],
        identity: &NodeIdentity,
        random: &mut Random,
    ) -> Option<(Self, Vec<u8>)> {
        let key = EncapsulationKey768::new_from_slice(message1).ok()?;
        let (ciphertext, secret) = key.encapsulate_with_rng(random);
        let transcript = start_transcript(peer, local, id, message1);
        let signed = extend(&transcript, &[&ciphertext, &identity.certificate]);
        let signature = sign(identity, &signed, RESPONDER_CONTEXT, random)?;
        let message2 = postcard::to_allocvec(&Message2 {
            ciphertext: &ciphertext,
            certificate: &identity.certificate,
            signature: &signature,
        })
        .ok()?;
        let state = Self {
            secret: Zeroizing::new(secret.into()),
            transcript: extend(&signed, &[&signature]),
        };
        Some((state, message2))
    }

    /// Check the initiator's message. Returns the shared secret and the final transcript.
    pub fn finish<E>(
        &self,
        message3: &[u8],
        verify_certificate: impl FnOnce(&[u8]) -> Result<VerifyingKey<MlDsa44>, E>,
    ) -> Result<(SharedSecret, Transcript), Failure<E>> {
        let msg: Message3 = postcard::from_bytes(message3).map_err(|_| Failure::Malformed)?;
        let key = verify_certificate(msg.certificate).map_err(Failure::Certificate)?;
        let signed = extend(&self.transcript, &[msg.certificate]);
        if !verify(&key, &signed, INITIATOR_CONTEXT, msg.signature) {
            return Err(Failure::Signature);
        }
        Ok((self.secret.clone(), extend(&signed, &[msg.signature])))
    }
}

/// Why a handshake message was rejected.
#[derive(Debug)]
pub(super) enum Failure<E> {
    Malformed,
    Certificate(E),
    Signature,
}

/// A handshake message being sent.
pub(super) struct Outgoing {
    handshake: u32,
    message: u8,
    data: Vec<u8>,
    chunk: usize,
    acknowledged: u64,
    sent_at: Vec<Option<u64>>,
}

impl Outgoing {
    pub fn new(handshake: u32, message: u8, data: Vec<u8>, chunk: usize) -> Self {
        let total = data.len().div_ceil(chunk);
        debug_assert!(total <= MAX_FRAGMENTS);
        Self {
            handshake,
            message,
            chunk,
            acknowledged: 0,
            sent_at: alloc::vec![None; total],
            data,
        }
    }

    pub fn acknowledge(&mut self, message: u8, received: u64) {
        if message == self.message {
            self.acknowledged |= received;
        }
    }

    /// Fragments that should be sent now.
    pub fn poll(&mut self, now: u64) -> Vec<EnvelopeContent> {
        let total = self.sent_at.len();
        let is_waiting =
            |at: Option<u64>| at.is_some_and(|at| now.saturating_sub(at) < RETRANSMIT_MS);
        let missing: Vec<usize> = (0..total)
            .filter(|i| self.acknowledged & (1 << i) == 0)
            .collect();
        let in_flight = missing
            .iter()
            .filter(|&&i| is_waiting(self.sent_at[i]))
            .count();

        let mut packets = Vec::new();
        for i in missing {
            if in_flight + packets.len() >= WINDOW {
                break;
            }
            if is_waiting(self.sent_at[i]) {
                continue;
            }
            let end = self.data.len().min((i + 1) * self.chunk);
            if let Ok(data) = heapless::Vec::from_slice(&self.data[i * self.chunk..end]) {
                self.sent_at[i] = Some(now);
                packets.push(EnvelopeContent::Handshake {
                    handshake: self.handshake,
                    message: self.message,
                    index: i as u8,
                    total: total as u8,
                    data,
                });
            }
        }
        packets
    }
}

/// A handshake message being received.
pub(super) struct Incoming {
    parts: Vec<Option<heapless::Vec<u8, MAX_FRAGMENT_DATA>>>,
}

impl Incoming {
    pub fn new(total: u8) -> Option<Self> {
        (1..=MAX_FRAGMENTS)
            .contains(&(total as usize))
            .then(|| Self {
                parts: alloc::vec![None; total as usize],
            })
    }

    /// Store a fragment. Returns false if it doesn't fit the message.
    pub fn add(&mut self, index: u8, total: u8, data: &[u8]) -> bool {
        if total as usize != self.parts.len() {
            return false;
        }
        let Some(part) = self.parts.get_mut(index as usize) else {
            return false;
        };
        if part.is_none() {
            *part = heapless::Vec::from_slice(data).ok();
        }
        true
    }

    /// Bitmap of received fragments.
    pub fn received(&self) -> u64 {
        let parts = self.parts.iter().enumerate();
        parts.fold(0, |bits, (i, part)| bits | (part.is_some() as u64) << i)
    }

    /// The whole message, if it has been received completely.
    pub fn complete(&self) -> Option<Vec<u8>> {
        let parts: Option<Vec<&[u8]>> = self.parts.iter().map(|p| p.as_deref()).collect();
        let message = parts?.concat();
        (message.len() <= MAX_MESSAGE_LEN).then_some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CertificateError;
    use crate::security::{TrustAnchor, verify_certificate};

    macro_rules! fixture {
        ($name:expr) => {
            include_bytes!(concat!("../../tests/fixtures/", $name, ".der"))
        };
    }

    fn random() -> Random {
        Random(|buf| getrandom::fill(buf).unwrap())
    }

    fn addr(n: u8) -> PeerAddress {
        PeerAddress::new(&[n; 6]).unwrap()
    }

    fn robot(n: u8) -> NodeIdentity {
        match n {
            1 => NodeIdentity::from_der(fixture!("robot1.crt"), fixture!("robot1.key")),
            _ => NodeIdentity::from_der(fixture!("robot2.crt"), fixture!("robot2.key")),
        }
        .unwrap()
    }

    /// The genuine certificate of a robot, but somebody else's key.
    fn impostor(n: u8) -> NodeIdentity {
        let mut identity = robot(n);
        identity.use_key_of(&robot(3 - n));
        identity
    }

    fn check(n: u8) -> impl Fn(&[u8]) -> Result<VerifyingKey<MlDsa44>, CertificateError> {
        let ca = TrustAnchor::from_der(fixture!("ca.crt")).unwrap();
        move |der| {
            verify_certificate(der, core::slice::from_ref(&ca), &[], addr(n), 1_893_456_000)
                .map(|c| c.key)
        }
    }

    type Outcome = Result<(), Failure<CertificateError>>;

    /// Run a handshake between robots 1 and 2, altering messages on the way.
    fn run(
        initiator: NodeIdentity,
        responder: NodeIdentity,
        responder_id: u32,
        mut alter: impl FnMut(u8, &mut Vec<u8>),
    ) -> Outcome {
        let (state1, mut message) = Initiator::start(&addr(1), &addr(2), 7, &random());
        alter(1, &mut message);
        let (state2, mut message) = Responder::start(
            &addr(2),
            &addr(1),
            responder_id,
            &message,
            &responder,
            &mut random(),
        )
        .ok_or(Failure::Malformed)?;
        alter(2, &mut message);
        let (mut message, secret1, transcript1) =
            state1.finish(&message, &initiator, &mut random(), check(2))?;
        alter(3, &mut message);
        let (secret2, transcript2) = state2.finish(&message, check(1))?;
        assert_eq!((secret1, transcript1), (secret2, transcript2));
        Ok(())
    }

    #[test]
    fn genuine_robots_agree_on_keys() {
        run(robot(1), robot(2), 7, |_, _| {}).unwrap();
    }

    #[test]
    fn certificate_without_its_key_is_rejected() {
        let result = run(robot(1), impostor(2), 7, |_, _| {});
        assert!(matches!(result, Err(Failure::Signature)), "{result:?}");
        let result = run(impostor(1), robot(2), 7, |_, _| {});
        assert!(matches!(result, Err(Failure::Signature)), "{result:?}");
    }

    #[test]
    fn signatures_cover_the_handshake_id() {
        let result = run(robot(1), robot(2), 8, |_, _| {});
        assert!(matches!(result, Err(Failure::Signature)), "{result:?}");
    }

    #[test]
    fn altered_messages_are_rejected() {
        for message in 1..=3 {
            for position in 0..24 {
                let result = run(robot(1), robot(2), 7, |n, data| {
                    if n == message {
                        let i = position * (data.len() - 1) / 23;
                        data[i] ^= 1;
                    }
                });
                assert!(result.is_err(), "message {message}, position {position}/23");
            }
        }
    }
}
