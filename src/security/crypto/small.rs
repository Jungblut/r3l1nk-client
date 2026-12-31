//! For the `low-memory` feature: mldsa-native and mlkem-native, written in C.

use alloc::boxed::Box;
use alloc::vec::Vec;

use mldsa_native::mldsa44 as dsa;
use mlkem_native::mlkem768 as kem;
use zeroize::Zeroizing;

use super::super::Random;
use super::{PublicKey, SharedSecret, SigningSeed};

fn key_pair(seed: &SigningSeed) -> Option<(Box<dsa::PublicKey>, Box<dsa::SecretKey>)> {
    let mut public = Box::new(dsa::PublicKey::uninit());
    let mut secret = Box::new(dsa::SecretKey::uninit());
    dsa::keypair_derand(seed, &mut public, &mut secret).ok()?;
    Some((public, secret))
}

pub(in super::super) fn public_key(seed: &SigningSeed) -> Option<Box<PublicKey>> {
    let mut bytes = Box::new([0; 1312]);
    key_pair(seed)?.0.export(&mut bytes).ok()?;
    Some(bytes)
}

pub(in super::super) fn sign(
    seed: &SigningSeed,
    message: &[u8],
    context: &[u8],
    random: &mut Random,
) -> Option<Vec<u8>> {
    let secret = key_pair(seed)?.1;
    let mut nonce = Zeroizing::new([0; dsa::RND_BYTES]);
    (random.0)(&mut *nonce);
    let mut signature = Box::new(dsa::Signature::uninit());
    dsa::sign_derand(&secret, message, context, &nonce, &mut signature).ok()?;
    Some(signature.as_bytes().to_vec())
}

pub(in super::super) fn verify(
    key: &PublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let mut public = Box::new(dsa::PublicKey::uninit());
    let Ok(signature) = dsa::Signature::try_from(signature) else {
        return false;
    };
    public.import(key).is_ok() && dsa::verify(&public, message, context, &signature).is_ok()
}

pub(in super::super) struct DecapsulationKey(Box<kem::SecretKey>);

impl DecapsulationKey {
    /// Returns the key and the encoded public key.
    pub fn generate(random: &mut Random) -> Option<(Self, Vec<u8>)> {
        let mut seed = Zeroizing::new([0; kem::KEYPAIR_COINS_BYTES]);
        (random.0)(&mut *seed);
        let mut public = Box::new(kem::PublicKey::uninit());
        let mut secret = Box::new(kem::SecretKey::uninit());
        kem::keypair_derand(&seed, &mut public, &mut secret).ok()?;
        let mut bytes = Box::new([0; kem::PUBLIC_KEY_BYTES]);
        public.export(&mut bytes);
        Some((Self(secret), bytes.to_vec()))
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<SharedSecret> {
        let ciphertext = kem::Ciphertext::try_from(ciphertext).ok()?;
        let mut secret = kem::SharedSecret::uninit();
        kem::decapsulate(&self.0, &ciphertext, &mut secret).ok()?;
        Some(Zeroizing::new(*secret.as_bytes()))
    }
}

/// Returns the ciphertext and the shared secret, or `None` if the key is invalid.
pub(in super::super) fn encapsulate(
    public: &[u8],
    random: &mut Random,
) -> Option<(Vec<u8>, SharedSecret)> {
    let mut key = Box::new(kem::PublicKey::uninit());
    key.import(public).ok()?;
    kem::validate_public_key(&key).ok()?;
    let mut coins = Zeroizing::new([0; kem::ENCAPSULATION_COINS_BYTES]);
    (random.0)(&mut *coins);
    let mut ciphertext = Box::new(kem::Ciphertext::uninit());
    let mut secret = kem::SharedSecret::uninit();
    kem::encapsulate_derand(&key, &coins, &mut ciphertext, &mut secret).ok()?;
    Some((
        ciphertext.as_bytes().to_vec(),
        Zeroizing::new(*secret.as_bytes()),
    ))
}
