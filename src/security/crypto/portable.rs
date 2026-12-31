//! The default: RustCrypto's pure Rust crates. Needs no C compiler, but a lot of stack.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ml_dsa::{EncodedVerifyingKey, MlDsa44, Seed, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use zeroize::Zeroizing;

use super::super::Random;
use super::{PublicKey, SharedSecret, SigningSeed};

pub(in super::super) fn public_key(seed: &SigningSeed) -> Option<Box<PublicKey>> {
    let key = SigningKey::<MlDsa44>::from_seed(&Seed::from(**seed));
    let public: &VerifyingKey<MlDsa44> = key.as_ref();
    Some(Box::new(public.encode().into()))
}

pub(in super::super) fn sign(
    seed: &SigningSeed,
    message: &[u8],
    context: &[u8],
    random: &mut Random,
) -> Option<Vec<u8>> {
    let signature = SigningKey::<MlDsa44>::from_seed(&Seed::from(**seed))
        .expanded_key()
        .sign_randomized(message, context, random)
        .ok()?;
    Some(signature.encode().to_vec())
}

pub(in super::super) fn verify(
    key: &PublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(signature) = Signature::try_from(signature) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&EncodedVerifyingKey::<MlDsa44>::from(*key))
        .verify_with_context(message, context, &signature)
}

pub(in super::super) struct DecapsulationKey(Box<DecapsulationKey768>);

impl DecapsulationKey {
    /// Returns the key and the encoded public key.
    pub fn generate(random: &mut Random) -> Option<(Self, Vec<u8>)> {
        let mut seed = Zeroizing::new([0u8; 64]);
        (random.0)(&mut *seed);
        let key = Box::new(DecapsulationKey768::from_seed((*seed).into()));
        let public = key.encapsulation_key().to_bytes().to_vec();
        Some((Self(key), public))
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Option<SharedSecret> {
        let secret = self.0.decapsulate_slice(ciphertext).ok()?;
        Some(Zeroizing::new(secret.into()))
    }
}

/// Returns the ciphertext and the shared secret, or `None` if the key is invalid.
pub(in super::super) fn encapsulate(
    public: &[u8],
    random: &mut Random,
) -> Option<(Vec<u8>, SharedSecret)> {
    let key = EncapsulationKey768::new_from_slice(public).ok()?;
    let (ciphertext, secret) = key.encapsulate_with_rng(random);
    Some((ciphertext.to_vec(), Zeroizing::new(secret.into())))
}
