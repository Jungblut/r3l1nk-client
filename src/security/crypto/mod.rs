//! ML-DSA-44 signatures and ML-KEM-768 key agreement.
//!
//! There are two implementations with the same interface. They follow the same standards,
//! so robots with different ones understand each other.

#[cfg(any(not(feature = "low-memory"), test))]
mod portable;
#[cfg(feature = "low-memory")]
mod small;

#[cfg(not(feature = "low-memory"))]
pub(super) use portable::*;
#[cfg(feature = "low-memory")]
pub(super) use small::*;

// Cargo has no way to say that a feature removes a dependency
#[cfg(all(feature = "low-memory", not(test)))]
use ml_kem as _;
use zeroize::Zeroizing;

/// An encoded ML-DSA-44 public key.
pub(crate) type PublicKey = [u8; 1312];
/// The seed that an ML-DSA-44 private key is derived from.
pub(super) type SigningSeed = Zeroizing<[u8; 32]>;
pub(super) type SharedSecret = Zeroizing<[u8; 32]>;

#[cfg(all(test, feature = "low-memory"))]
mod tests {
    use super::super::Random;
    use super::{portable, small};

    #[test]
    fn implementations_are_interchangeable() {
        for n in 0..50u8 {
            let mut seed = zeroize::Zeroizing::new([0; 32]);
            getrandom::fill(&mut *seed).unwrap();
            let public = portable::public_key(&seed).unwrap();
            assert_eq!(Some(&public), small::public_key(&seed).as_ref());

            // The same randomness must lead to the same bytes
            let fixed = || Random(|buf| buf.fill(7));
            let message = &[n; 40][..n as usize % 40];
            let signature = portable::sign(&seed, message, b"context", &mut fixed()).unwrap();
            assert_eq!(
                Some(&signature),
                small::sign(&seed, message, b"context", &mut fixed()).as_ref()
            );
            for i in [0, 31, 32, 2335, 2336, 2415, 2416, 2419] {
                let mut altered = signature.clone();
                altered[i] ^= 1 << (n % 8);
                assert!(!portable::verify(&public, message, b"context", &altered));
                assert!(!small::verify(&public, message, b"context", &altered));
            }
            for verify in [portable::verify, small::verify] {
                assert!(verify(&public, message, b"context", &signature));
                assert!(!verify(&public, message, b"other", &signature));
                assert!(!verify(&public, message, b"context", &signature[1..]));
            }

            let mut random = Random(|buf| getrandom::fill(buf).unwrap());
            let (key1, public1) = portable::DecapsulationKey::generate(&mut random).unwrap();
            let (key2, public2) = small::DecapsulationKey::generate(&mut random).unwrap();
            let (ciphertext, secret) = small::encapsulate(&public1, &mut random).unwrap();
            assert_eq!(key1.decapsulate(&ciphertext), Some(secret));
            let (ciphertext, secret) = portable::encapsulate(&public2, &mut random).unwrap();
            assert_eq!(key2.decapsulate(&ciphertext), Some(secret));

            for encapsulate in [portable::encapsulate, small::encapsulate] {
                // Coefficients must be below 3329
                let mut invalid = public1.clone();
                invalid[..2].fill(0xFF);
                assert!(encapsulate(&invalid, &mut random).is_none());
                assert!(encapsulate(&public1[1..], &mut random).is_none());
            }
            assert!(key1.decapsulate(&ciphertext[1..]).is_none());
            assert!(key2.decapsulate(&ciphertext[1..]).is_none());
        }
    }
}
