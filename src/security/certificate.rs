//! X.509 certificates with ML-DSA-44 keys (RFC 9881).
//!
//! Only what robots need is accepted: certificates issued directly by a trust
//! anchor, without intermediate CAs. Anything unusual is rejected.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ml_dsa::pkcs8::PrivateKeyInfoRef;
use ml_dsa::pkcs8::spki::{AssociatedAlgorithmIdentifier, SubjectPublicKeyInfoRef};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, Seed, Signature, SigningKey, VerifyingKey};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, SubjectAltName};
use x509_cert::{AlgorithmIdentifier, Certificate, Version};
use zeroize::Zeroizing;

use crate::error::CertificateError;
use crate::transport::PeerAddress;

/// Larger certificates are rejected, which bounds the size of handshake messages.
pub(crate) const MAX_CERTIFICATE_LEN: usize = 4500;

/// Prefix of the subject alternative name (a URI) that holds the peer address in hex.
const ADDRESS_URI_PREFIX: &str = "r3l1nk:";

type Result<T> = core::result::Result<T, CertificateError>;

/// Extensions of a certificate that we understand.
struct Extensions {
    is_ca: bool,
    usage: Option<KeyUsage>,
    names: Vec<GeneralName>,
}

/// A decoded certificate whose signature has not been checked.
struct Parsed<'a> {
    certificate: Certificate,
    /// The signed part, exactly as received.
    signed: &'a [u8],
    key: VerifyingKey<MlDsa44>,
    extensions: Extensions,
}

fn check_algorithm(algorithm: &AlgorithmIdentifier) -> Result<()> {
    if algorithm.oid != MlDsa44::ALGORITHM_IDENTIFIER.oid || algorithm.parameters.is_some() {
        return Err(CertificateError::UnsupportedAlgorithm);
    }
    Ok(())
}

impl<'a> Parsed<'a> {
    fn from_der(der: &'a [u8]) -> Result<Self> {
        let malformed = |_| CertificateError::Malformed;
        let certificate = Certificate::from_der(der).map_err(malformed)?;
        let mut reader = SliceReader::new(der).map_err(malformed)?;
        Header::decode(&mut reader).map_err(malformed)?;
        let signed = reader.tlv_bytes().map_err(malformed)?;

        let tbs = certificate.tbs_certificate();
        if tbs.version() != Version::V3 {
            return Err(CertificateError::Malformed);
        }
        check_algorithm(certificate.signature_algorithm())?;
        check_algorithm(tbs.signature())?;
        check_algorithm(&tbs.subject_public_key_info().algorithm)?;
        if der.len() > MAX_CERTIFICATE_LEN {
            return Err(CertificateError::Malformed);
        }

        let spki = tbs.subject_public_key_info().to_der().map_err(malformed)?;
        let key = SubjectPublicKeyInfoRef::from_der(&spki)
            .ok()
            .and_then(|spki| VerifyingKey::try_from(spki).ok())
            .ok_or(CertificateError::Malformed)?;

        let extensions = Self::extensions(&certificate)?;
        Ok(Self {
            certificate,
            signed,
            key,
            extensions,
        })
    }

    fn extensions(certificate: &Certificate) -> Result<Extensions> {
        let malformed = |_| CertificateError::Malformed;
        let mut result = Extensions {
            is_ca: false,
            usage: None,
            names: Vec::new(),
        };
        let all = certificate
            .tbs_certificate()
            .extensions()
            .map_or(&[][..], |e| e.as_slice());
        for (i, extension) in all.iter().enumerate() {
            if all[..i].iter().any(|e| e.extn_id == extension.extn_id) {
                return Err(CertificateError::Malformed);
            }
            let value = extension.extn_value.as_bytes();
            if extension.extn_id == BasicConstraints::OID {
                result.is_ca = BasicConstraints::from_der(value).map_err(malformed)?.ca;
            } else if extension.extn_id == KeyUsage::OID {
                result.usage = Some(KeyUsage::from_der(value).map_err(malformed)?);
            } else if extension.extn_id == SubjectAltName::OID {
                result.names = SubjectAltName::from_der(value).map_err(malformed)?.0;
            } else if extension.critical {
                return Err(CertificateError::UnknownCriticalExtension);
            }
        }
        Ok(result)
    }

    fn is_signed_by(&self, key: &VerifyingKey<MlDsa44>) -> bool {
        self.certificate
            .signature()
            .as_bytes()
            .and_then(|bytes| Signature::try_from(bytes).ok())
            .is_some_and(|signature| key.verify_with_context(self.signed, &[], &signature))
    }

    fn validity(&self) -> Validity {
        let validity = self.certificate.tbs_certificate().validity();
        Validity {
            not_before: validity.not_before.to_unix_duration().as_secs(),
            not_after: validity.not_after.to_unix_duration().as_secs(),
        }
    }

    /// The address this certificate was issued for.
    fn address(&self) -> Result<PeerAddress> {
        let mut addresses = self.extensions.names.iter().filter_map(|name| match name {
            GeneralName::UniformResourceIdentifier(uri) => {
                uri.as_str().strip_prefix(ADDRESS_URI_PREFIX)
            }
            _ => None,
        });
        match (addresses.next().and_then(parse_address), addresses.next()) {
            (Some(address), None) => Ok(address),
            _ => Err(CertificateError::InvalidAddress),
        }
    }

    /// Check that the certificate may be used by a robot to sign handshakes.
    fn check_usage(&self) -> Result<()> {
        let usage = self.extensions.usage.as_ref();
        if self.extensions.is_ca
            || !usage.is_some_and(|u| u.digital_signature() && !u.key_cert_sign())
        {
            return Err(CertificateError::InvalidUsage);
        }
        Ok(())
    }
}

fn parse_address(hex: &str) -> Option<PeerAddress> {
    if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    PeerAddress::new(&bytes?)
}

/// Validity period in Unix seconds, both ends inclusive.
#[derive(Clone, Copy)]
struct Validity {
    not_before: u64,
    not_after: u64,
}

impl Validity {
    fn check(&self, unix_time: u64) -> Result<()> {
        if unix_time < self.not_before {
            Err(CertificateError::NotYetValid)
        } else if unix_time > self.not_after {
            Err(CertificateError::Expired)
        } else {
            Ok(())
        }
    }
}

/// A CA that is trusted to issue robot certificates.
pub struct TrustAnchor {
    /// DER-encoded subject name.
    subject: Vec<u8>,
    /// Kept encoded: this is rarely needed, and 20 times larger when decoded.
    key: Box<EncodedVerifyingKey<MlDsa44>>,
    validity: Validity,
}

impl TrustAnchor {
    /// Load a self-signed CA certificate (DER).
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let parsed = Parsed::from_der(der)?;
        let may_sign = parsed.extensions.usage.as_ref().map(|u| u.key_cert_sign());
        if !parsed.extensions.is_ca || may_sign != Some(true) {
            return Err(CertificateError::InvalidUsage);
        }
        let tbs = parsed.certificate.tbs_certificate();
        if tbs.issuer() != tbs.subject() {
            return Err(CertificateError::UnknownIssuer);
        }
        if !parsed.is_signed_by(&parsed.key) {
            return Err(CertificateError::InvalidSignature);
        }
        Ok(Self {
            subject: tbs
                .subject()
                .to_der()
                .map_err(|_| CertificateError::Malformed)?,
            validity: parsed.validity(),
            key: Box::new(parsed.key.encode()),
        })
    }
}

/// A certificate that passed all checks of [`verify_certificate`].
pub struct VerifiedCertificate {
    pub(crate) key: VerifyingKey<MlDsa44>,
    /// Serial number, as big-endian bytes.
    pub serial: Vec<u8>,
    /// Last Unix second at which the certificate and its CA are both valid.
    pub not_after: u64,
}

/// Check that a certificate (DER) proves that its key belongs to the robot at `address`.
///
/// It must be issued by one of the `trust_anchors`, be valid at `unix_time`, not be
/// revoked, be meant for signing, and name exactly this address.
pub fn verify_certificate(
    der: &[u8],
    trust_anchors: &[TrustAnchor],
    revoked_serials: &[Vec<u8>],
    address: PeerAddress,
    unix_time: u64,
) -> Result<VerifiedCertificate> {
    let parsed = Parsed::from_der(der)?;
    let tbs = parsed.certificate.tbs_certificate();
    let issuer = tbs
        .issuer()
        .to_der()
        .map_err(|_| CertificateError::Malformed)?;

    // Several anchors can share a name while a CA key is being replaced
    let mut issuers = trust_anchors
        .iter()
        .filter(|a| a.subject == issuer)
        .peekable();
    if issuers.peek().is_none() {
        return Err(CertificateError::UnknownIssuer);
    }
    let anchor = issuers
        .find(|a| parsed.is_signed_by(&VerifyingKey::decode(&a.key)))
        .ok_or(CertificateError::InvalidSignature)?;

    anchor.validity.check(unix_time)?;
    let validity = parsed.validity();
    validity.check(unix_time)?;
    parsed.check_usage()?;

    let serial = tbs.serial_number().as_bytes().to_vec();
    if revoked_serials.iter().any(|r| same_serial(r, &serial)) {
        return Err(CertificateError::Revoked);
    }
    if parsed.address()? != address {
        return Err(CertificateError::WrongAddress);
    }
    Ok(VerifiedCertificate {
        key: parsed.key,
        serial,
        not_after: validity.not_after.min(anchor.validity.not_after),
    })
}

/// Compare serial numbers, ignoring leading zeros.
pub(crate) fn same_serial(a: &[u8], b: &[u8]) -> bool {
    let strip = |s: &[u8]| s.iter().position(|&x| x != 0).unwrap_or(s.len());
    a[strip(a)..] == b[strip(b)..]
}

/// A robot's own certificate and private key.
pub struct NodeIdentity {
    pub(crate) certificate: Vec<u8>,
    /// The private key. Expanded only when needed, because that takes 50 KB.
    seed: Zeroizing<[u8; 32]>,
    address: PeerAddress,
}

impl NodeIdentity {
    /// Load a certificate and its PKCS#8 private key, both in DER form.
    ///
    /// Accepts the private key formats of RFC 9881 that include the seed, as
    /// written by OpenSSL by default.
    pub fn from_der(certificate: &[u8], private_key: &[u8]) -> Result<Self> {
        let parsed = Parsed::from_der(certificate)?;
        parsed.check_usage()?;
        let address = parsed.address()?;

        let info =
            PrivateKeyInfoRef::from_der(private_key).map_err(|_| CertificateError::InvalidKey)?;
        if info.algorithm.oid != MlDsa44::ALGORITHM_IDENTIFIER.oid {
            return Err(CertificateError::InvalidKey);
        }
        // Either `[0] seed` or `SEQUENCE { OCTET STRING seed, OCTET STRING expanded }`
        let seed = match info.private_key.as_bytes() {
            [0x80, 32, seed @ ..] if seed.len() == 32 => seed,
            [0x30, 0x82, _, _, 0x04, 32, rest @ ..] if rest.len() > 32 => &rest[..32],
            _ => return Err(CertificateError::InvalidKey),
        };
        let seed =
            Zeroizing::new(<[u8; 32]>::try_from(seed).map_err(|_| CertificateError::InvalidKey)?);
        let key = SigningKey::<MlDsa44>::from_seed(&Seed::from(*seed));
        let public: &VerifyingKey<MlDsa44> = key.as_ref();
        if public.encode() != parsed.key.encode() {
            return Err(CertificateError::KeyMismatch);
        }
        Ok(Self {
            certificate: certificate.to_vec(),
            seed,
            address,
        })
    }

    pub(crate) fn signing_key(&self) -> SigningKey<MlDsa44> {
        SigningKey::from_seed(&Seed::from(*self.seed))
    }

    #[cfg(test)]
    pub(crate) fn use_key_of(&mut self, other: &Self) {
        self.seed = other.seed.clone();
    }

    /// The address this identity was issued for.
    pub fn address(&self) -> PeerAddress {
        self.address
    }
}

/// The URI to put into the subject alternative name of the certificate for `address`.
pub(crate) fn address_uri(address: &PeerAddress) -> String {
    let mut uri = String::from(ADDRESS_URI_PREFIX);
    for byte in address.as_bytes() {
        uri += &format!("{byte:02x}");
    }
    uri
}
