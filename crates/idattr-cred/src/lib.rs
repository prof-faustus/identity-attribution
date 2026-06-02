//! Issuer-signed **document credentials** and deterministic identities for the attribution
//! registry.
//!
//! An issuer (a passport authority, a KYC provider, ...) reads a source document and issues a
//! credential that:
//!
//! * commits to the holder's **birth year** and **image/photo hash** with Pedersen commitments
//!   ([`idattr_zkp`]) whose openings (the blindings) are handed to the holder — so the holder can
//!   later prove predicates ("over 21", "this photo is the enrolled one") in zero knowledge;
//! * carries cleartext, non-sensitive metadata (policy version, issue epoch, arbitrary attrs);
//! * is serialized with **canonical CBOR** (fixed field order) and **Ed25519-signed** by the issuer.
//!
//! The registry leaf for an identity is `SHA-256(canonical credential)` placed at
//! [`identity_key`]`(subject)` in the sparse Merkle tree. Inclusion + a valid issuer signature
//! together attest "this subject holds a genuine, enrolled credential"; the ZK predicates then
//! reveal only the asked-for fact.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

// Re-export so verifiers can name the issuer key type without depending on ed25519-dalek.
pub use ed25519_dalek::VerifyingKey as IssuerVerifyingKey;
use idattr_smt::{derive_key, Hash, Key};
use idattr_zkp::{scalar_from_bytes32, PedersenGens};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The public, signable part of a credential. Field order here is the canonical CBOR order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCredential {
    /// Schema version of this credential format.
    pub schema_version: u16,
    /// Issuer identity = `SHA-256(issuer Ed25519 verifying key)`.
    pub issuer: [u8; 32],
    /// Opaque subject identifier (e.g. a document number's hash, a holder handle).
    pub subject: Vec<u8>,
    /// Version of the committee/issuer policy this credential was issued under.
    pub policy_version: u64,
    /// Issue epoch (e.g. unix seconds or a chain epoch).
    pub issued_epoch: u64,
    /// Pedersen commitment to the birth year (compressed Ristretto).
    pub c_birth: [u8; 32],
    /// Pedersen commitment to the image/photo hash (compressed Ristretto).
    pub c_image: [u8; 32],
    /// Optional device binding: the `device_cert_commitment(device_pub, measurement)` of the
    /// holder's enrolled, attested device (see `idattr-device`). When `Some`, a verifier should
    /// require a device-bound presentation from exactly that device; when `None`, the credential is
    /// not device-bound.
    pub device_cert: Option<[u8; 32]>,
    /// Arbitrary cleartext attributes, sorted by key (canonical).
    pub attributes: Vec<(String, String)>,
}

/// A fully issued credential: the public part plus the issuer's signature over its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedCredential {
    /// The signed public credential.
    pub public: PublicCredential,
    /// Ed25519 signature over [`PublicCredential::digest`].
    pub issuer_sig: Vec<u8>,
}

/// Secrets handed to the holder at issuance; never leave the holder. Blindings are the openings
/// of the published commitments and are required to make ZK predicate proofs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HolderSecrets {
    /// The true birth year.
    pub birth_year: u64,
    /// Blinding for `c_birth` (32-byte scalar).
    pub r_birth: [u8; 32],
    /// The true image/photo hash.
    pub image_hash: [u8; 32],
    /// Blinding for `c_image` (32-byte scalar).
    pub r_image: [u8; 32],
}

impl PublicCredential {
    /// Canonical CBOR encoding (deterministic: fixed field order, definite lengths).
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).expect("CBOR encoding of credential is infallible");
        buf
    }

    /// `SHA-256` of the canonical encoding — the signed message and the registry leaf value.
    #[must_use]
    pub fn digest(&self) -> Hash {
        Sha256::digest(self.canonical_bytes()).into()
    }
}

/// Derive the registry [`Key`] (sparse-Merkle leaf position) for a subject. Deterministic, so any
/// of the `2^256` identities is addressable from its handle without pre-allocation.
#[must_use]
pub fn identity_key(subject: &[u8]) -> Key {
    derive_key(subject)
}

/// The sparse-Merkle leaf value to enrol for an issued credential.
#[must_use]
pub fn leaf_value(cred: &IssuedCredential) -> Hash {
    cred.public.digest()
}

/// A credential issuer holding an Ed25519 signing key and the shared Pedersen generators.
#[derive(Debug)]
pub struct Issuer {
    signing: SigningKey,
    gens: PedersenGens,
}

impl Issuer {
    /// Construct an issuer from a 32-byte seed (its Ed25519 secret).
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
            gens: PedersenGens::default(),
        }
    }

    /// The issuer's Ed25519 verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// Issuer identity = `SHA-256(verifying key)`.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        Sha256::digest(self.verifying_key().to_bytes()).into()
    }

    /// Issue a credential (not device-bound). Commits `birth_year` and `image_hash` with fresh
    /// blindings, signs the canonical digest, and returns the issued credential plus the holder's
    /// secrets.
    #[allow(clippy::too_many_arguments)]
    pub fn issue<R: RngCore + CryptoRng>(
        &self,
        subject: &[u8],
        birth_year: u64,
        image_hash: [u8; 32],
        attributes: Vec<(String, String)>,
        policy_version: u64,
        issued_epoch: u64,
        rng: &mut R,
    ) -> (IssuedCredential, HolderSecrets) {
        self.issue_inner(
            subject, birth_year, image_hash, attributes, policy_version, issued_epoch, None, rng,
        )
    }

    /// Issue a **device-bound** credential: identical to [`Issuer::issue`] but the credential also
    /// commits to the holder's enrolled, attested device via `device_cert` (the
    /// `idattr_device::device_cert_commitment` of that device). A verifier should then require a
    /// device-bound presentation from exactly that device.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_device<R: RngCore + CryptoRng>(
        &self,
        subject: &[u8],
        birth_year: u64,
        image_hash: [u8; 32],
        attributes: Vec<(String, String)>,
        policy_version: u64,
        issued_epoch: u64,
        device_cert: [u8; 32],
        rng: &mut R,
    ) -> (IssuedCredential, HolderSecrets) {
        self.issue_inner(
            subject,
            birth_year,
            image_hash,
            attributes,
            policy_version,
            issued_epoch,
            Some(device_cert),
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn issue_inner<R: RngCore + CryptoRng>(
        &self,
        subject: &[u8],
        birth_year: u64,
        image_hash: [u8; 32],
        attributes: Vec<(String, String)>,
        policy_version: u64,
        issued_epoch: u64,
        device_cert: Option<[u8; 32]>,
        rng: &mut R,
    ) -> (IssuedCredential, HolderSecrets) {
        let r_birth = idattr_zkp::random_blinding(rng);
        let r_image = idattr_zkp::random_blinding(rng);
        let c_birth = self.gens.commit(birth_year, &r_birth);
        let c_image = self
            .gens
            .commit_scalar(&scalar_from_bytes32(&image_hash), &r_image);

        let mut attributes = attributes;
        attributes.sort();

        let public = PublicCredential {
            schema_version: 2,
            issuer: self.id(),
            subject: subject.to_vec(),
            policy_version,
            issued_epoch,
            c_birth: c_birth.compress().to_bytes(),
            c_image: c_image.compress().to_bytes(),
            device_cert,
            attributes,
        };
        let sig: Signature = self.signing.sign(&public.digest());

        let issued = IssuedCredential {
            public,
            issuer_sig: sig.to_bytes().to_vec(),
        };
        let secrets = HolderSecrets {
            birth_year,
            r_birth: r_birth.to_bytes(),
            image_hash,
            r_image: r_image.to_bytes(),
        };
        (issued, secrets)
    }
}

/// Verify the issuer's signature over a credential against a known issuer verifying key.
#[must_use]
pub fn verify_issuer_sig(cred: &IssuedCredential, issuer_vk: &VerifyingKey) -> bool {
    // The verifying key must match the issuer id committed in the credential.
    let id: [u8; 32] = Sha256::digest(issuer_vk.to_bytes()).into();
    if id != cred.public.issuer {
        return false;
    }
    let Ok(sig_bytes): Result<[u8; 64], _> = cred.issuer_sig.as_slice().try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_bytes);
    issuer_vk.verify(&cred.public.digest(), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn issuer() -> Issuer {
        Issuer::from_seed([9u8; 32])
    }

    #[test]
    fn issue_sign_verify_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let iss = issuer();
        let (cred, secrets) = iss.issue(
            b"passport:ABC123",
            1990,
            [3u8; 32],
            vec![("country".into(), "GB".into())],
            7,
            1_700_000_000,
            &mut rng,
        );
        assert!(verify_issuer_sig(&cred, &iss.verifying_key()));
        assert_eq!(secrets.birth_year, 1990);
        assert_eq!(cred.public.issuer, iss.id());
    }

    #[test]
    fn device_bound_credential_embeds_cert_and_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let iss = issuer();
        let device_cert = [0x5a_u8; 32];
        let (cred, _) = iss.issue_with_device(
            b"passport:dev",
            1990,
            [3u8; 32],
            vec![],
            1,
            1,
            device_cert,
            &mut rng,
        );
        assert_eq!(cred.public.device_cert, Some(device_cert));
        assert!(verify_issuer_sig(&cred, &iss.verifying_key()));
        // a device-less issue leaves the binding empty
        let (plain, _) = iss.issue(b"passport:plain", 1990, [3u8; 32], vec![], 1, 1, &mut rng);
        assert_eq!(plain.public.device_cert, None);
    }

    #[test]
    fn canonical_encoding_is_stable() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let iss = issuer();
        let (cred, _) = iss.issue(b"s", 2000, [1u8; 32], vec![], 1, 1, &mut rng);
        assert_eq!(cred.public.canonical_bytes(), cred.public.canonical_bytes());
        assert_eq!(cred.public.digest(), cred.public.digest());
    }

    #[test]
    fn tampered_credential_fails_signature() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let iss = issuer();
        let (mut cred, _) = iss.issue(b"s", 2000, [1u8; 32], vec![], 1, 1, &mut rng);
        cred.public.policy_version = 999; // tamper
        assert!(!verify_issuer_sig(&cred, &iss.verifying_key()));
    }

    #[test]
    fn wrong_issuer_key_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let iss = issuer();
        let (cred, _) = iss.issue(b"s", 2000, [1u8; 32], vec![], 1, 1, &mut rng);
        let other = Issuer::from_seed([1u8; 32]);
        assert!(!verify_issuer_sig(&cred, &other.verifying_key()));
    }

    #[test]
    fn identity_key_is_deterministic_and_distinct() {
        assert_eq!(identity_key(b"alice"), identity_key(b"alice"));
        assert_ne!(identity_key(b"alice"), identity_key(b"bob"));
    }

    #[test]
    fn attributes_are_canonicalised_sorted() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let iss = issuer();
        let (cred, _) = iss.issue(
            b"s",
            2000,
            [1u8; 32],
            vec![("z".into(), "1".into()), ("a".into(), "2".into())],
            1,
            1,
            &mut rng,
        );
        assert_eq!(cred.public.attributes[0].0, "a");
        assert_eq!(cred.public.attributes[1].0, "z");
    }
}
