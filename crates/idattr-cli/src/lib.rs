//! End-to-end identity-attribution flow tying the registry, credentials, and ZK predicates
//! into one prove/verify path — and reusable by the CLI and the large-corpus harness.
//!
//! Roles:
//! * **Issuer** ([`idattr_cred::Issuer`]) signs a credential committing birth year + image hash.
//! * **Registry** ([`idattr_smt::Smt`]) enrols `identity_key(subject) -> leaf_value(cred)`.
//! * **Holder** assembles an [`AttributionBundle`]: an SMT inclusion proof + an age range proof +
//!   an image-binding opening proof — revealing only the asked-for facts.
//! * **Verifier** ([`verify_bundle`]) checks issuer signature, registry membership, age, and image,
//!   against only the public root and the issuer key. No secret ever reaches it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use anyhow::{anyhow, Result};
use idattr_cred::{identity_key, leaf_value, HolderSecrets, IssuedCredential, IssuerVerifyingKey};
use idattr_smt::{LeafValue, Proof as SmtProof, Smt};
use idattr_zkp::{
    point_from_bytes, prove_age_at_least, prove_image_binding, scalar_from_bytes32,
    scalar_from_canonical, verify_age_at_least, verify_image_binding, OpeningProof, PedersenGens,
    RangeProof,
};
use rand::{CryptoRng, RngCore};

/// Everything a holder presents to a verifier to attribute an identity, revealing only predicates.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AttributionBundle {
    /// The issuer-signed credential (carries the public commitments).
    pub cred: IssuedCredential,
    /// Sparse-Merkle inclusion proof that the credential is enrolled at `identity_key(subject)`.
    pub inclusion: SmtProof,
    /// Zero-knowledge proof that the committed birth year ≤ threshold (i.e. age ≥ min_age).
    pub age_proof: RangeProof,
    /// Sigma proof binding the revealed image hash to the issuer-committed `c_image`.
    pub image_opening: OpeningProof,
    /// The revealed image/photo hash the holder claims matches the enrolled photo.
    pub revealed_image_hash: [u8; 32],
}

/// Per-check outcome of verifying an [`AttributionBundle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct VerifyReport {
    /// Issuer Ed25519 signature over the credential is valid and matches the issuer id.
    pub issuer_ok: bool,
    /// The credential is enrolled in the registry under the committed root.
    pub inclusion_ok: bool,
    /// The age predicate (≥ min_age at the reference year) holds.
    pub age_ok: bool,
    /// The revealed image hash is the one the issuer committed.
    pub image_ok: bool,
}

impl VerifyReport {
    /// True iff every check passed.
    #[must_use]
    pub fn all_ok(&self) -> bool {
        self.issuer_ok && self.inclusion_ok && self.age_ok && self.image_ok
    }
}

/// The holder's side: build an [`AttributionBundle`] proving "enrolled & over `min_age` at
/// `reference_year` & this photo", from the issued credential and the holder's secrets.
///
/// Returns an error if the holder is under-age (no honest age proof exists).
pub fn make_bundle<R: RngCore + CryptoRng>(
    cred: &IssuedCredential,
    secrets: &HolderSecrets,
    smt: &Smt,
    reference_year: u64,
    min_age: u64,
    rng: &mut R,
) -> Result<AttributionBundle> {
    let inclusion = smt.prove(&identity_key(&cred.public.subject));
    make_bundle_with_inclusion(cred, secrets, inclusion, reference_year, min_age, rng)
}

/// Holder-side bundle builder when the inclusion proof was fetched from the registry service
/// (the holder does not hold the registry tree). Combines that proof with locally-built ZK proofs.
pub fn make_bundle_with_inclusion<R: RngCore + CryptoRng>(
    cred: &IssuedCredential,
    secrets: &HolderSecrets,
    inclusion: SmtProof,
    reference_year: u64,
    min_age: u64,
    rng: &mut R,
) -> Result<AttributionBundle> {
    let gens = PedersenGens::default();
    let threshold_year = reference_year - min_age;

    let r_birth = scalar_from_canonical(&secrets.r_birth).ok_or_else(|| anyhow!("bad r_birth"))?;
    let age_proof = prove_age_at_least(&gens, secrets.birth_year, &r_birth, threshold_year, rng)
        .ok_or_else(|| anyhow!("holder is under-age; no honest age proof exists"))?;

    let c_image = point_from_bytes(&cred.public.c_image).ok_or_else(|| anyhow!("bad c_image"))?;
    let r_image = scalar_from_canonical(&secrets.r_image).ok_or_else(|| anyhow!("bad r_image"))?;
    let image_value = scalar_from_bytes32(&secrets.image_hash);
    let image_opening = prove_image_binding(&gens, &c_image, &image_value, &r_image, rng);

    Ok(AttributionBundle {
        cred: cred.clone(),
        inclusion,
        age_proof,
        image_opening,
        revealed_image_hash: secrets.image_hash,
    })
}

/// The verifier's side: check a bundle against the public registry `root` and `issuer_vk`.
#[must_use]
pub fn verify_bundle(
    bundle: &AttributionBundle,
    issuer_vk: &IssuerVerifyingKey,
    root: &[u8; 32],
    reference_year: u64,
    min_age: u64,
) -> VerifyReport {
    let gens = PedersenGens::default();
    let threshold_year = reference_year - min_age;

    let issuer_ok = idattr_cred::verify_issuer_sig(&bundle.cred, issuer_vk);

    let key = identity_key(&bundle.cred.public.subject);
    let leaf = leaf_value(&bundle.cred);
    let inclusion_ok = bundle.inclusion.key == key
        && idattr_smt::verify(&bundle.inclusion, LeafValue::Present(&leaf), root);

    let age_ok = point_from_bytes(&bundle.cred.public.c_birth).is_some_and(|c_birth| {
        verify_age_at_least(&gens, &c_birth, threshold_year, &bundle.age_proof)
    });

    let image_ok = point_from_bytes(&bundle.cred.public.c_image).is_some_and(|c_image| {
        let v = scalar_from_bytes32(&bundle.revealed_image_hash);
        verify_image_binding(&gens, &c_image, &v, &bundle.image_opening)
    });

    VerifyReport {
        issuer_ok,
        inclusion_ok,
        age_ok,
        image_ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idattr_cred::Issuer;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn enrol(smt: &mut Smt, cred: &IssuedCredential) {
        let key = identity_key(&cred.public.subject);
        smt.insert(&key, &leaf_value(cred));
    }

    #[test]
    fn full_flow_over_21_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();

        let (cred, secrets) = issuer.issue(
            b"passport:UK:0001",
            1990,
            [42u8; 32],
            vec![("country".into(), "GB".into())],
            1,
            1_700_000_000,
            &mut rng,
        );
        enrol(&mut smt, &cred);
        let root = smt.root();

        let bundle = make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng).unwrap();
        let report = verify_bundle(&bundle, &issuer.verifying_key(), &root, 2026, 21);
        assert!(report.all_ok(), "{report:?}");
    }

    #[test]
    fn under_age_holder_cannot_build_bundle() {
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let (cred, secrets) =
            issuer.issue(b"minor:001", 2012, [1u8; 32], vec![], 1, 1, &mut rng);
        enrol(&mut smt, &cred);
        // 2012 in 2026 is 14 → cannot prove over-21
        assert!(make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng).is_err());
    }

    #[test]
    fn forged_image_fails_binding() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let (cred, secrets) =
            issuer.issue(b"u", 1980, [7u8; 32], vec![], 1, 1, &mut rng);
        enrol(&mut smt, &cred);
        let root = smt.root();
        let mut bundle = make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng).unwrap();
        bundle.revealed_image_hash = [8u8; 32]; // claim a different photo
        let report = verify_bundle(&bundle, &issuer.verifying_key(), &root, 2026, 21);
        assert!(!report.image_ok);
        assert!(!report.all_ok());
    }

    #[test]
    fn non_enrolled_identity_fails_inclusion() {
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        // enrol someone else so the root is non-empty
        let (other, _) = issuer.issue(b"other", 1980, [1u8; 32], vec![], 1, 1, &mut rng);
        enrol(&mut smt, &other);
        let root = smt.root();
        // issue but DON'T enrol this credential
        let (cred, secrets) = issuer.issue(b"ghost", 1980, [2u8; 32], vec![], 1, 1, &mut rng);
        let bundle = make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng).unwrap();
        let report = verify_bundle(&bundle, &issuer.verifying_key(), &root, 2026, 21);
        assert!(!report.inclusion_ok);
        assert!(!report.all_ok());
    }
}
