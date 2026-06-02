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
use idattr_device::{verify_binding, AttestationPolicy, DeviceBinding, SoftwareDeviceSee};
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

// ---- Device-bound presentation -----------------------------------------------------------------
//
// An [`AttributionBundle`] proves enrolment + the predicates but says nothing about WHICH device
// presents it: a leaked credential + blindings could be replayed from anywhere. A device-bound
// presentation additionally ties the exact bundle, under a verifier-supplied fresh nonce, to a
// hardware-attested non-exportable device key that the issuer certified at issuance
// (`cred.public.device_cert`). See `idattr-device` for the attestation/binding interface and its
// honesty boundary (the in-repo SEE is software-grade; genuine attestation needs the
// `scarcity-device-client` on real secure-element hardware).

/// A bundle plus the holder's device binding over it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DeviceBoundBundle {
    /// The attribution bundle (the presentation that is bound).
    pub bundle: AttributionBundle,
    /// The device's attestation + signature over the presentation transcript and the fresh nonce.
    pub binding: DeviceBinding,
}

/// Per-check outcome of verifying a [`DeviceBoundBundle`]: the base bundle checks plus the device.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DeviceVerifyReport {
    /// The base attribution checks (issuer, inclusion, age, image).
    pub base: VerifyReport,
    /// Attestation valid (genuine SEE, allowlisted measurement, non-exportable, fresh nonce), the
    /// binding signature is by that attested device, and it is the credential's enrolled device.
    pub device_ok: bool,
}

impl DeviceVerifyReport {
    /// True iff every base check passed **and** the device binding is valid.
    #[must_use]
    pub fn all_ok(&self) -> bool {
        self.base.all_ok() && self.device_ok
    }
}

/// Deterministic transcript bound by the device: the canonical CBOR of the bundle. Tampering any
/// part of the bundle changes the transcript and so breaks the binding signature.
fn presentation_transcript(bundle: &AttributionBundle) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(bundle, &mut buf).expect("CBOR encoding of bundle is infallible");
    buf
}

/// Holder side: build an attribution bundle and bind it to `see` under the verifier's `nonce`.
#[allow(clippy::too_many_arguments)]
pub fn make_device_bound_bundle<R: RngCore + CryptoRng>(
    cred: &IssuedCredential,
    secrets: &HolderSecrets,
    smt: &Smt,
    reference_year: u64,
    min_age: u64,
    see: &SoftwareDeviceSee,
    nonce: &[u8],
    rng: &mut R,
) -> Result<DeviceBoundBundle> {
    let bundle = make_bundle(cred, secrets, smt, reference_year, min_age, rng)?;
    let binding = see.bind(nonce, &presentation_transcript(&bundle));
    Ok(DeviceBoundBundle { bundle, binding })
}

/// Verifier side: check the base bundle and the device binding. `device_ok` is true only when the
/// credential is device-bound (`device_cert` present) and the binding verifies against it under the
/// fresh `expected_nonce` and the attestation `policy`.
pub fn verify_device_bound_bundle(
    dbb: &DeviceBoundBundle,
    issuer_vk: &IssuerVerifyingKey,
    root: &[u8; 32],
    reference_year: u64,
    min_age: u64,
    policy: &AttestationPolicy,
    expected_nonce: &[u8],
) -> DeviceVerifyReport {
    let base = verify_bundle(&dbb.bundle, issuer_vk, root, reference_year, min_age);
    let transcript = presentation_transcript(&dbb.bundle);
    let device_ok = match dbb.bundle.cred.public.device_cert {
        Some(cert) => {
            verify_binding(&dbb.binding, policy, expected_nonce, &transcript, &cert).is_ok()
        }
        None => false, // not a device-bound credential: nothing to bind to
    };
    DeviceVerifyReport { base, device_ok }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idattr_cred::Issuer;
    use idattr_device::device_cert_commitment;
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

    // ---- device-bound presentation ----

    fn device_see(seed: u64) -> SoftwareDeviceSee {
        let mut drng = ChaCha20Rng::seed_from_u64(seed);
        // measurement = an allowlisted app build; attestation root = the platform root seed
        SoftwareDeviceSee::new([0x7e; 32], [0x42; 32], &mut drng)
    }

    fn issue_enrol_device(
        rng: &mut ChaCha20Rng,
        issuer: &Issuer,
        smt: &mut Smt,
        see: &SoftwareDeviceSee,
        subject: &[u8],
        birth_year: u64,
    ) -> (IssuedCredential, HolderSecrets) {
        let (cred, secrets) = issuer.issue_with_device(
            subject,
            birth_year,
            [42u8; 32],
            vec![],
            1,
            1_700_000_000,
            see.device_cert(),
            rng,
        );
        enrol(smt, &cred);
        (cred, secrets)
    }

    fn policy(see: &SoftwareDeviceSee) -> AttestationPolicy {
        AttestationPolicy {
            measurement_allowlist: vec![see.measurement()],
            root: see.attestation_root(),
        }
    }

    #[test]
    fn device_bound_flow_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(20);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let see = device_see(100);
        let (cred, secrets) =
            issue_enrol_device(&mut rng, &issuer, &mut smt, &see, b"passport:dev:1", 1990);
        let root = smt.root();

        let nonce = b"fresh-verifier-challenge";
        let dbb =
            make_device_bound_bundle(&cred, &secrets, &smt, 2026, 21, &see, nonce, &mut rng).unwrap();
        let rep = verify_device_bound_bundle(
            &dbb,
            &issuer.verifying_key(),
            &root,
            2026,
            21,
            &policy(&see),
            nonce,
        );
        assert!(rep.base.all_ok(), "{:?}", rep.base);
        assert!(rep.device_ok);
        assert!(rep.all_ok());
    }

    #[test]
    fn replayed_presentation_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(21);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let see = device_see(101);
        let (cred, secrets) =
            issue_enrol_device(&mut rng, &issuer, &mut smt, &see, b"passport:dev:2", 1985);
        let root = smt.root();

        let dbb =
            make_device_bound_bundle(&cred, &secrets, &smt, 2026, 21, &see, b"nonce-A", &mut rng)
                .unwrap();
        // verifier demands a different fresh nonce -> replay rejected at attestation
        let rep = verify_device_bound_bundle(
            &dbb,
            &issuer.verifying_key(),
            &root,
            2026,
            21,
            &policy(&see),
            b"nonce-B",
        );
        assert!(rep.base.all_ok());
        assert!(!rep.device_ok);
        assert!(!rep.all_ok());
    }

    #[test]
    fn tampered_presentation_breaks_binding() {
        let mut rng = ChaCha20Rng::seed_from_u64(22);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let see = device_see(102);
        let (cred, secrets) =
            issue_enrol_device(&mut rng, &issuer, &mut smt, &see, b"passport:dev:3", 1980);
        let root = smt.root();

        let nonce = b"challenge";
        let mut dbb =
            make_device_bound_bundle(&cred, &secrets, &smt, 2026, 21, &see, nonce, &mut rng).unwrap();
        // swap the revealed photo after binding: transcript changes -> binding breaks (and image_ok fails)
        dbb.bundle.revealed_image_hash = [0u8; 32];
        let rep = verify_device_bound_bundle(
            &dbb,
            &issuer.verifying_key(),
            &root,
            2026,
            21,
            &policy(&see),
            nonce,
        );
        assert!(!rep.device_ok);
        assert!(!rep.all_ok());
    }

    #[test]
    fn presentation_from_wrong_device_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(23);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let enrolled = device_see(103);
        let attacker = device_see(104); // different device key, same allowlisted measurement
        let (cred, secrets) =
            issue_enrol_device(&mut rng, &issuer, &mut smt, &enrolled, b"passport:dev:4", 1990);
        let root = smt.root();

        // attacker holds the (leaked) credential + secrets and binds with ITS device
        let nonce = b"challenge";
        let dbb = make_device_bound_bundle(
            &cred, &secrets, &smt, 2026, 21, &attacker, nonce, &mut rng,
        )
        .unwrap();
        // verifier uses a policy trusting the same root; the binding is cryptographically valid for
        // the attacker's key, but the credential names the ENROLLED device -> cert mismatch -> reject
        let rep = verify_device_bound_bundle(
            &dbb,
            &issuer.verifying_key(),
            &root,
            2026,
            21,
            &policy(&attacker),
            nonce,
        );
        assert!(rep.base.all_ok(), "the leaked credential still passes the base checks");
        assert!(!rep.device_ok, "but it is not bound to the enrolled device");
        assert!(!rep.all_ok());
        // sanity: the credential's enrolled cert is the enrolled device's, not the attacker's
        assert_eq!(
            cred.public.device_cert,
            Some(device_cert_commitment(&enrolled.device_pub(), &enrolled.measurement()))
        );
    }

    #[test]
    fn off_allowlist_measurement_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(24);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut smt = Smt::new();
        let see = device_see(105);
        let (cred, secrets) =
            issue_enrol_device(&mut rng, &issuer, &mut smt, &see, b"passport:dev:5", 1990);
        let root = smt.root();

        let nonce = b"challenge";
        let dbb =
            make_device_bound_bundle(&cred, &secrets, &smt, 2026, 21, &see, nonce, &mut rng).unwrap();
        // verifier's policy allowlists a DIFFERENT measurement -> attestation (and device) rejected
        let strict_policy = AttestationPolicy {
            measurement_allowlist: vec![[0x00; 32]],
            root: see.attestation_root(),
        };
        let rep = verify_device_bound_bundle(
            &dbb,
            &issuer.verifying_key(),
            &root,
            2026,
            21,
            &strict_policy,
            nonce,
        );
        assert!(!rep.device_ok);
    }
}
