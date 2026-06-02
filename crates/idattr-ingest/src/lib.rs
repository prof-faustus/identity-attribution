//! Issuer-side **document / biometric ingestion pipeline** (SCARCITY honesty boundary #4).
//!
//! An issuer (passport authority, KYC provider) reads a source document and a portrait, validates
//! them, and issues a committed credential ([`idattr_cred`]). This crate models that pipeline with a
//! **genuinely correct** document validator and **clearly-bounded** capture/biometric stages:
//!
//! * [`mrz`] — a real **ICAO 9303 TD3 / MRZ** parser with the standard **check-digit** algorithm
//!   (weights 7,3,1; `<`=0, `A..Z`=10..35). This is a true, specified algorithm — not a stub — and is
//!   tested against the check-digit examples documented in Doc 9303. It extracts the document number,
//!   nationality, date of birth, sex, and expiry, and validates every check digit including the
//!   composite. A document whose check digits do not agree is **rejected before issuance**.
//! * [`DocumentCapture`] — the hardware/scanning boundary (camera OCR of the MRZ, or NFC read of the
//!   ICAO LDS chip). [`SimulatedPassportScanner`] synthesizes a *valid* MRZ from supplied fields.
//! * [`PortraitCheck`] — the biometric boundary (liveness + 1:1 face match to the document portrait).
//!   [`AcceptingPortraitCheck`] performs **no** real biometrics; it only hashes the portrait bytes.
//! * [`IssuerRoots`] — the trust anchor: the committee's allowlist of trusted issuer identities.
//! * [`IngestPipeline`] — capture → validate MRZ → biometric check → derive `(subject, birth_year,
//!   image_hash, attributes)` → issue (optionally device-bound) a credential + holder secrets.
//!
//! ## HONESTY: what is real here, and what needs real-world infrastructure
//!
//! **Real and tested:** the ICAO 9303 MRZ parse + check-digit validation, the derivation of the
//! credential's committed fields from the validated document, and issuance/commitment.
//!
//! **Intentionally NOT faked — needs real infrastructure / your credentials:**
//! 1. **Capture** — actually reading the MRZ (camera OCR) or the passport's **NFC LDS chip** (with
//!    BAC/PACE and passive authentication against the issuing country's CSCA) needs device hardware
//!    and the document in hand. [`DocumentCapture`] is that boundary; the simulated scanner only
//!    *constructs* a well-formed MRZ.
//! 2. **Biometrics** — genuine **liveness detection** and **1:1 face matching** of a live capture to
//!    the document portrait need a biometric SDK/hardware. [`PortraitCheck`] is that boundary;
//!    [`AcceptingPortraitCheck`] does no matching.
//! 3. **Issuer signing keys / roots** — a production issuer signs in an **HSM**, and its identity is
//!    certified into the committee's [`IssuerRoots`]. Here issuers are seeded deterministically.
//! 4. **Passive authentication** — verifying the document's own issuer signature (SOD) against the
//!    national CSCA trust list is out of scope here (needs the live PKD trust list).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use idattr_cred::{HolderSecrets, IssuedCredential, Issuer};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod mrz;
pub use mrz::{Mrz, MrzError};

/// A document + portrait as produced by a capture device.
#[derive(Clone, Debug)]
pub struct CapturedDocument {
    /// MRZ line 1 (44 chars for TD3).
    pub mrz_line1: String,
    /// MRZ line 2 (44 chars for TD3).
    pub mrz_line2: String,
    /// The document portrait (e.g. JPEG bytes). Hashed into the credential's image commitment.
    pub portrait: Vec<u8>,
}

/// Errors across the ingestion pipeline.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IngestError {
    /// The capture device failed to produce a document.
    #[error("capture failed: {0}")]
    Capture(String),
    /// The MRZ did not parse or a check digit did not validate.
    #[error("document invalid: {0}")]
    Mrz(#[from] MrzError),
    /// The biometric (liveness / face-match) check failed.
    #[error("biometric check failed: {0}")]
    Biometric(String),
    /// The issuer is not in the trusted-issuer roots.
    #[error("issuer not trusted")]
    UntrustedIssuer,
}

/// The hardware/scanning boundary: obtain a [`CapturedDocument`]. A real implementation reads the
/// MRZ by camera OCR or the passport's NFC chip; this trait is where that plugs in.
pub trait DocumentCapture {
    /// Capture one document + portrait.
    ///
    /// # Errors
    /// [`IngestError::Capture`] if the device cannot produce a document.
    fn capture(&mut self) -> Result<CapturedDocument, IngestError>;
}

/// The biometric boundary: confirm the live subject is present and matches the document portrait. A
/// real implementation runs liveness + 1:1 face matching; this trait is where that plugs in.
pub trait PortraitCheck {
    /// Verify liveness + match against the document portrait, returning the bytes to commit to.
    ///
    /// # Errors
    /// [`IngestError::Biometric`] if liveness/matching fails.
    fn verify(&self, portrait: &[u8]) -> Result<(), IngestError>;
}

/// A **simulated** passport scanner: builds a *valid* TD3 MRZ (correct check digits) from supplied
/// fields and a synthetic portrait. It performs no real scanning — it is the stand-in at the
/// [`DocumentCapture`] boundary for tests and demos.
#[derive(Clone, Debug)]
pub struct SimulatedPassportScanner {
    /// 3-letter issuing state / nationality (e.g. "GBR").
    pub nationality: String,
    /// Up to 9-char document number.
    pub document_number: String,
    /// Date of birth as `YYMMDD`.
    pub dob_yymmdd: String,
    /// Sex marker: 'M', 'F', or '<'.
    pub sex: char,
    /// Expiry as `YYMMDD`.
    pub expiry_yymmdd: String,
    /// Surname (filler-encoded into line 1).
    pub surname: String,
    /// Given names.
    pub given_names: String,
    /// Synthetic portrait bytes.
    pub portrait: Vec<u8>,
}

impl DocumentCapture for SimulatedPassportScanner {
    fn capture(&mut self) -> Result<CapturedDocument, IngestError> {
        let (l1, l2) = mrz::build_td3(
            &self.nationality,
            &self.document_number,
            &self.dob_yymmdd,
            self.sex,
            &self.expiry_yymmdd,
            &self.surname,
            &self.given_names,
        )
        .map_err(IngestError::Mrz)?;
        Ok(CapturedDocument { mrz_line1: l1, mrz_line2: l2, portrait: self.portrait.clone() })
    }
}

/// A biometric check that performs **no real biometrics**: it accepts any non-empty portrait. The
/// honest stand-in at the [`PortraitCheck`] boundary.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcceptingPortraitCheck;

impl PortraitCheck for AcceptingPortraitCheck {
    fn verify(&self, portrait: &[u8]) -> Result<(), IngestError> {
        if portrait.is_empty() {
            return Err(IngestError::Biometric("empty portrait".into()));
        }
        Ok(())
    }
}

/// The committee's trust anchor: the set of issuer identities (`SHA-256(issuer Ed25519 key)`) that a
/// verifier accepts. In production these are certified per the committee cert model.
#[derive(Clone, Debug, Default)]
pub struct IssuerRoots {
    ids: Vec<[u8; 32]>,
}

impl IssuerRoots {
    /// An empty trust set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Trust this issuer identity.
    pub fn trust(&mut self, issuer_id: [u8; 32]) {
        if !self.ids.contains(&issuer_id) {
            self.ids.push(issuer_id);
        }
    }
    /// Whether an issuer identity is trusted.
    #[must_use]
    pub fn is_trusted(&self, issuer_id: &[u8; 32]) -> bool {
        self.ids.contains(issuer_id)
    }
}

/// The validated, derived inputs an issuer commits, extracted from a captured+validated document.
#[derive(Clone, Debug)]
pub struct DerivedIdentity {
    /// Opaque subject id used as the registry handle: `"{nationality}:{document_number}"`.
    pub subject: Vec<u8>,
    /// Birth year recovered from the MRZ date of birth (century pivot applied).
    pub birth_year: u64,
    /// `SHA-256` of the portrait — the value bound by the image commitment.
    pub image_hash: [u8; 32],
    /// Cleartext attributes (sorted): doc_type, nationality.
    pub attributes: Vec<(String, String)>,
}

/// Derive the credential inputs from a captured document (validates the MRZ first).
///
/// # Errors
/// [`IngestError::Mrz`] if the MRZ is malformed or a check digit fails.
pub fn derive_from_capture(doc: &CapturedDocument) -> Result<DerivedIdentity, IngestError> {
    let mrz = Mrz::parse_td3(&doc.mrz_line1, &doc.mrz_line2)?;
    let subject = format!("{}:{}", mrz.nationality, mrz.document_number).into_bytes();
    let image_hash: [u8; 32] = Sha256::digest(&doc.portrait).into();
    let attributes = vec![
        ("doc_type".to_string(), "passport".to_string()),
        ("nationality".to_string(), mrz.nationality.clone()),
    ];
    Ok(DerivedIdentity { subject, birth_year: mrz.birth_year, image_hash, attributes })
}

/// The issuer-side ingestion pipeline: ties a capture source, a biometric check, an [`Issuer`], and
/// the issuer's published policy together.
pub struct IngestPipeline<'a, C: DocumentCapture, B: PortraitCheck> {
    /// The capture device (hardware boundary).
    pub capture: C,
    /// The biometric check (biometric boundary).
    pub biometrics: B,
    /// The issuing authority.
    pub issuer: &'a Issuer,
    /// Policy version stamped onto issued credentials.
    pub policy_version: u64,
    /// Issue epoch stamped onto issued credentials.
    pub issued_epoch: u64,
}

impl<'a, C: DocumentCapture, B: PortraitCheck> IngestPipeline<'a, C, B> {
    /// Run the pipeline: capture → validate MRZ → biometric check → derive → issue a credential.
    /// `device_cert` optionally binds the credential to an enrolled, attested device
    /// ([`idattr_device`]); pass `None` for a device-less credential.
    ///
    /// # Errors
    /// Any [`IngestError`] from capture, MRZ validation, or the biometric check.
    pub fn enrol<R: RngCore + CryptoRng>(
        &mut self,
        device_cert: Option<[u8; 32]>,
        rng: &mut R,
    ) -> Result<(IssuedCredential, HolderSecrets, DerivedIdentity), IngestError> {
        let doc = self.capture.capture()?;
        let derived = derive_from_capture(&doc)?;
        self.biometrics.verify(&doc.portrait)?;

        let (cred, secrets) = match device_cert {
            Some(cert) => self.issuer.issue_with_device(
                &derived.subject,
                derived.birth_year,
                derived.image_hash,
                derived.attributes.clone(),
                self.policy_version,
                self.issued_epoch,
                cert,
                rng,
            ),
            None => self.issuer.issue(
                &derived.subject,
                derived.birth_year,
                derived.image_hash,
                derived.attributes.clone(),
                self.policy_version,
                self.issued_epoch,
                rng,
            ),
        };
        Ok((cred, secrets, derived))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idattr_zkp::{scalar_from_canonical, PedersenGens};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn scanner() -> SimulatedPassportScanner {
        SimulatedPassportScanner {
            nationality: "GBR".into(),
            document_number: "L898902C3".into(),
            dob_yymmdd: "740812".into(),
            sex: 'F',
            expiry_yymmdd: "401231".into(),
            surname: "ERIKSSON".into(),
            given_names: "ANNA MARIA".into(),
            portrait: b"<<synthetic-portrait-bytes>>".to_vec(),
        }
    }

    #[test]
    fn pipeline_issues_credential_committing_the_validated_birth_year() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut pipe = IngestPipeline {
            capture: scanner(),
            biometrics: AcceptingPortraitCheck,
            issuer: &issuer,
            policy_version: 1,
            issued_epoch: 1_700_000_000,
        };
        let (cred, secrets, derived) = pipe.enrol(None, &mut rng).unwrap();

        // birth year recovered from MRZ DOB 740812 (century pivot) = 1974
        assert_eq!(derived.birth_year, 1974);
        assert_eq!(secrets.birth_year, 1974);
        assert!(idattr_cred::verify_issuer_sig(&cred, &issuer.verifying_key()));

        // the published c_birth genuinely opens to the validated birth year with the holder blinding
        let gens = PedersenGens::default();
        let r_birth = scalar_from_canonical(&secrets.r_birth).unwrap();
        let expected = gens.commit(derived.birth_year, &r_birth).compress().to_bytes();
        assert_eq!(cred.public.c_birth, expected);

        // subject is derived from the document
        assert_eq!(secrets.image_hash, derived.image_hash);
        assert_eq!(derived.subject, b"GBR:L898902C3");
    }

    #[test]
    fn tampered_mrz_is_rejected_before_issuance() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let issuer = Issuer::from_seed([5u8; 32]);
        // a scanner whose produced MRZ we corrupt by wrapping capture
        struct CorruptScanner(SimulatedPassportScanner);
        impl DocumentCapture for CorruptScanner {
            fn capture(&mut self) -> Result<CapturedDocument, IngestError> {
                let mut d = self.0.capture()?;
                // flip a digit in the DOB field (index 13) so its check digit no longer matches
                let mut b = d.mrz_line2.into_bytes();
                b[13] = if b[13] == b'7' { b'8' } else { b'7' };
                d.mrz_line2 = String::from_utf8(b).unwrap();
                Ok(d)
            }
        }
        let mut pipe = IngestPipeline {
            capture: CorruptScanner(scanner()),
            biometrics: AcceptingPortraitCheck,
            issuer: &issuer,
            policy_version: 1,
            issued_epoch: 1,
        };
        let err = pipe.enrol(None, &mut rng).unwrap_err();
        assert!(matches!(err, IngestError::Mrz(_)), "got {err:?}");
    }

    #[test]
    fn empty_portrait_fails_biometric_boundary() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut s = scanner();
        s.portrait = Vec::new();
        let mut pipe = IngestPipeline {
            capture: s,
            biometrics: AcceptingPortraitCheck,
            issuer: &issuer,
            policy_version: 1,
            issued_epoch: 1,
        };
        assert!(matches!(pipe.enrol(None, &mut rng), Err(IngestError::Biometric(_))));
    }

    #[test]
    fn issuer_roots_trust_set() {
        let issuer = Issuer::from_seed([5u8; 32]);
        let mut roots = IssuerRoots::new();
        assert!(!roots.is_trusted(&issuer.id()));
        roots.trust(issuer.id());
        assert!(roots.is_trusted(&issuer.id()));
        let other = Issuer::from_seed([6u8; 32]);
        assert!(!roots.is_trusted(&other.id()));
    }
}
