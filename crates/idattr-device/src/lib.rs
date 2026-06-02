//! Device binding for identity attribution (SCARCITY honesty boundary #2).
//!
//! A holder's credential and its ZK predicate proofs say nothing about *which device* presents
//! them: a leaked credential + its blindings could be replayed from anywhere. This crate binds a
//! presentation to a **hardware-attested, non-exportable device key** that the issuer certified at
//! enrolment, so a verifier additionally learns "this proof was produced on the enrolled, genuine
//! device, right now (fresh challenge)".
//!
//! The interface mirrors the SCARCITY device domain (`scarcity-system/crates/device`,
//! REQ-DEVICE-/REQ-ATTEST-) but on this workspace's own Ed25519 primitives (as used by
//! [`idattr_cred`]), so the workspace stays self-contained:
//!
//! * [`Attestation`] — a quote over the running app [`measurement`](Attestation::measurement),
//!   the [`device_pub`](Attestation::device_pub), a verifier-supplied freshness nonce, and the
//!   non-exportability flag, signed by the platform attestation root.
//! * [`AttestationPolicy`] + [`verify_attestation`] — fail-closed verification: genuine root
//!   signature, measurement on the allowlist, device key non-exportable, nonce fresh.
//! * [`device_cert_commitment`] — binds `(device_pub, measurement)` into a 32-byte commitment the
//!   issuer embeds in the credential, so the credential names its enrolled device.
//! * [`DeviceBinding`] / [`bind`] / [`verify_binding`] — the device signs `H(domain ‖ nonce ‖
//!   presentation)`; the verifier checks the attestation, the binding signature under the attested
//!   device key, and that the attested device is the credential's enrolled one.
//!
//! ## HONESTY: software emulation vs. genuine hardware
//!
//! [`SoftwareDeviceSee`] is a **software emulation**. It models the *exact API flow and the
//! verifier's checks*, but its "non-exportable" device key is an ordinary in-process Ed25519 key
//! and its attestation root is a local key, **not** a secure element. It MUST NOT be presented as a
//! genuine hardware attestation. Genuine non-exportability + a hardware-rooted attestation chain
//! require the `scarcity-device-client` (Android StrongBox / TEE) on **physical secure-element
//! hardware**, with the vendor attestation root verified off-device — see that project's README.
//! This crate is the verifier-side interface those real quotes plug into.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// The platform attestation-root public key type (Ed25519), re-exported so verifiers need not
/// depend on `ed25519-dalek` directly.
pub use ed25519_dalek::VerifyingKey as AttestationRootKey;

const ATTEST_DOMAIN: &[u8] = b"idattr-device/attestation/v1";
const BIND_DOMAIN: &[u8] = b"idattr-device/binding/v1";
const CERT_DOMAIN: &[u8] = b"idattr-device/device-cert/v1";

/// Device-domain errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceError {
    /// Attestation did not verify (root signature, measurement allowlist, non-export, freshness).
    #[error("attestation failed")]
    AttestationFailed,
    /// The presentation binding did not verify (signature, freshness, or wrong/uncertified device).
    #[error("device binding failed")]
    BindingFailed,
    /// Key construction / RNG failure.
    #[error("device key error")]
    KeyError,
}

/// A hardware-signed attestation quote. Proves the running app measurement, the device public key,
/// freshness (the verifier's nonce), and that the device key is non-exportable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// Measurement (hash) of the running SEE application; checked against the policy allowlist.
    pub measurement: [u8; 32],
    /// The device public key (Ed25519). Its private half never leaves the SEE.
    pub device_pub: [u8; 32],
    /// The verifier-supplied freshness nonce (anti-replay).
    pub nonce: Vec<u8>,
    /// Whether the device key is hardware-non-exportable (MUST be true to verify).
    pub non_exportable: bool,
    /// Ed25519 signature over [`Attestation::body`] by the platform attestation root.
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Canonical attestation body that the root signs (domain-separated, length-prefixed nonce).
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(ATTEST_DOMAIN.len() + 32 + 32 + 1 + 8 + self.nonce.len());
        b.extend_from_slice(ATTEST_DOMAIN);
        b.extend_from_slice(&self.measurement);
        b.extend_from_slice(&self.device_pub);
        b.push(u8::from(self.non_exportable));
        b.extend_from_slice(&(self.nonce.len() as u64).to_le_bytes());
        b.extend_from_slice(&self.nonce);
        b
    }
}

/// The attestation policy a verifier enforces: the allowlist of approved application measurements
/// and the platform attestation-root public key.
#[derive(Clone, Debug)]
pub struct AttestationPolicy {
    /// Approved application measurements (the committee's versioned allowlist).
    pub measurement_allowlist: Vec<[u8; 32]>,
    /// The platform attestation root verifying key.
    pub root: AttestationRootKey,
}

/// Verify an attestation **fail-closed**: the device key is non-exportable, the nonce is the fresh
/// one we issued, the measurement is on the allowlist, and the signature is valid under the root.
///
/// # Errors
/// [`DeviceError::AttestationFailed`] on any failing check.
pub fn verify_attestation(
    att: &Attestation,
    policy: &AttestationPolicy,
    expected_nonce: &[u8],
) -> Result<(), DeviceError> {
    if !att.non_exportable {
        return Err(DeviceError::AttestationFailed);
    }
    if att.nonce.as_slice() != expected_nonce {
        return Err(DeviceError::AttestationFailed); // freshness / replay
    }
    if !policy.measurement_allowlist.contains(&att.measurement) {
        return Err(DeviceError::AttestationFailed);
    }
    let sig_bytes: [u8; 64] = att
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| DeviceError::AttestationFailed)?;
    let sig = Signature::from_bytes(&sig_bytes);
    policy
        .root
        .verify(&att.body(), &sig)
        .map_err(|_| DeviceError::AttestationFailed)
}

/// Bind `(device_pub, measurement)` into a 32-byte device certificate commitment. The issuer
/// embeds this in the credential at enrolment, so the credential names exactly which attested
/// device may present it.
#[must_use]
pub fn device_cert_commitment(device_pub: &[u8; 32], measurement: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CERT_DOMAIN);
    h.update(device_pub);
    h.update(measurement);
    h.finalize().into()
}

/// The digest a device signs to bind a presentation: `H(domain ‖ len‖nonce ‖ len‖transcript)`.
fn binding_digest(nonce: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(BIND_DOMAIN);
    h.update((nonce.len() as u64).to_le_bytes());
    h.update(nonce);
    h.update((transcript.len() as u64).to_le_bytes());
    h.update(transcript);
    h.finalize().into()
}

/// A device-bound presentation: an [`Attestation`] plus the device's signature over the
/// presentation transcript bound to the verifier's fresh nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBinding {
    /// The attestation quote for the signing device.
    pub attestation: Attestation,
    /// Ed25519 signature by the attested device key over [`binding_digest`].
    pub binding_sig: Vec<u8>,
}

/// A **software-emulated** secure execution environment holding a (software) non-exportable device
/// key and the platform attestation root. See the crate-level HONESTY note: this is software-grade
/// and is NOT a genuine hardware attestation.
pub struct SoftwareDeviceSee {
    dk: SigningKey,
    device_pub: [u8; 32],
    measurement: [u8; 32],
    attest_root: SigningKey,
}

impl SoftwareDeviceSee {
    /// Construct an emulated SEE: generate a (software) device key, record the app `measurement`,
    /// and hold the platform attestation root seed (emulator).
    pub fn new<R: RngCore + CryptoRng>(
        measurement: [u8; 32],
        attest_root_seed: [u8; 32],
        rng: &mut R,
    ) -> Self {
        let mut dk_seed = [0u8; 32];
        rng.fill_bytes(&mut dk_seed);
        let dk = SigningKey::from_bytes(&dk_seed);
        let device_pub = dk.verifying_key().to_bytes();
        Self {
            dk,
            device_pub,
            measurement,
            attest_root: SigningKey::from_bytes(&attest_root_seed),
        }
    }

    /// The device public key (the only public output of the device key; the private half has no
    /// accessor — there is no method that returns it, mirroring REQ-ACCESS of the SEE).
    #[must_use]
    pub fn device_pub(&self) -> [u8; 32] {
        self.device_pub
    }

    /// The app measurement this SEE reports.
    #[must_use]
    pub fn measurement(&self) -> [u8; 32] {
        self.measurement
    }

    /// The platform attestation-root verifying key (what a verifier pins in its [`AttestationPolicy`]).
    #[must_use]
    pub fn attestation_root(&self) -> AttestationRootKey {
        self.attest_root.verifying_key()
    }

    /// This device's certificate commitment, for the issuer to embed in the credential.
    #[must_use]
    pub fn device_cert(&self) -> [u8; 32] {
        device_cert_commitment(&self.device_pub, &self.measurement)
    }

    /// Produce a fresh attestation quote over `nonce`.
    #[must_use]
    pub fn attest(&self, nonce: &[u8]) -> Attestation {
        let mut att = Attestation {
            measurement: self.measurement,
            device_pub: self.device_pub,
            nonce: nonce.to_vec(),
            non_exportable: true,
            signature: Vec::new(),
        };
        let sig: Signature = self.attest_root.sign(&att.body());
        att.signature = sig.to_bytes().to_vec();
        att
    }

    /// Bind a presentation: attest over `nonce`, then sign `H(domain ‖ nonce ‖ transcript)` with the
    /// device key. The verifier recovers the device key from the attestation and checks both.
    #[must_use]
    pub fn bind(&self, nonce: &[u8], transcript: &[u8]) -> DeviceBinding {
        let attestation = self.attest(nonce);
        let sig: Signature = self.dk.sign(&binding_digest(nonce, transcript));
        DeviceBinding {
            attestation,
            binding_sig: sig.to_bytes().to_vec(),
        }
    }
}

/// Verify a device-bound presentation **fail-closed**:
/// 1. the attestation is valid under `policy` and the fresh `expected_nonce`;
/// 2. the binding signature is valid over `transcript`+nonce under the **attested** device key;
/// 3. the attested device is the credential's enrolled one (`device_cert` match).
///
/// # Errors
/// [`DeviceError::AttestationFailed`] or [`DeviceError::BindingFailed`] on the first failing check.
pub fn verify_binding(
    binding: &DeviceBinding,
    policy: &AttestationPolicy,
    expected_nonce: &[u8],
    transcript: &[u8],
    expected_cert: &[u8; 32],
) -> Result<(), DeviceError> {
    verify_attestation(&binding.attestation, policy, expected_nonce)?;

    let device_pub = VerifyingKey::from_bytes(&binding.attestation.device_pub)
        .map_err(|_| DeviceError::BindingFailed)?;
    let sig_bytes: [u8; 64] = binding
        .binding_sig
        .as_slice()
        .try_into()
        .map_err(|_| DeviceError::BindingFailed)?;
    let sig = Signature::from_bytes(&sig_bytes);
    device_pub
        .verify(&binding_digest(expected_nonce, transcript), &sig)
        .map_err(|_| DeviceError::BindingFailed)?;

    let cert = device_cert_commitment(
        &binding.attestation.device_pub,
        &binding.attestation.measurement,
    );
    if &cert != expected_cert {
        return Err(DeviceError::BindingFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const MEAS: [u8; 32] = [0xab; 32];
    const ROOT_SEED: [u8; 32] = [0x11; 32];

    fn see(rng: &mut ChaCha20Rng) -> SoftwareDeviceSee {
        SoftwareDeviceSee::new(MEAS, ROOT_SEED, rng)
    }

    fn policy(see: &SoftwareDeviceSee) -> AttestationPolicy {
        AttestationPolicy {
            measurement_allowlist: vec![MEAS],
            root: see.attestation_root(),
        }
    }

    #[test]
    fn attestation_roundtrip_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let d = see(&mut rng);
        let nonce = b"verifier-challenge-1";
        let att = d.attest(nonce);
        assert!(verify_attestation(&att, &policy(&d), nonce).is_ok());
    }

    #[test]
    fn attestation_rejects_non_exportable_false() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let d = see(&mut rng);
        let nonce = b"n";
        let mut att = d.attest(nonce);
        att.non_exportable = false; // claim exportable -> reject before sig check
        assert_eq!(verify_attestation(&att, &policy(&d), nonce), Err(DeviceError::AttestationFailed));
    }

    #[test]
    fn attestation_rejects_stale_nonce_and_tamper() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let d = see(&mut rng);
        let att = d.attest(b"fresh");
        // verifier expected a different (fresh) nonce -> replay rejected
        assert_eq!(verify_attestation(&att, &policy(&d), b"other"), Err(DeviceError::AttestationFailed));
        // tampering the measurement breaks the root signature
        let mut t = att.clone();
        t.measurement = [0xff; 32];
        assert_eq!(verify_attestation(&t, &policy(&d), b"fresh"), Err(DeviceError::AttestationFailed));
    }

    #[test]
    fn attestation_rejects_off_allowlist_measurement() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let d = SoftwareDeviceSee::new([0x01; 32], ROOT_SEED, &mut rng); // measurement not on allowlist
        let nonce = b"n";
        let att = d.attest(nonce);
        let pol = AttestationPolicy { measurement_allowlist: vec![MEAS], root: d.attestation_root() };
        assert_eq!(verify_attestation(&att, &pol, nonce), Err(DeviceError::AttestationFailed));
    }

    #[test]
    fn attestation_rejects_wrong_root() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let d = see(&mut rng);
        let nonce = b"n";
        let att = d.attest(nonce);
        let other = SigningKey::from_bytes(&[0x22; 32]).verifying_key();
        let pol = AttestationPolicy { measurement_allowlist: vec![MEAS], root: other };
        assert_eq!(verify_attestation(&att, &pol, nonce), Err(DeviceError::AttestationFailed));
    }

    #[test]
    fn binding_roundtrip_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(6);
        let d = see(&mut rng);
        let nonce = b"challenge";
        let transcript = b"the canonical presentation bytes";
        let binding = d.bind(nonce, transcript);
        assert!(verify_binding(&binding, &policy(&d), nonce, transcript, &d.device_cert()).is_ok());
    }

    #[test]
    fn binding_rejects_tampered_transcript() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let d = see(&mut rng);
        let nonce = b"challenge";
        let binding = d.bind(nonce, b"original presentation");
        assert_eq!(
            verify_binding(&binding, &policy(&d), nonce, b"swapped presentation", &d.device_cert()),
            Err(DeviceError::BindingFailed)
        );
    }

    #[test]
    fn binding_rejects_replayed_nonce() {
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let d = see(&mut rng);
        let transcript = b"p";
        let binding = d.bind(b"old-nonce", transcript);
        // verifier now demands a fresh nonce; the replayed binding fails (at attestation)
        assert_eq!(
            verify_binding(&binding, &policy(&d), b"new-nonce", transcript, &d.device_cert()),
            Err(DeviceError::AttestationFailed)
        );
    }

    #[test]
    fn binding_rejects_uncertified_device() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let enrolled = see(&mut rng);
        let attacker = see(&mut rng); // different device key, same (allowlisted) measurement
        let nonce = b"challenge";
        let transcript = b"p";
        // attacker produces a perfectly valid attestation+binding for ITS key...
        let binding = attacker.bind(nonce, transcript);
        // ...but the credential names the ENROLLED device's cert -> cert mismatch -> reject
        assert_eq!(
            verify_binding(&binding, &policy(&enrolled), nonce, transcript, &enrolled.device_cert()),
            Err(DeviceError::BindingFailed)
        );
        // sanity: the attacker's binding does verify against the attacker's own cert
        assert!(verify_binding(&binding, &policy(&attacker), nonce, transcript, &attacker.device_cert()).is_ok());
    }

    #[test]
    fn device_cert_is_deterministic_and_binds_both_inputs() {
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let d = see(&mut rng);
        assert_eq!(d.device_cert(), device_cert_commitment(&d.device_pub(), &d.measurement()));
        // a different measurement gives a different cert
        assert_ne!(d.device_cert(), device_cert_commitment(&d.device_pub(), &[0x00; 32]));
    }

    fn hx32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().as_slice().try_into().unwrap()
    }

    /// Cross-implementation known-answer vector produced by the standalone **`tee-sim`** simulator
    /// (`Property/tee-sim`, its `kat` command + pinned lib test). A real device-client / TEE
    /// produces quotes off-device; this proves the simulator's wire format is byte-for-byte
    /// compatible with THIS verifier — the simulator's Ed25519 signatures verify here under a body
    /// reconstructed from the quote fields. Vector: dk_seed=01×32, measurement=7e×32, root_seed=42×32.
    #[test]
    fn interop_kat_from_tee_sim_verifies() {
        let measurement = [0x7e_u8; 32];
        let device_pub = hx32("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c");
        let root_pub = hx32("2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12");
        let attest_sig = hex::decode("d95164bdf1b2c9999c7fcb084f02a4c7474f7615dd94b0e1bcbd27a2954e0ce16b65670d867aef539ad15d76fd30712ba1418a370b2181e4a235651d907cae0f").unwrap();
        let binding_sig = hex::decode("0f2f41fb63cc1acd672f0be23ed1069f4a43158a04c9f0143af68fe69f32006d368efed4c333fc9628ac705b7a3bc82a737f8334e0408d7cc5209a7a61913503").unwrap();
        let nonce = b"idattr-kat-nonce";
        let transcript = b"idattr-kat-transcript";

        let policy = AttestationPolicy {
            measurement_allowlist: vec![measurement],
            root: AttestationRootKey::from_bytes(&root_pub).unwrap(),
        };
        let att = Attestation {
            measurement,
            device_pub,
            nonce: nonce.to_vec(),
            non_exportable: true,
            signature: attest_sig,
        };
        assert!(
            verify_attestation(&att, &policy, nonce).is_ok(),
            "a tee-sim attestation quote must verify under idattr-device"
        );

        // the device cert the simulator reports matches this crate's commitment over the same inputs
        let expected_cert = device_cert_commitment(&device_pub, &measurement);
        assert_eq!(
            hex::encode(expected_cert),
            "467c88c3034146ef5a3b993156a3ceac61501696dd6783a6b36c3bf1c037fd58"
        );
        let binding = DeviceBinding { attestation: att, binding_sig };
        assert!(
            verify_binding(&binding, &policy, nonce, transcript, &expected_cert).is_ok(),
            "a tee-sim device binding must verify under idattr-device"
        );
    }
}
