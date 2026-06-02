//! Zero-knowledge predicates for identity attribution (SCARCITY 09 spirit: prove a fact
//! about an attested credential without revealing the credential).
//!
//! Everything is built on the Ristretto group (`curve25519-dalek` v4) with Pedersen
//! commitments `C = v·G + r·H`, where `G` is the Ristretto basepoint and `H` is a second
//! generator with unknown discrete-log relative to `G` (hash-to-point of a fixed label).
//!
//! Three primitives, all non-interactive via Fiat–Shamir (SHA-512 transcript):
//!
//! * [`PedersenGens`] / [`commit`] — commit to an attribute value with a blinding the holder keeps.
//! * [`RangeProof`] — prove a committed value lies in `[0, 2^N)` by committing its bits and
//!   giving a Schnorr-OR proof that each bit is `0` or `1`; the bit commitments' weighted sum
//!   equals the value commitment, so the value is pinned. This is what powers
//!   [`prove_age_at_least`] — "I am over 21" — without revealing the birth year.
//! * [`OpeningProof`] — a sigma proof that a commitment opens to a *specific public value*,
//!   used to bind a revealed image/photo hash to the issuer-committed one ([`prove_image_binding`]).
//!
//! These are deliberately self-contained (no external proof-system dependency) so the whole
//! thing compiles and is auditable. The age range proof here is linear (one `BitProof` per
//! bit); a holder can federate to the AnchorChain Bulletproofs backend for a *logarithmic* proof
//! of the **same** age statement — see `anchorchain/packages/privacy/src/agebridge.ts`
//! (`proveAgeAtLeastBP` / `verifyAgeAtLeastBP`), whose verifier recomputes `C_delta` from the
//! issuer commitment exactly as [`verify_age_at_least`] does. The two backends are over different
//! groups (Ristretto here, secp256k1 there), so the bridge federates the statement, not a shared
//! commitment: to use it the issuer also commits the birth year in secp256k1.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

// Re-export the group types so downstream crates need not depend on curve25519-dalek directly.
pub use curve25519_dalek::ristretto::RistrettoPoint as Commitment;
pub use curve25519_dalek::scalar::Scalar as ScalarValue;

/// Decompress a commitment point from its 32-byte compressed form (e.g. a credential's
/// `c_birth` / `c_image`). Returns `None` if the bytes are not a valid Ristretto point.
#[must_use]
pub fn point_from_bytes(b: &[u8; 32]) -> Option<RistrettoPoint> {
    decompress(b)
}

/// Reconstruct a scalar (e.g. a stored blinding) from its 32-byte canonical form.
#[must_use]
pub fn scalar_from_canonical(b: &[u8; 32]) -> Option<Scalar> {
    scalar(b)
}

/// Number of bits a [`RangeProof`] covers: values in `[0, 2^32)`. Ample for any age/year delta.
pub const RANGE_BITS: usize = 32;

/// Pedersen generators `G` (value) and `H` (blinding), `H` with unknown dlog wrt `G`.
#[derive(Clone, Copy, Debug)]
pub struct PedersenGens {
    /// Value generator (the Ristretto basepoint).
    pub g: RistrettoPoint,
    /// Blinding generator (hash-to-point of a fixed label).
    pub h: RistrettoPoint,
}

impl Default for PedersenGens {
    fn default() -> Self {
        // H = hash-to-point of a domain label; nobody knows log_G(H).
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&Sha512::digest(b"idattr-zkp/pedersen/H/v1"));
        Self {
            g: RISTRETTO_BASEPOINT_POINT,
            h: RistrettoPoint::from_uniform_bytes(&wide),
        }
    }
}

impl PedersenGens {
    /// Commit to `value` with blinding `r`: `value·G + r·H`.
    #[must_use]
    pub fn commit(&self, value: u64, r: &Scalar) -> RistrettoPoint {
        Scalar::from(value) * self.g + r * self.h
    }

    /// Commit to an arbitrary scalar value (e.g. a hashed image) with blinding `r`.
    #[must_use]
    pub fn commit_scalar(&self, value: &Scalar, r: &Scalar) -> RistrettoPoint {
        value * self.g + r * self.h
    }
}

/// A fresh random blinding scalar.
#[must_use]
pub fn random_blinding<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    Scalar::random(rng)
}

/// Map 32 bytes (e.g. an image SHA-256) into a scalar attribute value.
#[must_use]
pub fn scalar_from_bytes32(b: &[u8; 32]) -> Scalar {
    Scalar::from_bytes_mod_order(*b)
}

// ---- Fiat–Shamir transcript --------------------------------------------------------------

/// A running SHA-512 transcript; challenges are derived from everything appended so far.
#[derive(Clone)]
struct Transcript(Sha512);

impl Transcript {
    fn new(label: &[u8]) -> Self {
        let mut h = Sha512::new();
        h.update(b"idattr-zkp/transcript/v1");
        h.update((label.len() as u64).to_le_bytes());
        h.update(label);
        Self(h)
    }
    fn append_point(&mut self, label: &[u8], p: &RistrettoPoint) {
        self.0.update(label);
        self.0.update(p.compress().to_bytes());
    }
    fn append_bytes(&mut self, label: &[u8], b: &[u8]) {
        self.0.update(label);
        self.0.update((b.len() as u64).to_le_bytes());
        self.0.update(b);
    }
    /// Derive a challenge scalar, folding it back so subsequent challenges differ.
    fn challenge(&mut self, label: &[u8]) -> Scalar {
        self.0.update(label);
        let bytes = self.0.clone().finalize();
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&bytes);
        let c = Scalar::from_bytes_mod_order_wide(&wide);
        // fold the challenge in so the transcript advances
        self.0.update(c.as_bytes());
        c
    }
}

// ---- Schnorr-OR proof that a commitment hides 0 or 1 --------------------------------------

/// One bit's OR proof: `C` commits to `0` (`C = r·H`) **or** `1` (`C - G = r·H`).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct BitProof {
    c: [u8; 32], // commitment to the bit
    a0: [u8; 32],
    a1: [u8; 32],
    e0: [u8; 32], // sub-challenge for branch 0
    e1: [u8; 32], // sub-challenge for branch 1 (e0+e1 = challenge)
    s0: [u8; 32],
    s1: [u8; 32],
}

fn prove_bit<R: RngCore + CryptoRng>(
    gens: &PedersenGens,
    transcript: &mut Transcript,
    bit: u8,
    r: &Scalar,
    rng: &mut R,
) -> (RistrettoPoint, BitProof) {
    // C = bit·G + r·H ; P0 = C (=r·H if bit 0) ; P1 = C - G (=r·H if bit 1)
    let c_point = gens.commit(u64::from(bit), r);
    let p0 = c_point;
    let p1 = c_point - gens.g;

    // Real branch = `bit`; the other branch is simulated. `k` is the real-branch nonce;
    // `e_fake`/`s_fake` are the simulated sub-challenge/response for the fake branch.
    let k = Scalar::random(rng);
    let (a0, a1, e_fake, s_fake) = if bit == 0 {
        // real branch 0: A0 = k·H ; fake branch 1: pick e1,s1 ; A1 = s1·H - e1·P1
        let e1 = Scalar::random(rng);
        let s1 = Scalar::random(rng);
        (k * gens.h, s1 * gens.h - e1 * p1, e1, s1)
    } else {
        // real branch 1: A1 = k·H ; fake branch 0
        let e0 = Scalar::random(rng);
        let s0 = Scalar::random(rng);
        (s0 * gens.h - e0 * p0, k * gens.h, e0, s0)
    };

    // Challenge binds C, A0, A1.
    let mut t = transcript.clone();
    t.append_point(b"C", &c_point);
    t.append_point(b"A0", &a0);
    t.append_point(b"A1", &a1);
    let e = t.challenge(b"bit-e");
    *transcript = t;

    let (e0, e1, s0, s1) = if bit == 0 {
        let e0 = e - e_fake;
        (e0, e_fake, k + e0 * r, s_fake) // P0 = r·H
    } else {
        let e1 = e - e_fake;
        (e_fake, e1, s_fake, k + e1 * r) // P1 = r·H
    };

    let proof = BitProof {
        c: c_point.compress().to_bytes(),
        a0: a0.compress().to_bytes(),
        a1: a1.compress().to_bytes(),
        e0: e0.to_bytes(),
        e1: e1.to_bytes(),
        s0: s0.to_bytes(),
        s1: s1.to_bytes(),
    };
    (c_point, proof)
}

fn decompress(b: &[u8; 32]) -> Option<RistrettoPoint> {
    CompressedRistretto::from_slice(b).ok()?.decompress()
}
fn scalar(b: &[u8; 32]) -> Option<Scalar> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*b))
}

fn verify_bit(
    gens: &PedersenGens,
    transcript: &mut Transcript,
    proof: &BitProof,
) -> Option<RistrettoPoint> {
    let c_point = decompress(&proof.c)?;
    let a0 = decompress(&proof.a0)?;
    let a1 = decompress(&proof.a1)?;
    let e0 = scalar(&proof.e0)?;
    let e1 = scalar(&proof.e1)?;
    let s0 = scalar(&proof.s0)?;
    let s1 = scalar(&proof.s1)?;

    let mut t = transcript.clone();
    t.append_point(b"C", &c_point);
    t.append_point(b"A0", &a0);
    t.append_point(b"A1", &a1);
    let e = t.challenge(b"bit-e");
    *transcript = t;

    if e0 + e1 != e {
        return None;
    }
    let p0 = c_point;
    let p1 = c_point - gens.g;
    // s_i·H == A_i + e_i·P_i
    if s0 * gens.h != a0 + e0 * p0 {
        return None;
    }
    if s1 * gens.h != a1 + e1 * p1 {
        return None;
    }
    Some(c_point)
}

// ---- Range proof -------------------------------------------------------------------------

/// A proof that a Pedersen commitment hides a value in `[0, 2^RANGE_BITS)`.
///
/// The verifier is given the value commitment out-of-band (for age it is *derived* from public
/// constants and the issuer's birth-year commitment, so the verifier never trusts the prover's
/// own commitment). The proof carries one [`BitProof`] per bit; the weighted sum of the bit
/// commitments must equal the value commitment, pinning the value to its bits.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RangeProof {
    bits: Vec<BitProof>,
}

/// Prove that `value` (with blinding `r`, committed as `value·G + r·H`) is in `[0, 2^RANGE_BITS)`.
///
/// Returns the proof. Fails (`None`) if `value` does not fit in `RANGE_BITS`.
#[must_use]
pub fn prove_range<R: RngCore + CryptoRng>(
    gens: &PedersenGens,
    label: &[u8],
    value: u64,
    r: &Scalar,
    rng: &mut R,
) -> Option<RangeProof> {
    if RANGE_BITS < 64 && value >= (1u64 << RANGE_BITS) {
        return None;
    }
    let mut transcript = Transcript::new(label);
    transcript.append_bytes(b"range-bits", &(RANGE_BITS as u64).to_le_bytes());

    // Per-bit blindings r_i chosen so that Σ 2^i r_i = r (set r_0 last to absorb the remainder).
    let mut r_bits: Vec<Scalar> = (0..RANGE_BITS).map(|_| Scalar::random(rng)).collect();
    let mut acc = Scalar::ZERO;
    let mut pow = Scalar::ONE;
    let two = Scalar::from(2u64);
    for i in 1..RANGE_BITS {
        pow *= two; // pow = 2^i
        acc += pow * r_bits[i];
    }
    // r = r_0 + Σ_{i>=1} 2^i r_i  ⇒  r_0 = r - acc
    r_bits[0] = r - acc;

    let mut bits = Vec::with_capacity(RANGE_BITS);
    for i in 0..RANGE_BITS {
        let b = ((value >> i) & 1) as u8;
        let (_c, p) = prove_bit(gens, &mut transcript, b, &r_bits[i], rng);
        bits.push(p);
    }
    Some(RangeProof { bits })
}

/// Verify a [`RangeProof`] against the value commitment `c_value`.
#[must_use]
pub fn verify_range(
    gens: &PedersenGens,
    label: &[u8],
    proof: &RangeProof,
    c_value: &RistrettoPoint,
) -> bool {
    if proof.bits.len() != RANGE_BITS {
        return false;
    }
    let mut transcript = Transcript::new(label);
    transcript.append_bytes(b"range-bits", &(RANGE_BITS as u64).to_le_bytes());

    let mut weighted_sum = RistrettoPoint::default();
    let two = Scalar::from(2u64);
    let mut pow = Scalar::ONE;
    for (i, bp) in proof.bits.iter().enumerate() {
        let Some(c_i) = verify_bit(gens, &mut transcript, bp) else {
            return false;
        };
        if i == 0 {
            weighted_sum = c_i;
        } else {
            pow *= two;
            weighted_sum += pow * c_i;
        }
    }
    // Σ 2^i C_i must equal the value commitment.
    &weighted_sum == c_value
}

// ---- Age predicate -----------------------------------------------------------------------

/// The verifier-recomputable value commitment for an age proof:
/// `C_delta = (threshold_year)·G - C_birth`, which commits to `delta = threshold_year - birth_year`
/// with blinding `-r_birth`. `delta ∈ [0, 2^RANGE_BITS)` ⇔ `birth_year ≤ threshold_year`.
#[must_use]
pub fn age_value_commitment(
    gens: &PedersenGens,
    threshold_year: u64,
    c_birth: &RistrettoPoint,
) -> RistrettoPoint {
    Scalar::from(threshold_year) * gens.g - c_birth
}

/// Prove "age ≥ (current_year - birth_year)" i.e. `birth_year ≤ threshold_year`, where
/// `threshold_year = current_year - min_age`. The holder supplies the secret `birth_year` and the
/// issuer-chosen blinding `r_birth` (the opening of the published `C_birth`). Reveals nothing about
/// `birth_year` beyond the predicate. Returns `None` if the holder is in fact under-age.
#[must_use]
pub fn prove_age_at_least<R: RngCore + CryptoRng>(
    gens: &PedersenGens,
    birth_year: u64,
    r_birth: &Scalar,
    threshold_year: u64,
    rng: &mut R,
) -> Option<RangeProof> {
    if birth_year > threshold_year {
        return None; // under-age: no honest proof exists
    }
    let delta = threshold_year - birth_year;
    // C_delta commits to `delta` with blinding `-r_birth`.
    let neg_r = -r_birth;
    prove_range(gens, b"idattr-age", delta, &neg_r, rng)
}

/// Verify an age proof against the issuer's published birth-year commitment.
#[must_use]
pub fn verify_age_at_least(
    gens: &PedersenGens,
    c_birth: &RistrettoPoint,
    threshold_year: u64,
    proof: &RangeProof,
) -> bool {
    let c_delta = age_value_commitment(gens, threshold_year, c_birth);
    verify_range(gens, b"idattr-age", proof, &c_delta)
}

// ---- Image/photo binding (sigma opening proof) -------------------------------------------

/// A sigma proof that a commitment `C = value·G + r·H` opens to a *specific public* `value`
/// (the verifier learns `value`, learns nothing about `r`). Used to bind a revealed image hash
/// to the issuer-committed one.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OpeningProof {
    a: [u8; 32],
    s: [u8; 32],
}

/// Prove that `c` opens to the public scalar `value` under blinding `r` (`c = value·G + r·H`).
#[must_use]
pub fn prove_image_binding<R: RngCore + CryptoRng>(
    gens: &PedersenGens,
    c: &RistrettoPoint,
    value: &Scalar,
    r: &Scalar,
    rng: &mut R,
) -> OpeningProof {
    // Statement: C - value·G = r·H. Schnorr PoK of r wrt base H.
    let k = Scalar::random(rng);
    let a = k * gens.h;
    let mut t = Transcript::new(b"idattr-image");
    t.append_point(b"C", c);
    t.append_bytes(b"value", value.as_bytes());
    t.append_point(b"A", &a);
    let e = t.challenge(b"e");
    let s = k + e * r;
    OpeningProof {
        a: a.compress().to_bytes(),
        s: s.to_bytes(),
    }
}

/// Verify an [`OpeningProof`] that `c` opens to public `value`.
#[must_use]
pub fn verify_image_binding(
    gens: &PedersenGens,
    c: &RistrettoPoint,
    value: &Scalar,
    proof: &OpeningProof,
) -> bool {
    let Some(a) = decompress(&proof.a) else {
        return false;
    };
    let Some(s) = scalar(&proof.s) else {
        return false;
    };
    let mut t = Transcript::new(b"idattr-image");
    t.append_point(b"C", c);
    t.append_bytes(b"value", value.as_bytes());
    t.append_point(b"A", &a);
    let e = t.challenge(b"e");
    // s·H == A + e·(C - value·G)
    let target = a + e * (c - value * gens.g);
    s * gens.h == target
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(42)
    }

    #[test]
    fn range_proof_accepts_in_range_and_pins_value() {
        let gens = PedersenGens::default();
        let mut r = rng();
        let value = 123_456u64;
        let blind = Scalar::random(&mut r);
        let c = gens.commit(value, &blind);
        let proof = prove_range(&gens, b"t", value, &blind, &mut r).unwrap();
        assert!(verify_range(&gens, b"t", &proof, &c));
        // wrong commitment (different value) must fail
        let c_wrong = gens.commit(value + 1, &blind);
        assert!(!verify_range(&gens, b"t", &proof, &c_wrong));
    }

    #[test]
    fn range_proof_rejects_tamper() {
        let gens = PedersenGens::default();
        let mut r = rng();
        let blind = Scalar::random(&mut r);
        let c = gens.commit(1000, &blind);
        let mut proof = prove_range(&gens, b"t", 1000, &blind, &mut r).unwrap();
        proof.bits[5].s0[0] ^= 1;
        assert!(!verify_range(&gens, b"t", &proof, &c));
    }

    #[test]
    fn over_21_proves_without_revealing_year() {
        let gens = PedersenGens::default();
        let mut r = rng();
        // issuer commits the holder's birth year
        let birth_year = 1990u64;
        let r_birth = Scalar::random(&mut r);
        let c_birth = gens.commit(birth_year, &r_birth);

        // "are you over 21 in 2026?" → threshold_year = 2026 - 21 = 2005; 1990 <= 2005 ✓
        let threshold = 2005u64;
        let proof = prove_age_at_least(&gens, birth_year, &r_birth, threshold, &mut r).unwrap();
        assert!(verify_age_at_least(&gens, &c_birth, threshold, &proof));
    }

    #[test]
    fn under_21_cannot_prove() {
        let gens = PedersenGens::default();
        let mut r = rng();
        let birth_year = 2010u64; // 16 in 2026
        let r_birth = Scalar::random(&mut r);
        let _c_birth = gens.commit(birth_year, &r_birth);
        let threshold = 2005u64; // 2010 > 2005 ⇒ under-age
        assert!(prove_age_at_least(&gens, birth_year, &r_birth, threshold, &mut r).is_none());
    }

    #[test]
    fn under_age_forged_commitment_is_rejected() {
        // An under-age holder tries to forge: pick delta they wish they had. They cannot,
        // because C_delta is recomputed by the verifier from the issuer's C_birth; any range
        // proof they make is against a commitment to the TRUE (negative-mod) delta, which is
        // astronomically large and out of [0,2^32). Simulate by proving a bogus small value
        // against the real C_delta.
        let gens = PedersenGens::default();
        let mut r = rng();
        let birth_year = 2010u64;
        let r_birth = Scalar::random(&mut r);
        let c_birth = gens.commit(birth_year, &r_birth);
        let threshold = 2005u64;
        // forger commits to delta=5 with some blinding and proves THAT range
        let forged_blind = Scalar::random(&mut r);
        let forged = prove_range(&gens, b"idattr-age", 5, &forged_blind, &mut r).unwrap();
        // but verification recomputes C_delta from C_birth ⇒ mismatch ⇒ reject
        assert!(!verify_age_at_least(&gens, &c_birth, threshold, &forged));
    }

    #[test]
    fn image_binding_roundtrip() {
        let gens = PedersenGens::default();
        let mut r = rng();
        let img_hash = [7u8; 32];
        let v = scalar_from_bytes32(&img_hash);
        let blind = Scalar::random(&mut r);
        let c = gens.commit_scalar(&v, &blind);
        let proof = prove_image_binding(&gens, &c, &v, &blind, &mut r);
        assert!(verify_image_binding(&gens, &c, &v, &proof));
        // a different revealed image hash must fail to bind
        let v_other = scalar_from_bytes32(&[8u8; 32]);
        assert!(!verify_image_binding(&gens, &c, &v_other, &proof));
    }
}
