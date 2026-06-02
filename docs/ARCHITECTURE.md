# Architecture — SCARCITY identity attribution

A unified, privacy-preserving identity-attribution system: an issuer attests facts about a holder;
the holder later proves *only the asked-for predicate* ("over 21", "this is my enrolled photo")
against a public registry, revealing nothing else. This document ties together the core flow and the
three federation boundaries that have been wired in (#1 on-chain anchoring, #2 device binding, #3 the
compact proof bridge), and states honestly what still needs real-world infrastructure (#4).

## Crates

| Crate | Role |
|---|---|
| `idattr-smt` | Sparse Merkle registry over a 256-bit keyspace (indefinite scale); inclusion proofs. |
| `idattr-zkp` | Pedersen commitments + a linear (bit-decomposition + Schnorr-OR) **age range proof** and a sigma **image-binding** proof, over Ristretto. |
| `idattr-cred` | Issuer-signed **credentials** (Ed25519, canonical CBOR): commit birth-year & image hash; optional `device_cert`. |
| `idattr-cli` (`idattr_flow`) | End-to-end issue→enrol→prove→verify; 10k-corpus generalization; `demo`/`corpus`/`scale`/`device`. |
| `idattr-anchor` | Federates registry roots into a Merkle anchor across two independent backends. |
| `idattr-svc` | HTTP issuer/registry/verifier services + acceptance client; Docker compose. |
| `idattr-device` | **Device-binding** interface: attestation + presentation binding (boundary #2). |
| `idattr-ingest` | Issuer-side **ingestion**: real ICAO 9303 MRZ + check-digit validation, capture/biometric boundaries, issue pipeline (boundary #4). |
| companion `idattr-onchain` | Builds/signs/broadcasts the on-chain anchor tx (boundary #1). |
| companion `tee-sim` | A **simulated** TEE that drives `idattr-device` end-to-end (boundary #2). |
| companion `anchorchain/packages/privacy` | The secp256k1 **Bulletproofs** backend for the compact bridge (boundary #3). |

## Core flow

```
 Issuer                      Registry (idattr-smt)                 Holder                 Verifier
 ──────                      ─────────────────────                 ──────                 ────────
 issue(): commit birth_year  enrol leaf =                          holds secrets          knows only:
   & image hash (Pedersen),    SHA256(canonical cred)              (blindings, year,        registry root
   Ed25519-sign the cred       at identity_key(subject)            image hash)              + issuer pubkey
        │                            │                                  │                       │
        └────── credential ─────────┤                                  │                       │
                                     └──── inclusion proof ────────────►│                       │
                                                                        │ build AttributionBundle:
                                                                        │  inclusion + age range proof
                                                                        │  + image-binding opening
                                                                        └──────── bundle ──────►│
                                                                                                │ verify_bundle:
                                                                                                │  issuer sig, inclusion,
                                                                                                │  age≥min (ZK), image (ZK)
```

The verifier learns four booleans and nothing else: the birth year and the photo stay hidden; an
under-age holder cannot even *produce* an age proof (the delta is out of range).

## Boundary #1 — On-chain anchoring (DONE)

Registry/anchor roots are committed to the BSV chain so the membership set is publicly timestamped
and tamper-evident. `idattr-onchain` builds and signs a standard BIP143/FORKID transaction and
broadcasts it to a Teranode regtest node.

**The commitment uses the SCARCITY/TEA-BSV note-anchoring template, never `OP_RETURN`** (REQ-CHAIN-0051
/ REQ-BUILD-0010 forbid it; REQ-CHAIN-0003 requires the root be committed by a *spendable* possession
transaction). The locking script is the envelope-drop carrier

```
<root> OP_DROP  OP_DUP OP_HASH160 <pkh> OP_EQUALVERIFY OP_CHECKSIG
```

— the 32-byte root rides as pushdata (carried, then dropped) ahead of a native P2PKH spend tail, so
the single output *is* the spendable possession outpoint. Verified live: root `700e28d3…41d74d4`
committed in tx `068093ae…97840580`, accepted by `sendrawtransaction` and mined into block 309
(`num_tx = 2`), with **no `OP_RETURN`** in the output. Mirrors `bsvscript::BuildEnvelopeDrop` and
`SPV/03-identity/anchor`. See `idattr-onchain/ANCHOR_RECEIPT.md`.

## Boundary #3 — Compact proof bridge (DONE)

The in-repo age proof is sound but **linear** (32 `BitProof`s over Ristretto). The same age statement
can be proved with a **logarithmic Bulletproof** over secp256k1 via
`anchorchain/packages/privacy/src/agebridge.ts` (`proveAgeAtLeastBP` / `verifyAgeAtLeastBP`).

It federates the *statement*, not a shared commitment (the two backends are over different groups).
Soundness is identical to `verify_age_at_least`: the verifier recomputes

```
C_delta = threshold·G − C_birth   (= commit(threshold_year − birth_year, −r_birth))
```

from the issuer's commitment and checks the Bulletproof against it, so a prover can never substitute
its own commitment and an under-age holder has `delta < 0` → out of range → no honest proof. To use
the compact backend the issuer also commits the birth year in secp256k1. Verified: 6 tests on the
same vector (birth 1990 / threshold 2005); the proof is 5 inner-product rounds for 32 bits vs. 32
linear `BitProof`s.

## Boundary #2 — Device binding (interface DONE; genuine hardware needs real silicon)

A credential + its blindings say nothing about *which device* presents them. `idattr-device` binds a
presentation to a hardware-attested, non-exportable device key that the issuer certified at
enrolment:

```
Issuer:    issue_with_device(...) embeds device_cert = H(device_pub ‖ measurement) in the credential
Device:    Attestation{measurement, device_pub, nonce, non_exportable, sig_by_root}
           binding = sign_DK( H(domain ‖ nonce ‖ presentation) )
Verifier:  verify_attestation  — non-exportable, fresh nonce, allowlisted measurement, root sig
           verify_binding       — binding sig under the attested key AND device_cert matches the credential
```

The `idattr device` demo shows an honest presentation verifying while a **replay** (stale nonce) and a
**leaked credential presented from another device** are rejected (the latter passes the base checks
but fails the device binding). Workspace: 44 tests green.

### TEE / hardware boundary (honest)

`idattr-device`'s `SoftwareDeviceSee` and the companion **`tee-sim`** are **software simulations** —
their "non-exportable" key and attestation root are ordinary in-process keys (sealed to a local
file), **not** a secure element, and the root is self-generated, not a vendor root. They exercise the
exact API flow and verifier checks but prove nothing about real hardware.

`tee-sim` is a separate, runnable repo (CLI + HTTP `serve`) so the device side can be driven
out-of-process like a real device-client. It is **wire-compatible** with `idattr-device`: a pinned
known-answer vector (`tee-sim kat`) is re-checked by `idattr-device`'s
`interop_kat_from_tee_sim_verifies` test, where the simulator's Ed25519 quote and binding signatures
verify under that crate's independent verifier — byte-for-byte format agreement.

**Genuine** attestation requires a real secure element (Android StrongBox/TEE via
`scarcity-device-client`, a TPM, or Apple Secure Enclave) with the **vendor attestation root verified
off-device**. Real quotes plug into the same `verify_attestation` / `verify_binding` interface; only
the source of the quote changes.

## Boundary #4 — Document/biometric ingestion (pipeline + real MRZ done)

`idattr-ingest` is the issuer side: it turns a captured passport + portrait into the committed
credential the rest of the system consumes.

```
DocumentCapture ─► CapturedDocument(mrz_line1, mrz_line2, portrait)
        │                     │
        │           Mrz::parse_td3 — REAL ICAO 9303 check-digit validation (rejects bad docs)
        │                     │
PortraitCheck ─────────► derive(subject, birth_year, image_hash, attributes)
        │                     │
        └────────► Issuer.issue[_with_device] ─► IssuedCredential + HolderSecrets
```

The **MRZ parser and the check-digit algorithm are real** (weights 7,3,1; `<`=0, `A..Z`=10..35),
validated against the Doc 9303 examples (`520727`→3, `AB2134<<<`→5, `D23145890734`→9) and every field
+ composite digit; a tampered MRZ is rejected before issuance. The `DocumentCapture` and
`PortraitCheck` traits are the real-world boundaries: `SimulatedPassportScanner` only *constructs* a
valid MRZ and `AcceptingPortraitCheck` does no matching. Genuine capture (camera OCR / NFC LDS chip
with BAC/PACE + passive authentication against the national CSCA), liveness + 1:1 face matching, and
an HSM-held issuer key plug in at exactly those traits.

## Honesty boundaries — status

| # | Boundary | Status |
|---|---|---|
| 1 | On-chain anchoring of roots (note-anchoring, no `OP_RETURN`) | **Done**, verified live (block 309). |
| 2 | Device binding interface + verifier | **Done** (`idattr-device` + `tee-sim`); **genuine hardware** still needs a real secure element (`scarcity-device-client`). |
| 3 | Compact Bulletproofs backend for the age statement | **Done** (`agebridge.ts`, logarithmic, same statement). |
| 4 | Document/biometric ingestion & issuer roots | **Pipeline + real MRZ validation done** (`idattr-ingest`): genuine ICAO 9303 check-digit validation, capture/biometric boundary traits, issuer-root trust, issue pipeline (`idattr ingest` demo). **Real-world boundaries remain:** capture hardware (camera OCR / NFC chip + passive auth vs. national CSCA), liveness + 1:1 face matching, and an HSM-held issuer key. |

## Repositories

- `D:\claude\Property\identity-attribution` — this workspace (the 7 crates).
- `D:\claude\Property\idattr-onchain` — on-chain anchoring (#1).
- `D:\claude\Property\tee-sim` — simulated TEE for the device side (#2).
- `D:\claude\anchorchain\packages\privacy` — Bulletproofs backend (#3).
- `D:\claude\Property\scarcity-device-client` — Android StrongBox/TEE client for **genuine** attestation (#2, real hardware).
