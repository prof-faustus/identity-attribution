//! `idattr` — end-to-end identity attribution CLI.
//!
//! * `demo`   — one identity, full issue→enrol→prove→verify with detail.
//! * `corpus` — generate N identities (default 10_000), enrol all, and prove+verify each, showing
//!              the system generalises to *any* identity, not a hardcoded example.
//! * `scale`  — show that per-identity cost is flat as the population grows (the indefinite-scale claim).

#![forbid(unsafe_code)]

use std::time::Instant;

use anyhow::Result;
use clap::{Parser, Subcommand};
use idattr_cred::{identity_key, leaf_value, IssuedCredential, Issuer};
use idattr_flow::{make_bundle, verify_bundle};
use idattr_smt::Smt;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

#[derive(Parser)]
#[command(name = "idattr", about = "Secure identity attribution: registry + ZK predicates")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// One identity, full detail.
    Demo,
    /// Generate and verify a large corpus of identities.
    Corpus {
        /// Number of identities to generate.
        #[arg(long, default_value_t = 10_000)]
        count: usize,
        /// Deterministic seed.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Reference ("today") year.
        #[arg(long, default_value_t = 2026)]
        year: u64,
        /// Minimum age to prove.
        #[arg(long, default_value_t = 21)]
        min_age: u64,
    },
    /// Show per-identity cost is flat as the population grows.
    Scale {
        /// Population sizes to measure at.
        #[arg(long, value_delimiter = ',', default_value = "1000,10000,50000")]
        steps: Vec<usize>,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Demo => demo(),
        Cmd::Corpus {
            count,
            seed,
            year,
            min_age,
        } => corpus(count, seed, year, min_age),
        Cmd::Scale { steps, seed } => scale(&steps, seed),
    }
}

fn demo() -> Result<()> {
    let mut rng = ChaCha20Rng::seed_from_u64(2024);
    let issuer = Issuer::from_seed([5u8; 32]);
    let mut smt = Smt::new();

    println!("== SCARCITY identity attribution — single identity ==\n");
    println!("issuer id        : {}", hx(&issuer.id()));

    let subject = b"passport:GBR:990143726";
    let birth_year = 1990u64;
    let image_hash = {
        // pretend this is SHA-256 of the document photo
        use sha2::{Digest, Sha256};
        let h: [u8; 32] = Sha256::digest(b"alice-photo.jpg").into();
        h
    };
    let (cred, secrets) = issuer.issue(
        subject,
        birth_year,
        image_hash,
        vec![("doc_type".into(), "passport".into())],
        1,
        1_700_000_000,
        &mut rng,
    );

    let key = identity_key(subject);
    smt.insert(&key, &leaf_value(&cred));
    let root = smt.root();

    println!("subject          : {}", String::from_utf8_lossy(subject));
    println!("identity key     : {}", hx(&key));
    println!("credential digest: {}", hx(&leaf_value(&cred)));
    println!("registry root    : {}", hx(&root));
    println!("(birth year {birth_year} is committed, NOT in the credential cleartext)\n");

    let bundle = make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng)?;
    let report = verify_bundle(&bundle, &issuer.verifying_key(), &root, 2026, 21);

    println!("Verifier sees only: registry root + issuer key + the bundle. It checks:");
    println!("  [{}] issuer signature genuine", tick(report.issuer_ok));
    println!("  [{}] enrolled in registry (Merkle inclusion)", tick(report.inclusion_ok));
    println!("  [{}] age >= 21 in 2026 (ZK range proof — year stays hidden)", tick(report.age_ok));
    println!("  [{}] presented photo == enrolled photo (ZK opening)", tick(report.image_ok));
    println!("\nattribution {}", if report.all_ok() { "VERIFIED" } else { "REJECTED" });
    anyhow::ensure!(report.all_ok(), "demo verification failed");
    Ok(())
}

fn tick(b: bool) -> char {
    if b {
        'x'
    } else {
        ' '
    }
}

#[allow(clippy::cast_precision_loss)]
fn corpus(count: usize, seed: u64, year: u64, min_age: u64) -> Result<()> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let issuer = Issuer::from_seed([5u8; 32]);
    let mut smt = Smt::new();
    let threshold_year = year - min_age;

    println!("== corpus: {count} identities, reference year {year}, min age {min_age} ==");

    // 1) Issue + enrol every identity. Mix in genuine minors to test soundness.
    let t0 = Instant::now();
    let mut creds: Vec<(IssuedCredential, idattr_cred::HolderSecrets, bool)> =
        Vec::with_capacity(count);
    for i in 0..count {
        let subject = format!("id-{i}");
        let birth_year = 1900 + (rng.gen::<u64>() % 130); // 1900..=2029
        let is_adult = birth_year <= threshold_year;
        let image_hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(format!("photo-{i}").as_bytes()).into()
        };
        let (cred, secrets) = issuer.issue(
            subject.as_bytes(),
            birth_year,
            image_hash,
            vec![],
            1,
            1_700_000_000,
            &mut rng,
        );
        smt.insert(&identity_key(subject.as_bytes()), &leaf_value(&cred));
        creds.push((cred, secrets, is_adult));
    }
    let enrol_ms = t0.elapsed().as_secs_f64() * 1e3;
    let root = smt.root();
    println!(
        "enrolled {} leaves in {:.0} ms ({:.1} k/s); root {}",
        smt.len(),
        enrol_ms,
        count as f64 / enrol_ms,
        hx(&root)
    );

    // 2) Each identity: holder builds a bundle, verifier checks it. Adults must verify; the
    //    genuine minors must FAIL to even produce an over-21 proof (soundness).
    let t1 = Instant::now();
    let (mut adults_ok, mut minors_blocked, mut anomalies) = (0usize, 0usize, 0usize);
    for (cred, secrets, is_adult) in &creds {
        match make_bundle(cred, secrets, &smt, year, min_age, &mut rng) {
            Ok(bundle) => {
                let rep = verify_bundle(&bundle, &issuer.verifying_key(), &root, year, min_age);
                if rep.all_ok() && *is_adult {
                    adults_ok += 1;
                } else {
                    anomalies += 1; // an adult that failed, or a minor that somehow proved
                }
            }
            Err(_) => {
                if *is_adult {
                    anomalies += 1; // an adult that couldn't prove — should not happen
                } else {
                    minors_blocked += 1;
                }
            }
        }
    }
    let verify_ms = t1.elapsed().as_secs_f64() * 1e3;

    // 3) A never-enrolled identity must fail inclusion against this root.
    let (ghost, ghost_secrets) =
        issuer.issue(b"ghost-never-enrolled", 1980, [9u8; 32], vec![], 1, 1, &mut rng);
    let ghost_bundle = make_bundle(&ghost, &ghost_secrets, &smt, year, min_age, &mut rng)?;
    let ghost_rep = verify_bundle(&ghost_bundle, &issuer.verifying_key(), &root, year, min_age);

    let total_adults = creds.iter().filter(|c| c.2).count();
    let total_minors = count - total_adults;
    println!(
        "prove+verify {} identities in {:.0} ms ({:.2} ms/identity)",
        count,
        verify_ms,
        verify_ms / count as f64
    );
    println!("  adults proven & verified : {adults_ok} / {total_adults}");
    println!("  minors correctly blocked : {minors_blocked} / {total_minors}");
    println!("  anomalies                : {anomalies}");
    println!(
        "  ghost (never-enrolled) inclusion check: {} (expected: rejected)",
        if ghost_rep.inclusion_ok { "ACCEPTED!" } else { "rejected" }
    );

    anyhow::ensure!(anomalies == 0, "soundness/completeness anomaly detected");
    anyhow::ensure!(adults_ok == total_adults, "not every adult verified");
    anyhow::ensure!(minors_blocked == total_minors, "a minor was not blocked");
    anyhow::ensure!(!ghost_rep.inclusion_ok, "ghost wrongly included");
    println!("\nALL CHECKS PASSED — the flow generalises across all {count} identities.");
    Ok(())
}

#[allow(clippy::cast_precision_loss)]
fn scale(steps: &[usize], seed: u64) -> Result<()> {
    println!("== scale: per-identity cost vs population (indefinite-scale check) ==");
    println!("{:>12}  {:>14}  {:>16}", "population", "insert (us/op)", "prove+verify (ms/op)");
    let issuer = Issuer::from_seed([5u8; 32]);
    for &n in steps {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut smt = Smt::new();
        // fill to n-1
        let mut last = None;
        let t0 = Instant::now();
        for i in 0..n {
            let subject = format!("s-{i}");
            let (cred, secrets) = issuer.issue(
                subject.as_bytes(),
                1980,
                [1u8; 32],
                vec![],
                1,
                1,
                &mut rng,
            );
            smt.insert(&identity_key(subject.as_bytes()), &leaf_value(&cred));
            last = Some((cred, secrets));
        }
        let insert_us = t0.elapsed().as_secs_f64() * 1e6 / n as f64;

        // measure one prove+verify at population n
        let root = smt.root();
        let (cred, secrets) = last.unwrap();
        let t1 = Instant::now();
        let bundle = make_bundle(&cred, &secrets, &smt, 2026, 21, &mut rng)?;
        let _ = verify_bundle(&bundle, &issuer.verifying_key(), &root, 2026, 21);
        let pv_ms = t1.elapsed().as_secs_f64() * 1e3;

        println!("{n:>12}  {insert_us:>14.1}  {pv_ms:>16.3}");
    }
    println!("(insert and proof cost are O(256) — independent of population, hence indefinite scale.)");
    Ok(())
}
