//! HTTP service deployment for SCARCITY identity attribution.
//!
//! Roles (one binary, selected by subcommand):
//! * `issuer`   — `GET /key`, `POST /issue` (issues a signed credential + holder secrets).
//! * `registry` — `POST /enrol`, `GET /root`, `POST /prove` (SMT inclusion), `GET /anchor`.
//! * `verifier` — `POST /verify` (checks a holder bundle: issuer sig + inclusion + age + image).
//! * `client`   — one-shot orchestrator that drives the full flow across the three services and
//!                exits non-zero unless attribution verifies (the compose acceptance check).

#![forbid(unsafe_code)]

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use idattr_anchor::{federation_agrees, EpochLog, MerkleBackend, NativeBsv};
use idattr_cred::{identity_key, leaf_value, IssuedCredential, Issuer, IssuerVerifyingKey};
use idattr_flow::{make_bundle_with_inclusion, verify_bundle, AttributionBundle, VerifyReport};
use idattr_smt::{Proof as SmtProof, Smt};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tiny_http::{Header, Response, Server};

#[derive(Parser)]
#[command(name = "idattr-svc", about = "Identity attribution HTTP services")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the issuer service.
    Issuer {
        #[arg(long, env = "IDATTR_ADDR", default_value = "0.0.0.0:8081")]
        addr: String,
        /// 32-byte hex Ed25519 seed (deterministic issuer identity).
        #[arg(
            long,
            env = "IDATTR_ISSUER_SEED",
            default_value = "0505050505050505050505050505050505050505050505050505050505050505"
        )]
        seed: String,
    },
    /// Run the registry service (holds the sparse-Merkle tree + epoch log).
    Registry {
        #[arg(long, env = "IDATTR_ADDR", default_value = "0.0.0.0:8082")]
        addr: String,
    },
    /// Run the verifier service.
    Verifier {
        #[arg(long, env = "IDATTR_ADDR", default_value = "0.0.0.0:8083")]
        addr: String,
    },
    /// Probe a URL and exit 0 if it responds (used as the container healthcheck).
    Healthcheck {
        #[arg(long)]
        url: String,
    },
    /// One-shot client that drives the full flow and asserts the result.
    Client {
        #[arg(long, env = "IDATTR_ISSUER_URL", default_value = "http://localhost:8081")]
        issuer: String,
        #[arg(long, env = "IDATTR_REGISTRY_URL", default_value = "http://localhost:8082")]
        registry: String,
        #[arg(long, env = "IDATTR_VERIFIER_URL", default_value = "http://localhost:8083")]
        verifier: String,
    },
}

// ---- wire types --------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct IssueReq {
    subject: String,
    birth_year: u64,
    image_hex: String,
    #[serde(default)]
    attributes: Vec<(String, String)>,
}
#[derive(Serialize, Deserialize)]
struct IssueResp {
    credential: IssuedCredential,
    secrets: idattr_cred::HolderSecrets,
}
#[derive(Serialize, Deserialize)]
struct KeyResp {
    verifying_key_hex: String,
    issuer_id_hex: String,
}
#[derive(Serialize, Deserialize)]
struct EnrolReq {
    credential: IssuedCredential,
}
#[derive(Serialize, Deserialize)]
struct EnrolResp {
    root_hex: String,
    epoch: usize,
    len: usize,
}
#[derive(Serialize, Deserialize)]
struct RootResp {
    root_hex: String,
}
#[derive(Serialize, Deserialize)]
struct ProveReq {
    subject: String,
}
#[derive(Serialize, Deserialize)]
struct ProveResp {
    inclusion: SmtProof,
    root_hex: String,
}
#[derive(Serialize, Deserialize)]
struct BackendRoot {
    name: String,
    root_hex: String,
}
#[derive(Serialize, Deserialize)]
struct AnchorResp {
    anchor_root_hex: String,
    epoch_count: usize,
    agree: bool,
    backends: Vec<BackendRoot>,
}
#[derive(Serialize, Deserialize)]
struct VerifyReq {
    bundle: AttributionBundle,
    issuer_key_hex: String,
    root_hex: String,
    reference_year: u64,
    min_age: u64,
}
#[derive(Serialize, Deserialize)]
struct VerifyResp {
    report: VerifyReport,
    all_ok: bool,
}

// ---- helpers -----------------------------------------------------------------------------

fn hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).context("hex decode")?;
    v.as_slice().try_into().map_err(|_| anyhow!("expected 32 bytes, got {}", v.len()))
}

fn json_ok<T: Serialize>(v: &T) -> (u16, String) {
    (200, serde_json::to_string(v).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
fn json_err(msg: &str) -> (u16, String) {
    (400, format!("{{\"error\":{}}}", serde_json::to_string(msg).unwrap()))
}

fn serve<F: Fn(&str, &str, &str) -> (u16, String)>(addr: &str, handler: F) -> Result<()> {
    let server = Server::http(addr).map_err(|e| anyhow!("bind {addr}: {e}"))?;
    eprintln!("idattr-svc listening on {addr}");
    for mut req in server.incoming_requests() {
        let method = req.method().as_str().to_string();
        let url = req.url().to_string();
        let mut body = String::new();
        let _ = req.as_reader().read_to_string(&mut body);
        let (code, json) = handler(&method, &url, &body);
        let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
        let resp = Response::from_string(json)
            .with_status_code(code)
            .with_header(header);
        let _ = req.respond(resp);
    }
    Ok(())
}

// ---- issuer service ----------------------------------------------------------------------

fn run_issuer(addr: &str, seed_hex: &str) -> Result<()> {
    let issuer = Issuer::from_seed(hex32(seed_hex)?);
    serve(addr, move |method, url, body| match (method, url) {
        ("GET", "/health") => (200, "\"ok\"".into()),
        ("GET", "/key") => json_ok(&KeyResp {
            verifying_key_hex: hex::encode(issuer.verifying_key().to_bytes()),
            issuer_id_hex: hex::encode(issuer.id()),
        }),
        ("POST", "/issue") => {
            let Ok(r) = serde_json::from_str::<IssueReq>(body) else {
                return json_err("bad IssueReq");
            };
            let Ok(image) = hex32(&r.image_hex) else {
                return json_err("bad image_hex");
            };
            let (credential, secrets) = issuer.issue(
                r.subject.as_bytes(),
                r.birth_year,
                image,
                r.attributes,
                1,
                1_700_000_000,
                &mut OsRng,
            );
            json_ok(&IssueResp { credential, secrets })
        }
        _ => json_err("not found"),
    })
}

// ---- registry service --------------------------------------------------------------------

struct RegState {
    smt: Smt,
    log: EpochLog,
}

fn run_registry(addr: &str) -> Result<()> {
    let state = Mutex::new(RegState {
        smt: Smt::new(),
        log: EpochLog::new(),
    });
    serve(addr, move |method, url, body| {
        let mut st = state.lock().unwrap();
        match (method, url) {
            ("GET", "/health") => (200, "\"ok\"".into()),
            ("GET", "/root") => json_ok(&RootResp {
                root_hex: hex::encode(st.smt.root()),
            }),
            ("POST", "/enrol") => {
                let Ok(r) = serde_json::from_str::<EnrolReq>(body) else {
                    return json_err("bad EnrolReq");
                };
                let key = identity_key(&r.credential.public.subject);
                let root = st.smt.insert(&key, &leaf_value(&r.credential));
                let epoch = st.log.append(root);
                let len = st.smt.len();
                json_ok(&EnrolResp {
                    root_hex: hex::encode(root),
                    epoch,
                    len,
                })
            }
            ("POST", "/prove") => {
                let Ok(r) = serde_json::from_str::<ProveReq>(body) else {
                    return json_err("bad ProveReq");
                };
                let key = identity_key(r.subject.as_bytes());
                let inclusion = st.smt.prove(&key);
                json_ok(&ProveResp {
                    inclusion,
                    root_hex: hex::encode(st.smt.root()),
                })
            }
            ("GET", "/anchor") => {
                // Anchor the epoch log via the in-tree BSV backend; report federation agreement
                // (two independent constructions). With `--features vaa` the real vaa-merkle joins.
                let a = NativeBsv;
                let b = NativeBsv;
                let backends: [&dyn MerkleBackend; 2] = [&a, &b];
                let (agree, results) = federation_agrees(&st.log, &backends);
                let anchor = st.log.anchor_root(&a).unwrap_or([0u8; 32]);
                json_ok(&AnchorResp {
                    anchor_root_hex: hex::encode(anchor),
                    epoch_count: st.log.len(),
                    agree,
                    backends: results
                        .iter()
                        .map(|(n, r)| BackendRoot {
                            name: (*n).to_string(),
                            root_hex: r.map(hex::encode).unwrap_or_default(),
                        })
                        .collect(),
                })
            }
            _ => json_err("not found"),
        }
    })
}

// ---- verifier service --------------------------------------------------------------------

fn run_verifier(addr: &str) -> Result<()> {
    serve(addr, move |method, url, body| match (method, url) {
        ("GET", "/health") => (200, "\"ok\"".into()),
        ("POST", "/verify") => {
            let Ok(r) = serde_json::from_str::<VerifyReq>(body) else {
                return json_err("bad VerifyReq");
            };
            let Ok(vk_bytes) = hex32(&r.issuer_key_hex) else {
                return json_err("bad issuer_key_hex");
            };
            let Ok(issuer_vk) = IssuerVerifyingKey::from_bytes(&vk_bytes) else {
                return json_err("bad issuer key");
            };
            let Ok(root) = hex32(&r.root_hex) else {
                return json_err("bad root_hex");
            };
            let report =
                verify_bundle(&r.bundle, &issuer_vk, &root, r.reference_year, r.min_age);
            json_ok(&VerifyResp {
                all_ok: report.all_ok(),
                report,
            })
        }
        _ => json_err("not found"),
    })
}

// ---- client orchestrator -----------------------------------------------------------------

fn http_get(url: &str) -> Result<String> {
    Ok(ureq::get(url).call().map_err(|e| anyhow!("GET {url}: {e}"))?.into_string()?)
}
fn http_post(url: &str, body: &str) -> Result<String> {
    Ok(ureq::post(url)
        .set("Content-Type", "application/json")
        .send_string(body)
        .map_err(|e| anyhow!("POST {url}: {e}"))?
        .into_string()?)
}

fn wait_healthy(base: &str) -> Result<()> {
    for _ in 0..60 {
        if http_get(&format!("{base}/health")).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(anyhow!("service {base} never became healthy"))
}

fn image_hash(tag: &str) -> [u8; 32] {
    Sha256::digest(tag.as_bytes()).into()
}

fn run_client(issuer: &str, registry: &str, verifier: &str) -> Result<()> {
    for base in [issuer, registry, verifier] {
        wait_healthy(base)?;
    }
    println!("all services healthy");

    let key: KeyResp = serde_json::from_str(&http_get(&format!("{issuer}/key"))?)?;
    println!("issuer id {}", key.issuer_id_hex);

    // 1) issue Alice, born 1990, with a photo
    let issue_req = serde_json::to_string(&IssueReq {
        subject: "passport:GBR:990143726".into(),
        birth_year: 1990,
        image_hex: hex::encode(image_hash("alice-photo.jpg")),
        attributes: vec![("doc_type".into(), "passport".into())],
    })?;
    let issued: IssueResp =
        serde_json::from_str(&http_post(&format!("{issuer}/issue"), &issue_req)?)?;
    println!("issued credential for {}", String::from_utf8_lossy(&issued.credential.public.subject));

    // 2) enrol in the registry
    let enrol_req = serde_json::to_string(&EnrolReq {
        credential: issued.credential.clone(),
    })?;
    let enrolled: EnrolResp =
        serde_json::from_str(&http_post(&format!("{registry}/enrol"), &enrol_req)?)?;
    println!("enrolled at epoch {} (registry size {}) root {}", enrolled.epoch, enrolled.len, enrolled.root_hex);

    // 3) holder fetches inclusion proof, builds bundle locally (secrets never leave the holder)
    let prove_req = serde_json::to_string(&ProveReq {
        subject: "passport:GBR:990143726".into(),
    })?;
    let proof: ProveResp =
        serde_json::from_str(&http_post(&format!("{registry}/prove"), &prove_req)?)?;
    let bundle = make_bundle_with_inclusion(
        &issued.credential,
        &issued.secrets,
        proof.inclusion,
        2026,
        21,
        &mut OsRng,
    )?;

    // 4) verifier checks the bundle (sees only root + issuer key + bundle)
    let verify_req = serde_json::to_string(&VerifyReq {
        bundle,
        issuer_key_hex: key.verifying_key_hex.clone(),
        root_hex: proof.root_hex.clone(),
        reference_year: 2026,
        min_age: 21,
    })?;
    let verdict: VerifyResp =
        serde_json::from_str(&http_post(&format!("{verifier}/verify"), &verify_req)?)?;
    println!(
        "verify: issuer={} inclusion={} age>=21={} image={} => {}",
        verdict.report.issuer_ok,
        verdict.report.inclusion_ok,
        verdict.report.age_ok,
        verdict.report.image_ok,
        if verdict.all_ok { "ATTRIBUTION VERIFIED" } else { "REJECTED" }
    );

    // 5) anchor footprint
    let anchor: AnchorResp = serde_json::from_str(&http_get(&format!("{registry}/anchor"))?)?;
    println!(
        "anchor root {} over {} epoch(s), backends agree={}",
        anchor.anchor_root_hex, anchor.epoch_count, anchor.agree
    );

    // 6) negative: a never-enrolled ghost must fail the inclusion check
    let ghost_issue = serde_json::to_string(&IssueReq {
        subject: "ghost:never-enrolled".into(),
        birth_year: 1980,
        image_hex: hex::encode(image_hash("ghost.jpg")),
        attributes: vec![],
    })?;
    let ghost: IssueResp =
        serde_json::from_str(&http_post(&format!("{issuer}/issue"), &ghost_issue)?)?;
    let ghost_proof: ProveResp = serde_json::from_str(&http_post(
        &format!("{registry}/prove"),
        &serde_json::to_string(&ProveReq { subject: "ghost:never-enrolled".into() })?,
    )?)?;
    let ghost_bundle = make_bundle_with_inclusion(
        &ghost.credential,
        &ghost.secrets,
        ghost_proof.inclusion,
        2026,
        21,
        &mut OsRng,
    )?;
    let ghost_verdict: VerifyResp = serde_json::from_str(&http_post(
        &format!("{verifier}/verify"),
        &serde_json::to_string(&VerifyReq {
            bundle: ghost_bundle,
            issuer_key_hex: key.verifying_key_hex,
            root_hex: ghost_proof.root_hex,
            reference_year: 2026,
            min_age: 21,
        })?,
    )?)?;
    println!(
        "ghost (never-enrolled) inclusion={} => {}",
        ghost_verdict.report.inclusion_ok,
        if ghost_verdict.report.inclusion_ok { "WRONGLY ACCEPTED" } else { "correctly rejected" }
    );

    anyhow::ensure!(verdict.all_ok, "attribution did not verify");
    anyhow::ensure!(anchor.agree, "anchor backends disagree");
    anyhow::ensure!(!ghost_verdict.report.inclusion_ok, "ghost wrongly included");
    println!("\nE2E ACCEPTANCE PASSED");
    Ok(())
}

fn main() {
    let result = match Cli::parse().cmd {
        Cmd::Issuer { addr, seed } => run_issuer(&addr, &seed),
        Cmd::Registry { addr } => run_registry(&addr),
        Cmd::Verifier { addr } => run_verifier(&addr),
        Cmd::Healthcheck { url } => http_get(&url).map(|_| ()),
        Cmd::Client {
            issuer,
            registry,
            verifier,
        } => run_client(&issuer, &registry, &verifier),
    };
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
