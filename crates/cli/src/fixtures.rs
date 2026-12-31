//! Deterministic fixture corpus generator: policies, pinned root certs, COSE evidence
//! binaries and sample `AttestationBundle` JSON files (valid and intentionally invalid).

use attest::bundle::{sign_result_bundle, AttestationBundle, DECISION_RELEASE, SCOPE_FULL_RAW};
use attest::posture::PostureClaims;
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance};
use dev_nsm::measurement::{default_stale_kernel_pcrs, MeasurementLabels};
use dev_nsm::nsm::SimNsm;
use dev_nsm::vectors::{FixtureWorld, FIXTURE_NOW_MS};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::{PolicyConfig, ThreatModelMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureManifestEntry {
    pub file: String,
    pub label: String,
    pub description: String,
    pub expected_valid: bool,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureManifest {
    pub version: u32,
    pub trust_anchor_note: String,
    pub policy_file: String,
    pub posture_policy_file: String,
    pub reference_now_ms: u64,
    pub entries: Vec<FixtureManifestEntry>,
}

fn run_real_release(
    world: &FixtureWorld,
    threat_model: ThreatModelMode,
    posture_claims: &PostureClaims,
    compute_op: ComputeOperation,
) -> AttestationBundle {
    let mut broker = TrustBroker::new(
        world.quote_policy.clone(),
        world.posture_policy.clone(),
        PolicyConfig::default(),
        threat_model,
        [0x44u8; 32],
    );
    let secret = FixtureWorld::default_enclave_secret();
    let mut enclave = EnclaveInstance::new(&world.nsm.module_id, secret, world.good_pcrs.clone());
    let rows = sample_payroll_dataset();
    let vault_plain = serde_json::to_vec(&rows).unwrap();
    let vault_ct = broker.seal_dataset_for_vault(&vault_plain);

    let ch = broker.issue_challenge(FIXTURE_NOW_MS);
    let nonce = attest::hex_decode(&ch.nonce_hex).unwrap();
    let quote = enclave.request_quote(&world.nsm, &nonce, FIXTURE_NOW_MS - 100);
    let posture = world.posture.emit(posture_claims);
    let resp: BrokerResponse = broker.request_key_release(
        &ch.nonce_hex,
        &quote,
        &posture,
        FIXTURE_NOW_MS,
        Some("job-fixture-demo"),
    );
    assert!(
        resp.wrapped_key.is_some(),
        "fixture setup expected release, got {:?}",
        resp.decision
    );
    let sid = resp.session_id.clone().unwrap();
    enclave
        .ingest_broker_response(&resp, FIXTURE_NOW_MS)
        .unwrap();
    enclave
        .compute(&vault_ct, compute_op, &sid, FIXTURE_NOW_MS + 500)
        .expect("fixture enclave compute succeeds")
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    fs::write(path, format!("{s}\n"))
}

pub fn generate_fixtures(out_dir: &Path) -> std::io::Result<FixtureManifest> {
    let world = FixtureWorld::deterministic();
    fs::create_dir_all(out_dir.join("bundles"))?;
    fs::create_dir_all(out_dir.join("policies"))?;
    fs::create_dir_all(out_dir.join("trust-roots"))?;
    fs::create_dir_all(out_dir.join("evidence"))?;

    // 1. Policies & root certs
    write_json_pretty(
        &out_dir.join("policies/quote-policy.json"),
        &world.quote_policy,
    )?;
    write_json_pretty(
        &out_dir.join("policies/posture-policy.json"),
        &world.posture_policy,
    )?;
    fs::write(
        out_dir.join("trust-roots/nsm-root-ca.der"),
        &world.nsm.pki.root.cert_der,
    )?;
    fs::write(
        out_dir.join("trust-roots/posture-root-ca.der"),
        &world.posture.pki.root.cert_der,
    )?;

    // 2. Raw COSE evidence binaries
    let sk = FixtureWorld::default_enclave_secret();
    let nonce = FixtureWorld::fresh_nonce(42);
    let clean_quote = world.make_quote(&sk, &nonce, FIXTURE_NOW_MS - 100, &world.good_pcrs);
    fs::write(out_dir.join("evidence/clean.quote.cose.cbor"), &clean_quote)?;
    let clean_claims = PostureClaims::clean(
        &world.nsm.module_id,
        &world.nsm.module_id,
        &world.pcr3(),
        FIXTURE_NOW_MS - 100,
    );
    let clean_posture = world.posture.emit(&clean_claims);
    fs::write(
        out_dir.join("evidence/clean.posture.cose.cbor"),
        &clean_posture,
    )?;

    // 3. Sample bundles
    let b_full = run_real_release(
        &world,
        ThreatModelMode::HonestButCuriousProvider,
        &PostureClaims::clean(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            FIXTURE_NOW_MS - 100,
        ),
        ComputeOperation::FullRows,
    );

    let b_scoped = run_real_release(
        &world,
        ThreatModelMode::HonestButCuriousProvider,
        &PostureClaims::public_ip_only(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            FIXTURE_NOW_MS - 100,
        ),
        ComputeOperation::Aggregates,
    );

    let b_quote_only = run_real_release(
        &world,
        ThreatModelMode::FullyMaliciousProvider,
        &PostureClaims::toxic_combo(
            &world.nsm.module_id,
            &world.nsm.module_id,
            &world.pcr3(),
            FIXTURE_NOW_MS - 100,
        ),
        ComputeOperation::FullRows,
    );

    // Invalid #1: scope & decision relabel tamper (attempt to upgrade AggregateOnly -> FullRaw label)
    let mut b_bad_scope = b_scoped.clone();
    b_bad_scope.scope = SCOPE_FULL_RAW.to_string();
    b_bad_scope.decision = DECISION_RELEASE.to_string();

    // Invalid #2: display result_json edited (attacker inflates displayed salary without re-signing)
    let mut b_bad_json = b_full.clone();
    b_bad_json.result_json["rows"][0]["base_salary"] = serde_json::json!(99_999_999);

    // Invalid #3: wrong PCR0 pin (valid COSE signature from real simulated NSM, wrong image measurement)
    let evil_pcrs = MeasurementLabels::modified_eif().to_pcrs();
    let nonce3 = b"fixture-wrong-pcr0-nonce-001";
    let q_evil = world.nsm.issue_quote(
        &evil_pcrs,
        &sk.public_key().to_sec1_bytes(),
        nonce3,
        FIXTURE_NOW_MS - 100,
    );
    let b_bad_pcr = sign_result_bundle(
        &sk,
        &q_evil,
        nonce3,
        "context-aware",
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "job-wrong-pcr0",
        "sess-wrong-pcr0",
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS + 180_000,
        true,
        Some("synthetic posture".to_string()),
        &b_full.result_json,
    );

    // Invalid #4: stale TCB kernel quote (valid signature, deprecated kernel PCR1)
    let stale_pcrs = default_stale_kernel_pcrs();
    let nonce4 = b"fixture-stale-tcb-nonce-0001";
    let q_stale = world.nsm.issue_quote(
        &stale_pcrs,
        &sk.public_key().to_sec1_bytes(),
        nonce4,
        FIXTURE_NOW_MS - 100,
    );
    let b_stale = sign_result_bundle(
        &sk,
        &q_stale,
        nonce4,
        "context-aware",
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "job-stale-tcb",
        "sess-stale-tcb",
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS + 180_000,
        true,
        Some("stale kernel".to_string()),
        &b_full.result_json,
    );

    // Invalid #5: rogue PKI root (valid chain and COSE signature under ATTACKER root, not pinned root)
    let rogue_nsm = SimNsm::new([0xEEu8; 32], &world.nsm.module_id);
    let nonce5 = b"fixture-rogue-root-nonce-0001";
    let q_rogue = rogue_nsm.issue_quote(
        &world.good_pcrs,
        &sk.public_key().to_sec1_bytes(),
        nonce5,
        FIXTURE_NOW_MS - 100,
    );
    let b_rogue = sign_result_bundle(
        &sk,
        &q_rogue,
        nonce5,
        "context-aware",
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "job-rogue-root",
        "sess-rogue-root",
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS + 180_000,
        true,
        Some("rogue".to_string()),
        &b_full.result_json,
    );

    let bundles: Vec<(&str, &AttestationBundle, FixtureManifestEntry)> = vec![
        ("valid-full-raw.bundle.json", &b_full, FixtureManifestEntry {
            file: "bundles/valid-full-raw.bundle.json".into(),
            label: "Clean context — FullRaw release".into(),
            description: "Full key-release flow on clean posture: decrypts and signs individual payroll records. Should PASS offline verification.".into(),
            expected_valid: true,
            category: "positive".into(),
        }),
        ("valid-aggregate-scoped.bundle.json", &b_scoped, FixtureManifestEntry {
            file: "bundles/valid-aggregate-scoped.bundle.json".into(),
            label: "Elevated exposure — AggregateOnly scoped release".into(),
            description: "Public IP posture triggered release-scoped: enclave computed aggregates only (rows = null). Scope and result signed. Should PASS.".into(),
            expected_valid: true,
            category: "positive".into(),
        }),
        ("valid-quote-only-fallback.bundle.json", &b_quote_only, FixtureManifestEntry {
            file: "bundles/valid-quote-only-fallback.bundle.json".into(),
            label: "Malicious provider — quote-only fallback release".into(),
            description: "R2 threat model ignored toxic posture and released quote-only (trust_mode='quote-only-fallback', posture_used=false). Signature/scope consistent — PASS, but trust mode badge flags weaker assurance.".into(),
            expected_valid: true,
            category: "positive".into(),
        }),
        ("invalid-tampered-scope.bundle.json", &b_bad_scope, FixtureManifestEntry {
            file: "bundles/invalid-tampered-scope.bundle.json".into(),
            label: "Attack: relabel AggregateOnly run as FullRaw".into(),
            description: "Host changed bundle scope='FullRaw' and decision='release' after signing to make a scoped aggregate run look like full access. Result signature / consistency checks MUST reject it.".into(),
            expected_valid: false,
            category: "negative".into(),
        }),
        ("invalid-tampered-result-display.bundle.json", &b_bad_json, FixtureManifestEntry {
            file: "bundles/invalid-tampered-result-display.bundle.json".into(),
            label: "Attack: edit displayed salary figures".into(),
            description: "Host edited result_json display fields (salary inflated to 99,999,999) without updating signed result bytes. Display-consistency check MUST fail.".into(),
            expected_valid: false,
            category: "negative".into(),
        }),
        ("invalid-wrong-pcr0-pin.bundle.json", &b_bad_pcr, FixtureManifestEntry {
            file: "bundles/invalid-wrong-pcr0-pin.bundle.json".into(),
            label: "Attack: unapproved binary (PCR0 mismatch)".into(),
            description: "Quote genuinely signed by NSM key, result signed by enclave key — but PCR0 is a modified image. PCR0 pin check MUST reject it.".into(),
            expected_valid: false,
            category: "negative".into(),
        }),
        ("invalid-stale-tcb-kernel.bundle.json", &b_stale, FixtureManifestEntry {
            file: "bundles/invalid-stale-tcb-kernel.bundle.json".into(),
            label: "Stale TCB: deprecated kernel measurement".into(),
            description: "Quote signature and PCR0 are valid, but PCR1 kernel is in known-deprecated set. TCB policy MUST reject stale TCB.".into(),
            expected_valid: false,
            category: "negative".into(),
        }),
        ("invalid-rogue-root-quote.bundle.json", &b_rogue, FixtureManifestEntry {
            file: "bundles/invalid-rogue-root-quote.bundle.json".into(),
            label: "Attack: rogue PKI root in cabundle".into(),
            description: "Chain verifies under attacker's own Root CA (supplied in cabundle) and COSE signature is valid — but root fingerprint is NOT the pinned root. Chain check MUST fail.".into(),
            expected_valid: false,
            category: "negative".into(),
        }),
    ];

    for (filename, b, _) in &bundles {
        write_json_pretty(&out_dir.join("bundles").join(filename), b)?;
    }

    let manifest = FixtureManifest {
        version: 1,
        trust_anchor_note: "Simulated prototype NSM and Posture roots (real X.509/ES384/COSE crypto, NOT AWS hardware roots). Root trust is pinned by fingerprint in policies/quote-policy.json.".to_string(),
        policy_file: "policies/quote-policy.json".to_string(),
        posture_policy_file: "policies/posture-policy.json".to_string(),
        reference_now_ms: FIXTURE_NOW_MS,
        entries: bundles.into_iter().map(|(_, _, e)| e).collect(),
    };
    write_json_pretty(&out_dir.join("manifest.json"), &manifest)?;

    // README inside fixtures/
    let mut readme = String::new();
    readme.push_str("# Deterministic Fixture Corpus (Zythera)\n\n");
    readme.push_str("Generated by `cargo run -p zythera-cli -- fixtures --out fixtures`.\n\n");
    readme.push_str(&format!("{}\n\n", manifest.trust_anchor_note));
    readme.push_str("## Offline verification from terminal\n\n```bash\n");
    readme.push_str("cargo run -p zythera-cli -- verify-bundle \\\n  --bundle fixtures/bundles/valid-full-raw.bundle.json \\\n  --policy fixtures/policies/quote-policy.json\n```\n\n");
    readme.push_str("Exit code `0` = valid, `1` = verification failed (expected for `invalid-*` bundles), `2` = usage/IO error.\n\n");
    readme.push_str("## Sample bundles\n\n| File | Expected | Notes |\n|---|---|---|\n");
    for e in &manifest.entries {
        readme.push_str(&format!(
            "| `{}` | `{}` | {} |\n",
            e.file,
            if e.expected_valid { "PASS" } else { "FAIL" },
            e.label
        ));
    }
    fs::write(out_dir.join("README.md"), readme)?;

    Ok(manifest)
}

pub fn policy_from_file(path: &Path) -> Result<attest::verify::QuotePolicy, String> {
    let s = fs::read_to_string(path)
        .map_err(|e| format!("cannot read policy {}: {e}", path.display()))?;
    serde_json::from_str(&s).map_err(|e| format!("cannot parse QuotePolicy JSON: {e}"))
}
