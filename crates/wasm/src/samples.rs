//! Deterministic sample bundles for the in-browser Offline Bundle Verifier gallery.
//! Pure logical timestamps (no Instant) — safe in WASM.

use attest::bundle::{sign_result_bundle, AttestationBundle, DECISION_RELEASE, SCOPE_FULL_RAW};
use attest::posture::PostureClaims;
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance};
use dev_nsm::measurement::MeasurementLabels;
use dev_nsm::nsm::SimNsm;
use dev_nsm::vectors::{FixtureWorld, FIXTURE_NOW_MS};
use trust_broker::broker::TrustBroker;
use trust_broker::{PolicyConfig, ThreatModelMode};

use crate::types::SampleBundleItem;

fn make_release_bundle(
    world: &FixtureWorld,
    mode: ThreatModelMode,
    claims: &PostureClaims,
    op: ComputeOperation,
) -> AttestationBundle {
    let mut broker = TrustBroker::new(
        world.quote_policy.clone(),
        world.posture_policy.clone(),
        PolicyConfig::default(),
        mode,
        [0x44u8; 32],
    );
    let sk = FixtureWorld::default_enclave_secret();
    let mut enc = EnclaveInstance::new(&world.nsm.module_id, sk, world.good_pcrs.clone());
    let vault_plain = serde_json::to_vec(&sample_payroll_dataset()).unwrap();
    let vct = broker.seal_dataset_for_vault(&vault_plain);

    let ch = broker.issue_challenge(FIXTURE_NOW_MS);
    let nonce = attest::hex_decode(&ch.nonce_hex).unwrap();
    let q = enc.request_quote(&world.nsm, &nonce, FIXTURE_NOW_MS - 100);
    let p = world.posture.emit(claims);
    let resp = broker.request_key_release(
        &ch.nonce_hex,
        &q,
        &p,
        FIXTURE_NOW_MS,
        Some("job-sample-demo"),
    );
    let sid = resp
        .session_id
        .clone()
        .expect("sample preset must release a key");
    enc.ingest_broker_response(&resp, FIXTURE_NOW_MS).unwrap();
    enc.compute(&vct, op, &sid, FIXTURE_NOW_MS + 500)
        .expect("sample compute allowed")
}

pub fn build_sample_bundles() -> Vec<SampleBundleItem> {
    let world = FixtureWorld::deterministic();
    let m = &world.nsm.module_id;
    let pcr3 = world.pcr3();
    let ts = FIXTURE_NOW_MS - 100;

    let b_full = make_release_bundle(
        &world,
        ThreatModelMode::HonestButCuriousProvider,
        &PostureClaims::clean(m, m, &pcr3, ts),
        ComputeOperation::FullRows,
    );
    let b_scoped = make_release_bundle(
        &world,
        ThreatModelMode::HonestButCuriousProvider,
        &PostureClaims::public_ip_only(m, m, &pcr3, ts),
        ComputeOperation::Aggregates,
    );
    let b_fallback = make_release_bundle(
        &world,
        ThreatModelMode::FullyMaliciousProvider,
        &PostureClaims::toxic_combo(m, m, &pcr3, ts),
        ComputeOperation::FullRows,
    );

    let mut b_bad_scope = b_scoped.clone();
    b_bad_scope.scope = SCOPE_FULL_RAW.to_string();
    b_bad_scope.decision = DECISION_RELEASE.to_string();

    let mut b_bad_display = b_full.clone();
    b_bad_display.result_json["rows"][0]["base_salary"] = serde_json::json!(99_999_999);

    let sk = FixtureWorld::default_enclave_secret();
    let evil_pcrs = MeasurementLabels::modified_eif().to_pcrs();
    let nonce_p = b"sample-pcr0-nonce-000001";
    let q_evil = world
        .nsm
        .issue_quote(&evil_pcrs, &sk.public_key().to_sec1_bytes(), nonce_p, ts);
    let b_pcr = sign_result_bundle(
        &sk,
        &q_evil,
        nonce_p,
        "context-aware",
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "job-pcr0-sample",
        "sess-pcr0-sample",
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS + 180_000,
        true,
        Some("clean posture on modified image".into()),
        &b_full.result_json,
    );

    let rogue = SimNsm::new([0xEEu8; 32], m);
    let nonce_r = b"sample-rogue-nonce-000001";
    let q_r = rogue.issue_quote(
        &world.good_pcrs,
        &sk.public_key().to_sec1_bytes(),
        nonce_r,
        ts,
    );
    let b_rogue = sign_result_bundle(
        &sk,
        &q_r,
        nonce_r,
        "context-aware",
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "job-rogue-sample",
        "sess-rogue-sample",
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS,
        FIXTURE_NOW_MS + 180_000,
        true,
        Some("rogue root chain".into()),
        &b_full.result_json,
    );

    vec![
        SampleBundleItem { label: "Clean release — FullRaw rows (VALID)".into(), description: "Clean posture -> release -> decrypted payroll rows + signed result bundle. Passes offline verification.".into(), expected_valid: true, category: "positive".into(), bundle: b_full },
        SampleBundleItem { label: "Public IP posture — AggregateOnly scoped (VALID)".into(), description: "Elevated exposure triggered release-scoped: rows redacted, aggregates signed under AggregateOnly scope. Passes offline verification.".into(), expected_valid: true, category: "positive".into(), bundle: b_scoped },
        SampleBundleItem { label: "Malicious provider — quote-only fallback (VALID, weaker mode)".into(), description: "R2 fallback ignored toxic posture and released quote-only. Cryptographically consistent and valid, but trust_mode warns assurance is quote-only.".into(), expected_valid: true, category: "positive".into(), bundle: b_fallback },
        SampleBundleItem { label: "Tampered scope label (INVALID)".into(), description: "Host relabeled AggregateOnly bundle to scope='FullRaw', decision='release'. Signature & consistency checks must reject.".into(), expected_valid: false, category: "negative".into(), bundle: b_bad_scope },
        SampleBundleItem { label: "Tampered displayed salaries (INVALID)".into(), description: "Displayed result_json edited (salary set to 99,999,999) without re-signing signed result bytes. Display consistency check must fail.".into(), expected_valid: false, category: "negative".into(), bundle: b_bad_display },
        SampleBundleItem { label: "Wrong PCR0 image pin (INVALID)".into(), description: "Genuine NSM signature and enclave result signature, but PCR0 belongs to a tampered binary. PCR0 pin rejects it.".into(), expected_valid: false, category: "negative".into(), bundle: b_pcr },
        SampleBundleItem { label: "Rogue root in cabundle (INVALID)".into(), description: "Attacker PKI chain verifies under its own root in cabundle — root is not pinned by verifier. Chain check must reject.".into(), expected_valid: false, category: "negative".into(), bundle: b_rogue },
    ]
}
