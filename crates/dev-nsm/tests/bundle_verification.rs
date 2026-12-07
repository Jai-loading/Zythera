use attest::bundle::{
    sign_result_bundle, verify_bundle, verify_bundle_from_json, DECISION_RELEASE,
    DECISION_RELEASE_SCOPED, SCOPE_AGGREGATE_ONLY, SCOPE_FULL_RAW, TRUST_MODE_CONTEXT_AWARE,
    TRUST_MODE_QUOTE_ONLY,
};
use attest::verify::QuotePolicy;
use dev_nsm::measurement::{
    default_approved_pcr1, default_deprecated_pcr1, default_good_pcrs, default_stale_kernel_pcrs,
};
use dev_nsm::nsm::SimNsm;
use p384::elliptic_curve::Generate;
use rand_core::SeedableRng;
use serde_json::json;

const NOW_MS: u64 = 1_793_361_600_000;

fn setup() -> (SimNsm, QuotePolicy) {
    let nsm = SimNsm::new([61u8; 32], "i-bundle-test");
    let good = default_good_pcrs();
    let pcr0 = good[&0].clone().try_into().unwrap();
    let qpol = QuotePolicy::from_pinned_root(
        &nsm.pki.root.cert_der,
        &pcr0,
        default_approved_pcr1(),
        default_deprecated_pcr1(),
    );
    (nsm, qpol)
}

fn make_bundle(nsm: &SimNsm, scope: &str, decision: &str) -> attest::bundle::AttestationBundle {
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([71u8; 32]);
    let secret = p384::SecretKey::generate_from_rng(&mut rng);
    let pk_bytes = secret.public_key().to_sec1_bytes();
    let nonce = b"bundle-nonce-012345";
    let pcrs = default_good_pcrs();
    let quote = nsm.issue_quote(&pcrs, &pk_bytes, nonce, NOW_MS - 500);
    let result = if scope == SCOPE_FULL_RAW {
        json!({"rows": [{"emp": "E01", "salary": 120000}], "count": 1})
    } else {
        json!({"count": 1, "mean_salary": 120000.0})
    };
    sign_result_bundle(
        &secret,
        &quote,
        nonce,
        TRUST_MODE_CONTEXT_AWARE,
        decision,
        scope,
        "job-001",
        "sess-001",
        NOW_MS,
        NOW_MS,
        NOW_MS + 60_000,
        true,
        Some("clean posture".into()),
        &result,
    )
}

#[test]
fn valid_full_and_scoped_bundles_verify_offline() {
    let (nsm, qpol) = setup();
    let full = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    let r1 = verify_bundle(&full, &qpol, None);
    assert!(r1.valid, "{}", r1.summary);

    let scoped = make_bundle(&nsm, SCOPE_AGGREGATE_ONLY, DECISION_RELEASE_SCOPED);
    let r2 = verify_bundle(&scoped, &qpol, None);
    assert!(r2.valid, "{}", r2.summary);

    // Historical verification still works years after issuance
    let far_future = NOW_MS + 1_000_000_000;
    let r3 = verify_bundle(&scoped, &qpol, None);
    assert!(r3.valid);
    // But verifying at current wall-clock time years later fails quote freshness
    let r4 = verify_bundle(&scoped, &qpol, Some(far_future));
    assert!(!r4.valid);

    // JSON string roundtrip
    let js = serde_json::to_string(&scoped).unwrap();
    assert!(verify_bundle_from_json(&js, &qpol, None).valid);
    assert!(!verify_bundle_from_json("not json", &qpol, None).valid);
}

#[test]
fn tampered_scope_label_fails_result_signature() {
    let (nsm, qpol) = setup();
    let mut b = make_bundle(&nsm, SCOPE_AGGREGATE_ONLY, DECISION_RELEASE_SCOPED);
    // Attacker tries to relabel scoped run as release / FullRaw
    b.scope = SCOPE_FULL_RAW.to_string();
    b.decision = DECISION_RELEASE.to_string();
    let r = verify_bundle(&b, &qpol, None);
    assert!(!r.valid);
    assert!(r
        .checks
        .iter()
        .any(|c| c.id == "result_signature" && !c.passed));
}

#[test]
fn tampered_result_or_display_json_fails() {
    let (nsm, qpol) = setup();
    let mut b = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    // Display-only tampering
    b.result_json["rows"][0]["salary"] = json!(999999);
    assert!(!verify_bundle(&b, &qpol, None).valid);

    // Both result bytes & digest & display edited -> signature catches it
    let mut b2 = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    let mut new_json = b2.result_json.clone();
    new_json["rows"][0]["salary"] = json!(999999);
    b2.result_bytes_hex = attest::hex_encode(serde_json::to_vec(&new_json).unwrap());
    b2.result_digest_sha384_hex = attest::hex_encode(attest::sha384_digest(
        &serde_json::to_vec(&new_json).unwrap(),
    ));
    b2.result_json = new_json;
    let r2 = verify_bundle(&b2, &qpol, None);
    assert!(!r2.valid);
    assert!(r2
        .checks
        .iter()
        .any(|c| c.id == "result_signature" && !c.passed));
}

#[test]
fn mismatched_decision_scope_or_trust_mode_labels_rejected() {
    let (nsm, qpol) = setup();
    let mut b = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    b.decision = DECISION_RELEASE_SCOPED.to_string(); // claims release-scoped but FullRaw scope
    assert!(!verify_bundle(&b, &qpol, None).valid);

    let mut b2 = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    b2.trust_mode = TRUST_MODE_QUOTE_ONLY.to_string(); // posture_used still true
    assert!(!verify_bundle(&b2, &qpol, None).valid);
}

#[test]
fn quote_for_different_enclave_key_rejected() {
    let (nsm, qpol) = setup();
    let mut b = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    // Swap quote with a valid quote for another enclave's public key
    let other_secret =
        p384::SecretKey::generate_from_rng(&mut rand_chacha::ChaCha20Rng::from_seed([99u8; 32]));
    let other_pk = other_secret.public_key().to_sec1_bytes();
    let nonce = attest::hex_decode(&b.nonce_hex).unwrap();
    let q2 = nsm.issue_quote(&default_good_pcrs(), &other_pk, &nonce, NOW_MS - 500);
    b.quote_cose_hex = attest::hex_encode(&q2);
    let r = verify_bundle(&b, &qpol, None);
    assert!(!r.valid);
    assert!(r
        .checks
        .iter()
        .any(|c| c.id == "result_signature" && !c.passed));
}

#[test]
fn stale_tcb_and_excessive_ttl_rejected_in_bundle() {
    let (nsm, qpol) = setup();
    // Stale kernel quote cannot verify bundle cleanly
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([72u8; 32]);
    let secret = p384::SecretKey::generate_from_rng(&mut rng);
    let nonce = b"bundle-nonce-999999";
    let q = nsm.issue_quote(
        &default_stale_kernel_pcrs(),
        &secret.public_key().to_sec1_bytes(),
        nonce,
        NOW_MS - 500,
    );
    let b = sign_result_bundle(
        &secret,
        &q,
        nonce,
        TRUST_MODE_CONTEXT_AWARE,
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "j",
        "s",
        NOW_MS,
        NOW_MS,
        NOW_MS + 60_000,
        true,
        None,
        &json!({"ok":true}),
    );
    assert!(!verify_bundle(&b, &qpol, None).valid);

    // Excessive TTL (> 5 minutes)
    let q2 = nsm.issue_quote(
        &default_good_pcrs(),
        &secret.public_key().to_sec1_bytes(),
        nonce,
        NOW_MS - 500,
    );
    let b2 = sign_result_bundle(
        &secret,
        &q2,
        nonce,
        TRUST_MODE_CONTEXT_AWARE,
        DECISION_RELEASE,
        SCOPE_FULL_RAW,
        "j",
        "s",
        NOW_MS,
        NOW_MS,
        NOW_MS + 900_000,
        true,
        None,
        &json!({"ok":true}),
    );
    let r2 = verify_bundle(&b2, &qpol, None);
    assert!(!r2.valid);
    assert!(r2
        .checks
        .iter()
        .any(|c| c.id == "key_ttl_bound" && !c.passed));
}

#[test]
fn js_style_float_normalization_roundtrip_preserves_bundle_validity() {
    let (nsm, qpol) = setup();
    let b = make_bundle(&nsm, SCOPE_FULL_RAW, DECISION_RELEASE);
    assert!(verify_bundle(&b, &qpol, None).valid);

    // Simulate JavaScript JSON.stringify + JSON.parse: integral f64 values like 120000.0 become integer 120000
    let serialized = serde_json::to_string(&b).unwrap();
    let mut js_value: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    fn normalize_floats_to_int(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Number(n) if n.is_f64() => {
                if let Some(f) = n.as_f64() {
                    if f.fract() == 0.0 && f.is_finite() && f.abs() < 9e15 {
                        *v = serde_json::json!(f as i64);
                    }
                }
            }
            serde_json::Value::Array(arr) => arr.iter_mut().for_each(normalize_floats_to_int),
            serde_json::Value::Object(m) => m.values_mut().for_each(normalize_floats_to_int),
            _ => {}
        }
    }
    normalize_floats_to_int(&mut js_value);
    let js_roundtrip_str = serde_json::to_string(&js_value).unwrap();
    let r = verify_bundle_from_json(&js_roundtrip_str, &qpol, None);
    assert!(
        r.valid,
        "JS number formatting roundtrip must remain VALID: {}",
        r.summary
    );

    // Still catches actual value tampering after normalization
    js_value["result_json"]["rows"][0]["salary"] = json!(424242);
    assert!(
        !verify_bundle_from_json(&serde_json::to_string(&js_value).unwrap(), &qpol, None).valid
    );
}
