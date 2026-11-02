use attest::posture::PostureClaims;
use attest::verify::{
    verify_environment_binding, verify_posture, verify_quote, PostureFailureClass, PosturePolicy,
    QuoteFailureClass, QuotePolicy,
};
use dev_nsm::measurement::{
    default_approved_pcr1, default_deprecated_pcr1, default_good_pcrs, default_stale_kernel_pcrs,
    PCR3_IAM_ROLE,
};
use dev_nsm::nsm::SimNsm;
use dev_nsm::pki::generate_pki;
use dev_nsm::posture::PostureEmitter;

const NOW_MS: u64 = 1793361600000u64;

fn setup() -> (SimNsm, PostureEmitter, QuotePolicy, PosturePolicy) {
    let nsm = SimNsm::new([21u8; 32], "i-0a1b2c3d4e5f67890");
    let emitter = PostureEmitter::new([22u8; 32]);
    let good = default_good_pcrs();
    let pcr0 = good[&0].clone().try_into().unwrap();
    let qpol = QuotePolicy::from_pinned_root(
        &nsm.pki.root.cert_der,
        &pcr0,
        default_approved_pcr1(),
        default_deprecated_pcr1(),
    );
    let ppol =
        PosturePolicy::from_pinned_root(&emitter.pki.root.cert_der, vec![emitter.issuer.clone()]);
    (nsm, emitter, qpol, ppol)
}

#[test]
fn happy_path_quote_and_posture_verify() {
    let (nsm, emitter, qpol, ppol) = setup();
    let pcrs = default_good_pcrs();
    let pubkey = [7u8; 65];
    let nonce = b"challenge-nonce-001";
    let quote_cose = nsm.issue_quote(&pcrs, &pubkey, nonce, NOW_MS - 1_000);
    let qr = verify_quote(&quote_cose, nonce, &qpol, NOW_MS);
    assert!(qr.hard_gates_ok, "{:?}", qr.checks);
    assert!(qr.ok);
    assert!(!qr.stale_tcb);

    let pcr3 = pcrs[&PCR3_IAM_ROLE].clone();
    let claims = PostureClaims::clean(
        nsm.module_id.as_str(),
        "i-0a1b2c3d4e5f67890",
        &pcr3,
        NOW_MS - 2_000,
    );
    let ptoken = emitter.emit(&claims);
    let pr = verify_posture(&ptoken, &ppol, NOW_MS);
    assert!(pr.ok, "{:?}", pr.checks);
    assert!(!pr.stale_posture);
    let qd = qr.decoded.as_ref().unwrap();
    verify_environment_binding(qd, pr.claims.as_ref().unwrap()).unwrap();
}

#[test]
fn cross_host_posture_splicing_fails_binding() {
    let (nsm, emitter, qpol, ppol) = setup();
    let pcrs = default_good_pcrs();
    let nonce = b"challenge-nonce-bind";
    let quote_cose = nsm.issue_quote(&pcrs, &[7u8; 65], nonce, NOW_MS - 500);
    let qr = verify_quote(&quote_cose, nonce, &qpol, NOW_MS);
    assert!(qr.ok);

    // Clean posture from a DIFFERENT module / different PCR3 is signed by real posture key,
    // verifies cryptographically OK, but cross-domain binding must reject splicing.
    let foreign_pcr3 = vec![0x77u8; 48];
    let foreign =
        PostureClaims::clean("i-OTHER-HOST", "i-OTHER-HOST", &foreign_pcr3, NOW_MS - 1000);
    let ftok = emitter.emit(&foreign);
    let pr = verify_posture(&ftok, &ppol, NOW_MS);
    assert!(
        pr.ok,
        "foreign posture is individually authentic and well-signed"
    );
    let err = verify_environment_binding(qr.decoded.as_ref().unwrap(), pr.claims.as_ref().unwrap());
    assert!(err.is_err(), "cross-host posture must fail binding");
}

#[test]
fn wrong_pcr0_fails_hard() {
    let (nsm, _, qpol, _) = setup();
    let mut pcrs = default_good_pcrs();
    pcrs.insert(0, vec![0xAA; 48]);
    let nonce = b"challenge-nonce-002";
    let cose = nsm.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
    let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
    assert!(!r.hard_gates_ok);
    assert_eq!(
        r.failure_class,
        Some(QuoteFailureClass::MeasurementMismatch)
    );
}

#[test]
fn stale_tcb_defers_class_not_unverifiable() {
    let (nsm, _, qpol, _) = setup();
    let stale = default_stale_kernel_pcrs();
    let nonce = b"challenge-nonce-003";
    let cose = nsm.issue_quote(&stale, &[1u8; 65], nonce, NOW_MS - 500);
    let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
    assert!(r.hard_gates_ok);
    assert!(r.stale_tcb);
    assert!(!r.ok);
    assert_eq!(r.failure_class, Some(QuoteFailureClass::StaleTcb));
}

#[test]
fn unknown_kernel_pcr1_refuses() {
    let (nsm, _, qpol, _) = setup();
    let mut pcrs = default_good_pcrs();
    pcrs.insert(1, vec![0x55; 48]);
    let nonce = b"challenge-nonce-004";
    let cose = nsm.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
    let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
    assert!(!r.hard_gates_ok);
    assert_eq!(r.failure_class, Some(QuoteFailureClass::UnapprovedKernel));
}

#[test]
fn nonce_and_timestamp_attacks_fail() {
    let (nsm, _, qpol, _) = setup();
    let pcrs = default_good_pcrs();
    let quote_nonce = b"original-nonce-1234";
    let cose = nsm.issue_quote(&pcrs, &[1u8; 65], quote_nonce, NOW_MS - 500);
    let r = verify_quote(&cose, b"different-nonce-999", &qpol, NOW_MS);
    assert_eq!(r.failure_class, Some(QuoteFailureClass::NonceMismatch));

    let old = nsm.issue_quote(&pcrs, &[1u8; 65], quote_nonce, NOW_MS - 10_000_000);
    assert_eq!(
        verify_quote(&old, quote_nonce, &qpol, NOW_MS).failure_class,
        Some(QuoteFailureClass::TimestampInvalid)
    );

    let fut = nsm.issue_quote(&pcrs, &[1u8; 65], quote_nonce, NOW_MS + 1_000_000);
    assert_eq!(
        verify_quote(&fut, quote_nonce, &qpol, NOW_MS).failure_class,
        Some(QuoteFailureClass::TimestampInvalid)
    );
}

#[test]
fn expired_and_future_certs_rejected() {
    let pcrs = default_good_pcrs();
    for (label, nb, na) in [
        ("expired", "2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        (
            "not-yet-valid",
            "2027-01-01T00:00:00Z",
            "2028-01-01T00:00:00Z",
        ),
    ] {
        let pki = generate_pki([31u8; 32], label, "Root", "Int", "Leaf", nb, na, true);
        let nsm = SimNsm::with_pki(pki, "m-cert-test");
        let nonce = b"challenge-nonce-005";
        let cose = nsm.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
        let qpol = QuotePolicy::from_pinned_root(
            &nsm.pki.root.cert_der,
            &pcrs[&0].clone().try_into().unwrap(),
            default_approved_pcr1(),
            default_deprecated_pcr1(),
        );
        let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
        assert!(!r.hard_gates_ok, "{} cert should fail", label);
        assert_eq!(r.failure_class, Some(QuoteFailureClass::Unverifiable));
    }
}

#[test]
fn intermediate_without_key_cert_sign_rejected() {
    let pki = generate_pki(
        [32u8; 32],
        "bad-ku",
        "Root KU",
        "Int NoSign",
        "Leaf KU",
        "2026-01-01T00:00:00Z",
        "2036-01-01T00:00:00Z",
        false,
    );
    let nsm = SimNsm::with_pki(pki, "m-ku-test");
    let pcrs = default_good_pcrs();
    let nonce = b"challenge-nonce-ku1";
    let cose = nsm.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
    let qpol = QuotePolicy::from_pinned_root(
        &nsm.pki.root.cert_der,
        &pcrs[&0].clone().try_into().unwrap(),
        default_approved_pcr1(),
        default_deprecated_pcr1(),
    );
    let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
    assert!(!r.hard_gates_ok);
    assert!(r
        .checks
        .iter()
        .any(|c| c.id == "cert_basic_constraints" && !c.passed));
}

#[test]
fn rogue_root_in_cabundle_never_trusted() {
    let (_, _, qpol, _) = setup();
    let rogue = SimNsm::new([99u8; 32], "i-0a1b2c3d4e5f67890");
    let pcrs = default_good_pcrs();
    let nonce = b"challenge-nonce-006";
    let quote = rogue.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
    let r = verify_quote(&quote, nonce, &qpol, NOW_MS);
    assert!(!r.hard_gates_ok);
    assert_eq!(r.failure_class, Some(QuoteFailureClass::Unverifiable));

    let rogue_qpol = QuotePolicy::from_pinned_root(
        &rogue.pki.root.cert_der,
        &pcrs[&0].clone().try_into().unwrap(),
        default_approved_pcr1(),
        default_deprecated_pcr1(),
    );
    assert!(verify_quote(&quote, nonce, &rogue_qpol, NOW_MS).ok);
}

#[test]
fn tampered_payload_breaks_cose_signature() {
    let (nsm, _, qpol, _) = setup();
    let pcrs = default_good_pcrs();
    let nonce = b"challenge-nonce-007";
    let mut cose = nsm.issue_quote(&pcrs, &[1u8; 65], nonce, NOW_MS - 500);
    let target = nsm.module_id.as_bytes();
    let pos = cose
        .windows(target.len())
        .position(|w| w == target)
        .expect("module_id in cose bytes");
    cose[pos] = b'z';
    let r = verify_quote(&cose, nonce, &qpol, NOW_MS);
    assert!(!r.hard_gates_ok);
    assert!(
        r.checks
            .iter()
            .any(|c| c.id == "cose_es384_signature" && !c.passed),
        "expected signature failure: {:?}",
        r.checks
    );
}

#[test]
fn posture_forgery_issuer_staleness_and_root_separation() {
    let (nsm, emitter, _, ppol) = setup();
    let pcrs = default_good_pcrs();
    let pcr3 = pcrs[&PCR3_IAM_ROLE].clone();
    let clean = PostureClaims::clean(&nsm.module_id, "i-1", &pcr3, NOW_MS - 1_000);

    let toxic = PostureClaims::toxic_combo(&nsm.module_id, "i-1", &pcr3, NOW_MS - 1_000);
    let r_tox = verify_posture(&emitter.emit(&toxic), &ppol, NOW_MS);
    assert!(r_tox.ok);
    assert!(r_tox.claims.as_ref().unwrap().is_toxic_combination());

    // Mutated COSE signature bytes directly -> signature failure
    let mut tampered = emitter.emit(&clean);
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let r_tam = verify_posture(&tampered, &ppol, NOW_MS);
    assert!(!r_tam.hard_gates_ok);
    assert!(r_tam
        .checks
        .iter()
        .any(|c| c.id == "posture_es384_signature" && !c.passed));

    let mut bad_issuer = clean.clone();
    bad_issuer.issuer = "evil-scanner.example".to_string();
    assert_eq!(
        verify_posture(&emitter.emit(&bad_issuer), &ppol, NOW_MS).failure_class,
        Some(PostureFailureClass::PostureIssuerForbidden)
    );

    let old = PostureClaims {
        timestamp_ms: NOW_MS - 600_000,
        ..clean.clone()
    };
    let r_old = verify_posture(&emitter.emit(&old), &ppol, NOW_MS);
    assert!(r_old.hard_gates_ok);
    assert!(r_old.stale_posture);
    assert_eq!(r_old.failure_class, Some(PostureFailureClass::StalePosture));

    let nsm_as_posture_root =
        PosturePolicy::from_pinned_root(&nsm.pki.root.cert_der, vec![emitter.issuer.clone()]);
    assert!(!verify_posture(&emitter.emit(&clean), &nsm_as_posture_root, NOW_MS).hard_gates_ok);
}
