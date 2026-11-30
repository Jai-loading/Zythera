//! Fail-closed negative-test suite — maps one-to-one to attacks A1–A15 in `docs/threat-model.md`.
//! Every test exercises the real `TrustBroker`, `EnclaveInstance`, `attest` verifier and simulator PKIs.
//! Run catalog: `cargo test -p dev-nsm --test negative_fail_closed_suite -- --list`

use attest::bundle::{verify_bundle, SCOPE_FULL_RAW};
use attest::cose::{assemble_cose_sign1, parse_cose_sign1};
use attest::payload::{decode_nitro_payload, encode_nitro_payload};
use attest::posture::PostureClaims;
use attest::util::{hex_decode, hex_encode};
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveError, EnclaveInstance};
use dev_nsm::measurement::{
    default_approved_pcr1, default_deprecated_pcr1, default_good_pcrs, default_stale_kernel_pcrs,
    MeasurementLabels, PCR0_EIF, PCR2_APP,
};
use dev_nsm::nsm::SimNsm;
use dev_nsm::pki::generate_pki;
use dev_nsm::posture::PostureEmitter;
use std::collections::BTreeMap;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::{Decision, PolicyConfig, Scope, ThreatModelMode};

const NOW: u64 = 1_793_361_600_000;

struct Env {
    nsm: SimNsm,
    emitter: PostureEmitter,
    broker: TrustBroker,
    enclave: EnclaveInstance,
    vault_ct: Vec<u8>,
    clock: u64,
}

impl Env {
    fn new(mode: ThreatModelMode) -> Self {
        let nsm = SimNsm::new([101u8; 32], "i-neg-suite-host-01");
        let emitter = PostureEmitter::new([102u8; 32]);
        let good = default_good_pcrs();
        let qpol = attest::verify::QuotePolicy::from_pinned_root(
            &nsm.pki.root.cert_der,
            &good[&PCR0_EIF].clone().try_into().unwrap(),
            default_approved_pcr1(),
            default_deprecated_pcr1(),
        );
        let mut qpol = qpol;
        qpol.expected_pcr2_hex = Some(hex_encode(good[&PCR2_APP].clone()));
        let ppol = attest::verify::PosturePolicy::from_pinned_root(
            &emitter.pki.root.cert_der,
            vec![emitter.issuer.clone()],
        );
        let mut broker = TrustBroker::new(qpol, ppol, PolicyConfig::default(), mode, [103u8; 32]);
        let secret = dev_nsm::vectors::FixtureWorld::enclave_secret_from_seed([104u8; 32]);
        let enclave = EnclaveInstance::new(&nsm.module_id, secret, good);
        let vault_plain = serde_json::to_vec(&sample_payroll_dataset()).unwrap();
        let vault_ct = broker.seal_dataset_for_vault(&vault_plain);
        Self {
            nsm,
            emitter,
            broker,
            enclave,
            vault_ct,
            clock: NOW,
        }
    }

    fn clean_posture(&self, ts: u64) -> PostureClaims {
        PostureClaims::clean(
            &self.nsm.module_id,
            &self.nsm.module_id,
            &self.enclave.pcrs[&3],
            ts,
        )
    }

    fn request_custom(
        &mut self,
        pcrs: &BTreeMap<u32, Vec<u8>>,
        claims: &PostureClaims,
        quote_ts: u64,
        challenge_nonce_hex: Option<&str>,
    ) -> BrokerResponse {
        let nonce_hex = match challenge_nonce_hex {
            Some(h) => h.to_string(),
            None => self.broker.issue_challenge(self.clock).nonce_hex,
        };
        let nonce_bytes = hex_decode(&nonce_hex).unwrap();
        let q = self.nsm.issue_quote(
            pcrs,
            &self.enclave.public_key_sec1(),
            &nonce_bytes,
            quote_ts,
        );
        let p = self.emitter.emit(claims);
        self.broker
            .request_key_release(&nonce_hex, &q, &p, self.clock, None)
    }

    fn request_clean(&mut self) -> BrokerResponse {
        let claims = self.clean_posture(self.clock - 100);
        self.request_custom(&self.good_pcrs_vec(), &claims, self.clock - 100, None)
    }

    fn good_pcrs_vec(&self) -> BTreeMap<u32, Vec<u8>> {
        default_good_pcrs()
    }
}

#[test]
fn a01_quote_replay_rejected_by_single_use_ledger() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let first = e.request_clean();
    assert_eq!(first.decision, Decision::Release);
    assert!(first.wrapped_key.is_some());
    let q_bytes = hex_decode(&first.quote_cose_hex).unwrap();
    let p_bytes = e.emitter.emit(&e.clean_posture(e.clock - 100));

    let second =
        e.broker
            .request_key_release(&first.nonce_hex, &q_bytes, &p_bytes, e.clock + 10, None);
    assert_eq!(second.decision, Decision::Refuse);
    assert!(second.wrapped_key.is_none());
    assert!(second
        .reason_codes
        .contains(&"nonce_replay_or_unissued".to_string()));
}

#[test]
fn a02_stale_and_future_quote_timestamps_rejected() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let claims = e.clean_posture(e.clock - 100);
    let pcrs = e.good_pcrs_vec();
    let old = e.request_custom(&pcrs, &claims, e.clock - 600_000, None);
    assert_eq!(old.decision, Decision::Refuse);
    assert_eq!(
        old.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::TimestampInvalid)
    );
    assert!(old.wrapped_key.is_none());

    e.clock += 1000;
    let fut = e.request_custom(&pcrs, &claims, e.clock + 600_000, None);
    assert_eq!(fut.decision, Decision::Refuse);
    assert_eq!(
        fut.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::TimestampInvalid)
    );
    assert!(fut.wrapped_key.is_none());
}

#[test]
fn a03_tampered_binary_wrong_pcr0_and_pcr2_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let claims = e.clean_posture(e.clock - 100);
    let mut bad0 = e.good_pcrs_vec();
    bad0.insert(PCR0_EIF, vec![0x99u8; 48]);
    let r0 = e.request_custom(&bad0, &claims, e.clock - 100, None);
    assert_eq!(r0.decision, Decision::Refuse);
    assert_eq!(
        r0.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::MeasurementMismatch)
    );
    assert!(r0.wrapped_key.is_none());

    // Pinned PCR2 mismatch also refused
    let mut bad2 = e.good_pcrs_vec();
    bad2.insert(PCR2_APP, vec![0x12u8; 48]);
    e.clock += 100;
    let r2 = e.request_custom(&bad2, &claims, e.clock - 100, None);
    assert_eq!(r2.decision, Decision::Refuse);
    assert_eq!(
        r2.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::MeasurementMismatch)
    );
}

#[test]
fn a04_tampered_cose_quote_or_signature_rejected() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let ch = e.broker.issue_challenge(e.clock);
    let nonce_b = hex_decode(&ch.nonce_hex).unwrap();
    let mut q = e.nsm.issue_quote(
        &e.good_pcrs_vec(),
        &e.enclave.public_key_sec1(),
        &nonce_b,
        e.clock - 50,
    );
    let p = e.emitter.emit(&e.clean_posture(e.clock - 50));
    // Tamper last byte of COSE signature (96-byte signature is at end of outer bstr)
    let last = q.len() - 1;
    q[last] ^= 0x01;
    let r = e
        .broker
        .request_key_release(&ch.nonce_hex, &q, &p, e.clock, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert!(r
        .quote_report
        .checks
        .iter()
        .any(|c| c.id == "cose_es384_signature" && !c.passed));
    assert!(r.wrapped_key.is_none());
}

#[test]
fn a05_rogue_root_and_self_minted_pki_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let rogue_nsm = SimNsm::new([0xEEu8; 32], &e.nsm.module_id);
    let ch = e.broker.issue_challenge(e.clock);
    let nonce_b = hex_decode(&ch.nonce_hex).unwrap();
    // Even with rogue root present in cabundle, only pinned root is trusted
    let q = rogue_nsm.issue_quote(
        &e.good_pcrs_vec(),
        &e.enclave.public_key_sec1(),
        &nonce_b,
        e.clock - 50,
    );
    let p = e.emitter.emit(&e.clean_posture(e.clock - 50));
    let r = e
        .broker
        .request_key_release(&ch.nonce_hex, &q, &p, e.clock, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert_eq!(
        r.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::Unverifiable)
    );
    assert!(r.wrapped_key.is_none());
}

#[test]
fn a06_expired_and_not_yet_valid_certificates_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    // Expired PKI
    let exp_pki = generate_pki(
        [110u8; 32],
        "exp",
        "Root EXP",
        "Int EXP",
        "Leaf EXP",
        "2025-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
        true,
    );
    // Pin exp root so chain root matches, only cert expiry fails
    e.broker.quote_policy.pinned_root_der_hex = hex_encode(&exp_pki.root.cert_der);
    e.broker.quote_policy.pinned_root_sha384_hex = exp_pki.root.fingerprint_sha384_hex();
    let nsm_exp = SimNsm::with_pki(exp_pki, &e.nsm.module_id);
    let ch = e.broker.issue_challenge(e.clock);
    let q = nsm_exp.issue_quote(
        &e.good_pcrs_vec(),
        &e.enclave.public_key_sec1(),
        &hex_decode(&ch.nonce_hex).unwrap(),
        e.clock - 50,
    );
    let p = e.emitter.emit(&e.clean_posture(e.clock - 50));
    let r = e
        .broker
        .request_key_release(&ch.nonce_hex, &q, &p, e.clock, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert!(r
        .quote_report
        .checks
        .iter()
        .any(|c| c.id.starts_with("cert_validity") && !c.passed));

    // Not-yet-valid PKI
    let fut_pki = generate_pki(
        [111u8; 32],
        "fut",
        "Root FUT",
        "Int FUT",
        "Leaf FUT",
        "2027-01-01T00:00:00Z",
        "2028-01-01T00:00:00Z",
        true,
    );
    e.broker.quote_policy.pinned_root_der_hex = hex_encode(&fut_pki.root.cert_der);
    e.broker.quote_policy.pinned_root_sha384_hex = fut_pki.root.fingerprint_sha384_hex();
    let nsm_fut = SimNsm::with_pki(fut_pki, &e.nsm.module_id);
    e.clock += 100;
    let ch2 = e.broker.issue_challenge(e.clock);
    let q2 = nsm_fut.issue_quote(
        &e.good_pcrs_vec(),
        &e.enclave.public_key_sec1(),
        &hex_decode(&ch2.nonce_hex).unwrap(),
        e.clock - 50,
    );
    let p2 = e.emitter.emit(&e.clean_posture(e.clock - 50));
    let r2 = e
        .broker
        .request_key_release(&ch2.nonce_hex, &q2, &p2, e.clock, None);
    assert_eq!(r2.decision, Decision::Refuse);
}

#[test]
fn a07_stale_tcb_defers_new_and_revokes_active() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let stale = default_stale_kernel_pcrs();
    let claims = e.clean_posture(e.clock - 100);
    let r_new = e.request_custom(&stale, &claims, e.clock - 100, None);
    assert_eq!(r_new.decision, Decision::Defer);
    assert!(
        r_new.wrapped_key.is_none(),
        "stale TCB new request must never release key"
    );

    // Active clean session -> switch kernel to stale (PCR1) -> revoke
    let init = e.request_clean();
    let sid = init.session_id.clone().unwrap();
    e.clock += 1_000;
    e.enclave.pcrs = stale.clone();
    let ch = e.broker.issue_challenge(e.clock);
    let q = e
        .enclave
        .request_quote(&e.nsm, &hex_decode(&ch.nonce_hex).unwrap(), e.clock - 50);
    let p = e.emitter.emit(&e.clean_posture(e.clock - 50));
    let rev = e
        .broker
        .reattest_session(&sid, &ch.nonce_hex, &q, &p, e.clock);
    assert_eq!(rev.decision, Decision::Revoke);
    assert!(rev.wrapped_key.is_none());
}

#[test]
fn a08_unapproved_unknown_kernel_pcr1_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let mut unknown = e.good_pcrs_vec();
    unknown.insert(1, vec![0x33u8; 48]); // neither approved nor in known-deprecated list
    let claims = e.clean_posture(e.clock - 100);
    let r = e.request_custom(&unknown, &claims, e.clock - 100, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert_eq!(
        r.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::UnapprovedKernel)
    );
    assert!(r.wrapped_key.is_none());
}

#[test]
fn a09_toxic_combination_never_releases_key() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let pcr3 = e.enclave.pcrs[&3].clone();
    let tox = PostureClaims::toxic_combo(&e.nsm.module_id, &e.nsm.module_id, &pcr3, e.clock - 100);
    let r = e.request_custom(&e.good_pcrs_vec(), &tox, e.clock - 100, None);
    assert_eq!(r.decision, Decision::Defer);
    assert!(r.wrapped_key.is_none());
    assert_eq!(e.broker.active_session_count(), 0);
}

#[test]
fn a10_cross_host_posture_splicing_and_pcr3_rotation_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    // Clean posture from a different host, signed by legitimate posture emitter
    let foreign = PostureClaims::clean(
        "i-NEIGHBOR-CLEAN",
        "i-NEIGHBOR-CLEAN",
        &e.enclave.pcrs[&3],
        e.clock - 100,
    );
    let r1 = e.request_custom(&e.good_pcrs_vec(), &foreign, e.clock - 100, None);
    assert!(r1.quote_report.ok && r1.posture_report.ok);
    assert_eq!(r1.decision, Decision::Refuse);
    assert!(r1
        .reason_codes
        .contains(&"environment_binding_mismatch".to_string()));

    // Same module_id, but PCR3 rotated (host IAM role changed since posture scan)
    let mut rotated = e.clean_posture(e.clock - 100);
    rotated.pcr3 = vec![0xAAu8; 48];
    e.clock += 100;
    let r2 = e.request_custom(&e.good_pcrs_vec(), &rotated, e.clock - 100, None);
    assert_eq!(r2.decision, Decision::Refuse);
    assert!(r2
        .reason_codes
        .contains(&"environment_binding_mismatch".to_string()));
}

#[test]
fn a11_stale_posture_deferred_on_new_and_revoked_after_grace_on_session() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let old = e.clean_posture(e.clock - 600_000); // 10 min old -> > 120s TTL
    let r = e.request_custom(&e.good_pcrs_vec(), &old, e.clock - 100, None);
    assert_eq!(r.decision, Decision::Defer);
    assert!(r.wrapped_key.is_none());

    // Active session with repeated stale posture across grace window -> revoke
    let init = e.request_clean();
    let sid = init.session_id.clone().unwrap();
    for step in 1..=3 {
        e.clock += 1_000;
        let stale_p = e.clean_posture(e.clock - 600_000);
        let ch = e.broker.issue_challenge(e.clock);
        let q = e
            .enclave
            .request_quote(&e.nsm, &hex_decode(&ch.nonce_hex).unwrap(), e.clock - 50);
        let p = e.emitter.emit(&stale_p);
        let resp = e
            .broker
            .reattest_session(&sid, &ch.nonce_hex, &q, &p, e.clock);
        if step == 1 {
            assert_eq!(
                resp.decision,
                Decision::Defer,
                "grace tick 1 holds renewal without immediate revoke"
            );
            assert!(resp.wrapped_key.is_none());
        } else {
            assert_eq!(
                resp.decision,
                Decision::Revoke,
                "grace exhausted -> revoke at tick {}",
                step
            );
            assert!(resp.wrapped_key.is_none());
            break;
        }
    }
}

#[test]
fn a12_forged_or_rogue_signed_posture_refused() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    // Attacker runs their own fake posture emitter claiming environment is clean
    let rogue_emitter = PostureEmitter::new([0xABu8; 32]);
    let fake_clean = e.clean_posture(e.clock - 100);
    let forged_token = rogue_emitter.emit(&fake_clean);

    let ch = e.broker.issue_challenge(e.clock);
    let q = e
        .enclave
        .request_quote(&e.nsm, &hex_decode(&ch.nonce_hex).unwrap(), e.clock - 50);
    let r = e
        .broker
        .request_key_release(&ch.nonce_hex, &q, &forged_token, e.clock, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert!(r
        .reason_codes
        .contains(&"posture_hard_gate_failed".to_string()));
    assert!(r.wrapped_key.is_none());
}

#[test]
fn a13_scope_escalation_blocked_and_relabel_bundle_rejected() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let pcr3 = e.enclave.pcrs[&3].clone();
    let pub_only =
        PostureClaims::public_ip_only(&e.nsm.module_id, &e.nsm.module_id, &pcr3, e.clock - 100);
    let resp = e.request_custom(&e.good_pcrs_vec(), &pub_only, e.clock - 100, None);
    assert_eq!(resp.decision, Decision::ReleaseScoped);
    let sid = resp.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&resp, e.clock).unwrap();

    assert!(matches!(
        e.enclave
            .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, e.clock + 10),
        Err(EnclaveError::ScopeViolation { .. })
    ));

    // Legitimate aggregates work; relabeling result bundle scope afterwards fails offline verify
    let b = e
        .enclave
        .compute(
            &e.vault_ct,
            ComputeOperation::Aggregates,
            &sid,
            e.clock + 20,
        )
        .unwrap();
    assert!(verify_bundle(&b, &e.broker.quote_policy, None).valid);
    let mut forged = b.clone();
    forged.scope = SCOPE_FULL_RAW.to_string();
    forged.decision = "release".to_string();
    assert!(!verify_bundle(&forged, &e.broker.quote_policy, None).valid);
}

#[test]
fn a14_recipient_key_substitution_breaks_cose_signature() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let ch = e.broker.issue_challenge(e.clock);
    let nonce_b = hex_decode(&ch.nonce_hex).unwrap();
    let q = e.enclave.request_quote(&e.nsm, &nonce_b, e.clock - 50);

    // Attacker parses COSE, swaps `public_key` in payload to attacker's key, keeps original signature!
    let attacker_sk = dev_nsm::vectors::FixtureWorld::enclave_secret_from_seed([0x77u8; 32]);
    let attacker_pk = attacker_sk.public_key().to_sec1_bytes().to_vec();
    let parsed = parse_cose_sign1(&q).unwrap();
    let mut pl = decode_nitro_payload(&parsed.payload).unwrap();
    pl.public_key = attacker_pk;
    let new_payload_bytes = encode_nitro_payload(&pl);
    let forged_cose = assemble_cose_sign1(
        &parsed.protected_bstr_raw,
        &{
            // encode new payload as CBOR bstr item
            let mut b = Vec::new();
            minicbor::Encoder::new(&mut b)
                .bytes(&new_payload_bytes)
                .unwrap();
            b
        },
        &parsed.signature,
    );

    let p = e.emitter.emit(&e.clean_posture(e.clock - 50));
    let r = e
        .broker
        .request_key_release(&ch.nonce_hex, &forged_cose, &p, e.clock, None);
    assert_eq!(r.decision, Decision::Refuse);
    assert!(r
        .quote_report
        .checks
        .iter()
        .any(|c| c.id == "cose_es384_signature" && !c.passed));
    assert!(
        r.wrapped_key.is_none(),
        "broker never wraps key to substituted public_key"
    );
}

#[test]
fn a15_result_forgery_and_metadata_relabel_fail_offline_verification() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let init = e.request_clean();
    let sid = init.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&init, e.clock).unwrap();
    let b = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, e.clock + 100)
        .unwrap();
    assert!(verify_bundle(&b, &e.broker.quote_policy, None).valid);

    // Host relabels job_id, session_id, nonce -> preimage changes -> signature fails
    let mut forged = b.clone();
    forged.job_id = "job-attacker-claimed".to_string();
    forged.session_id = "sess-other".to_string();
    assert!(!verify_bundle(&forged, &e.broker.quote_policy, None).valid);

    // Host uses bundle's quote signature over a different result signed by wrong key:
    // covered by bundle_verification tests; here also confirm non-JSON bundle rejected gracefully
    let bad_json =
        attest::bundle::verify_bundle_from_json("{ broken", &e.broker.quote_policy, None);
    assert!(!bad_json.valid);
}

#[test]
fn bonus_host_drops_revoke_still_bounded_by_local_key_ttl() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let pcr3 = e.enclave.pcrs[&3].clone();
    // Scoped key TTL is 60s
    let scoped_claims =
        PostureClaims::public_ip_only(&e.nsm.module_id, &e.nsm.module_id, &pcr3, e.clock - 100);
    let init = e.request_custom(&e.good_pcrs_vec(), &scoped_claims, e.clock - 100, None);
    assert_eq!(init.decision, Decision::ReleaseScoped);
    let sid = init.session_id.clone().unwrap();
    let exp = init.expires_at_ms.unwrap();
    e.enclave.ingest_broker_response(&init, e.clock).unwrap();

    // Host becomes fully hostile and blocks re-attestation AND drops all revoke messages.
    // Enclave still computes up to key expiry and refuses at/after expiry without any message:
    assert!(e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid, exp - 1)
        .is_ok());
    assert!(matches!(
        e.enclave
            .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid, exp),
        Err(EnclaveError::KeyExpired { .. })
    ));
}

#[test]
fn bonus_unsolicited_key_envelope_on_defer_ignored_by_enclave() {
    let mut e = Env::new(ThreatModelMode::HonestButCuriousProvider);
    let init = e.request_clean();
    assert!(init.wrapped_key.is_some());
    // Attacker crafts a response with decision=Defer but attaches a real wrapped_key envelope from a prior release
    let mut deceptive = init.clone();
    deceptive.decision = Decision::Defer;
    deceptive.scope = None;
    // Note enclave never saw `init` yet; it must refuse to install on Defer even with attached envelope
    let outcome = e
        .enclave
        .ingest_broker_response(&deceptive, e.clock)
        .unwrap();
    assert_eq!(outcome.action, "no_key_material_released");
    assert_eq!(
        e.enclave.held_count(),
        0,
        "enclave never installs key on Defer decision even if host attaches envelope"
    );
}
