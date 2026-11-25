use attest::posture::{NetworkExposure, PostureClaims, Vulnerability};
use attest::util::{hex_decode, hex_encode};
use dev_nsm::measurement::{default_good_pcrs, default_stale_kernel_pcrs, PCR0_EIF};
use dev_nsm::nsm::SimNsm;
use dev_nsm::posture::PostureEmitter;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::kms::unseal_key_envelope;
use trust_broker::{Decision, PolicyConfig, Scope, ThreatModelMode};

const NOW: u64 = 1_793_361_600_000;

struct Rig {
    nsm: SimNsm,
    emitter: PostureEmitter,
    broker: TrustBroker,
    good_pcrs: std::collections::BTreeMap<u32, Vec<u8>>,
    secret: p384::SecretKey,
}

impl Rig {
    fn new(mode: ThreatModelMode) -> Self {
        let nsm = SimNsm::new([41u8; 32], "i-broker-rig-001");
        let emitter = PostureEmitter::new([42u8; 32]);
        let good_pcrs = default_good_pcrs();
        let qpol = attest::verify::QuotePolicy::from_pinned_root(
            &nsm.pki.root.cert_der,
            &good_pcrs[&PCR0_EIF].clone().try_into().unwrap(),
            dev_nsm::measurement::default_approved_pcr1(),
            dev_nsm::measurement::default_deprecated_pcr1(),
        );
        let ppol = attest::verify::PosturePolicy::from_pinned_root(
            &emitter.pki.root.cert_der,
            vec![emitter.issuer.clone()],
        );
        let broker = TrustBroker::new(qpol, ppol, PolicyConfig::default(), mode, [43u8; 32]);
        Self {
            nsm,
            emitter,
            broker,
            good_pcrs,
            secret: dev_nsm::vectors::FixtureWorld::default_enclave_secret(),
        }
    }

    fn clean_claims(&self, ts: u64) -> PostureClaims {
        PostureClaims::clean(
            &self.nsm.module_id,
            &self.nsm.module_id,
            &self.good_pcrs[&3],
            ts,
        )
    }

    fn issue_fresh_quote_for(
        &self,
        nonce_hex: &str,
        now_ms: u64,
        pcrs: &std::collections::BTreeMap<u32, Vec<u8>>,
    ) -> Vec<u8> {
        let nonce = hex_decode(nonce_hex).unwrap();
        self.nsm.issue_quote(
            pcrs,
            &self.secret.public_key().to_sec1_bytes(),
            &nonce,
            now_ms - 100,
        )
    }

    fn request_with_posture(&mut self, claims: &PostureClaims, now_ms: u64) -> BrokerResponse {
        let ch = self.broker.issue_challenge(now_ms);
        let q = self.issue_fresh_quote_for(&ch.nonce_hex, now_ms, &self.good_pcrs);
        let p = self.emitter.emit(claims);
        self.broker
            .request_key_release(&ch.nonce_hex, &q, &p, now_ms, None)
    }

    fn reattest_with(
        &mut self,
        sid: &str,
        claims: &PostureClaims,
        now_ms: u64,
        pcrs_override: Option<std::collections::BTreeMap<u32, Vec<u8>>>,
    ) -> BrokerResponse {
        let ch = self.broker.issue_challenge(now_ms);
        let chosen_pcrs = pcrs_override.unwrap_or_else(|| self.good_pcrs.clone());
        let q = self.issue_fresh_quote_for(&ch.nonce_hex, now_ms, &chosen_pcrs);
        let p = self.emitter.emit(claims);
        self.broker
            .reattest_session(sid, &ch.nonce_hex, &q, &p, now_ms)
    }
}

#[test]
fn clean_release_and_replay_and_self_chosen_nonce_fail_closed() {
    let mut r = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    let claims = r.clean_claims(NOW - 500);
    let res = r.request_with_posture(&claims, NOW);
    assert_eq!(res.decision, Decision::Release);
    assert_eq!(res.scope, Some(Scope::FullRaw));
    assert!(res.wrapped_key.is_some());
    assert_eq!(res.key_revision, 1);

    // Enclave can unwrap with its private key; attacker cannot
    let env = res.wrapped_key.clone().unwrap();
    let nonce_b = hex_decode(&res.nonce_hex).unwrap();
    let sid = res.session_id.clone().unwrap();
    let job = res.job_id.clone();
    let u = unseal_key_envelope(&r.secret, &env, &nonce_b, NOW + 100, &sid, &job).unwrap();
    assert_eq!(u.dek, r.broker.dataset_vault_dek_for_test());
    assert_eq!(u.scope, Scope::FullRaw);

    // Replay exact captured request with same nonce -> nonce burned -> refuse
    let ch2_q = r.issue_fresh_quote_for(&res.nonce_hex, NOW, &r.good_pcrs);
    let _ = ch2_q;
    let quote1 = res.quote_cose_hex.clone();
    let qbytes = hex_decode(&quote1).unwrap();
    let pbytes = r.emitter.emit(&claims);
    let replay = r
        .broker
        .request_key_release(&res.nonce_hex, &qbytes, &pbytes, NOW + 10, None);
    assert_eq!(replay.decision, Decision::Refuse);
    assert!(replay.wrapped_key.is_none());
    assert!(replay
        .reason_codes
        .contains(&"nonce_replay_or_unissued".to_string()));

    // Self-chosen nonce never issued by broker: quote is cryptographically VALID (quote_report.ok == true)
    // yet broker refuses via stateful challenge ledger.
    let chosen = hex_encode(b"self-chosen-nonce-12345678901234");
    let qself = r.issue_fresh_quote_for(&chosen, NOW + 20, &r.good_pcrs);
    let rself = r
        .broker
        .request_key_release(&chosen, &qself, &pbytes, NOW + 20, None);
    assert!(
        rself.quote_report.ok,
        "quote itself is well-formed and signature-valid"
    );
    assert_eq!(rself.decision, Decision::Refuse);
    assert!(rself.wrapped_key.is_none());
}

#[test]
fn expired_challenge_nonce_rejected_and_unissued_nonce_never_accepted() {
    let mut r = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    let ch = r.broker.issue_challenge(NOW);
    let later = NOW + r.broker.quote_policy.max_quote_age_ms + 5_000;
    // Fresh quote timestamp, but challenge expired before use
    let q = r.nsm.issue_quote(
        &r.good_pcrs,
        &r.secret.public_key().to_sec1_bytes(),
        &hex_decode(&ch.nonce_hex).unwrap(),
        later - 100,
    );
    let p = r.emitter.emit(&r.clean_claims(later - 100));
    let resp = r
        .broker
        .request_key_release(&ch.nonce_hex, &q, &p, later, None);
    assert_eq!(resp.decision, Decision::Refuse);
    assert!(resp.wrapped_key.is_none());
}

#[test]
fn splicing_and_forged_posture_and_bad_pcr0_and_expired_cert_refuse_without_key() {
    let mut r = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    // Cross-host splicing: clean posture from a DIFFERENT module_id (real emitter signature!)
    let foreign = PostureClaims::clean("i-OTHER-HOST", "i-OTHER", &vec![9u8; 48], NOW - 200);
    let res = r.request_with_posture(&foreign, NOW);
    assert_eq!(res.decision, Decision::Refuse);
    assert!(res.quote_report.ok);
    assert!(
        res.posture_report.ok,
        "foreign posture is authentic on its own"
    );
    assert!(res
        .reason_codes
        .contains(&"environment_binding_mismatch".to_string()));
    assert!(res.wrapped_key.is_none());
    assert!(!res.posture_binding_check.passed);

    // PCR3 mismatch on same module_id (host IAM role rotated after posture scan)
    let mut pcr3_rotated = r.clean_claims(NOW - 200);
    pcr3_rotated.pcr3 = vec![0x42u8; 48];
    let res2 = r.request_with_posture(&pcr3_rotated, NOW);
    assert_eq!(res2.decision, Decision::Refuse);
    assert!(res2
        .reason_codes
        .contains(&"environment_binding_mismatch".to_string()));

    // Wrong PCR0 (evil EIF)
    let mut bad_pcrs = r.good_pcrs.clone();
    bad_pcrs.insert(0, vec![0xEEu8; 48]);
    let ch = r.broker.issue_challenge(NOW);
    let q = r.issue_fresh_quote_for(&ch.nonce_hex, NOW, &bad_pcrs);
    let p = r.emitter.emit(&r.clean_claims(NOW - 100));
    let rb = r
        .broker
        .request_key_release(&ch.nonce_hex, &q, &p, NOW, None);
    assert_eq!(rb.decision, Decision::Refuse);
    assert_eq!(
        rb.quote_report.failure_class,
        Some(attest::verify::QuoteFailureClass::MeasurementMismatch)
    );
    assert!(rb.wrapped_key.is_none());

    // Forged posture byte (signature tamper)
    let ch2 = r.broker.issue_challenge(NOW);
    let q2 = r.issue_fresh_quote_for(&ch2.nonce_hex, NOW, &r.good_pcrs);
    let mut p2 = r.emitter.emit(&r.clean_claims(NOW - 100));
    let last = p2.len() - 1;
    p2[last] ^= 0x40;
    let rf = r
        .broker
        .request_key_release(&ch2.nonce_hex, &q2, &p2, NOW, None);
    assert_eq!(rf.decision, Decision::Refuse);
    assert!(rf
        .reason_codes
        .contains(&"posture_hard_gate_failed".to_string()));
    assert!(rf.wrapped_key.is_none());

    // Expired cert chain quote
    let expired_pki = dev_nsm::pki::generate_pki(
        [77u8; 32],
        "exp",
        "R-EXP",
        "I-EXP",
        "L-EXP",
        "2025-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
        true,
    );
    let exp_nsm = SimNsm::with_pki(expired_pki, &r.nsm.module_id);
    // Pin expired root so root pin matches and cert validity is the failing step (not root pin)
    let mut r_exp = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    r_exp.broker.quote_policy.pinned_root_der_hex = hex_encode(&exp_nsm.pki.root.cert_der);
    r_exp.broker.quote_policy.pinned_root_sha384_hex = exp_nsm.pki.root.fingerprint_sha384_hex();
    let ch3 = r_exp.broker.issue_challenge(NOW);
    let qe = exp_nsm.issue_quote(
        &r_exp.good_pcrs,
        &r_exp.secret.public_key().to_sec1_bytes(),
        &hex_decode(&ch3.nonce_hex).unwrap(),
        NOW - 100,
    );
    let pe = r_exp.emitter.emit(&r_exp.clean_claims(NOW - 100));
    let re = r_exp
        .broker
        .request_key_release(&ch3.nonce_hex, &qe, &pe, NOW, None);
    assert_eq!(re.decision, Decision::Refuse);
    assert!(re
        .quote_report
        .checks
        .iter()
        .any(|c| c.id.starts_with("cert_validity") && !c.passed));
    assert!(re.wrapped_key.is_none());
}

#[test]
fn active_session_downscope_grace_hysteresis_stale_tcb_and_toxic_revoke() {
    let mut r = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    let sid = r
        .request_with_posture(&r.clean_claims(NOW - 100), NOW)
        .session_id
        .unwrap();

    // 1. Moderate risk on active session down-scopes FullRaw -> AggregateOnly
    let mod_c = PostureClaims::moderate_risk(
        &r.nsm.module_id,
        &r.nsm.module_id,
        &r.good_pcrs[&3],
        NOW + 1_000,
    );
    let r1 = r.reattest_with(&sid, &mod_c, NOW + 1_100, None);
    assert_eq!(r1.decision, Decision::ReleaseScoped);
    assert_eq!(r1.scope, Some(Scope::AggregateOnly));
    assert!(r1.down_scoped);
    assert_eq!(r1.key_revision, 2);
    assert!(r1.wrapped_key.is_some());

    // 2. Soft high risk (score < 55, non-toxic) triggers probation grace before revoke
    let mut soft_high = PostureClaims::clean(
        &r.nsm.module_id,
        &r.nsm.module_id,
        &r.good_pcrs[&3],
        NOW + 2_000,
    );
    soft_high.network_exposure = NetworkExposure::Internal;
    soft_high.vulnerabilities = vec![
        Vulnerability::new("CVE-A", 9.1, false, false),
        Vulnerability::new("CVE-B", 9.2, false, false),
        Vulnerability::new("CVE-C", 9.3, false, false),
    ];
    // score: Internal 8 + vuln (14*3=42) = 50 < 55, toxic false
    let t1 = r.reattest_with(&sid, &soft_high, NOW + 2_100, None);
    assert_eq!(
        t1.decision,
        Decision::Defer,
        "tick 1 of soft degradation enters probation, does not revoke immediately"
    );
    assert!(t1.session_probation);
    assert!(
        t1.wrapped_key.is_none(),
        "probation never releases key material"
    );
    assert!(
        r.broker.active_sessions.contains_key(&sid),
        "session still on probation, not yet revoked"
    );

    let t2 = r.reattest_with(&sid, &soft_high, NOW + 3_100, None);
    assert_eq!(
        t2.decision,
        Decision::Revoke,
        "tick 2 persistent soft degradation revokes after grace ticks"
    );
    assert!(t2.wrapped_key.is_none());
    assert!(!r.broker.active_sessions.contains_key(&sid));
    assert!(r.broker.revoked_sessions.contains_key(&sid));

    // 3. New toxic combo on a fresh clean session revokes immediately on 1st tick (no grace)
    let sid2 = r
        .request_with_posture(&r.clean_claims(NOW + 4_000), NOW + 4_100)
        .session_id
        .unwrap();
    let tox = PostureClaims::toxic_combo(
        &r.nsm.module_id,
        &r.nsm.module_id,
        &r.good_pcrs[&3],
        NOW + 4_200,
    );
    let tr = r.reattest_with(&sid2, &tox, NOW + 4_300, None);
    assert_eq!(tr.decision, Decision::Revoke);
    assert!(tr
        .reason_codes
        .contains(&"toxic_combination_active".to_string()));
    assert!(tr.wrapped_key.is_none());

    // 4. Stale TCB on active session revokes (low-level.md: defer new / revoke session)
    let sid3 = r
        .request_with_posture(&r.clean_claims(NOW + 5_000), NOW + 5_100)
        .session_id
        .unwrap();
    // stale TCB case below constructs its override directly
    let sr = r.reattest_with(
        &sid3,
        &r.clean_claims(NOW + 5_200),
        NOW + 5_300,
        Some(default_stale_kernel_pcrs()),
    );
    assert_eq!(sr.decision, Decision::Revoke);
    assert!(sr.reason_codes.contains(&"stale_tcb".to_string()));

    // 5. Initial request on stale TCB -> defer (no key), initial request on toxic -> defer (no key)
    let ch = r.broker.issue_challenge(NOW + 6_000);
    let qst = r.issue_fresh_quote_for(&ch.nonce_hex, NOW + 6_000, &default_stale_kernel_pcrs());
    let pst = r.emitter.emit(&r.clean_claims(NOW + 6_000));
    let rst = r
        .broker
        .request_key_release(&ch.nonce_hex, &qst, &pst, NOW + 6_000, None);
    assert_eq!(rst.decision, Decision::Defer);
    assert!(rst.wrapped_key.is_none());
}

#[test]
fn malicious_provider_fallback_drops_posture_but_keeps_quote_hard_gates() {
    let mut r = Rig::new(ThreatModelMode::FullyMaliciousProvider);
    // Toxic posture ignored -> release with quote-only-fallback and posture_used=false
    let tox = PostureClaims::toxic_combo(
        &r.nsm.module_id,
        &r.nsm.module_id,
        &r.good_pcrs[&3],
        NOW - 100,
    );
    let res = r.request_with_posture(&tox, NOW);
    assert_eq!(res.decision, Decision::Release);
    assert_eq!(res.trust_mode, "quote-only-fallback");
    assert!(!res.posture_used);
    assert!(res.wrapped_key.is_some());
    // Cross-host posture also ignored in R2 (attacker-controlled control plane)
    let foreign = PostureClaims::clean("i-EVIL-OTHER", "i-X", &[1u8; 48], NOW - 100);
    let res2 = r.request_with_posture(&foreign, NOW + 50);
    assert_eq!(res2.decision, Decision::Release);

    // Bad PCR0 STILL refuses in R2
    let mut bad = r.good_pcrs.clone();
    bad.insert(0, vec![0xAB; 48]);
    let ch = r.broker.issue_challenge(NOW + 100);
    let q = r.issue_fresh_quote_for(&ch.nonce_hex, NOW + 100, &bad);
    let resp_bad =
        r.broker
            .request_key_release(&ch.nonce_hex, &q, &r.emitter.emit(&tox), NOW + 100, None);
    assert_eq!(resp_bad.decision, Decision::Refuse);
    assert!(resp_bad.wrapped_key.is_none());
}

#[test]
fn serialized_responses_never_leak_private_keys_or_dek() {
    let mut r = Rig::new(ThreatModelMode::HonestButCuriousProvider);
    let res = r.request_with_posture(&r.clean_claims(NOW - 100), NOW);
    assert!(res.wrapped_key.is_some());
    let js = serde_json::to_string(&res).unwrap();
    let dek_hex = hex_encode(r.broker.dataset_vault_dek_for_test());
    let enclave_priv_hex = hex_encode(r.secret.to_bytes());
    assert!(
        !js.contains(&dek_hex),
        "DEK must never appear in serialized broker response"
    );
    assert!(
        !js.contains(&enclave_priv_hex),
        "enclave private scalar must never appear in serialized response"
    );

    // Non-release responses must carry wrapped_key: null
    let defer = r.request_with_posture(
        &PostureClaims::toxic_combo(&r.nsm.module_id, &r.nsm.module_id, &r.good_pcrs[&3], NOW),
        NOW + 10,
    );
    assert_eq!(defer.decision, Decision::Defer);
    let dj = serde_json::to_string(&defer).unwrap();
    assert!(dj.contains("\"wrapped_key\":null"));
}
