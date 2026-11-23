use attest::bundle::{verify_bundle, SCOPE_AGGREGATE_ONLY, SCOPE_FULL_RAW};
use attest::posture::PostureClaims;
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveError, EnclaveInstance};
use dev_nsm::measurement::{
    default_approved_pcr1, default_deprecated_pcr1, default_good_pcrs, PCR0_EIF,
};
use dev_nsm::nsm::SimNsm;
use dev_nsm::posture::PostureEmitter;
use trust_broker::broker::TrustBroker;
use trust_broker::{PolicyConfig, Scope, ThreatModelMode};

const NOW: u64 = 1_793_361_600_000;

struct E2E {
    nsm: SimNsm,
    emitter: PostureEmitter,
    broker: TrustBroker,
    enclave: EnclaveInstance,
    vault_ct: Vec<u8>,
}

impl E2E {
    fn new(mode: ThreatModelMode) -> Self {
        let nsm = SimNsm::new([51u8; 32], "i-e2e-enclave-01");
        let emitter = PostureEmitter::new([52u8; 32]);
        let good = default_good_pcrs();
        let qpol = attest::verify::QuotePolicy::from_pinned_root(
            &nsm.pki.root.cert_der,
            &good[&PCR0_EIF].clone().try_into().unwrap(),
            default_approved_pcr1(),
            default_deprecated_pcr1(),
        );
        let ppol = attest::verify::PosturePolicy::from_pinned_root(
            &emitter.pki.root.cert_der,
            vec![emitter.issuer.clone()],
        );
        let mut broker = TrustBroker::new(qpol, ppol, PolicyConfig::default(), mode, [53u8; 32]);
        let rows = sample_payroll_dataset();
        let vault_plain = serde_json::to_vec(&rows).unwrap();
        let vault_ct = broker.seal_dataset_for_vault(&vault_plain);
        let secret = dev_nsm::vectors::FixtureWorld::default_enclave_secret();
        let enclave = EnclaveInstance::new(&nsm.module_id, secret, good);
        Self {
            nsm,
            emitter,
            broker,
            enclave,
            vault_ct,
        }
    }

    fn clean_claims(&self, ts: u64) -> PostureClaims {
        PostureClaims::clean(
            &self.nsm.module_id,
            &self.nsm.module_id,
            &self.enclave.pcrs[&3],
            ts,
        )
    }

    fn request(
        &mut self,
        claims: &PostureClaims,
        now_ms: u64,
    ) -> trust_broker::broker::BrokerResponse {
        let ch = self.broker.issue_challenge(now_ms);
        let nonce = attest::hex_decode(&ch.nonce_hex).unwrap();
        let quote = self.enclave.request_quote(&self.nsm, &nonce, now_ms - 100);
        let posture = self.emitter.emit(claims);
        self.broker
            .request_key_release(&ch.nonce_hex, &quote, &posture, now_ms, None)
    }

    fn reattest(
        &mut self,
        sid: &str,
        claims: &PostureClaims,
        now_ms: u64,
    ) -> trust_broker::broker::BrokerResponse {
        let ch = self.broker.issue_challenge(now_ms);
        let nonce = attest::hex_decode(&ch.nonce_hex).unwrap();
        let quote = self.enclave.request_quote(&self.nsm, &nonce, now_ms - 100);
        let posture = self.emitter.emit(claims);
        self.broker
            .reattest_session(sid, &ch.nonce_hex, &quote, &posture, now_ms)
    }
}

#[test]
fn fullraw_release_decrypts_raw_rows_and_produces_offline_verifiable_bundle() {
    let mut e = E2E::new(ThreatModelMode::HonestButCuriousProvider);
    let resp = e.request(&e.clean_claims(NOW - 200), NOW);
    assert_eq!(resp.decision, trust_broker::Decision::Release);
    let ingest = e.enclave.ingest_broker_response(&resp, NOW).unwrap();
    assert_eq!(ingest.action, "installed_new_key");
    assert_eq!(e.enclave.held_count(), 1);
    let sid = resp.session_id.clone().unwrap();

    let b_raw = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 1_000)
        .unwrap();
    assert_eq!(b_raw.scope, SCOPE_FULL_RAW);
    assert_eq!(b_raw.result_json["rows"].as_array().unwrap().len(), 12);
    let v1 = verify_bundle(&b_raw, &e.broker.quote_policy, None);
    assert!(v1.valid, "{}", v1.summary);

    // Delayed computation 90s later (within 180s key TTL but > 60s quote freshness window) must still verify
    let b_delayed = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 90_000)
        .unwrap();
    let v2 = verify_bundle(&b_delayed, &e.broker.quote_policy, None);
    assert!(
        v2.valid,
        "delayed compute within key TTL must verify offline: {}",
        v2.summary
    );

    // Serialized held key views and enclave Debug never contain private key or DEK
    let dbg = format!("{:?}", e.enclave);
    assert!(dbg.contains("redacted"));
    let views = serde_json::to_string(&e.enclave.held_key_views(NOW)).unwrap();
    assert!(views.contains("AggregateOnly") || views.contains("FullRaw"));
}

#[test]
fn aggregate_only_scope_blocks_raw_rows_but_allows_signed_aggregates() {
    let mut e = E2E::new(ThreatModelMode::HonestButCuriousProvider);
    let pub_claims = PostureClaims::public_ip_only(
        &e.nsm.module_id,
        &e.nsm.module_id,
        &e.enclave.pcrs[&3],
        NOW - 100,
    );
    let resp = e.request(&pub_claims, NOW);
    assert_eq!(resp.decision, trust_broker::Decision::ReleaseScoped);
    assert_eq!(resp.scope, Some(Scope::AggregateOnly));
    let sid = resp.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&resp, NOW).unwrap();

    // Raw rows operation is refused with ScopeViolation and NO bundle produced
    let raw_attempt = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 500);
    assert!(matches!(
        raw_attempt,
        Err(EnclaveError::ScopeViolation { .. })
    ));

    // Aggregates succeed and verify offline
    let b_agg = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid, NOW + 500)
        .unwrap();
    assert_eq!(b_agg.scope, SCOPE_AGGREGATE_ONLY);
    assert_eq!(b_agg.decision, "release-scoped");
    assert!(b_agg.result_json["rows"].is_null());
    assert_eq!(
        b_agg.result_json["aggregates"]["record_count"],
        serde_json::json!(12)
    );
    let v = verify_bundle(&b_agg, &e.broker.quote_policy, None);
    assert!(
        v.valid,
        "scoped aggregate bundle must verify offline: {}",
        v.summary
    );
}

#[test]
fn mid_session_downscope_replaces_key_and_blocks_host_rollback_replay() {
    let mut e = E2E::new(ThreatModelMode::HonestButCuriousProvider);
    let initial = e.request(&e.clean_claims(NOW - 200), NOW);
    let sid = initial.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&initial, NOW).unwrap();
    assert!(e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 200)
        .is_ok());

    // Environment degrades -> re-attestation down-scopes to AggregateOnly with key_revision = 2
    let mod_claims = PostureClaims::moderate_risk(
        &e.nsm.module_id,
        &e.nsm.module_id,
        &e.enclave.pcrs[&3],
        NOW + 900,
    );
    let down = e.reattest(&sid, &mod_claims, NOW + 1_000);
    assert_eq!(down.decision, trust_broker::Decision::ReleaseScoped);
    assert!(down.down_scoped);
    e.enclave
        .ingest_broker_response(&down, NOW + 1_000)
        .unwrap();

    // Old FullRaw key overwritten -> raw rows now ScopeViolation; aggregates succeed
    assert!(matches!(
        e.enclave
            .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 1_100),
        Err(EnclaveError::ScopeViolation { .. })
    ));
    assert!(e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid, NOW + 1_100)
        .is_ok());

    // Host tries to replay the captured initial FullRaw envelope (key_revision 1 < held revision 2) -> rejected!
    let rb = e.enclave.ingest_broker_response(&initial, NOW + 1_200);
    assert!(matches!(
        rb,
        Err(EnclaveError::KeyRollbackRejected {
            held: 2,
            incoming: 1
        })
    ));

    // Held key still AggregateOnly (not reverted by rollback attempt)
    let views = e.enclave.held_key_views(NOW + 1_300);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].scope, Scope::AggregateOnly);
    assert_eq!(views[0].key_revision, 2);
}

#[test]
fn revoke_signal_purges_key_and_expiry_self_expires_without_revoke_delivery() {
    let mut e = E2E::new(ThreatModelMode::HonestButCuriousProvider);
    // Part A: revoke signal delivered -> local key purged immediately
    let init = e.request(&e.clean_claims(NOW - 200), NOW);
    let sid = init.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&init, NOW).unwrap();
    let tox = PostureClaims::toxic_combo(
        &e.nsm.module_id,
        &e.nsm.module_id,
        &e.enclave.pcrs[&3],
        NOW + 400,
    );
    let rev = e.reattest(&sid, &tox, NOW + 500);
    assert_eq!(rev.decision, trust_broker::Decision::Revoke);
    let outcome = e.enclave.ingest_broker_response(&rev, NOW + 500).unwrap();
    assert_eq!(outcome.action, "cleared_revoked_key");
    assert_eq!(e.enclave.held_count(), 0);
    assert!(matches!(
        e.enclave
            .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid, NOW + 600),
        Err(EnclaveError::NoKeyForSession(_))
    ));

    // Part B: hostile host DROPS revoke / blocks re-attestation -> key still expires at TTL!
    let scoped_resp = e.request(
        &PostureClaims::public_ip_only(
            &e.nsm.module_id,
            &e.nsm.module_id,
            &e.enclave.pcrs[&3],
            NOW + 1_000,
        ),
        NOW + 1_100,
    );
    assert_eq!(scoped_resp.decision, trust_broker::Decision::ReleaseScoped);
    let sid2 = scoped_resp.session_id.clone().unwrap();
    let exp = scoped_resp.expires_at_ms.unwrap();
    e.enclave
        .ingest_broker_response(&scoped_resp, NOW + 1_100)
        .unwrap();
    assert!(e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid2, exp - 1)
        .is_ok());
    // At exact expiry boundary (or after), enclave refuses compute and purges key even without any revoke message
    let after = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::Aggregates, &sid2, exp);
    assert!(matches!(after, Err(EnclaveError::KeyExpired { .. })));
    assert_eq!(
        e.enclave.held_key_views(exp + 1).len(),
        0,
        "expired key purged from enclave"
    );
}

#[test]
fn tampered_envelope_cannot_be_unsealed_by_enclave() {
    let mut e = E2E::new(ThreatModelMode::HonestButCuriousProvider);
    let mut resp = e.request(&e.clean_claims(NOW - 200), NOW);
    let env = resp.wrapped_key.as_mut().unwrap();
    let mut ct = attest::hex_decode(&env.ciphertext_hex).unwrap();
    ct[10] ^= 0x80;
    env.ciphertext_hex = attest::hex_encode(ct);
    let ingest = e.enclave.ingest_broker_response(&resp, NOW);
    assert!(matches!(ingest, Err(EnclaveError::UnsealFailed(_))));
    assert_eq!(
        e.enclave.held_count(),
        0,
        "failed unseal never installs key"
    );
}

#[test]
fn quote_only_fallback_bundle_verifies_with_quote_only_trust_mode() {
    let mut e = E2E::new(ThreatModelMode::FullyMaliciousProvider);
    let tox = PostureClaims::toxic_combo(
        &e.nsm.module_id,
        &e.nsm.module_id,
        &e.enclave.pcrs[&3],
        NOW - 100,
    );
    let resp = e.request(&tox, NOW);
    assert_eq!(resp.trust_mode, "quote-only-fallback");
    let sid = resp.session_id.clone().unwrap();
    e.enclave.ingest_broker_response(&resp, NOW).unwrap();
    let b = e
        .enclave
        .compute(&e.vault_ct, ComputeOperation::FullRows, &sid, NOW + 1_000)
        .unwrap();
    assert_eq!(b.trust_mode, "quote-only-fallback");
    assert!(!b.posture_used);
    let v = verify_bundle(&b, &e.broker.quote_policy, None);
    assert!(
        v.valid,
        "quote-only fallback bundle must still verify cleanly offline: {}",
        v.summary
    );
}
