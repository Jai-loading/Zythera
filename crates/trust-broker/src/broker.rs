//! Stateful trust broker: single-use challenge ledger, active session management,
//! continuous re-attestation, key down-scoping, revocation, and audit log.

use crate::kms::{wrap_key_envelope, WrapRequest, WrappedKeyEnvelope};
use crate::policy::evaluate_policy;
use crate::types::{
    Decision, PolicyConfig, PolicyDecision, PolicyInput, Scope, ScoreBreakdown, ThreatModelMode,
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use attest::bundle::{TRUST_MODE_CONTEXT_AWARE, TRUST_MODE_QUOTE_ONLY};
use attest::cose::parse_cose_sign1;
use attest::payload::decode_nitro_payload;
use attest::types::CheckResult;
use attest::util::{hex_decode, hex_encode};
use attest::verify::{
    verify_environment_binding, verify_posture, verify_quote, PostureVerificationReport,
    QuoteVerificationReport,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeroize::Zeroize;

const MAX_CONSUMED_LEDGER: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub nonce_hex: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub job_id: String,
    pub module_id: String,
    pub enclave_public_key_hex: String,
    pub current_scope: Scope,
    pub created_at_ms: u64,
    pub last_attested_at_ms: u64,
    pub current_envelope_expires_at_ms: u64,
    pub consecutive_soft_failures: u32,
    pub key_revision: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub at_ms: u64,
    pub event_type: String,
    pub session_id: Option<String>,
    pub job_id: String,
    pub decision: String,
    pub trust_score: Option<u32>,
    pub trust_mode: String,
    pub reason_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerResponse {
    pub decision: Decision,
    pub scope: Option<Scope>,
    pub trust_score: Option<u32>,
    pub score_breakdown: Option<ScoreBreakdown>,
    pub reason_codes: Vec<String>,
    pub reasons: Vec<String>,
    pub trust_mode: String,
    pub threat_model: ThreatModelMode,
    pub posture_used: bool,
    pub session_id: Option<String>,
    pub job_id: String,
    pub key_revision: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub reattest_after_ms: u64,
    pub wrapped_key: Option<WrappedKeyEnvelope>,
    pub down_scoped: bool,
    pub session_probation: bool,
    pub consecutive_soft_failures: u32,
    pub grace_ticks_remaining: u32,
    pub nonce_hex: String,
    pub quote_cose_hex: String,
    pub quote_report: QuoteVerificationReport,
    pub posture_report: PostureVerificationReport,
    pub posture_binding_check: CheckResult,
    pub audit_event_id: String,
}

pub struct TrustBroker {
    pub quote_policy: attest::verify::QuotePolicy,
    pub posture_policy: attest::verify::PosturePolicy,
    pub config: PolicyConfig,
    pub threat_model: ThreatModelMode,
    rng: ChaCha20Rng,
    dataset_dek: [u8; 32],
    pending_nonces: BTreeMap<Vec<u8>, u64>,
    consumed_nonces: BTreeSet<Vec<u8>>,
    consumed_order: VecDeque<Vec<u8>>,
    pub active_sessions: BTreeMap<String, SessionRecord>,
    pub revoked_sessions: BTreeMap<String, SessionRecord>,
    pub audit_log: Vec<AuditEvent>,
    session_counter: u64,
    job_counter: u64,
    event_counter: u64,
}

impl Drop for TrustBroker {
    fn drop(&mut self) {
        self.dataset_dek.zeroize();
    }
}

impl TrustBroker {
    pub fn new(
        quote_policy: attest::verify::QuotePolicy,
        posture_policy: attest::verify::PosturePolicy,
        config: PolicyConfig,
        threat_model: ThreatModelMode,
        broker_seed: [u8; 32],
    ) -> Self {
        let mut derived = attest::sha384_digest(
            &[&b"private-compute/kms-dataset-dek/v1"[..], &broker_seed].concat(),
        );
        let mut dataset_dek = [0u8; 32];
        dataset_dek.copy_from_slice(&derived[..32]);
        derived.zeroize();
        Self {
            quote_policy,
            posture_policy,
            config,
            threat_model,
            rng: ChaCha20Rng::from_seed(broker_seed),
            dataset_dek,
            pending_nonces: BTreeMap::new(),
            consumed_nonces: BTreeSet::new(),
            consumed_order: VecDeque::new(),
            active_sessions: BTreeMap::new(),
            revoked_sessions: BTreeMap::new(),
            audit_log: Vec::new(),
            session_counter: 0,
            job_counter: 0,
            event_counter: 0,
        }
    }

    pub fn set_threat_model(&mut self, mode: ThreatModelMode) {
        self.threat_model = mode;
    }

    /// Simulator vault helper: KMS-side dataset encryption under held dataset DEK.
    pub fn seal_dataset_for_vault(&self, plaintext_json_bytes: &[u8]) -> Vec<u8> {
        let h = attest::sha384_digest(&[&b"vault-iv"[..], plaintext_json_bytes].concat());
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&h[..12]);
        let cipher = Aes256Gcm::new_from_slice(&self.dataset_dek).expect("32-byte DEK");
        let mut out = iv.to_vec();
        out.extend(
            cipher
                .encrypt(
                    <&Nonce<aes_gcm::aead::consts::U12>>::try_from(iv.as_slice())
                        .expect("12-byte IV"),
                    plaintext_json_bytes,
                )
                .expect("AES-GCM encrypt"),
        );
        out
    }

    pub fn issue_challenge(&mut self, now_ms: u64) -> Challenge {
        self.expire_pending(now_ms);
        let mut b = [0u8; 32];
        self.rng.fill_bytes(&mut b);
        let exp = now_ms + self.quote_policy.max_quote_age_ms;
        self.pending_nonces.insert(b.to_vec(), exp);
        Challenge {
            nonce_hex: hex_encode(b),
            issued_at_ms: now_ms,
            expires_at_ms: exp,
        }
    }

    fn expire_pending(&mut self, now_ms: u64) {
        self.pending_nonces.retain(|_, exp| now_ms <= *exp);
    }

    fn consume_challenge(&mut self, nonce: &[u8], now_ms: u64) -> bool {
        self.expire_pending(now_ms);
        if self.consumed_nonces.contains(nonce) {
            return false;
        }
        match self.pending_nonces.remove(nonce) {
            Some(_) => {
                self.consumed_nonces.insert(nonce.to_vec());
                self.consumed_order.push_back(nonce.to_vec());
                if self.consumed_order.len() > MAX_CONSUMED_LEDGER {
                    if let Some(old) = self.consumed_order.pop_front() {
                        self.consumed_nonces.remove(&old);
                    }
                }
                true
            }
            None => false,
        }
    }

    fn next_job_id(&mut self) -> String {
        self.job_counter += 1;
        format!("job-{:05}", self.job_counter)
    }

    fn next_session_id(&mut self) -> String {
        self.session_counter += 1;
        format!("sess-{:05}", self.session_counter)
    }

    fn next_event_id(&mut self) -> String {
        self.event_counter += 1;
        format!("evt-{:05}", self.event_counter)
    }

    fn best_effort_quote_nonce(&self, quote_cose: &[u8]) -> Vec<u8> {
        parse_cose_sign1(quote_cose)
            .ok()
            .and_then(|p| decode_nitro_payload(&p.payload).ok())
            .and_then(|pl| pl.nonce)
            .unwrap_or_default()
    }

    fn run_evidence_checks(
        &self,
        nonce_hex: &str,
        quote_cose: &[u8],
        posture_cose: &[u8],
        now_ms: u64,
    ) -> (
        QuoteVerificationReport,
        PostureVerificationReport,
        CheckResult,
        Option<String>,
        Vec<u8>,
    ) {
        let nonce_bytes = hex_decode(nonce_hex).unwrap_or_default();
        let verify_nonce = if nonce_bytes.is_empty() {
            self.best_effort_quote_nonce(quote_cose)
        } else {
            nonce_bytes.clone()
        };
        let qr = verify_quote(quote_cose, &verify_nonce, &self.quote_policy, now_ms);
        let pr = verify_posture(posture_cose, &self.posture_policy, now_ms);

        let (binding_check, binding_err) = match (&qr.decoded, &pr.claims) {
            (Some(qd), Some(pc)) => match verify_environment_binding(qd, pc) {
                Ok(()) => (
                    CheckResult::pass(
                        "cross_domain_binding",
                        "Cross-domain evidence binding (module_id + PCR3)",
                        format!(
                            "posture bound to quote module_id '{}' and matching host IAM PCR3",
                            qd.module_id
                        ),
                    ),
                    None,
                ),
                Err(e) => {
                    let detail = format!("{e}");
                    (
                        CheckResult::fail(
                            "cross_domain_binding",
                            "Cross-domain evidence binding (module_id + PCR3)",
                            format!(
                                "posture module_id='{}' vs quote='{}' — {detail}",
                                pc.module_id, qd.module_id
                            ),
                        ),
                        Some(format!("module_id or pcr3 mismatch ({detail})")),
                    )
                }
            },
            _ => (
                CheckResult::fail(
                    "cross_domain_binding",
                    "Cross-domain evidence binding (module_id + PCR3)",
                    "quote or posture did not decode to verified claims; binding not evaluable"
                        .to_string(),
                ),
                None,
            ),
        };

        (qr, pr, binding_check, binding_err, nonce_bytes)
    }

    fn build_policy_input(
        &self,
        is_new_request: bool,
        nonce_ledger_ok: bool,
        qr: &QuoteVerificationReport,
        pr: &PostureVerificationReport,
        binding_error: Option<String>,
        session: Option<&SessionRecord>,
    ) -> PolicyInput {
        let failing_ids: Vec<String> = qr
            .checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.id.clone())
            .collect();
        PolicyInput {
            is_new_request,
            threat_model: self.threat_model,
            nonce_ledger_ok,
            quote_hard_ok: qr.hard_gates_ok,
            quote_failure_summary: Some(qr.summary_reason.clone()),
            quote_failing_check_ids: failing_ids,
            quote_stale_tcb: qr.stale_tcb,
            posture_hard_ok: pr.hard_gates_ok,
            posture_stale: pr.stale_posture,
            posture_failure_summary: Some(pr.summary_reason.clone()),
            posture_claims: pr.claims.clone(),
            posture_report_age_ms: pr.age_ms,
            binding_error,
            session_current_scope: session.map(|s| s.current_scope),
            consecutive_soft_failures: session.map(|s| s.consecutive_soft_failures).unwrap_or(0),
        }
    }

    fn record_audit(
        &mut self,
        now_ms: u64,
        event_type: &str,
        session_id: Option<String>,
        job_id: &str,
        pd: &PolicyDecision,
    ) -> String {
        let id = self.next_event_id();
        self.audit_log.push(AuditEvent {
            id: id.clone(),
            at_ms: now_ms,
            event_type: event_type.to_string(),
            session_id,
            job_id: job_id.to_string(),
            decision: pd.decision.as_str().to_string(),
            trust_score: pd.trust_score,
            trust_mode: pd.trust_mode.clone(),
            reason_codes: pd.reason_codes.clone(),
        });
        id
    }

    fn revoke_internal(&mut self, session_id: &str, now_ms: u64) {
        if let Some(mut s) = self.active_sessions.remove(session_id) {
            s.status = "revoked".to_string();
            s.last_attested_at_ms = now_ms;
            self.revoked_sessions.insert(session_id.to_string(), s);
        }
    }

    fn fallback_trust_mode(&self) -> String {
        match self.threat_model {
            ThreatModelMode::HonestButCuriousProvider => TRUST_MODE_CONTEXT_AWARE.to_string(),
            ThreatModelMode::FullyMaliciousProvider => TRUST_MODE_QUOTE_ONLY.to_string(),
        }
    }

    pub fn request_key_release(
        &mut self,
        nonce_hex: &str,
        quote_cose: &[u8],
        posture_cose: &[u8],
        now_ms: u64,
        job_id_override: Option<&str>,
    ) -> BrokerResponse {
        let nonce_ledger_ok = {
            let nonce_bytes = hex_decode(nonce_hex).unwrap_or_default();
            self.consume_challenge(&nonce_bytes, now_ms)
        };
        let (qr, pr, binding_check, binding_err, nonce_bytes) =
            self.run_evidence_checks(nonce_hex, quote_cose, posture_cose, now_ms);
        let input = self.build_policy_input(true, nonce_ledger_ok, &qr, &pr, binding_err, None);
        let mut pd = evaluate_policy(&self.config, &input);

        let job_id = job_id_override
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.next_job_id());
        let mut session_id = None;
        let mut wrapped_key = None;
        let mut expires_at_ms = None;
        let mut key_revision = 0u64;

        if pd.decision.releases_key() {
            let scope = pd.scope.unwrap_or(Scope::AggregateOnly);
            let mut wrap_ok = false;
            if let Some(qd) = &qr.decoded {
                if let Ok(recipient_pk) = hex_decode(&qd.public_key_hex) {
                    let sid = self.next_session_id();
                    let exp = now_ms + pd.ttl_ms;
                    if let Ok(wk) = wrap_key_envelope(
                        &mut self.rng,
                        &WrapRequest {
                            dek: &self.dataset_dek,
                            recipient_public_key_sec1: &recipient_pk,
                            challenge_nonce: &nonce_bytes,
                            scope,
                            issued_at_ms: now_ms,
                            expires_at_ms: exp,
                            session_id: &sid,
                            job_id: &job_id,
                            key_revision: 1,
                            trust_mode: &pd.trust_mode,
                            posture_used: pd.posture_used,
                        },
                    ) {
                        wrapped_key = Some(wk);
                        expires_at_ms = Some(exp);
                        key_revision = 1;
                        session_id = Some(sid.clone());
                        wrap_ok = true;
                        self.active_sessions.insert(
                            sid.clone(),
                            SessionRecord {
                                session_id: sid,
                                job_id: job_id.clone(),
                                module_id: qd.module_id.clone(),
                                enclave_public_key_hex: qd.public_key_hex.clone(),
                                current_scope: scope,
                                created_at_ms: now_ms,
                                last_attested_at_ms: now_ms,
                                current_envelope_expires_at_ms: exp,
                                consecutive_soft_failures: 0,
                                key_revision: 1,
                                status: "active".to_string(),
                            },
                        );
                    }
                }
            }
            if !wrap_ok {
                pd.decision = Decision::Defer;
                pd.scope = None;
                pd.reason_codes.push("key_wrap_unavailable".to_string());
                pd.reasons.push("Broker could not wrap key to quote public_key; failing closed (defer, zero key material returned)".to_string());
            }
        }

        let releases = pd.decision.releases_key() && wrapped_key.is_some();
        let out_wrapped = if releases { wrapped_key } else { None };
        let out_scope = if releases { pd.scope } else { None };
        let out_expires = if releases { expires_at_ms } else { None };
        let out_down_scoped = pd.down_scoped && releases;
        let audit_event_id = self.record_audit(
            now_ms,
            "key_release_request",
            session_id.clone(),
            &job_id,
            &pd,
        );

        BrokerResponse {
            decision: pd.decision,
            scope: out_scope,
            trust_score: pd.trust_score,
            score_breakdown: pd.score_breakdown,
            reason_codes: pd.reason_codes,
            reasons: pd.reasons,
            trust_mode: pd.trust_mode,
            threat_model: self.threat_model,
            posture_used: pd.posture_used,
            session_id,
            job_id,
            key_revision,
            issued_at_ms: now_ms,
            expires_at_ms: out_expires,
            reattest_after_ms: pd.reattest_after_ms,
            wrapped_key: out_wrapped,
            down_scoped: out_down_scoped,
            session_probation: pd.session_probation,
            consecutive_soft_failures: pd.consecutive_soft_failures,
            grace_ticks_remaining: pd.grace_ticks_remaining,
            nonce_hex: nonce_hex.to_string(),
            quote_cose_hex: hex_encode(quote_cose),
            quote_report: qr,
            posture_report: pr,
            posture_binding_check: binding_check,
            audit_event_id,
        }
    }

    pub fn reattest_session(
        &mut self,
        session_id: &str,
        nonce_hex: &str,
        quote_cose: &[u8],
        posture_cose: &[u8],
        now_ms: u64,
    ) -> BrokerResponse {
        let existing = self.active_sessions.get(session_id).cloned();
        let (qr, pr, binding_check, binding_err, nonce_bytes) =
            self.run_evidence_checks(nonce_hex, quote_cose, posture_cose, now_ms);

        let Some(sess) = existing else {
            let mut pd = PolicyDecision {
                decision: Decision::Revoke,
                scope: None,
                trust_score: None,
                score_breakdown: None,
                reason_codes: vec!["session_not_active".to_string()],
                reasons: vec![format!(
                    "Session '{}' is not active (already revoked or unknown)",
                    session_id
                )],
                trust_mode: self.fallback_trust_mode(),
                posture_used: self.threat_model == ThreatModelMode::HonestButCuriousProvider,
                ttl_ms: 0,
                reattest_after_ms: 0,
                down_scoped: false,
                session_probation: false,
                consecutive_soft_failures: 0,
                grace_ticks_remaining: 0,
            };
            let audit_event_id = self.record_audit(
                now_ms,
                "session_reattest",
                Some(session_id.to_string()),
                "job-unbound",
                &pd,
            );
            return self.build_reattest_response(
                &mut pd,
                None,
                None,
                0,
                Some(session_id.to_string()),
                "job-unbound".to_string(),
                nonce_hex,
                quote_cose,
                qr,
                pr,
                binding_check,
                now_ms,
                audit_event_id,
            );
        };

        let nonce_ledger_ok = self.consume_challenge(&nonce_bytes, now_ms);
        let input =
            self.build_policy_input(false, nonce_ledger_ok, &qr, &pr, binding_err, Some(&sess));
        let mut pd = evaluate_policy(&self.config, &input);

        let mut wrapped_key: Option<WrappedKeyEnvelope> = None;
        let mut out_expires: Option<u64> = None;
        let mut out_rev = sess.key_revision;

        if pd.decision.releases_key() {
            let scope = pd.scope.unwrap_or(Scope::AggregateOnly);
            let same_module = qr
                .decoded
                .as_ref()
                .map(|d| d.module_id == sess.module_id)
                .unwrap_or(false);
            let mut wrap_ok = false;
            if same_module {
                if let Some(qd) = &qr.decoded {
                    if let Ok(recipient_pk) = hex_decode(&qd.public_key_hex) {
                        let exp = now_ms + pd.ttl_ms;
                        let rev = sess.key_revision + 1;
                        if let Ok(wk) = wrap_key_envelope(
                            &mut self.rng,
                            &WrapRequest {
                                dek: &self.dataset_dek,
                                recipient_public_key_sec1: &recipient_pk,
                                challenge_nonce: &nonce_bytes,
                                scope,
                                issued_at_ms: now_ms,
                                expires_at_ms: exp,
                                session_id,
                                job_id: &sess.job_id,
                                key_revision: rev,
                                trust_mode: &pd.trust_mode,
                                posture_used: pd.posture_used,
                            },
                        ) {
                            wrapped_key = Some(wk);
                            out_expires = Some(exp);
                            out_rev = rev;
                            wrap_ok = true;
                            self.active_sessions.insert(
                                session_id.to_string(),
                                SessionRecord {
                                    current_scope: scope,
                                    last_attested_at_ms: now_ms,
                                    current_envelope_expires_at_ms: exp,
                                    consecutive_soft_failures: 0,
                                    key_revision: rev,
                                    status: "active".to_string(),
                                    ..sess.clone()
                                },
                            );
                        }
                    }
                }
            }
            if !wrap_ok {
                pd.decision = Decision::Revoke;
                pd.scope = None;
                pd.down_scoped = false;
                pd.reason_codes
                    .push("reattest_identity_or_wrap_failed".to_string());
                pd.reasons.push("Re-attestation failed to bind same module_id or wrap key; failing closed and revoking session".to_string());
                self.revoke_internal(session_id, now_ms);
            }
        } else if pd.decision == Decision::Defer {
            // Probation: hold renewal, no key envelope released, keep session record with grace countdown
            if let Some(s) = self.active_sessions.get_mut(session_id) {
                s.consecutive_soft_failures = pd.consecutive_soft_failures;
                s.status = "probation".to_string();
                s.last_attested_at_ms = now_ms;
            }
            out_expires = Some(sess.current_envelope_expires_at_ms);
        } else {
            // Revoke or any non-key decision for active session terminates session
            pd.decision = Decision::Revoke;
            pd.scope = None;
            self.revoke_internal(session_id, now_ms);
        }

        let audit_event_id = self.record_audit(
            now_ms,
            "session_reattest",
            Some(session_id.to_string()),
            &sess.job_id,
            &pd,
        );
        self.build_reattest_response(
            &mut pd,
            wrapped_key,
            out_expires,
            out_rev,
            Some(session_id.to_string()),
            sess.job_id,
            nonce_hex,
            quote_cose,
            qr,
            pr,
            binding_check,
            now_ms,
            audit_event_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_reattest_response(
        &self,
        pd: &PolicyDecision,
        wrapped_key: Option<WrappedKeyEnvelope>,
        expires_at_ms: Option<u64>,
        key_revision: u64,
        session_id: Option<String>,
        job_id: String,
        nonce_hex: &str,
        quote_cose: &[u8],
        qr: QuoteVerificationReport,
        pr: PostureVerificationReport,
        binding_check: CheckResult,
        now_ms: u64,
        audit_event_id: String,
    ) -> BrokerResponse {
        let releases = pd.decision.releases_key() && wrapped_key.is_some();
        let out_wrapped = if releases { wrapped_key } else { None };
        let out_scope = if releases { pd.scope } else { None };
        let out_expires = if releases || pd.decision == Decision::Defer {
            expires_at_ms
        } else {
            None
        };
        let out_down_scoped = pd.down_scoped && releases;
        BrokerResponse {
            decision: pd.decision,
            scope: out_scope,
            trust_score: pd.trust_score,
            score_breakdown: pd.score_breakdown.clone(),
            reason_codes: pd.reason_codes.clone(),
            reasons: pd.reasons.clone(),
            trust_mode: pd.trust_mode.clone(),
            threat_model: self.threat_model,
            posture_used: pd.posture_used,
            session_id,
            job_id,
            key_revision,
            issued_at_ms: now_ms,
            expires_at_ms: out_expires,
            reattest_after_ms: pd.reattest_after_ms,
            wrapped_key: out_wrapped,
            down_scoped: out_down_scoped,
            session_probation: pd.session_probation,
            consecutive_soft_failures: pd.consecutive_soft_failures,
            grace_ticks_remaining: pd.grace_ticks_remaining,
            nonce_hex: nonce_hex.to_string(),
            quote_cose_hex: hex_encode(quote_cose),
            quote_report: qr,
            posture_report: pr,
            posture_binding_check: binding_check,
            audit_event_id,
        }
    }

    pub fn session_summaries(&self) -> Vec<SessionRecord> {
        self.active_sessions.values().cloned().collect()
    }

    pub fn active_session_count(&self) -> usize {
        self.active_sessions.len()
    }

    pub fn pending_challenge_count(&self) -> usize {
        self.pending_nonces.len()
    }

    pub fn consumed_nonce_count(&self) -> usize {
        self.consumed_nonces.len()
    }

    pub fn dataset_vault_dek_for_test(&self) -> [u8; 32] {
        self.dataset_dek
    }
}
