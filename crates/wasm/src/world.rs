//! Pure-Rust simulation world behind the WASM bridge. All methods return plain serde structs
//! and never panic on adversarial inputs (enclave unseal errors are reported, not unwrapped).

use crate::graph::build_security_graph;
use crate::types::*;
use attest::bundle::{verify_bundle, verify_bundle_from_json, AttestationBundle};
use attest::cose::{assemble_cose_sign1, parse_cose_sign1};
use attest::payload::{decode_nitro_payload, encode_nitro_payload};
use attest::posture::{IamPrivilege, NetworkExposure, PostureClaims, Vulnerability};
use attest::util::{hex_decode, hex_encode};
use attest::verify::QuotePolicy;
use dev_nsm::dataset::sample_payroll_dataset;
use dev_nsm::enclave::{ComputeOperation, EnclaveInstance, KeyIngestOutcome};
use dev_nsm::measurement::{
    default_good_pcrs, default_stale_kernel_pcrs, MeasurementLabels, PCR0_EIF, PCR1_KERNEL,
};
use dev_nsm::nsm::SimNsm;
use dev_nsm::pki::{issue_extra_leaf, KeyCert, PkiHierarchy};
use dev_nsm::posture::PostureEmitter;
use dev_nsm::vectors::{FixtureWorld, FIXTURE_MODULE_ID, FIXTURE_NOW_MS};
use std::collections::BTreeMap;
use trust_broker::broker::{BrokerResponse, TrustBroker};
use trust_broker::types::{PolicyConfig, ThreatModelMode};

pub struct LabWorld {
    pub nsm: SimNsm,
    pub emitter: PostureEmitter,
    pub rogue_nsm: SimNsm,
    pub rogue_emitter: PostureEmitter,
    expired_leaf_cert: KeyCert,
    future_leaf_cert: KeyCert,
    attacker_secret: p384::SecretKey,
    pub broker: TrustBroker,
    pub enclave: EnclaveInstance,
    vault_ct: Vec<u8>,
    pub now_ms: u64,
    pub threat_model: ThreatModelMode,
    pub active_preset: String,
    pub base_claims: PostureClaims,
    pub posture_age_ms: u64,
    pub focus_session_id: Option<String>,
    pub last_response: Option<BrokerResponse>,
    pub last_ingest: Option<KeyIngestOutcome>,
    pub last_captured: Option<(String, Vec<u8>, Vec<u8>)>,
    timeline: Vec<TimelineEntry>,
    compute_log: Vec<ComputeLogSummary>,
    bundles_by_log_id: BTreeMap<String, AttestationBundle>,
    decision_counts: BTreeMap<String, u32>,
    seq: u32,
}

const SIM_DISCLAIMER: &str =
    "Simulator PKI roots (local prototype CAs) with real X.509/COSE_Sign1 ES384 cryptography. Software enclave boundary (not AWS silicon). Root pins come from verifier policy, never from cabundle.";

impl LabWorld {
    pub fn new() -> Self {
        let fw = FixtureWorld::deterministic();
        let nsm = fw.nsm;
        let emitter = fw.posture;
        let rogue_nsm = SimNsm::new([0xEEu8; 32], FIXTURE_MODULE_ID);
        let rogue_emitter = PostureEmitter::new([0xEFu8; 32]);

        let expired_leaf_cert = issue_extra_leaf(
            &nsm.pki,
            [0x81u8; 32],
            "NSM Expired Leaf Module",
            "2025-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
        );
        let future_leaf_cert = issue_extra_leaf(
            &nsm.pki,
            [0x82u8; 32],
            "NSM Future Leaf Module",
            "2027-01-01T00:00:00Z",
            "2028-01-01T00:00:00Z",
        );

        let broker = TrustBroker::new(
            fw.quote_policy.clone(),
            fw.posture_policy.clone(),
            PolicyConfig::default(),
            ThreatModelMode::HonestButCuriousProvider,
            [0x83u8; 32],
        );
        let enclave_secret = FixtureWorld::enclave_secret_from_seed([0x84u8; 32]);
        let enclave = EnclaveInstance::new(&nsm.module_id, enclave_secret, default_good_pcrs());
        let vault_plain = serde_json::to_vec(&sample_payroll_dataset()).unwrap_or_default();
        let vault_ct = broker.seal_dataset_for_vault(&vault_plain);

        let mut decision_counts = BTreeMap::new();
        for k in ["release", "release-scoped", "defer", "refuse", "revoke"] {
            decision_counts.insert(k.to_string(), 0);
        }

        let base_claims = PostureClaims::clean(
            &nsm.module_id,
            &nsm.module_id,
            &default_good_pcrs()[&3],
            FIXTURE_NOW_MS,
        );
        Self {
            nsm,
            emitter,
            rogue_nsm,
            rogue_emitter,
            expired_leaf_cert,
            future_leaf_cert,
            attacker_secret: FixtureWorld::enclave_secret_from_seed([0x85u8; 32]),
            broker,
            enclave,
            vault_ct,
            now_ms: FIXTURE_NOW_MS,
            threat_model: ThreatModelMode::HonestButCuriousProvider,
            active_preset: "initial".to_string(),
            base_claims,
            posture_age_ms: 100,
            focus_session_id: None,
            last_response: None,
            last_ingest: None,
            last_captured: None,
            timeline: Vec::new(),
            compute_log: Vec::new(),
            bundles_by_log_id: BTreeMap::new(),
            decision_counts,
            seq: 0,
        }
    }

    fn next_seq(&mut self) -> u32 {
        self.seq += 1;
        self.seq
    }

    fn push_timeline(
        &mut self,
        kind: &str,
        label: &str,
        decision: &str,
        scope: Option<String>,
        score: Option<u32>,
    ) {
        let seq = self.next_seq();
        self.timeline.push(TimelineEntry {
            seq,
            at_ms: self.now_ms,
            kind: kind.to_string(),
            label: label.to_string(),
            decision: decision.to_string(),
            scope,
            score,
        });
        if self.timeline.len() > 80 {
            let excess = self.timeline.len() - 80;
            self.timeline.drain(0..excess);
        }
    }

    fn bump_decision(&mut self, decision: &str) {
        *self
            .decision_counts
            .entry(decision.to_string())
            .or_insert(0) += 1;
    }

    fn current_pcr0_hex(&self) -> String {
        self.enclave
            .pcrs
            .get(&PCR0_EIF)
            .map(|v| hex_encode(v))
            .unwrap_or_default()
    }

    fn current_pcr1_hex(&self) -> String {
        self.enclave
            .pcrs
            .get(&PCR1_KERNEL)
            .map(|v| hex_encode(v))
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> Snapshot {
        let sb = trust_broker::policy::score_posture(&self.base_claims);
        let would_be_stale = self.posture_age_ms > self.broker.posture_policy.max_posture_age_ms
            || self.posture_age_ms > self.base_claims.valid_for_ms;
        let predicted_band = if sb.toxic_combination {
            "Toxic combination -> defer (new) / revoke (active session)".to_string()
        } else if sb.score >= self.broker.config.release_min_score {
            "Clean band (>= 85) -> release FullRaw candidate".to_string()
        } else if sb.score >= self.broker.config.scoped_min_score {
            "Scoped band (55..84) -> release-scoped AggregateOnly candidate".to_string()
        } else {
            "High-risk band (< 55, non-toxic) -> defer candidate".to_string()
        };

        let last_scope = self
            .last_response
            .as_ref()
            .and_then(|r| r.scope.map(|s| s.as_str()));
        let last_dec = self.last_response.as_ref().map(|r| r.decision.as_str());
        let graph = build_security_graph(
            &self.base_claims,
            &self.current_pcr0_hex(),
            last_dec,
            last_scope,
            self.threat_model == ThreatModelMode::HonestButCuriousProvider,
        );

        let mut active_sessions = self.broker.session_summaries();
        active_sessions.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));

        let mut revoked: Vec<_> = self.broker.revoked_sessions.values().cloned().collect();
        revoked.sort_by(|a, b| b.last_attested_at_ms.cmp(&a.last_attested_at_ms));
        revoked.truncate(12);

        let mut audit_tail: Vec<_> = self.broker.audit_log.clone();
        if audit_tail.len() > 40 {
            audit_tail = audit_tail.split_off(audit_tail.len() - 40);
        }

        let vault_hex = hex_encode(&self.vault_ct[..self.vault_ct.len().min(64)]);

        Snapshot {
            now_ms: self.now_ms,
            threat_model: self.threat_model,
            active_preset: self.active_preset.clone(),
            posture_age_ms: self.posture_age_ms,
            posture_claims_template: self.base_claims.clone(),
            posture_preview: PosturePreview {
                score_breakdown: sb,
                predicted_band,
                posture_age_ms: self.posture_age_ms,
                posture_ttl_ms: self
                    .base_claims
                    .valid_for_ms
                    .min(self.broker.posture_policy.max_posture_age_ms),
                posture_would_be_stale: would_be_stale,
            },
            enclave: EnclaveView {
                module_id: self.enclave.module_id.clone(),
                pcrs_hex: self
                    .enclave
                    .pcrs
                    .iter()
                    .map(|(k, v)| (format!("PCR{k}"), hex_encode(v)))
                    .collect(),
                public_key_hex: self.enclave.public_key_hex(),
                held_keys: self.enclave.held_key_views(self.now_ms),
                held_count: self.enclave.held_count(),
            },
            vault: VaultView {
                ciphertext_bytes: self.vault_ct.len(),
                ciphertext_hex_preview: format!("{vault_hex}..."),
                ciphertext_hex_full: hex_encode(&self.vault_ct),
                dataset_rows: 12,
            },
            focus_session_id: self.focus_session_id.clone(),
            active_sessions,
            revoked_sessions_recent: revoked,
            decision_counts: self.decision_counts.clone(),
            pending_challenges: self.broker.pending_challenge_count(),
            consumed_nonces: self.broker.consumed_nonce_count(),
            audit_log: audit_tail,
            timeline: self.timeline.clone(),
            compute_log: self.compute_log.iter().take(20).cloned().collect(),
            policy_view: PolicyView {
                quote_policy: self.broker.quote_policy.clone(),
                posture_policy: self.broker.posture_policy.clone(),
                policy_config: self.broker.config.clone(),
                expected_pcr0_hex: self.broker.quote_policy.expected_pcr0_hex.clone(),
                approved_pcr1_hex: self.broker.quote_policy.approved_pcr1_hex.clone(),
                deprecated_pcr1_hex: self.broker.quote_policy.deprecated_pcr1_hex.clone(),
                current_enclave_pcr0_hex: self.current_pcr0_hex(),
                current_enclave_pcr1_hex: self.current_pcr1_hex(),
            },
            graph,
            sim_disclaimer: SIM_DISCLAIMER.to_string(),
        }
    }

    pub fn set_threat_model(&mut self, mode: &str) -> Result<Snapshot, String> {
        self.threat_model = match mode {
            "honest_but_curious_provider" => ThreatModelMode::HonestButCuriousProvider,
            "fully_malicious_provider" => ThreatModelMode::FullyMaliciousProvider,
            other => return Err(format!("Unknown threat model '{other}'")),
        };
        self.broker.set_threat_model(self.threat_model);
        self.push_timeline(
            "mode",
            &format!("Threat model -> {}", mode),
            "mode",
            None,
            None,
        );
        Ok(self.snapshot())
    }

    fn reset_binding_to_own_host(&mut self) {
        let m = self.nsm.module_id.clone();
        self.base_claims.module_id = m;
        self.base_claims.instance_id = self.nsm.module_id.clone();
        if let Some(p3) = self.enclave.pcrs.get(&3) {
            self.base_claims.pcr3 = p3.clone();
        }
    }

    pub fn apply_preset(&mut self, preset: &str) -> Result<Snapshot, String> {
        let m = self.nsm.module_id.clone();
        let pcr3 = self
            .enclave
            .pcrs
            .get(&3)
            .cloned()
            .unwrap_or_else(|| vec![0u8; 48]);
        let ts = self.now_ms;
        self.posture_age_ms = 100;
        self.enclave.pcrs = default_good_pcrs();

        match preset {
            "clean" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "public-ip" => {
                self.base_claims =
                    PostureClaims::public_ip_only(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "kev-cve" => {
                self.base_claims =
                    PostureClaims::kev_not_exposed(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "overprivileged-iam" => {
                self.base_claims =
                    PostureClaims::overprivileged_iam(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "moderate-risk" => {
                self.base_claims = PostureClaims::moderate_risk(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "toxic-combo" => {
                self.base_claims = PostureClaims::toxic_combo(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            "stale-tcb" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
                let stale = default_stale_kernel_pcrs();
                self.enclave
                    .pcrs
                    .insert(PCR1_KERNEL, stale[&PCR1_KERNEL].clone());
            }
            "unknown-kernel" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
                self.enclave.pcrs.insert(PCR1_KERNEL, vec![0x33u8; 48]);
            }
            "wrong-pcr0" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
                let evil = MeasurementLabels::modified_eif().to_pcrs();
                self.enclave.pcrs.insert(PCR0_EIF, evil[&PCR0_EIF].clone());
            }
            "stale-posture" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
                self.posture_age_ms = 600_000; // 10 min old > 120s TTL
            }
            "splice-posture" => {
                self.base_claims =
                    PostureClaims::clean("i-NEIGHBOR-CLEAN", "i-NEIGHBOR-CLEAN", &[0x77u8; 48], ts);
            }
            // Quote-mutation presets also set clean environment & mark preset; request_key applies wire mutation
            "expired-leaf" | "future-leaf" | "tamper-cose" | "swap-pubkey" | "rogue-root"
            | "bad-nonce" => {
                self.base_claims = PostureClaims::clean(&m, &m, &self.enclave.pcrs[&3], ts);
            }
            other => return Err(format!("Unknown preset '{other}'")),
        }

        let _ = pcr3;
        self.active_preset = preset.to_string();
        self.push_timeline(
            "preset",
            &format!("Environment preset applied: {preset}"),
            "preset",
            None,
            Some(trust_broker::policy::score_posture(&self.base_claims).score),
        );
        Ok(self.snapshot())
    }

    pub fn set_custom_posture(&mut self, json: &str) -> Result<Snapshot, String> {
        let input: CustomPostureInput =
            serde_json::from_str(json).map_err(|e| format!("Invalid posture JSON: {e}"))?;
        if let Some(ne) = &input.network_exposure {
            self.base_claims.network_exposure = match ne.as_str() {
                "private" => NetworkExposure::Private,
                "internal" => NetworkExposure::Internal,
                "public" => NetworkExposure::Public,
                other => return Err(format!("Invalid network_exposure '{other}'")),
            };
        }
        // Rebuild open_ports if any port flag provided
        if input.port_22.is_some()
            || input.port_443.is_some()
            || input.port_3389.is_some()
            || input.port_8080.is_some()
        {
            let mut ports: Vec<u32> = self.base_claims.open_ports.clone();
            for (port, flag) in [
                (22u32, input.port_22),
                (443, input.port_443),
                (3389, input.port_3389),
                (8080, input.port_8080),
            ] {
                if let Some(want) = flag {
                    if want && !ports.contains(&port) {
                        ports.push(port);
                    } else if !want {
                        ports.retain(|p| *p != port);
                    }
                }
            }
            ports.sort();
            self.base_claims.open_ports = ports;
        }
        if input.critical_kev_count.is_some() || input.medium_cve_count.is_some() {
            let kev_n = input.critical_kev_count.unwrap_or_else(|| {
                self.base_claims
                    .vulnerabilities
                    .iter()
                    .filter(|v| v.is_critical_kev())
                    .count() as u32
            });
            let med_n = input.medium_cve_count.unwrap_or_else(|| {
                self.base_claims
                    .vulnerabilities
                    .iter()
                    .filter(|v| !v.kev)
                    .count() as u32
            });
            let mut vulns = Vec::new();
            for i in 0..kev_n.min(6) {
                vulns.push(Vulnerability::new(
                    &format!("CVE-2026-41{i:03}"),
                    9.8,
                    true,
                    true,
                ));
            }
            for j in 0..med_n.min(8) {
                vulns.push(Vulnerability::new(
                    &format!("CVE-2026-31{j:03}"),
                    5.3,
                    false,
                    true,
                ));
            }
            self.base_claims.vulnerabilities = vulns;
        }
        if let Some(iam) = &input.iam_privilege {
            self.base_claims.iam_privilege = match iam.as_str() {
                "least_priv" => IamPrivilege::LeastPrivilege,
                "broad" => IamPrivilege::Broad,
                "admin" => IamPrivilege::Admin,
                other => return Err(format!("Invalid iam_privilege '{other}'")),
            };
        }
        if let Some(eg) = input.unencrypted_egress {
            self.base_claims.unencrypted_egress = eg;
        }
        if let Some(ct) = input.co_tenant_alerts {
            self.base_claims.co_tenant_alerts = ct.min(10);
        }
        if let Some(age_s) = input.posture_age_seconds {
            self.posture_age_ms = age_s.saturating_mul(1000);
        }
        if let Some(km) = &input.kernel_mode {
            match km.as_str() {
                "current" => {
                    self.enclave
                        .pcrs
                        .insert(PCR1_KERNEL, default_good_pcrs()[&PCR1_KERNEL].clone());
                }
                "stale" => {
                    self.enclave.pcrs.insert(
                        PCR1_KERNEL,
                        default_stale_kernel_pcrs()[&PCR1_KERNEL].clone(),
                    );
                }
                "unknown" => {
                    self.enclave.pcrs.insert(PCR1_KERNEL, vec![0x33u8; 48]);
                }
                other => return Err(format!("Invalid kernel_mode '{other}'")),
            }
        }
        if let Some(im) = &input.image_mode {
            match im.as_str() {
                "good" => {
                    self.enclave
                        .pcrs
                        .insert(PCR0_EIF, default_good_pcrs()[&PCR0_EIF].clone());
                }
                "tampered" => {
                    self.enclave.pcrs.insert(
                        PCR0_EIF,
                        MeasurementLabels::modified_eif().to_pcrs()[&PCR0_EIF].clone(),
                    );
                }
                other => return Err(format!("Invalid image_mode '{other}'")),
            }
        }

        // Keep posture bound to own host unless splice preset explicitly set
        if self.base_claims.module_id != "i-NEIGHBOR-CLEAN" {
            self.reset_binding_to_own_host();
        }

        self.active_preset = "custom".to_string();
        Ok(self.snapshot())
    }

    fn build_quote_for_request(&self, nonce_bytes: &[u8], mutation: Option<&str>) -> Vec<u8> {
        match mutation {
            Some("rogue-root") => self.rogue_nsm.issue_quote(
                &self.enclave.pcrs,
                &self.enclave.public_key_sec1(),
                nonce_bytes,
                self.now_ms - 50,
            ),
            Some("expired-leaf") | Some("future-leaf") => {
                let leaf = if mutation == Some("expired-leaf") {
                    self.expired_leaf_cert.clone()
                } else {
                    self.future_leaf_cert.clone()
                };
                let pki = PkiHierarchy {
                    label: "exp-leaf-variant".to_string(),
                    root: self.nsm.pki.root.clone(),
                    intermediate: self.nsm.pki.intermediate.clone(),
                    leaf,
                };
                SimNsm::with_pki(pki, &self.nsm.module_id).issue_quote(
                    &self.enclave.pcrs,
                    &self.enclave.public_key_sec1(),
                    nonce_bytes,
                    self.now_ms - 50,
                )
            }
            _ => {
                // Normal quote over expected nonce except "bad-nonce" which embeds wrong nonce
                let nonce_for_quote = if mutation == Some("bad-nonce") {
                    b"wrong-nonce-in-quote-12345" as &[u8]
                } else {
                    nonce_bytes
                };
                let q = self
                    .enclave
                    .request_quote(&self.nsm, nonce_for_quote, self.now_ms - 50);
                match mutation {
                    Some("tamper-cose") => {
                        let mut qt = q;
                        let last = qt.len() - 1;
                        qt[last] ^= 0x01;
                        qt
                    }
                    Some("swap-pubkey") => {
                        if let Ok(parsed) = parse_cose_sign1(&q) {
                            if let Ok(mut pl) = decode_nitro_payload(&parsed.payload) {
                                pl.public_key =
                                    self.attacker_secret.public_key().to_sec1_bytes().to_vec();
                                let new_bytes = encode_nitro_payload(&pl);
                                let mut pb = Vec::new();
                                minicbor::Encoder::new(&mut pb).bytes(&new_bytes).ok();
                                return assemble_cose_sign1(
                                    &parsed.protected_bstr_raw,
                                    &pb,
                                    &parsed.signature,
                                );
                            }
                        }
                        q
                    }
                    _ => q,
                }
            }
        }
    }

    pub fn request_key(&mut self, mutation: Option<String>) -> Result<ActionResult, String> {
        let ch = self.broker.issue_challenge(self.now_ms);
        let nonce_bytes = hex_decode(&ch.nonce_hex).map_err(|e| e.to_string())?;
        let quote = self.build_quote_for_request(&nonce_bytes, mutation.as_deref());
        let posture_claims = PostureClaims {
            timestamp_ms: self.now_ms.saturating_sub(self.posture_age_ms),
            ..self.base_claims.clone()
        };
        let posture = self.emitter.emit(&posture_claims);

        let resp =
            self.broker
                .request_key_release(&ch.nonce_hex, &quote, &posture, self.now_ms, None);
        let ingest_res = self.enclave.ingest_broker_response(&resp, self.now_ms);

        self.bump_decision(resp.decision.as_str());
        if let Some(sid) = &resp.session_id {
            self.focus_session_id = Some(sid.clone());
        }
        self.last_captured = Some((ch.nonce_hex.clone(), quote, posture));
        self.push_timeline(
            "request",
            &format!(
                "Key request ({}{})",
                self.active_preset,
                mutation
                    .as_ref()
                    .map(|m| format!(" / {m}"))
                    .unwrap_or_default()
            ),
            resp.decision.as_str(),
            resp.scope.map(|s| s.as_str().to_string()),
            resp.trust_score,
        );

        let (ingest_outcome, ingest_error) = match ingest_res {
            Ok(o) => (Some(o), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.last_ingest = ingest_outcome.clone();
        self.last_response = Some(resp.clone());

        Ok(ActionResult {
            ok: true,
            error: None,
            response: Some(resp),
            ingest_outcome,
            ingest_error,
            note: None,
            snapshot: self.snapshot(),
        })
    }

    pub fn replay_last(&mut self) -> Result<ActionResult, String> {
        let Some((nonce_hex, quote, posture)) = self.last_captured.clone() else {
            return Ok(ActionResult {
                ok: false,
                error: Some(
                    "No prior key request captured yet — run a key request first, then replay it."
                        .to_string(),
                ),
                response: None,
                ingest_outcome: None,
                ingest_error: None,
                note: None,
                snapshot: self.snapshot(),
            });
        };
        self.now_ms += 50;
        let resp = self
            .broker
            .request_key_release(&nonce_hex, &quote, &posture, self.now_ms, None);
        let ingest_res = self.enclave.ingest_broker_response(&resp, self.now_ms);
        self.bump_decision(resp.decision.as_str());
        self.push_timeline(
            "replay",
            "Replay of last captured exchange (same nonce)",
            resp.decision.as_str(),
            resp.scope.map(|s| s.as_str().to_string()),
            resp.trust_score,
        );

        let (ingest_outcome, ingest_error) = match ingest_res {
            Ok(o) => (Some(o), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.last_ingest = ingest_outcome.clone();
        self.last_response = Some(resp.clone());

        Ok(ActionResult {
            ok: true,
            error: None,
            response: Some(resp),
            ingest_outcome,
            ingest_error,
            note: Some("Replayed exact captured (nonce, quote, posture) bytes. Quote is still within freshness window, so only stateful replay ledger catches it.".to_string()),
            snapshot: self.snapshot(),
        })
    }

    pub fn reattest(&mut self, session_id: Option<String>) -> Result<ActionResult, String> {
        let sid = session_id.or_else(|| self.focus_session_id.clone());
        let Some(sid) = sid else {
            return Ok(ActionResult {
                ok: false,
                error: Some(
                    "No session selected yet — issue a key request first to create a session."
                        .to_string(),
                ),
                response: None,
                ingest_outcome: None,
                ingest_error: None,
                note: None,
                snapshot: self.snapshot(),
            });
        };

        let ch = self.broker.issue_challenge(self.now_ms);
        let nonce_bytes = hex_decode(&ch.nonce_hex).map_err(|e| e.to_string())?;
        let quote = self
            .enclave
            .request_quote(&self.nsm, &nonce_bytes, self.now_ms - 50);
        let posture_claims = PostureClaims {
            timestamp_ms: self.now_ms.saturating_sub(self.posture_age_ms),
            ..self.base_claims.clone()
        };
        let posture = self.emitter.emit(&posture_claims);

        let resp = self
            .broker
            .reattest_session(&sid, &ch.nonce_hex, &quote, &posture, self.now_ms);
        let ingest_res = self.enclave.ingest_broker_response(&resp, self.now_ms);

        self.bump_decision(resp.decision.as_str());
        self.push_timeline(
            "reattest",
            &format!("Re-attestation tick ({sid})"),
            resp.decision.as_str(),
            resp.scope.map(|s| s.as_str().to_string()),
            resp.trust_score,
        );

        let (ingest_outcome, ingest_error) = match ingest_res {
            Ok(o) => (Some(o), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.last_ingest = ingest_outcome.clone();
        self.last_response = Some(resp.clone());
        self.focus_session_id = Some(sid);

        Ok(ActionResult {
            ok: true,
            error: None,
            response: Some(resp),
            ingest_outcome,
            ingest_error,
            note: None,
            snapshot: self.snapshot(),
        })
    }

    pub fn tick_all_sessions(&mut self, advance_ms: u64, run_reattest: bool) -> TickAllResult {
        self.now_ms += advance_ms;
        let mut responses = Vec::new();
        let mut summaries = Vec::new();

        if !run_reattest {
            self.push_timeline(
                "clock",
                &format!("Clock +{}s without re-attestation", advance_ms / 1000),
                "clock",
                None,
                None,
            );
        } else {
            let sids: Vec<String> = self
                .broker
                .session_summaries()
                .into_iter()
                .map(|s| s.session_id)
                .collect();
            for sid in &sids {
                let ch = self.broker.issue_challenge(self.now_ms);
                if let Ok(nonce_bytes) = hex_decode(&ch.nonce_hex) {
                    let quote =
                        self.enclave
                            .request_quote(&self.nsm, &nonce_bytes, self.now_ms - 50);
                    let posture_claims = PostureClaims {
                        timestamp_ms: self.now_ms.saturating_sub(self.posture_age_ms),
                        ..self.base_claims.clone()
                    };
                    let posture = self.emitter.emit(&posture_claims);
                    let resp = self.broker.reattest_session(
                        sid,
                        &ch.nonce_hex,
                        &quote,
                        &posture,
                        self.now_ms,
                    );
                    let ingest_ok = self
                        .enclave
                        .ingest_broker_response(&resp, self.now_ms)
                        .is_ok();
                    self.bump_decision(resp.decision.as_str());
                    self.push_timeline(
                        "reattest",
                        &format!("Scheduled tick ({sid})"),
                        resp.decision.as_str(),
                        resp.scope.map(|s| s.as_str().to_string()),
                        resp.trust_score,
                    );

                    let still_active = self.broker.active_sessions.contains_key(sid);
                    let holds_key = self
                        .enclave
                        .held_key_views(self.now_ms)
                        .iter()
                        .any(|k| k.session_id == *sid && !k.expired_at_view_time);
                    let _ = ingest_ok;
                    summaries.push(SessionTickSummary {
                        session_id: sid.clone(),
                        decision: resp.decision.as_str().to_string(),
                        scope: resp.scope.map(|s| s.as_str().to_string()),
                        down_scoped: resp.down_scoped,
                        key_released: resp.wrapped_key.is_some(),
                        still_active,
                        enclave_holds_key: holds_key,
                    });
                    responses.push(resp);
                }
            }
            if let Some(last) = responses.last() {
                self.last_response = Some(last.clone());
            }
        }

        TickAllResult {
            snapshot: self.snapshot(),
            summaries,
            responses,
        }
    }

    pub fn set_focus_session(&mut self, session_id: &str) -> Snapshot {
        self.focus_session_id = Some(session_id.to_string());
        self.snapshot()
    }

    pub fn compute(&mut self, op_str: &str, session_id: Option<String>) -> ComputeAttemptResult {
        let operation_label = if op_str == "full" {
            "FullRows"
        } else {
            "Aggregates"
        }
        .to_string();
        let op = if op_str == "full" {
            ComputeOperation::FullRows
        } else {
            ComputeOperation::Aggregates
        };
        let sid_opt = session_id.or_else(|| self.focus_session_id.clone());

        let Some(sid) = sid_opt else {
            self.seq += 1;
            let log_id = format!("compute-{}", self.seq);
            self.compute_log.insert(
                0,
                ComputeLogSummary {
                    id: log_id,
                    at_ms: self.now_ms,
                    session_id: "none".into(),
                    operation: operation_label.clone(),
                    ok: false,
                    outcome: "No key requested yet (no session)".into(),
                    error_kind: Some("NoSession".into()),
                    has_bundle: false,
                    bundle_valid_offline: None,
                },
            );
            return ComputeAttemptResult {
                ok: false,
                error_kind: Some("NoSession".to_string()),
                message: "No key has been released to this enclave yet — no session exists."
                    .to_string(),
                operation: operation_label,
                scope: None,
                bundle_valid_offline: None,
                offline_summary: None,
                log_id: Some(self.compute_log[0].id.clone()),
                bundle: None,
                snapshot: self.snapshot(),
            };
        };

        match self.enclave.compute(&self.vault_ct, op, &sid, self.now_ms) {
            Ok(bundle) => {
                let offline = verify_bundle(&bundle, &self.broker.quote_policy, None);
                self.seq += 1;
                let log_id = format!("compute-{}", self.seq);
                self.bundles_by_log_id
                    .insert(log_id.clone(), bundle.clone());
                self.compute_log.insert(
                    0,
                    ComputeLogSummary {
                        id: log_id.clone(),
                        at_ms: self.now_ms,
                        session_id: sid,
                        operation: operation_label.clone(),
                        ok: true,
                        outcome: format!(
                            "Computed {} inside enclave; result bundle signed",
                            bundle.scope
                        ),
                        error_kind: None,
                        has_bundle: true,
                        bundle_valid_offline: Some(offline.valid),
                    },
                );
                if self.compute_log.len() > 40 {
                    let excess = self.compute_log.len() - 40;
                    let removed: Vec<_> = self.compute_log.drain(excess..).collect();
                    for r in removed {
                        self.bundles_by_log_id.remove(&r.id);
                    }
                }
                ComputeAttemptResult {
                    ok: true,
                    error_kind: None,
                    message: format!("Sealed compute succeeded inside enclave (scope={}). Result bundle signed and checked offline: {}.", bundle.scope, if offline.valid { "VALID" } else { "INVALID" }),
                    operation: operation_label,
                    scope: Some(bundle.scope.clone()),
                    bundle_valid_offline: Some(offline.valid),
                    offline_summary: Some(offline.summary),
                    log_id: Some(log_id),
                    bundle: Some(bundle),
                    snapshot: self.snapshot(),
                }
            }
            Err(e) => {
                let kind = match &e {
                    dev_nsm::enclave::EnclaveError::ScopeViolation { .. } => "ScopeViolation",
                    dev_nsm::enclave::EnclaveError::KeyExpired { .. } => "KeyExpired",
                    dev_nsm::enclave::EnclaveError::NoKeyForSession(_) => "NoKeyForSession",
                    dev_nsm::enclave::EnclaveError::UnsealFailed(_) => "UnsealFailed",
                    dev_nsm::enclave::EnclaveError::KeyRollbackRejected { .. } => {
                        "KeyRollbackRejected"
                    }
                    _ => "EnclaveError",
                }
                .to_string();
                self.seq += 1;
                let log_id = format!("compute-{}", self.seq);
                self.compute_log.insert(
                    0,
                    ComputeLogSummary {
                        id: log_id.clone(),
                        at_ms: self.now_ms,
                        session_id: sid,
                        operation: operation_label.clone(),
                        ok: false,
                        outcome: e.to_string(),
                        error_kind: Some(kind.clone()),
                        has_bundle: false,
                        bundle_valid_offline: None,
                    },
                );
                ComputeAttemptResult {
                    ok: false,
                    error_kind: Some(kind),
                    message: e.to_string(),
                    operation: operation_label,
                    scope: None,
                    bundle_valid_offline: None,
                    offline_summary: None,
                    log_id: Some(log_id),
                    bundle: None,
                    snapshot: self.snapshot(),
                }
            }
        }
    }

    pub fn get_bundle_by_log(&self, log_id: &str) -> Option<String> {
        self.bundles_by_log_id
            .get(log_id)
            .map(|b| serde_json::to_string_pretty(b).unwrap_or_default())
    }

    pub fn verify_bundle_json(
        &self,
        bundle_json: &str,
        policy_override_json: Option<String>,
        at_current_clock: bool,
    ) -> String {
        let policy: QuotePolicy = match policy_override_json.filter(|s| !s.trim().is_empty()) {
            Some(j) => match serde_json::from_str(&j) {
                Ok(p) => p,
                Err(e) => {
                    let rep = attest::bundle::BundleVerificationReport {
                        valid: false,
                        checks: vec![attest::types::CheckResult::fail(
                            "policy_override_parse",
                            "Custom policy JSON parse",
                            format!("{e}"),
                        )],
                        quote_checks: vec![],
                        summary: format!("Custom policy JSON invalid: {e}"),
                        result_json: None,
                        scope: None,
                        trust_mode: None,
                        quote: None,
                    };
                    return serde_json::to_string(&rep).unwrap_or_else(|_| "{}".into());
                }
            },
            None => self.broker.quote_policy.clone(),
        };
        let at_now = if at_current_clock {
            Some(self.now_ms)
        } else {
            None
        };
        serde_json::to_string(&verify_bundle_from_json(bundle_json, &policy, at_now))
            .unwrap_or_else(|_| "{}".into())
    }

    pub fn run_wasm_benchmarks(&self) -> String {
        serde_json::to_string(&crate::bench::run_wasm_benchmarks()).unwrap_or_else(|_| "{}".into())
    }
}
