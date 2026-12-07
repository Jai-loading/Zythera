//! Pure implementation of `docs/policy-spec.md` (`policy-v1`).

use crate::types::{
    Decision, PolicyConfig, PolicyDecision, PolicyInput, Scope, ScoreBreakdown, ScoreFactor,
    ThreatModelMode,
};
use attest::bundle::{TRUST_MODE_CONTEXT_AWARE, TRUST_MODE_QUOTE_ONLY};
use attest::posture::{IamPrivilege, NetworkExposure, PostureClaims};

const HIGH_RISK_PORTS: &[u32] = &[22, 3389, 445, 2375, 5985];

pub fn score_posture(claims: &PostureClaims) -> ScoreBreakdown {
    let mut factors = Vec::new();
    let mut raw = 0u32;

    let base_exp = match claims.network_exposure {
        NetworkExposure::Private => 0,
        NetworkExposure::Internal => 8,
        NetworkExposure::Public => 26,
    };
    let risky_ports = claims.high_risk_ports();
    let hp_set: Vec<u32> = risky_ports
        .iter()
        .copied()
        .filter(|p| HIGH_RISK_PORTS.contains(p))
        .collect();
    let port_pen = ((hp_set.len() as u32) * 3).min(9);
    let exposure_sub = (base_exp + port_pen).min(35);
    if exposure_sub > 0 {
        factors.push(ScoreFactor {
            name: "network_exposure".to_string(),
            penalty: exposure_sub,
            detail: format!(
                "{} exposure (+{} high-risk ports {:?})",
                claims.network_exposure.as_cbor_str(),
                hp_set.len(),
                hp_set
            ),
        });
    }
    raw += exposure_sub;

    let mut vuln_pen = 0u32;
    for v in &claims.vulnerabilities {
        let base = if v.cvss >= 9.0 {
            14
        } else if v.cvss >= 7.0 {
            8
        } else if v.cvss >= 4.0 {
            4
        } else {
            1
        };
        vuln_pen += if v.kev { base + 12 } else { base };
    }
    vuln_pen = vuln_pen.min(40);
    if vuln_pen > 0 {
        factors.push(ScoreFactor {
            name: "vulnerabilities".to_string(),
            penalty: vuln_pen,
            detail: format!(
                "{} CVEs ({} known-exploited KEV), max CVSS {:.1}",
                claims.vulnerabilities.len(),
                claims.kev_count(),
                claims.max_cvss()
            ),
        });
    }
    raw += vuln_pen;

    let iam_pen = match claims.iam_privilege {
        IamPrivilege::LeastPrivilege => 0,
        IamPrivilege::Broad => 10,
        IamPrivilege::Admin => 24,
    };
    if iam_pen > 0 {
        factors.push(ScoreFactor {
            name: "iam_privilege".to_string(),
            penalty: iam_pen,
            detail: format!(
                "host IAM privilege = {}",
                claims.iam_privilege.as_cbor_str()
            ),
        });
    }
    raw += iam_pen;

    if claims.unencrypted_egress {
        raw += 6;
        factors.push(ScoreFactor {
            name: "unencrypted_egress".to_string(),
            penalty: 6,
            detail: "unencrypted/unmonitored outbound egress path present".to_string(),
        });
    }

    let ct_pen = (claims.co_tenant_alerts * 4).min(12);
    if ct_pen > 0 {
        factors.push(ScoreFactor {
            name: "co_tenant_alerts".to_string(),
            penalty: ct_pen,
            detail: format!(
                "{} co-tenant suspicious activity alerts",
                claims.co_tenant_alerts
            ),
        });
    }
    raw += ct_pen;

    let toxic_legs = claims.toxic_legs();
    let toxic = claims.is_toxic_combination();
    if toxic {
        raw += 35;
        factors.push(ScoreFactor {
            name: "toxic_combination".to_string(),
            penalty: 35,
            detail: "toxic combination: internet exposure + critical KEV vulnerability + admin IAM"
                .to_string(),
        });
    }

    let total_pen = raw.min(100);
    ScoreBreakdown {
        score: 100 - total_pen,
        raw_penalty: raw,
        factors,
        toxic_legs,
        toxic_combination: toxic,
    }
}

pub fn evaluate_policy(cfg: &PolicyConfig, input: &PolicyInput) -> PolicyDecision {
    let mut pd = evaluate_policy_inner(cfg, input);
    let mut seen = std::collections::BTreeSet::new();
    pd.reason_codes.retain(|c| seen.insert(c.clone()));
    pd
}

fn evaluate_policy_inner(cfg: &PolicyConfig, input: &PolicyInput) -> PolicyDecision {
    let r1 = input.threat_model == ThreatModelMode::HonestButCuriousProvider;
    let trust_mode = if r1 {
        TRUST_MODE_CONTEXT_AWARE
    } else {
        TRUST_MODE_QUOTE_ONLY
    }
    .to_string();
    let posture_used = r1;
    let mut codes = Vec::new();
    let mut reasons = Vec::new();

    let fail = |decision: Decision,
                code: &str,
                reason: String,
                score_bd: Option<ScoreBreakdown>,
                trust_mode_s: &str,
                posture_used_b: bool,
                reattest_ms: u64,
                codes_v: Vec<String>,
                extra_reasons: Vec<String>| {
        PolicyDecision {
            decision,
            scope: None,
            trust_score: score_bd.as_ref().map(|b| b.score),
            score_breakdown: score_bd,
            reason_codes: std::iter::once(code.to_string()).chain(codes_v).collect(),
            reasons: std::iter::once(reason).chain(extra_reasons).collect(),
            trust_mode: trust_mode_s.to_string(),
            posture_used: posture_used_b,
            ttl_ms: 0,
            reattest_after_ms: reattest_ms,
            down_scoped: false,
            session_probation: false,
            consecutive_soft_failures: 0,
            grace_ticks_remaining: 0,
        }
    };

    let (bad_decision, term_label) = if input.is_new_request {
        (Decision::Refuse, "request refused")
    } else {
        (Decision::Revoke, "active session revoked immediately")
    };

    // G1: single-use broker nonce ledger
    if !input.nonce_ledger_ok {
        codes.push("nonce_replay_or_unissued".to_string());
        return fail(
            bad_decision,
            "nonce_replay_or_unissued",
            format!("Nonce was not issued by this broker, already consumed, or expired ({term_label}); replay/self-chosen challenge rejected"),
            None, &trust_mode, posture_used, cfg.probation_reattest_ms, codes.clone(), reasons.clone(),
        );
    }

    // G2: quote hard gates (chain, COSE signature, nonce match, timestamp, PCR0/PCR2, unknown PCR1)
    if !input.quote_hard_ok {
        codes.push("quote_hard_gate_failed".to_string());
        for id in &input.quote_failing_check_ids {
            codes.push(format!("quote_check_failed:{id}"));
        }
        let detail = input
            .quote_failure_summary
            .clone()
            .unwrap_or_else(|| "quote failed cryptographic/policy appraisal".to_string());
        let mut extra = Vec::new();
        if !input.quote_failing_check_ids.is_empty() {
            extra.push(format!(
                "Failing quote checks: {}",
                input.quote_failing_check_ids.join(", ")
            ));
        }
        return fail(
            bad_decision,
            "quote_hard_gate_failed",
            format!("Quote failed non-overridable hard gate ({term_label}): {detail}"),
            None,
            &trust_mode,
            posture_used,
            cfg.probation_reattest_ms,
            codes.clone(),
            extra,
        );
    }

    // G3: stale TCB -> defer (new) / revoke (active session) per docs/low-level.md
    if input.quote_stale_tcb {
        codes.push("stale_tcb".to_string());
        let d = if input.is_new_request {
            Decision::Defer
        } else {
            Decision::Revoke
        };
        let r = if input.is_new_request {
            "Stale TCB: PCR1 kernel is in known-deprecated set; new key deferred".to_string()
        } else {
            "Stale TCB: kernel dropped to deprecated patch level during session; session revoked"
                .to_string()
        };
        return fail(
            d,
            "stale_tcb",
            r,
            None,
            &trust_mode,
            posture_used,
            cfg.probation_reattest_ms,
            codes.clone(),
            reasons.clone(),
        );
    }

    // R2: FullyMaliciousProvider -> ignore posture for gating, quote-only fallback
    if !r1 {
        codes.push("quote_only_fallback_active".to_string());
        reasons.push("Threat model assumes fully malicious provider: control-plane posture is distrusted and ignored; gating strictly on enclave quote and pinned measurements".to_string());
        reasons.push("Environmental exploitability is NOT checked in this degraded assurance mode (explicit trade-off)".to_string());
        return match (input.is_new_request, input.session_current_scope) {
            (true, _) => PolicyDecision {
                decision: Decision::Release,
                scope: Some(Scope::FullRaw),
                trust_score: None,
                score_breakdown: input.posture_claims.as_ref().map(score_posture),
                reason_codes: codes,
                reasons,
                trust_mode,
                posture_used: false,
                ttl_ms: cfg.full_ttl_ms,
                reattest_after_ms: cfg.full_reattest_ms,
                down_scoped: false,
                session_probation: false,
                consecutive_soft_failures: 0,
                grace_ticks_remaining: 0,
            },
            (false, Some(Scope::AggregateOnly)) => PolicyDecision {
                decision: Decision::ReleaseScoped,
                scope: Some(Scope::AggregateOnly),
                trust_score: None,
                score_breakdown: input.posture_claims.as_ref().map(score_posture),
                reason_codes: codes,
                reasons: {
                    reasons.push("Session already held scoped-only key; fallback renewal keeps AggregateOnly (no privilege elevation via fallback)".to_string());
                    reasons
                },
                trust_mode,
                posture_used: false,
                ttl_ms: cfg.scoped_ttl_ms,
                reattest_after_ms: cfg.scoped_reattest_ms,
                down_scoped: false,
                session_probation: false,
                consecutive_soft_failures: 0,
                grace_ticks_remaining: 0,
            },
            (false, _) => PolicyDecision {
                decision: Decision::Release,
                scope: Some(Scope::FullRaw),
                trust_score: None,
                score_breakdown: input.posture_claims.as_ref().map(score_posture),
                reason_codes: codes,
                reasons,
                trust_mode,
                posture_used: false,
                ttl_ms: cfg.full_ttl_ms,
                reattest_after_ms: cfg.full_reattest_ms,
                down_scoped: false,
                session_probation: false,
                consecutive_soft_failures: 0,
                grace_ticks_remaining: 0,
            },
        };
    }

    // R1 Layer 1 continued: G4 posture hard gates (unforgeable signature/chain/issuer)
    if !input.posture_hard_ok {
        codes.push("posture_hard_gate_failed".to_string());
        let detail = input.posture_failure_summary.clone().unwrap_or_else(|| {
            "posture token failed cryptographic or issuer verification".to_string()
        });
        return fail(
            bad_decision,
            "posture_hard_gate_failed",
            format!("Posture token rejected by hard gate ({term_label}): {detail}"),
            None,
            &trust_mode,
            true,
            cfg.probation_reattest_ms,
            codes.clone(),
            reasons.clone(),
        );
    }

    // G5: cross-domain binding (module_id + pcr3 equality)
    if let Some(berr) = &input.binding_error {
        codes.push("environment_binding_mismatch".to_string());
        return fail(
            bad_decision,
            "environment_binding_mismatch",
            format!("Cross-domain binding failed ({term_label}): {berr} — posture does not belong to this enclave/host (splicing defense)"),
            None, &trust_mode, true, cfg.probation_reattest_ms, codes.clone(), reasons.clone(),
        );
    }

    // G5 binding sanity: claims must exist when posture hard_ok
    let claims = match &input.posture_claims {
        Some(c) => c,
        None => {
            return fail(
                bad_decision,
                "posture_claims_missing",
                "Verified posture report had no claims payload".to_string(),
                None,
                &trust_mode,
                true,
                cfg.probation_reattest_ms,
                codes.clone(),
                reasons.clone(),
            );
        }
    };

    let bd = score_posture(claims);
    let score = bd.score;
    let cur_scope = input.session_current_scope;

    // Helper to build soft-degradation decision for active sessions with hysteresis
    let soft_degrade = |mut codes: Vec<String>,
                        mut reasons: Vec<String>,
                        code: &str|
     -> PolicyDecision {
        if input.is_new_request {
            PolicyDecision {
                decision: Decision::Defer,
                scope: None,
                trust_score: Some(score),
                score_breakdown: Some(bd.clone()),
                reason_codes: std::iter::once(code.to_string()).chain(codes).collect(),
                reasons,
                trust_mode: trust_mode.clone(),
                posture_used: true,
                ttl_ms: 0,
                reattest_after_ms: cfg.probation_reattest_ms,
                down_scoped: false,
                session_probation: false,
                consecutive_soft_failures: 0,
                grace_ticks_remaining: cfg.revoke_grace_ticks,
            }
        } else {
            let fails = input.consecutive_soft_failures + 1;
            if fails < cfg.revoke_grace_ticks {
                codes.push("soft_failure_probation".to_string());
                let grace_left = cfg.revoke_grace_ticks - fails;
                reasons.push(format!(
                    "Soft risk degradation observed ({fails}/{}) — key renewal held during probation (no new key issued); {grace_left} consecutive clean ticks grace remaining before revoke",
                    cfg.revoke_grace_ticks
                ));
                PolicyDecision {
                    decision: Decision::Defer,
                    scope: None,
                    trust_score: Some(score),
                    score_breakdown: Some(bd.clone()),
                    reason_codes: codes,
                    reasons,
                    trust_mode: trust_mode.clone(),
                    posture_used: true,
                    ttl_ms: 0,
                    reattest_after_ms: cfg.probation_reattest_ms,
                    down_scoped: false,
                    session_probation: true,
                    consecutive_soft_failures: fails,
                    grace_ticks_remaining: grace_left,
                }
            } else {
                codes.push("probation_exhausted_revoke".to_string());
                reasons.push(format!(
                    "Soft risk degradation persisted for {} consecutive checks (grace limit {}) — session revoked",
                    fails, cfg.revoke_grace_ticks
                ));
                PolicyDecision {
                    decision: Decision::Revoke,
                    scope: None,
                    trust_score: Some(score),
                    score_breakdown: Some(bd.clone()),
                    reason_codes: codes,
                    reasons,
                    trust_mode: trust_mode.clone(),
                    posture_used: true,
                    ttl_ms: 0,
                    reattest_after_ms: 0,
                    down_scoped: false,
                    session_probation: false,
                    consecutive_soft_failures: fails,
                    grace_ticks_remaining: 0,
                }
            }
        }
    };

    // Toxic combination: immediate defer / immediate revoke (bypasses hysteresis)
    if bd.toxic_combination {
        codes.push("toxic_combination_active".to_string());
        let legs = &bd.toxic_legs;
        reasons.push(format!(
            "Toxic combination active (internet_exposed={}, critical_KEV={}, admin_IAM={}): reachable attack path to host memory around a quote-valid enclave",
            legs.internet_exposed, legs.critical_kev, legs.admin_iam
        ));
        reasons.push(format!("Composite context score dropped to {score}/100 (>= {release_min} needed for full release)", release_min = cfg.release_min_score));
        let d = if input.is_new_request {
            Decision::Defer
        } else {
            Decision::Revoke
        };
        reasons.push(if input.is_new_request {
            "Decision: defer — withhold decryption key entirely until toxic combination is remediated".to_string()
        } else {
            "Decision: revoke — immediately terminate active session on live toxic path".to_string()
        });
        return PolicyDecision {
            decision: d,
            scope: None,
            trust_score: Some(score),
            score_breakdown: Some(bd),
            reason_codes: codes,
            reasons,
            trust_mode,
            posture_used: true,
            ttl_ms: 0,
            reattest_after_ms: cfg.probation_reattest_ms,
            down_scoped: false,
            session_probation: false,
            consecutive_soft_failures: 0,
            grace_ticks_remaining: 0,
        };
    }

    // Stale posture: soft degradation branch (defer on new, hysteresis on active session)
    if input.posture_stale {
        codes.push("stale_posture".to_string());
        let mut rs = vec![input
            .posture_failure_summary
            .clone()
            .unwrap_or_else(|| "Posture token is stale/expired".to_string())];
        rs.push(format!("Stale posture cannot be trusted to certify current environmental safety (context score of last claims = {score}/100)"));
        return soft_degrade(codes, rs, "stale_posture");
    }

    // High risk score < scoped_min_score -> soft degradation branch
    if score < cfg.scoped_min_score {
        codes.push("context_score_below_scoped".to_string());
        reasons.push(format!(
            "Context trust score {score}/100 is below scoped_min_score {} (high environmental exploitability risk, no toxic combination yet)",
            cfg.scoped_min_score
        ));
        return soft_degrade(codes, reasons, "context_score_below_scoped");
    }

    // Scoped band: scoped_min_score <= score < release_min_score
    if score < cfg.release_min_score {
        codes.push("elevated_context_risk".to_string());
        let mut down_scoped = false;
        let mut reasons_local = vec![format!(
            "Context trust score {score}/100 in scoped band [{}, {}): environment carries elevated exploitability signals",
            cfg.scoped_min_score, cfg.release_min_score
        )];
        if let Some(b) = &bd.factors.first() {
            reasons_local.push(format!(
                "Dominant penalty: {} (-{}) — {}",
                b.name, b.penalty, b.detail
            ));
        }
        if !input.is_new_request && cur_scope == Some(Scope::FullRaw) {
            down_scoped = true;
            codes.push("down_scoped_from_full".to_string());
            reasons_local.push("Active session down-scoped from FullRaw to AggregateOnly: raw record export disabled, short key TTL and frequent re-attestation enforced".to_string());
        } else {
            reasons_local.push("Releasing AggregateOnly scope: key unlocks aggregate statistics only (short TTL, early re-attestation)".to_string());
        }
        return PolicyDecision {
            decision: Decision::ReleaseScoped,
            scope: Some(Scope::AggregateOnly),
            trust_score: Some(score),
            score_breakdown: Some(bd),
            reason_codes: codes,
            reasons: reasons_local,
            trust_mode,
            posture_used: true,
            ttl_ms: cfg.scoped_ttl_ms,
            reattest_after_ms: cfg.scoped_reattest_ms,
            down_scoped,
            session_probation: false,
            consecutive_soft_failures: 0,
            grace_ticks_remaining: 0,
        };
    }

    // Clean band: score >= release_min_score
    codes.push("clean_context".to_string());
    if !input.is_new_request && cur_scope == Some(Scope::AggregateOnly) {
        // Monotonic privilege rule: never auto-upgrade mid-session
        codes.push("monotonic_scope_no_auto_upgrade".to_string());
        return PolicyDecision {
            decision: Decision::ReleaseScoped,
            scope: Some(Scope::AggregateOnly),
            trust_score: Some(score),
            score_breakdown: Some(bd),
            reason_codes: codes,
            reasons: vec![
                format!("Context trust score {score}/100 >= release_min_score {} (clean environment)", cfg.release_min_score),
                "Session currently holds AggregateOnly scope: renewed under existing scope (monotonic privilege rule — FullRaw requires a fresh initial key request)".to_string(),
            ],
            trust_mode,
            posture_used: true,
            ttl_ms: cfg.scoped_ttl_ms,
            reattest_after_ms: cfg.scoped_reattest_ms,
            down_scoped: false,
            session_probation: false,
            consecutive_soft_failures: 0,
            grace_ticks_remaining: 0,
        };
    }

    PolicyDecision {
        decision: Decision::Release,
        scope: Some(Scope::FullRaw),
        trust_score: Some(score),
        score_breakdown: Some(bd),
        reason_codes: codes,
        reasons: vec![
            format!("Quote verified (signature chain to pinned root, fresh challenge nonce, pinned PCRs, current TCB)"),
            format!("Fresh cross-bound posture verified and clean (context trust score {score}/100 >= {})", cfg.release_min_score),
            if input.is_new_request {
                "Decision: release — FullRaw key envelope wrapped exclusively to the quote-certified enclave public_key".to_string()
            } else {
                "Decision: release (session healthy) — renewing FullRaw key envelope with fresh attestation".to_string()
            },
        ],
        trust_mode,
        posture_used: true,
        ttl_ms: cfg.full_ttl_ms,
        reattest_after_ms: cfg.full_reattest_ms,
        down_scoped: false,
        session_probation: false,
        consecutive_soft_failures: 0,
        grace_ticks_remaining: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims_clean() -> PostureClaims {
        PostureClaims::clean("m", "i", &[1u8; 48], 1_000)
    }

    fn base_input(claims: PostureClaims) -> PolicyInput {
        PolicyInput {
            is_new_request: true,
            threat_model: ThreatModelMode::HonestButCuriousProvider,
            nonce_ledger_ok: true,
            quote_hard_ok: true,
            quote_failure_summary: None,
            quote_failing_check_ids: vec![],
            quote_stale_tcb: false,
            posture_hard_ok: true,
            posture_stale: false,
            posture_failure_summary: None,
            posture_report_age_ms: Some(0),
            posture_claims: Some(claims),
            binding_error: None,
            session_current_scope: None,
            consecutive_soft_failures: 0,
        }
    }

    #[test]
    fn preset_scores_match_policy_v1_spec() {
        let c = claims_clean();
        assert_eq!(score_posture(&c).score, 100);
        assert_eq!(
            score_posture(&PostureClaims::public_ip_only("m", "i", &[1u8; 48], 1_000)).score,
            74
        );
        assert_eq!(
            score_posture(&PostureClaims::kev_not_exposed("m", "i", &[1u8; 48], 1_000)).score,
            74
        );
        assert_eq!(
            score_posture(&PostureClaims::overprivileged_iam(
                "m", "i", &[1u8; 48], 1_000
            ))
            .score,
            76
        );
        assert_eq!(
            score_posture(&PostureClaims::moderate_risk("m", "i", &[1u8; 48], 1_000)).score,
            71
        );
        assert_eq!(
            score_posture(&PostureClaims::toxic_combo("m", "i", &[1u8; 48], 1_000)).score,
            0
        );
        assert!(
            score_posture(&PostureClaims::toxic_combo("m", "i", &[1u8; 48], 1_000))
                .toxic_combination
        );
    }

    #[test]
    fn policy_decisions_match_outcome_matrix() {
        let cfg = PolicyConfig::default();

        // Clean -> release FullRaw
        let d = evaluate_policy(&cfg, &base_input(claims_clean()));
        assert_eq!(d.decision, Decision::Release);
        assert_eq!(d.scope, Some(Scope::FullRaw));

        // public_ip_only -> release-scoped AggregateOnly
        let d = evaluate_policy(
            &cfg,
            &base_input(PostureClaims::public_ip_only("m", "i", &[1u8; 48], 1_000)),
        );
        assert_eq!(d.decision, Decision::ReleaseScoped);
        assert_eq!(d.scope, Some(Scope::AggregateOnly));

        // toxic -> defer (never release key on defer/refuse/revoke)
        let d = evaluate_policy(
            &cfg,
            &base_input(PostureClaims::toxic_combo("m", "i", &[1u8; 48], 1_000)),
        );
        assert_eq!(d.decision, Decision::Defer);
        assert!(d.scope.is_none());
        assert!(!d.decision.releases_key());

        // Stale TCB: defer new / revoke session
        let mut it = base_input(claims_clean());
        it.quote_stale_tcb = true;
        assert_eq!(evaluate_policy(&cfg, &it).decision, Decision::Defer);
        it.is_new_request = false;
        assert_eq!(evaluate_policy(&cfg, &it).decision, Decision::Revoke);

        // Grace-tick hysteresis on soft high risk (score < 55 without toxic combo):
        // Build posture with multiple non-KEV critical CVEs (2 * 14 = 28, plus broad IAM 10 + egress 6 = 44 -> score 56? Let's construct score < 55 deterministically)
        use attest::posture::Vulnerability;
        let mut high_risk = claims_clean();
        high_risk.vulnerabilities = vec![
            Vulnerability::new("CVE-A", 9.1, false, false),
            Vulnerability::new("CVE-B", 9.2, false, false),
            Vulnerability::new("CVE-C", 9.3, false, false), // 3*14 = 42 vuln points
        ];
        high_risk.network_exposure = NetworkExposure::Internal; // +8 => raw penalty 50 => score 50 < 55
        assert!(score_posture(&high_risk).score < 55);
        assert!(!score_posture(&high_risk).toxic_combination);
        assert_eq!(
            evaluate_policy(&cfg, &base_input(high_risk.clone())).decision,
            Decision::Defer
        );

        let mut sess_in = base_input(high_risk);
        sess_in.is_new_request = false;
        sess_in.session_current_scope = Some(Scope::FullRaw);
        sess_in.consecutive_soft_failures = 0;
        let t1 = evaluate_policy(&cfg, &sess_in);
        assert_eq!(t1.decision, Decision::Defer);
        assert!(t1.session_probation);
        assert_eq!(t1.consecutive_soft_failures, 1);
        assert!(t1.scope.is_none());

        sess_in.consecutive_soft_failures = t1.consecutive_soft_failures;
        let t2 = evaluate_policy(&cfg, &sess_in);
        assert_eq!(t2.decision, Decision::Revoke);

        // Down-scope FullRaw -> AggregateOnly on moderate risk, and no auto-upgrade back
        let mut mod_in = base_input(PostureClaims::moderate_risk("m", "i", &[1u8; 48], 1_000));
        mod_in.is_new_request = false;
        mod_in.session_current_scope = Some(Scope::FullRaw);
        let dm = evaluate_policy(&cfg, &mod_in);
        assert_eq!(dm.decision, Decision::ReleaseScoped);
        assert!(dm.down_scoped);
        assert_eq!(dm.scope, Some(Scope::AggregateOnly));

        let mut clean_sess = base_input(claims_clean());
        clean_sess.is_new_request = false;
        clean_sess.session_current_scope = Some(Scope::AggregateOnly);
        let dc = evaluate_policy(&cfg, &clean_sess);
        assert_eq!(
            dc.decision,
            Decision::ReleaseScoped,
            "no silent mid-session upgrade back to FullRaw"
        );
        assert_eq!(dc.scope, Some(Scope::AggregateOnly));

        // R2 malicious provider: toxic posture ignored -> release with quote-only-fallback and posture_used=false
        let mut r2 = base_input(PostureClaims::toxic_combo("m", "i", &[1u8; 48], 1_000));
        r2.threat_model = ThreatModelMode::FullyMaliciousProvider;
        let dr2 = evaluate_policy(&cfg, &r2);
        assert_eq!(dr2.decision, Decision::Release);
        assert_eq!(dr2.trust_mode, TRUST_MODE_QUOTE_ONLY);
        assert!(!dr2.posture_used);
        assert!(dr2.scope == Some(Scope::FullRaw));

        // R2 still enforces hard quote gates (bad PCR0 / bad signature -> refuse)
        r2.quote_hard_ok = false;
        assert_eq!(evaluate_policy(&cfg, &r2).decision, Decision::Refuse);

        // R2 posture hard failure ignored (forged posture channel doesn't block fallback)
        let mut r2f = base_input(claims_clean());
        r2f.threat_model = ThreatModelMode::FullyMaliciousProvider;
        r2f.posture_hard_ok = false;
        assert_eq!(evaluate_policy(&cfg, &r2f).decision, Decision::Release);

        // Nonce ledger failure -> refuse (new) / revoke (session)
        let mut nl = base_input(claims_clean());
        nl.nonce_ledger_ok = false;
        assert_eq!(evaluate_policy(&cfg, &nl).decision, Decision::Refuse);
        assert!(nl.is_new_request && nl.nonce_ledger_ok == false);
        let d_nl = evaluate_policy(&cfg, &nl);
        assert!(d_nl.scope.is_none());
    }
}
