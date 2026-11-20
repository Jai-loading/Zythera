use attest::posture::{PostureClaims, ToxicLegs};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    Release,
    ReleaseScoped,
    Defer,
    Refuse,
    Revoke,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::ReleaseScoped => "release-scoped",
            Self::Defer => "defer",
            Self::Refuse => "refuse",
            Self::Revoke => "revoke",
        }
    }

    pub fn releases_key(&self) -> bool {
        matches!(self, Self::Release | Self::ReleaseScoped)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    FullRaw,
    AggregateOnly,
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FullRaw => "FullRaw",
            Self::AggregateOnly => "AggregateOnly",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "FullRaw" => Some(Self::FullRaw),
            "AggregateOnly" => Some(Self::AggregateOnly),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatModelMode {
    #[serde(rename = "honest_but_curious_provider")]
    HonestButCuriousProvider,
    #[serde(rename = "fully_malicious_provider")]
    FullyMaliciousProvider,
}

impl ThreatModelMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HonestButCuriousProvider => "honest_but_curious_provider",
            Self::FullyMaliciousProvider => "fully_malicious_provider",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub release_min_score: u32,
    pub scoped_min_score: u32,
    pub revoke_grace_ticks: u32,
    pub full_ttl_ms: u64,
    pub scoped_ttl_ms: u64,
    pub full_reattest_ms: u64,
    pub scoped_reattest_ms: u64,
    pub probation_reattest_ms: u64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            release_min_score: 85,
            scoped_min_score: 55,
            revoke_grace_ticks: 2,
            full_ttl_ms: 180_000,
            scoped_ttl_ms: 60_000,
            full_reattest_ms: 60_000,
            scoped_reattest_ms: 15_000,
            probation_reattest_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreFactor {
    pub name: String,
    pub penalty: u32,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub score: u32,
    pub raw_penalty: u32,
    pub factors: Vec<ScoreFactor>,
    pub toxic_legs: ToxicLegs,
    pub toxic_combination: bool,
}

/// Compact, pure input to `evaluate_policy`. Populated by `TrustBroker` from verification reports.
#[derive(Debug, Clone)]
pub struct PolicyInput {
    pub is_new_request: bool,
    pub threat_model: ThreatModelMode,
    pub nonce_ledger_ok: bool,
    pub quote_hard_ok: bool,
    pub quote_failure_summary: Option<String>,
    pub quote_failing_check_ids: Vec<String>,
    pub quote_stale_tcb: bool,
    pub posture_hard_ok: bool,
    pub posture_stale: bool,
    pub posture_failure_summary: Option<String>,
    pub posture_claims: Option<PostureClaims>,
    pub posture_report_age_ms: Option<i64>,
    pub binding_error: Option<String>,
    pub session_current_scope: Option<Scope>,
    pub consecutive_soft_failures: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub decision: Decision,
    pub scope: Option<Scope>,
    pub trust_score: Option<u32>,
    pub score_breakdown: Option<ScoreBreakdown>,
    pub reason_codes: Vec<String>,
    pub reasons: Vec<String>,
    pub trust_mode: String,
    pub posture_used: bool,
    pub ttl_ms: u64,
    pub reattest_after_ms: u64,
    pub down_scoped: bool,
    pub session_probation: bool,
    pub consecutive_soft_failures: u32,
    pub grace_ticks_remaining: u32,
}
