use attest::bundle::AttestationBundle;
use dev_nsm::enclave::{HeldKeyView, KeyIngestOutcome};
use serde::{Deserialize, Serialize};
use trust_broker::broker::{AuditEvent, BrokerResponse, SessionRecord};
use trust_broker::types::{PolicyConfig, ScoreBreakdown, ThreatModelMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub seq: u32,
    pub at_ms: u64,
    pub kind: String,
    pub label: String,
    pub decision: String,
    pub scope: Option<String>,
    pub score: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeLogSummary {
    pub id: String,
    pub at_ms: u64,
    pub session_id: String,
    pub operation: String,
    pub ok: bool,
    pub outcome: String,
    pub error_kind: Option<String>,
    pub has_bundle: bool,
    pub bundle_valid_offline: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub subtitle: String,
    pub kind: String,
    pub status: String,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub label: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackPath {
    pub id: String,
    pub name: String,
    pub severity: String,
    pub active: bool,
    pub hops: Vec<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub attack_paths: Vec<AttackPath>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosturePreview {
    pub score_breakdown: ScoreBreakdown,
    pub predicted_band: String,
    pub posture_age_ms: u64,
    pub posture_ttl_ms: u64,
    pub posture_would_be_stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveView {
    pub module_id: String,
    pub pcrs_hex: std::collections::BTreeMap<String, String>,
    pub public_key_hex: String,
    pub held_keys: Vec<HeldKeyView>,
    pub held_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultView {
    pub ciphertext_bytes: usize,
    pub ciphertext_hex_preview: String,
    pub ciphertext_hex_full: String,
    pub dataset_rows: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyView {
    pub quote_policy: attest::verify::QuotePolicy,
    pub posture_policy: attest::verify::PosturePolicy,
    pub policy_config: PolicyConfig,
    pub expected_pcr0_hex: String,
    pub approved_pcr1_hex: Vec<String>,
    pub deprecated_pcr1_hex: Vec<String>,
    pub current_enclave_pcr0_hex: String,
    pub current_enclave_pcr1_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub now_ms: u64,
    pub threat_model: ThreatModelMode,
    pub active_preset: String,
    pub posture_age_ms: u64,
    pub posture_claims_template: attest::posture::PostureClaims,
    pub posture_preview: PosturePreview,
    pub enclave: EnclaveView,
    pub vault: VaultView,
    pub focus_session_id: Option<String>,
    pub active_sessions: Vec<SessionRecord>,
    pub revoked_sessions_recent: Vec<SessionRecord>,
    pub decision_counts: std::collections::BTreeMap<String, u32>,
    pub pending_challenges: usize,
    pub consumed_nonces: usize,
    pub audit_log: Vec<AuditEvent>,
    pub timeline: Vec<TimelineEntry>,
    pub compute_log: Vec<ComputeLogSummary>,
    pub policy_view: PolicyView,
    pub graph: SecurityGraph,
    pub sim_disclaimer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub ok: bool,
    pub error: Option<String>,
    pub response: Option<BrokerResponse>,
    pub ingest_outcome: Option<KeyIngestOutcome>,
    pub ingest_error: Option<String>,
    pub note: Option<String>,
    pub snapshot: Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTickSummary {
    pub session_id: String,
    pub decision: String,
    pub scope: Option<String>,
    pub down_scoped: bool,
    pub key_released: bool,
    pub still_active: bool,
    pub enclave_holds_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TickAllResult {
    pub snapshot: Snapshot,
    pub summaries: Vec<SessionTickSummary>,
    pub responses: Vec<BrokerResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeAttemptResult {
    pub ok: bool,
    pub error_kind: Option<String>,
    pub message: String,
    pub operation: String,
    pub scope: Option<String>,
    pub bundle_valid_offline: Option<bool>,
    pub offline_summary: Option<String>,
    pub log_id: Option<String>,
    pub bundle: Option<AttestationBundle>,
    pub snapshot: Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SampleBundleItem {
    pub label: String,
    pub description: String,
    pub expected_valid: bool,
    pub category: String,
    pub bundle: AttestationBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomPostureInput {
    pub network_exposure: Option<String>,
    pub port_22: Option<bool>,
    pub port_443: Option<bool>,
    pub port_3389: Option<bool>,
    pub port_8080: Option<bool>,
    pub critical_kev_count: Option<u32>,
    pub medium_cve_count: Option<u32>,
    pub iam_privilege: Option<String>,
    pub unencrypted_egress: Option<bool>,
    pub co_tenant_alerts: Option<u32>,
    pub posture_age_seconds: Option<u64>,
    pub kernel_mode: Option<String>,
    pub image_mode: Option<String>,
}
