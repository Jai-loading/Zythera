export type Decision = 'release' | 'release-scoped' | 'defer' | 'refuse' | 'revoke';
export type Scope = 'FullRaw' | 'AggregateOnly';
export type ThreatModelMode = 'honest_but_curious_provider' | 'fully_malicious_provider';
export type NetworkExposure = 'private' | 'internal' | 'public';
export type IamPrivilege = 'least_priv' | 'broad' | 'admin';

export interface CheckResult {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface TrustAnchorKind {
  kind: string;
  label: string;
  root_sha384: string;
}

export interface CertSummary {
  subject: string;
  issuer: string;
  serial: string;
  is_ca: boolean;
  not_before_ms: number;
  not_after_ms: number;
  sha384_fingerprint: string;
  fingerprint_pretty: string;
}

export interface DecodedQuoteView {
  module_id: string;
  timestamp_ms: number;
  age_ms: number;
  digest: string;
  nonce_hex: string | null;
  public_key_hex: string;
  pcrs_hex: Record<string, string>;
  cert_subject: string;
  cert_serial: string;
  cert_not_before_ms: number;
  cert_not_after_ms: number;
  chain: CertSummary[];
  tagged_cose: boolean;
  quote_cose_bytes: number;
}

export interface QuoteVerificationReport {
  hard_gates_ok: boolean;
  ok: boolean;
  stale_tcb: boolean;
  failure_class: string | null;
  checks: CheckResult[];
  trust_anchor: TrustAnchorKind;
  decoded: DecodedQuoteView | null;
  summary_reason: string;
}

export interface Vulnerability {
  id: string;
  cvss: number;
  kev: boolean;
  fix: boolean;
}

export interface PostureClaims {
  version: number;
  issuer: string;
  instance_id: string;
  module_id: string;
  pcr3: number[];
  timestamp_ms: number;
  valid_for_ms: number;
  network_exposure: NetworkExposure;
  open_ports: number[];
  vulnerabilities: Vulnerability[];
  iam_privilege: IamPrivilege;
  unencrypted_egress: boolean;
  co_tenant_alerts: number;
}

export interface PostureVerificationReport {
  hard_gates_ok: boolean;
  ok: boolean;
  stale_posture: boolean;
  failure_class: string | null;
  checks: CheckResult[];
  claims: PostureClaims | null;
  age_ms: number | null;
  trust_anchor: TrustAnchorKind;
  summary_reason: string;
}

export interface ToxicLegs {
  internet_exposed: boolean;
  critical_kev: boolean;
  admin_iam: boolean;
}

export interface ScoreFactor {
  name: string;
  penalty: number;
  detail: string;
}

export interface ScoreBreakdown {
  score: number;
  raw_penalty: number;
  factors: ScoreFactor[];
  toxic_legs: ToxicLegs;
  toxic_combination: boolean;
}

export interface WrappedKeyEnvelope {
  kem: string;
  kdf: string;
  aead: string;
  eph_public_key_hex: string;
  nonce_hex: string;
  ciphertext_hex: string;
  scope_label_untrusted: string;
}

export interface SessionRecord {
  session_id: string;
  job_id: string;
  module_id: string;
  enclave_public_key_hex: string;
  current_scope: Scope;
  created_at_ms: number;
  last_attested_at_ms: number;
  current_envelope_expires_at_ms: number;
  consecutive_soft_failures: number;
  key_revision: number;
  status: string;
}

export interface HeldKeyView {
  session_id: string;
  job_id: string;
  scope: Scope;
  key_revision: number;
  key_released_at_ms: number;
  expires_at_ms: number;
  expired_at_view_time: boolean;
  key_commitment_sha384_prefix: string;
  trust_mode: string;
}

export interface AuditEvent {
  id: string;
  at_ms: number;
  event_type: string;
  session_id: string | null;
  job_id: string;
  decision: string;
  trust_score: number | null;
  trust_mode: string;
  reason_codes: string[];
}

export interface BrokerResponse {
  decision: Decision;
  scope: Scope | null;
  trust_score: number | null;
  score_breakdown: ScoreBreakdown | null;
  reason_codes: string[];
  reasons: string[];
  trust_mode: string;
  threat_model: ThreatModelMode;
  posture_used: boolean;
  session_id: string | null;
  job_id: string;
  key_revision: number;
  issued_at_ms: number;
  expires_at_ms: number | null;
  reattest_after_ms: number;
  wrapped_key: WrappedKeyEnvelope | null;
  down_scoped: boolean;
  session_probation: boolean;
  consecutive_soft_failures: number;
  grace_ticks_remaining: number;
  nonce_hex: string;
  quote_cose_hex: string;
  quote_report: QuoteVerificationReport;
  posture_report: PostureVerificationReport;
  posture_binding_check: CheckResult;
  audit_event_id: string;
}

export interface KeyIngestOutcome {
  action: string;
  session_id: string | null;
  scope: Scope | null;
  key_revision: number;
  expires_at_ms: number | null;
  detail: string;
}

export interface PolicyConfig {
  release_min_score: number;
  scoped_min_score: number;
  revoke_grace_ticks: number;
  full_ttl_ms: number;
  scoped_ttl_ms: number;
  full_reattest_ms: number;
  scoped_reattest_ms: number;
  probation_reattest_ms: number;
}

export interface QuotePolicy {
  pinned_root_der_hex: string;
  pinned_root_sha384_hex: string;
  expected_pcr0_hex: string;
  approved_pcr1_hex: string[];
  deprecated_pcr1_hex: string[];
  expected_pcr2_hex: string | null;
  max_quote_age_ms: number;
  max_clock_skew_ms: number;
  min_nonce_len: number;
}

export interface PosturePolicy {
  pinned_root_der_hex: string;
  pinned_root_sha384_hex: string;
  allowed_issuers: string[];
  max_posture_age_ms: number;
  max_clock_skew_ms: number;
}

export interface PolicyView {
  quote_policy: QuotePolicy;
  posture_policy: PosturePolicy;
  policy_config: PolicyConfig;
  expected_pcr0_hex: string;
  approved_pcr1_hex: string[];
  deprecated_pcr1_hex: string[];
  current_enclave_pcr0_hex: string;
  current_enclave_pcr1_hex: string;
}

export interface TimelineEntry {
  seq: number;
  at_ms: number;
  kind: string;
  label: string;
  decision: string;
  scope: string | null;
  score: number | null;
}

export interface ComputeLogSummary {
  id: string;
  at_ms: number;
  session_id: string;
  operation: string;
  ok: boolean;
  outcome: string;
  error_kind: string | null;
  has_bundle: boolean;
  bundle_valid_offline: boolean | null;
}

export interface GraphNode {
  id: string;
  label: string;
  subtitle: string;
  kind: string;
  status: string;
  x: number;
  y: number;
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  label: string;
  status: string;
}

export interface AttackPath {
  id: string;
  name: string;
  severity: string;
  active: boolean;
  hops: string[];
  description: string;
}

export interface SecurityGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  attack_paths: AttackPath[];
  summary: string;
}

export interface PosturePreview {
  score_breakdown: ScoreBreakdown;
  predicted_band: string;
  posture_age_ms: number;
  posture_ttl_ms: number;
  posture_would_be_stale: boolean;
}

export interface EnclaveView {
  module_id: string;
  pcrs_hex: Record<string, string>;
  public_key_hex: string;
  held_keys: HeldKeyView[];
  held_count: number;
}

export interface VaultView {
  ciphertext_bytes: number;
  ciphertext_hex_preview: string;
  ciphertext_hex_full: string;
  dataset_rows: number;
}

export interface Snapshot {
  now_ms: number;
  threat_model: ThreatModelMode;
  active_preset: string;
  posture_age_ms: number;
  posture_claims_template: PostureClaims;
  posture_preview: PosturePreview;
  enclave: EnclaveView;
  vault: VaultView;
  focus_session_id: string | null;
  active_sessions: SessionRecord[];
  revoked_sessions_recent: SessionRecord[];
  decision_counts: Record<string, number>;
  pending_challenges: number;
  consumed_nonces: number;
  audit_log: AuditEvent[];
  timeline: TimelineEntry[];
  compute_log: ComputeLogSummary[];
  policy_view: PolicyView;
  graph: SecurityGraph;
  sim_disclaimer: string;
}

export interface ActionResult {
  ok: boolean;
  error: string | null;
  response: BrokerResponse | null;
  ingest_outcome: KeyIngestOutcome | null;
  ingest_error: string | null;
  note: string | null;
  snapshot: Snapshot;
}

export interface SessionTickSummary {
  session_id: string;
  decision: string;
  scope: string | null;
  down_scoped: boolean;
  key_released: boolean;
  still_active: boolean;
  enclave_holds_key: boolean;
}

export interface TickAllResult {
  snapshot: Snapshot;
  summaries: SessionTickSummary[];
  responses: BrokerResponse[];
}

export interface AttestationBundle {
  version: number;
  trust_anchor_kind: string;
  trust_mode: string;
  decision: string;
  scope: string;
  job_id: string;
  session_id: string;
  nonce_hex: string;
  quote_cose_hex: string;
  issued_at_ms: number;
  key_released_at_ms: number;
  expires_at_ms: number;
  posture_used: boolean;
  posture_summary: string | null;
  result_bytes_hex: string;
  result_json: Record<string, unknown>;
  result_digest_sha384_hex: string;
  enclave_signature_hex: string;
}

export interface ComputeAttemptResult {
  ok: boolean;
  error_kind: string | null;
  message: string;
  operation: string;
  scope: string | null;
  bundle_valid_offline: boolean | null;
  offline_summary: string | null;
  log_id: string | null;
  bundle: AttestationBundle | null;
  snapshot: Snapshot;
}

export interface BundleVerificationReport {
  valid: boolean;
  checks: CheckResult[];
  quote_checks: CheckResult[];
  summary: string;
  result_json: unknown;
  scope: string | null;
  trust_mode: string | null;
  quote: DecodedQuoteView | null;
}

export interface SampleBundleItem {
  label: string;
  description: string;
  expected_valid: boolean;
  category: string;
  bundle: AttestationBundle;
}

export interface CustomPostureInput {
  network_exposure?: NetworkExposure;
  port_22?: boolean;
  port_443?: boolean;
  port_3389?: boolean;
  port_8080?: boolean;
  critical_kev_count?: number;
  medium_cve_count?: number;
  iam_privilege?: IamPrivilege;
  unencrypted_egress?: boolean;
  co_tenant_alerts?: number;
  posture_age_seconds?: number;
  kernel_mode?: 'current' | 'stale' | 'unknown';
  image_mode?: 'good' | 'tampered';
}

export interface WasmBenchSeries {
  name: string;
  description: string;
  batches: number;
  batch_size: number;
  mean_ms: number;
  p50_ms: number;
  p95_ms: number;
}

export interface WasmBenchReport {
  runtime: string;
  methodology: string;
  series: WasmBenchSeries[];
  note: string;
}
