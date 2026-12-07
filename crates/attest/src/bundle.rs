//! Portable result attestation bundles and offline third-party verification (C3).
//!
//! An `AttestationBundle` is self-contained JSON that any relying party can verify without
//! contacting the compute host:
//! - certificate chain from embedded NSM leaf to **pinned** root + cert validity
//! - COSE_Sign1 ES384 signature over the Nitro quote
//! - PCR0 / PCR2 pins, TCB floor, and nonce binding
//! - ECDSA signature over the canonical result preimage using the enclave's `public_key`
//!   certified inside the quote (binds result digest, job_id, session_id, nonce, scope,
//!   issue time, and key-envelope expiry so the host cannot alter scope or relabel outputs).

use crate::types::CheckResult;
use crate::util::{hex_decode, hex_encode, sha384_digest};
use crate::verify::{quote_enclave_verifying_key, verify_quote, DecodedQuoteView, QuotePolicy};
use p384::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey,
};
use p384::SecretKey;
use serde::{Deserialize, Serialize};

pub const SCOPE_FULL_RAW: &str = "FullRaw";
pub const SCOPE_AGGREGATE_ONLY: &str = "AggregateOnly";

pub const DECISION_RELEASE: &str = "release";
pub const DECISION_RELEASE_SCOPED: &str = "release-scoped";

pub const TRUST_MODE_CONTEXT_AWARE: &str = "context-aware";
pub const TRUST_MODE_QUOTE_ONLY: &str = "quote-only-fallback";

/// Upper bound on key-envelope lifetime accepted by offline verifiers (5 minutes).
pub const MAX_KEY_ENVELOPE_TTL_MS: u64 = 300_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationBundle {
    pub version: u32,
    pub trust_anchor_kind: String,
    pub trust_mode: String,
    pub decision: String,
    pub scope: String,
    pub job_id: String,
    pub session_id: String,
    pub nonce_hex: String,
    pub quote_cose_hex: String,
    pub issued_at_ms: u64,
    pub key_released_at_ms: u64,
    pub expires_at_ms: u64,
    pub posture_used: bool,
    pub posture_summary: Option<String>,
    pub result_bytes_hex: String,
    pub result_json: serde_json::Value,
    pub result_digest_sha384_hex: String,
    pub enclave_signature_hex: String,
}

/// Canonical preimage bound by the enclave's ECDSA signature.
/// Length-prefixes variable-length fields to eliminate concatenation ambiguity.
pub fn result_preimage(
    job_id: &str,
    session_id: &str,
    nonce: &[u8],
    scope: &str,
    issued_at_ms: u64,
    key_released_at_ms: u64,
    expires_at_ms: u64,
    result_digest: &[u8; 48],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + job_id.len() + session_id.len() + scope.len());
    out.extend_from_slice(b"private-compute/result/v1\0");
    for part in [
        job_id.as_bytes(),
        session_id.as_bytes(),
        nonce,
        scope.as_bytes(),
    ] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&issued_at_ms.to_le_bytes());
    out.extend_from_slice(&key_released_at_ms.to_le_bytes());
    out.extend_from_slice(&expires_at_ms.to_le_bytes());
    out.extend_from_slice(result_digest);
    out
}

#[allow(clippy::too_many_arguments)]
pub fn sign_result_bundle(
    enclave_secret: &SecretKey,
    quote_cose: &[u8],
    nonce: &[u8],
    trust_mode: &str,
    decision: &str,
    scope: &str,
    job_id: &str,
    session_id: &str,
    issued_at_ms: u64,
    key_released_at_ms: u64,
    expires_at_ms: u64,
    posture_used: bool,
    posture_summary: Option<String>,
    result_value: &serde_json::Value,
) -> AttestationBundle {
    let signing_key = SigningKey::from(enclave_secret.clone());
    let result_bytes = serde_json::to_vec(result_value).expect("result JSON serializable");
    let digest = sha384_digest(&result_bytes);
    let preimage = result_preimage(
        job_id,
        session_id,
        nonce,
        scope,
        issued_at_ms,
        key_released_at_ms,
        expires_at_ms,
        &digest,
    );
    let sig: Signature = signing_key.sign(&preimage);
    AttestationBundle {
        version: 1,
        trust_anchor_kind: "simulated-dev-root".to_string(),
        trust_mode: trust_mode.to_string(),
        decision: decision.to_string(),
        scope: scope.to_string(),
        job_id: job_id.to_string(),
        session_id: session_id.to_string(),
        nonce_hex: hex_encode(nonce),
        quote_cose_hex: hex_encode(quote_cose),
        issued_at_ms,
        key_released_at_ms,
        expires_at_ms,
        posture_used,
        posture_summary,
        result_bytes_hex: hex_encode(&result_bytes),
        result_json: result_value.clone(),
        result_digest_sha384_hex: hex_encode(digest),
        enclave_signature_hex: hex_encode(sig.to_bytes()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleVerificationReport {
    pub valid: bool,
    pub checks: Vec<CheckResult>,
    pub quote_checks: Vec<CheckResult>,
    pub summary: String,
    pub result_json: Option<serde_json::Value>,
    pub scope: Option<String>,
    pub trust_mode: Option<String>,
    pub quote: Option<DecodedQuoteView>,
}

pub fn verify_bundle(
    bundle: &AttestationBundle,
    policy: &QuotePolicy,
    verify_at_now_ms: Option<u64>,
) -> BundleVerificationReport {
    verify_bundle_inner(bundle, policy, verify_at_now_ms)
}

pub fn verify_bundle_from_json(
    json_str: &str,
    policy: &QuotePolicy,
    verify_at_now_ms: Option<u64>,
) -> BundleVerificationReport {
    match serde_json::from_str::<AttestationBundle>(json_str) {
        Ok(b) => verify_bundle_inner(&b, policy, verify_at_now_ms),
        Err(e) => BundleVerificationReport {
            valid: false,
            checks: vec![CheckResult::fail(
                "bundle_json_parse",
                "Bundle JSON schema parse",
                e.to_string(),
            )],
            quote_checks: vec![],
            summary: format!("Not a valid AttestationBundle JSON: {e}"),
            result_json: None,
            scope: None,
            trust_mode: None,
            quote: None,
        },
    }
}

/// Structural JSON equality that treats numerically equal integers and floats as equal
/// (e.g. `1945000.0` == `1945000`), because JSON formatters (like JS `JSON.stringify`) drop `.0`
/// from integral floats, which `serde_json` otherwise deserializes into different Number variants.
/// Value changes still compare unequal, so display tampering remains detectable.
pub fn json_semantic_eq(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => {
            if na == nb {
                return true;
            }
            match (na.as_f64(), nb.as_f64()) {
                (Some(x), Some(y)) => {
                    if x != y {
                        return false;
                    }
                    // Avoid >2^53 precision mismatch when both are exact integers
                    if (na.is_u64() || na.is_i64()) && (nb.is_u64() || nb.is_i64()) {
                        return false;
                    }
                    true
                }
                _ => false,
            }
        }
        (Value::Array(aa), Value::Array(bb)) => {
            aa.len() == bb.len()
                && aa
                    .iter()
                    .zip(bb.iter())
                    .all(|(x, y)| json_semantic_eq(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa.iter().all(|(k, va)| {
                    ob.get(k)
                        .map(|vb| json_semantic_eq(va, vb))
                        .unwrap_or(false)
                })
        }
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Null, Value::Null) => true,
        _ => false,
    }
}

fn tagged_quote_checks(qr_checks: &[CheckResult]) -> Vec<CheckResult> {
    qr_checks
        .iter()
        .cloned()
        .map(|mut c| {
            c.label = format!("[quote] {}", c.label);
            c
        })
        .collect()
}

fn fail_bundle_with(
    checks: Vec<CheckResult>,
    quote_checks: Vec<CheckResult>,
    bundle: &AttestationBundle,
    quote_view: Option<DecodedQuoteView>,
    reason: String,
) -> BundleVerificationReport {
    BundleVerificationReport {
        valid: false,
        checks,
        quote_checks,
        summary: reason,
        result_json: Some(bundle.result_json.clone()),
        scope: Some(bundle.scope.clone()),
        trust_mode: Some(bundle.trust_mode.clone()),
        quote: quote_view,
    }
}

fn verify_bundle_inner(
    bundle: &AttestationBundle,
    policy: &QuotePolicy,
    verify_at_now_ms: Option<u64>,
) -> BundleVerificationReport {
    let mut checks: Vec<CheckResult> = Vec::new();

    let nonce = match hex_decode(&bundle.nonce_hex) {
        Ok(n) => n,
        Err(e) => {
            checks.push(CheckResult::fail(
                "bundle_hex",
                "Bundle hex fields",
                format!("nonce_hex: {e}"),
            ));
            return fail_bundle_with(
                checks,
                vec![],
                bundle,
                None,
                "Bundle contains invalid hex encoding".to_string(),
            );
        }
    };
    let quote_bytes = match hex_decode(&bundle.quote_cose_hex) {
        Ok(q) => q,
        Err(e) => {
            checks.push(CheckResult::fail(
                "bundle_hex",
                "Bundle hex fields",
                format!("quote_cose_hex: {e}"),
            ));
            return fail_bundle_with(
                checks,
                vec![],
                bundle,
                None,
                "Bundle quote hex invalid".to_string(),
            );
        }
    };
    let result_bytes = match hex_decode(&bundle.result_bytes_hex) {
        Ok(r) => r,
        Err(e) => {
            checks.push(CheckResult::fail(
                "bundle_hex",
                "Bundle hex fields",
                format!("result_bytes_hex: {e}"),
            ));
            return fail_bundle_with(
                checks,
                vec![],
                bundle,
                None,
                "Bundle result hex invalid".to_string(),
            );
        }
    };

    let ref_time_for_quote = verify_at_now_ms.unwrap_or(bundle.key_released_at_ms);
    let qr = verify_quote(&quote_bytes, &nonce, policy, ref_time_for_quote);
    let quote_checks = qr.checks.clone();
    let mut all_checks = tagged_quote_checks(&quote_checks);

    if !qr.hard_gates_ok {
        return BundleVerificationReport {
            valid: false,
            checks: all_checks,
            quote_checks,
            summary: format!("Quote verification failed: {}", qr.summary_reason),
            result_json: Some(bundle.result_json.clone()),
            scope: Some(bundle.scope.clone()),
            trust_mode: Some(bundle.trust_mode.clone()),
            quote: qr.decoded,
        };
    }
    if qr.stale_tcb {
        return BundleVerificationReport {
            valid: false,
            checks: all_checks,
            quote_checks,
            summary:
                "Quote TCB is stale (deprecated kernel not acceptable under verification policy)"
                    .to_string(),
            result_json: Some(bundle.result_json.clone()),
            scope: Some(bundle.scope.clone()),
            trust_mode: Some(bundle.trust_mode.clone()),
            quote: qr.decoded,
        };
    }

    // 1. Decision / scope / trust-mode consistency
    let decision_scope_ok = matches!(
        (bundle.decision.as_str(), bundle.scope.as_str()),
        (DECISION_RELEASE, SCOPE_FULL_RAW) | (DECISION_RELEASE_SCOPED, SCOPE_AGGREGATE_ONLY)
    );
    checks.push(CheckResult {
        id: "decision_scope_consistency".to_string(),
        label: "Decision and scope consistency".to_string(),
        passed: decision_scope_ok,
        detail: format!("decision='{}', scope='{}'", bundle.decision, bundle.scope),
    });

    let trust_mode_ok = match bundle.trust_mode.as_str() {
        TRUST_MODE_CONTEXT_AWARE => bundle.posture_used,
        TRUST_MODE_QUOTE_ONLY => !bundle.posture_used,
        _ => false,
    };
    checks.push(CheckResult {
        id: "trust_mode_consistency".to_string(),
        label: "Trust mode / posture usage consistency".to_string(),
        passed: trust_mode_ok,
        detail: format!(
            "trust_mode='{}', posture_used={}",
            bundle.trust_mode, bundle.posture_used
        ),
    });

    // 2. Temporal causality (quote at key release <= compute time, within key TTL window) and key TTL bound
    let quote_ts = qr
        .decoded
        .as_ref()
        .map(|d| d.timestamp_ms)
        .unwrap_or(bundle.key_released_at_ms);
    let order_ok = quote_ts
        <= bundle
            .key_released_at_ms
            .saturating_add(policy.max_clock_skew_ms)
        && bundle.key_released_at_ms.saturating_sub(quote_ts) <= policy.max_quote_age_ms
        && bundle.key_released_at_ms <= bundle.issued_at_ms
        && bundle.issued_at_ms < bundle.expires_at_ms;
    checks.push(CheckResult {
        id: "quote_causality".to_string(),
        label: "Key-release/compute temporal order & quote freshness".to_string(),
        passed: order_ok,
        detail: format!(
            "quote_ts={}ms, key_released={}ms, compute_ts={}ms, key_expires={}ms",
            quote_ts, bundle.key_released_at_ms, bundle.issued_at_ms, bundle.expires_at_ms
        ),
    });

    let ttl_ms = bundle
        .expires_at_ms
        .saturating_sub(bundle.key_released_at_ms);
    let ttl_ok =
        bundle.expires_at_ms > bundle.key_released_at_ms && ttl_ms <= MAX_KEY_ENVELOPE_TTL_MS;
    checks.push(CheckResult {
        id: "key_ttl_bound".to_string(),
        label: "Key envelope TTL bound".to_string(),
        passed: ttl_ok,
        detail: format!(
            "key TTL {}ms from release (max allowed {}ms)",
            ttl_ms, MAX_KEY_ENVELOPE_TTL_MS
        ),
    });

    // 3. Result bytes digest & displayed JSON consistency
    let digest = sha384_digest(&result_bytes);
    let digest_ok = hex_encode(digest) == bundle.result_digest_sha384_hex.to_lowercase();
    checks.push(CheckResult {
        id: "result_digest".to_string(),
        label: "Result SHA-384 digest matches bytes".to_string(),
        passed: digest_ok,
        detail: format!("sha384(result_bytes)={}...", &hex_encode(digest)[..16]),
    });

    let parsed_json: Result<serde_json::Value, _> = serde_json::from_slice(&result_bytes);
    let json_consistent = match &parsed_json {
        Ok(v) => json_semantic_eq(v, &bundle.result_json),
        Err(_) => false,
    };
    checks.push(CheckResult {
        id: "result_json_consistency".to_string(),
        label: "Signed result bytes match displayed result_json".to_string(),
        passed: json_consistent,
        detail: if json_consistent {
            "signed result bytes parse and equal displayed result_json".to_string()
        } else {
            "displayed result_json does not match signed result_bytes (display tampering)"
                .to_string()
        },
    });

    // 4. Result signature under quote-certified public_key
    let mut sig_ok = false;
    if let Some(qd) = &qr.decoded {
        if let Ok(vk) = quote_enclave_verifying_key(qd) {
            if let Ok(raw_sig) = hex_decode(&bundle.enclave_signature_hex) {
                if let Ok(sig) = Signature::from_slice(&raw_sig) {
                    let pre = result_preimage(
                        &bundle.job_id,
                        &bundle.session_id,
                        &nonce,
                        &bundle.scope,
                        bundle.issued_at_ms,
                        bundle.key_released_at_ms,
                        bundle.expires_at_ms,
                        &digest,
                    );
                    sig_ok = vk.verify(&pre, &sig).is_ok();
                }
            }
        }
    }
    checks.push(CheckResult {
        id: "result_signature".to_string(),
        label: "Enclave ECDSA result signature (quote-bound public_key)".to_string(),
        passed: sig_ok,
        detail: if sig_ok {
            "signature over canonical preimage verified with quote's public_key".to_string()
        } else {
            "result signature invalid for quote public_key, scope, times, or result digest"
                .to_string()
        },
    });

    all_checks.extend(checks.clone());

    let valid = decision_scope_ok
        && trust_mode_ok
        && order_ok
        && ttl_ok
        && digest_ok
        && json_consistent
        && sig_ok;

    if !valid {
        let failed: Vec<&str> = checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.id.as_str())
            .collect();
        return fail_bundle_with(
            all_checks,
            quote_checks,
            bundle,
            qr.decoded,
            format!("Offline verification failed checks: {}", failed.join(", ")),
        );
    }

    BundleVerificationReport {
        valid: true,
        checks: all_checks,
        quote_checks,
        summary: format!(
            "Bundle VALID offline: {} decision, scope={}, trust_mode={}, signed result bound to quote public_key",
            bundle.decision, bundle.scope, bundle.trust_mode
        ),
        result_json: Some(bundle.result_json.clone()),
        scope: Some(bundle.scope.clone()),
        trust_mode: Some(bundle.trust_mode.clone()),
        quote: qr.decoded,
    }
}
