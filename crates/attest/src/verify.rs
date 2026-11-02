//! Policy appraisal for Nitro-shaped quotes and signed posture tokens.
//!
//! Separation of concerns (IETF RATS RFC 9334):
//! - `attest` verifies evidence authenticity, chain-to-pinned-root, freshness, and measurement
//!   conformance, classifying failures into hard (refuse) vs stale-state (defer/revoke) classes.
//! - `trust-broker` combines verified quote + verified posture evidence into one of the
//!   five key-release decisions.

use crate::cose::{parse_cose_sign1, verify_cose_signature};
use crate::error::AttestError;
use crate::payload::{decode_nitro_payload, DIGEST_ALGORITHM};
use crate::posture::{decode_posture_payload, PostureClaims};
use crate::types::{CheckResult, TrustAnchorKind};
use crate::util::{hex_decode, hex_encode};
use crate::x509::{verify_x509_chain, verifying_key_from_public_bytes, CertSummary};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_MAX_QUOTE_AGE_MS: u64 = 60_000;
pub const DEFAULT_QUOTE_SKEW_MS: u64 = 5_000;
pub const DEFAULT_MAX_POSTURE_AGE_MS: u64 = 120_000;
pub const DEFAULT_POSTURE_SKEW_MS: u64 = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotePolicy {
    pub pinned_root_der_hex: String,
    pub pinned_root_sha384_hex: String,
    pub expected_pcr0_hex: String,
    pub approved_pcr1_hex: Vec<String>,
    pub deprecated_pcr1_hex: Vec<String>,
    pub expected_pcr2_hex: Option<String>,
    pub max_quote_age_ms: u64,
    pub max_clock_skew_ms: u64,
    pub min_nonce_len: usize,
}

impl QuotePolicy {
    pub fn from_pinned_root(
        root_der: &[u8],
        expected_pcr0: &[u8; 48],
        approved_pcr1: Vec<[u8; 48]>,
        deprecated_pcr1: Vec<[u8; 48]>,
    ) -> Self {
        Self {
            pinned_root_der_hex: hex_encode(root_der),
            pinned_root_sha384_hex: crate::util::sha384_fingerprint_hex(root_der),
            expected_pcr0_hex: hex_encode(expected_pcr0),
            approved_pcr1_hex: approved_pcr1.iter().map(hex_encode).collect(),
            deprecated_pcr1_hex: deprecated_pcr1.iter().map(hex_encode).collect(),
            expected_pcr2_hex: None,
            max_quote_age_ms: DEFAULT_MAX_QUOTE_AGE_MS,
            max_clock_skew_ms: DEFAULT_QUOTE_SKEW_MS,
            min_nonce_len: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteFailureClass {
    Unverifiable,
    NonceMismatch,
    TimestampInvalid,
    MeasurementMismatch,
    StaleTcb,
    UnapprovedKernel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedQuoteView {
    pub module_id: String,
    pub timestamp_ms: u64,
    pub age_ms: i64,
    pub digest: String,
    pub nonce_hex: Option<String>,
    pub public_key_hex: String,
    pub pcrs_hex: BTreeMap<String, String>,
    pub cert_subject: String,
    pub cert_serial: String,
    pub cert_not_before_ms: i64,
    pub cert_not_after_ms: i64,
    pub chain: Vec<CertSummary>,
    pub tagged_cose: bool,
    pub quote_cose_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteVerificationReport {
    pub hard_gates_ok: bool,
    pub ok: bool,
    pub stale_tcb: bool,
    pub failure_class: Option<QuoteFailureClass>,
    pub checks: Vec<CheckResult>,
    pub trust_anchor: TrustAnchorKind,
    pub decoded: Option<DecodedQuoteView>,
    pub summary_reason: String,
}

fn signed_age(now_ms: u64, ts_ms: u64) -> i64 {
    (now_ms as i128 - ts_ms as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

pub fn verify_quote(
    quote_cose: &[u8],
    expected_nonce: &[u8],
    policy: &QuotePolicy,
    now_ms: u64,
) -> QuoteVerificationReport {
    let root_der_for_label = hex_decode(&policy.pinned_root_der_hex).unwrap_or_default();
    let trust_anchor = TrustAnchorKind::simulated_nsm(&policy.pinned_root_sha384_hex);
    let _ = &root_der_for_label;

    let mut checks: Vec<CheckResult> = Vec::new();

    // 0. Policy encoding sanity
    let pinned_root_der = match hex_decode(&policy.pinned_root_der_hex) {
        Ok(b) => b,
        Err(e) => {
            checks.push(CheckResult::fail(
                "policy_config",
                "Quote policy encoding",
                format!("invalid pinned_root_der_hex: {e}"),
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::Unverifiable),
                None,
                "Invalid quote policy hex encoding",
            );
        }
    };
    let expected_pcr0 = match hex_decode(&policy.expected_pcr0_hex) {
        Ok(b) if b.len() == 48 => b,
        _ => {
            checks.push(CheckResult::fail(
                "policy_config",
                "Quote policy encoding",
                "expected_pcr0_hex must decode to 48 bytes",
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::Unverifiable),
                None,
                "Invalid expected_pcr0 pin length",
            );
        }
    };

    // 1. COSE_Sign1 structure + alg header
    let parsed = match parse_cose_sign1(quote_cose) {
        Ok(p) => {
            checks.push(CheckResult::pass(
                "cose_structure",
                "COSE_Sign1 structure & protected alg",
                format!(
                    "COSE_Sign1 ES384 (alg=-35) structure valid (tagged={}, {} bytes)",
                    p.tagged,
                    quote_cose.len()
                ),
            ));
            p
        }
        Err(e) => {
            checks.push(CheckResult::fail(
                "cose_structure",
                "COSE_Sign1 structure & protected alg",
                format!("{e}"),
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::Unverifiable),
                None,
                format!("COSE_Sign1 structure rejected: {e}"),
            );
        }
    };

    // 2. Nitro CBOR payload decode
    let payload = match decode_nitro_payload(&parsed.payload) {
        Ok(p) => {
            checks.push(CheckResult::pass(
                "payload_cbor",
                "Nitro payload CBOR decode",
                format!(
                    "module_id={}, pcrs={}, fields decoded cleanly (no trailing bytes)",
                    p.module_id,
                    p.pcrs.len()
                ),
            ));
            p
        }
        Err(e) => {
            checks.push(CheckResult::fail(
                "payload_cbor",
                "Nitro payload CBOR decode",
                format!("{e}"),
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::Unverifiable),
                None,
                format!("Attestation payload CBOR rejected: {e}"),
            );
        }
    };

    // 2b. digest algorithm identifier
    if payload.digest != DIGEST_ALGORITHM {
        checks.push(CheckResult::fail(
            "digest_alg",
            "PCR digest algorithm identifier",
            format!(
                "payload digest '{}' != expected '{}'",
                payload.digest, DIGEST_ALGORITHM
            ),
        ));
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::Unverifiable),
            None,
            "Payload digest algorithm is not SHA384",
        );
    }
    checks.push(CheckResult::pass(
        "digest_alg",
        "PCR digest algorithm identifier",
        "digest == \"SHA384\"".to_string(),
    ));

    // 3-5. X.509 chain to pinned root (also checks leaf CA=false, CA=true on issuers, validity at now)
    let chain = verify_x509_chain(
        &payload.certificate,
        &payload.cabundle,
        &pinned_root_der,
        &policy.pinned_root_sha384_hex,
        now_ms,
    );
    let chain_ok = chain.ok;
    let chain_fail_reason = chain.failure_reason.clone();
    let chain_summaries = chain.summaries.clone();
    let leaf_key = chain.leaf_key;
    checks.extend(chain.checks);
    if !chain_ok {
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::Unverifiable),
            None,
            format!(
                "X.509 certificate chain / validity failed: {}",
                chain_fail_reason.unwrap_or_else(|| "unknown".to_string())
            ),
        );
    }

    // 6. COSE ES384 signature with leaf certificate public key
    let leaf_vk = match leaf_key {
        Some(vk) => vk,
        None => {
            checks.push(CheckResult::fail(
                "cose_es384_signature",
                "COSE ES384 signature",
                "leaf public key unavailable",
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::Unverifiable),
                None,
                "Leaf public key unavailable",
            );
        }
    };
    if let Err(e) = verify_cose_signature(&parsed, &leaf_vk) {
        checks.push(CheckResult::fail(
            "cose_es384_signature",
            "COSE ES384 signature",
            format!("{e}"),
        ));
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::Unverifiable),
            None,
            "COSE ES384 signature invalid (quote tampered or wrong signer key)",
        );
    }
    checks.push(CheckResult::pass(
        "cose_es384_signature",
        "COSE ES384 signature",
        "96-byte raw r||s signature verified over exact Sig_structure bytes with NSM leaf public key".to_string(),
    ));

    // Build decoded view for downstream consumers (broker / UI)
    let mut pcrs_hex = BTreeMap::new();
    for (k, v) in &payload.pcrs {
        pcrs_hex.insert(format!("PCR{k}"), hex_encode(v));
    }
    let root_sum = chain_summaries.last().cloned();
    let leaf_sum = chain_summaries.first().cloned();
    let decoded = DecodedQuoteView {
        module_id: payload.module_id.clone(),
        timestamp_ms: payload.timestamp_ms,
        age_ms: signed_age(now_ms, payload.timestamp_ms),
        digest: payload.digest.clone(),
        nonce_hex: payload.nonce.as_ref().map(hex_encode),
        public_key_hex: hex_encode(&payload.public_key),
        pcrs_hex,
        cert_subject: leaf_sum
            .as_ref()
            .map(|s| s.subject.clone())
            .unwrap_or_default(),
        cert_serial: leaf_sum
            .as_ref()
            .map(|s| s.serial.clone())
            .unwrap_or_default(),
        cert_not_before_ms: leaf_sum.as_ref().map(|s| s.not_before_ms).unwrap_or(0),
        cert_not_after_ms: leaf_sum.as_ref().map(|s| s.not_after_ms).unwrap_or(0),
        chain: chain_summaries,
        tagged_cose: parsed.tagged,
        quote_cose_bytes: quote_cose.len(),
    };
    let _ = root_sum;

    // 7. Nonce freshness (exact match + minimum length)
    let nonce_ok = expected_nonce.len() >= policy.min_nonce_len
        && payload.nonce.as_deref() == Some(expected_nonce);
    if !nonce_ok {
        let detail = if expected_nonce.len() < policy.min_nonce_len {
            format!(
                "expected challenge nonce length {} below min_nonce_len {}",
                expected_nonce.len(),
                policy.min_nonce_len
            )
        } else {
            format!(
                "quote nonce ({}) does not match fresh challenge ({})",
                payload
                    .nonce
                    .as_ref()
                    .map(hex_encode)
                    .unwrap_or_else(|| "<missing>".to_string()),
                hex_encode(expected_nonce)
            )
        };
        checks.push(CheckResult::fail(
            "nonce_match",
            "Nonce binding (fresh challenge)",
            detail,
        ));
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::NonceMismatch),
            Some(decoded),
            "Quote nonce does not match fresh challenge (replay or wrong session)",
        );
    }
    checks.push(CheckResult::pass(
        "nonce_match",
        "Nonce binding (fresh challenge)",
        format!(
            "quote binds verifier challenge nonce ({} bytes)",
            expected_nonce.len()
        ),
    ));

    // 8. Timestamp freshness & clock skew
    let age_ms = signed_age(now_ms, payload.timestamp_ms);
    let future_ok = payload.timestamp_ms <= now_ms.saturating_add(policy.max_clock_skew_ms);
    let age_ok = age_ms <= (policy.max_quote_age_ms as i64);
    if !future_ok || !age_ok {
        checks.push(CheckResult::fail(
            "timestamp_freshness",
            "Quote timestamp freshness",
            format!(
                "quote timestamp {} vs now {} (age {}ms; max_age={}ms, skew={}ms)",
                payload.timestamp_ms,
                now_ms,
                age_ms,
                policy.max_quote_age_ms,
                policy.max_clock_skew_ms
            ),
        ));
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::TimestampInvalid),
            Some(decoded),
            format!(
                "Quote timestamp outside freshness window (age={}ms, future_skew_allowed={}ms)",
                age_ms, policy.max_clock_skew_ms
            ),
        );
    }
    checks.push(CheckResult::pass(
        "timestamp_freshness",
        "Quote timestamp freshness",
        format!(
            "quote age {}ms within max {}ms (clock skew allowance {}ms)",
            age_ms.max(0),
            policy.max_quote_age_ms,
            policy.max_clock_skew_ms
        ),
    ));

    // 9. PCR0 measurement pin
    if payload.pcrs.get(&0).map(|v| v.as_slice()) != Some(expected_pcr0.as_slice()) {
        checks.push(CheckResult::fail(
            "pcr0_pin",
            "PCR0 (enclave image) pin",
            format!(
                "quote PCR0={} != pinned={}",
                payload
                    .pcr(0)
                    .map(hex_encode)
                    .unwrap_or_else(|| "<missing>".to_string()),
                hex_encode(&expected_pcr0)
            ),
        ));
        return make_quote_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(QuoteFailureClass::MeasurementMismatch),
            Some(decoded),
            "PCR0 mismatch: enclave is not running the pinned image (fail closed)",
        );
    }
    checks.push(CheckResult::pass(
        "pcr0_pin",
        "PCR0 (enclave image) pin",
        format!(
            "PCR0 == pinned EIF measurement ({}...)",
            &policy.expected_pcr0_hex[..16]
        ),
    ));

    // 10. PCR2 optional pin
    if let Some(expected_pcr2_hex) = &policy.expected_pcr2_hex {
        let exp2 = hex_decode(expected_pcr2_hex).unwrap_or_default();
        if payload.pcrs.get(&2).map(|v| v.as_slice()) != Some(exp2.as_slice()) {
            checks.push(CheckResult::fail(
                "pcr2_pin",
                "PCR2 (application config) pin",
                "PCR2 does not match pinned application measurement".to_string(),
            ));
            return make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::MeasurementMismatch),
                Some(decoded),
                "PCR2 mismatch: application configuration differs from pinned value",
            );
        }
        checks.push(CheckResult::pass(
            "pcr2_pin",
            "PCR2 (application config) pin",
            "PCR2 matches pinned value".to_string(),
        ));
    } else {
        checks.push(CheckResult::pass(
            "pcr2_pin",
            "PCR2 (application config) pin",
            "PCR2 not pinned by policy (skipped)".to_string(),
        ));
    }

    // 11. TCB floor (PCR1 kernel patch set)
    let pcr1_hex = payload.pcr(1).map(hex_encode);
    match pcr1_hex {
        None => {
            checks.push(CheckResult::fail(
                "tcb_floor",
                "PCR1 TCB patch floor",
                "PCR1 missing from quote".to_string(),
            ));
            make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::UnapprovedKernel),
                Some(decoded),
                "PCR1 kernel measurement missing",
            )
        }
        Some(ref h)
            if policy
                .approved_pcr1_hex
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h)) =>
        {
            checks.push(CheckResult::pass(
                "tcb_floor",
                "PCR1 TCB patch floor",
                "PCR1 kernel measurement is in approved current TCB set".to_string(),
            ));
            make_quote_report(
                &trust_anchor,
                checks,
                true,
                false,
                None,
                Some(decoded),
                "Quote cryptographically verified, pinned measurements match, TCB current",
            )
        }
        Some(ref h)
            if policy
                .deprecated_pcr1_hex
                .iter()
                .any(|a| a.eq_ignore_ascii_case(h)) =>
        {
            checks.push(CheckResult::fail(
                "tcb_floor",
                "PCR1 TCB patch floor",
                "PCR1 matches known-deprecated kernel measurement (stale TCB)".to_string(),
            ));
            make_quote_report(
                &trust_anchor,checks, true, true, Some(QuoteFailureClass::StaleTcb), Some(decoded), "Stale TCB: kernel PCR1 is in known-deprecated set (defer new keys / revoke active sessions)")
        }
        Some(h) => {
            checks.push(CheckResult::fail("tcb_floor", "PCR1 TCB patch floor", format!(
                "PCR1 ({h}) is in neither approved nor known-deprecated set (unrecognized kernel, fail closed)"
            )));
            make_quote_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(QuoteFailureClass::UnapprovedKernel),
                Some(decoded),
                "Unapproved kernel measurement (PCR1 not in approved TCB set)",
            )
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosturePolicy {
    pub pinned_root_der_hex: String,
    pub pinned_root_sha384_hex: String,
    pub allowed_issuers: Vec<String>,
    pub max_posture_age_ms: u64,
    pub max_clock_skew_ms: u64,
}

impl PosturePolicy {
    pub fn from_pinned_root(root_der: &[u8], allowed_issuers: Vec<String>) -> Self {
        Self {
            pinned_root_der_hex: hex_encode(root_der),
            pinned_root_sha384_hex: crate::util::sha384_fingerprint_hex(root_der),
            allowed_issuers,
            max_posture_age_ms: DEFAULT_MAX_POSTURE_AGE_MS,
            max_clock_skew_ms: DEFAULT_POSTURE_SKEW_MS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureFailureClass {
    UnverifiablePosture,
    PostureIssuerForbidden,
    StalePosture,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureVerificationReport {
    pub hard_gates_ok: bool,
    pub ok: bool,
    pub stale_posture: bool,
    pub failure_class: Option<PostureFailureClass>,
    pub checks: Vec<CheckResult>,
    pub claims: Option<PostureClaims>,
    pub age_ms: Option<i64>,
    pub trust_anchor: TrustAnchorKind,
    pub summary_reason: String,
}

pub fn verify_posture(
    token_cose: &[u8],
    policy: &PosturePolicy,
    now_ms: u64,
) -> PostureVerificationReport {
    let trust_anchor = TrustAnchorKind::simulated_posture(&policy.pinned_root_sha384_hex);

    let mut checks: Vec<CheckResult> = Vec::new();
    let pinned_root_der = match hex_decode(&policy.pinned_root_der_hex) {
        Ok(b) => b,
        Err(e) => {
            checks.push(CheckResult::fail(
                "posture_policy_config",
                "Posture policy config",
                format!("invalid root hex: {e}"),
            ));
            return make_posture_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(PostureFailureClass::UnverifiablePosture),
                None,
                None,
                "Invalid posture policy root encoding",
            );
        }
    };

    let parsed = match parse_cose_sign1(token_cose) {
        Ok(p) => {
            checks.push(CheckResult::pass(
                "posture_cose_structure",
                "Posture COSE_Sign1 structure",
                format!(
                    "COSE_Sign1 ES384 structure valid ({} bytes)",
                    token_cose.len()
                ),
            ));
            p
        }
        Err(e) => {
            checks.push(CheckResult::fail(
                "posture_cose_structure",
                "Posture COSE_Sign1 structure",
                format!("{e}"),
            ));
            return make_posture_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(PostureFailureClass::UnverifiablePosture),
                None,
                None,
                format!("Posture COSE structure invalid: {e}"),
            );
        }
    };

    let decoded = match decode_posture_payload(&parsed.payload) {
        Ok(d) => {
            checks.push(CheckResult::pass(
                "posture_payload_cbor",
                "Posture payload CBOR decode",
                format!(
                    "issuer={}, module_id={}, claims decoded cleanly",
                    d.claims.issuer, d.claims.module_id
                ),
            ));
            d
        }
        Err(e) => {
            checks.push(CheckResult::fail(
                "posture_payload_cbor",
                "Posture payload CBOR decode",
                format!("{e}"),
            ));
            return make_posture_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(PostureFailureClass::UnverifiablePosture),
                None,
                None,
                format!("Posture CBOR decode failed: {e}"),
            );
        }
    };

    let chain = verify_x509_chain(
        &decoded.certificate,
        &decoded.cabundle,
        &pinned_root_der,
        &policy.pinned_root_sha384_hex,
        now_ms,
    );
    let chain_ok = chain.ok;
    let chain_reason = chain.failure_reason.clone();
    let leaf_key = chain.leaf_key;
    checks.extend(chain.checks);
    if !chain_ok {
        return make_posture_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(PostureFailureClass::UnverifiablePosture),
            None,
            None,
            format!(
                "Posture X.509 chain / validity failed: {}",
                chain_reason.unwrap_or_default()
            ),
        );
    }

    if let Some(ref vk) = leaf_key {
        if verify_cose_signature(&parsed, vk).is_err() {
            checks.push(CheckResult::fail(
                "posture_es384_signature",
                "Posture ES384 signature",
                "signature invalid (token tampered or wrong signing key)",
            ));
            return make_posture_report(
                &trust_anchor,
                checks,
                false,
                false,
                Some(PostureFailureClass::UnverifiablePosture),
                None,
                None,
                "Posture COSE ES384 signature invalid (forged or mutated posture token)",
            );
        }
        checks.push(CheckResult::pass(
            "posture_es384_signature",
            "Posture ES384 signature",
            "96-byte ES384 signature verified with posture leaf signer key",
        ));
    } else {
        return make_posture_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(PostureFailureClass::UnverifiablePosture),
            None,
            None,
            "Posture leaf key missing",
        );
    }

    if !policy
        .allowed_issuers
        .iter()
        .any(|a| a == &decoded.claims.issuer)
    {
        checks.push(CheckResult::fail(
            "posture_issuer_allowlist",
            "Posture issuer allowlist",
            format!(
                "issuer '{}' not in allowlist {:?}",
                decoded.claims.issuer, policy.allowed_issuers
            ),
        ));
        return make_posture_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(PostureFailureClass::PostureIssuerForbidden),
            Some(decoded.claims),
            None,
            "Posture issuer not authorized",
        );
    }
    checks.push(CheckResult::pass(
        "posture_issuer_allowlist",
        "Posture issuer allowlist",
        format!("issuer '{}' in allowlist", decoded.claims.issuer),
    ));

    if decoded.claims.pcr3.len() != 48 || decoded.claims.module_id.is_empty() {
        checks.push(CheckResult::fail(
            "posture_binding_shape",
            "Binding claim shape",
            "pcr3 must be 48 bytes and module_id non-empty",
        ));
        return make_posture_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(PostureFailureClass::UnverifiablePosture),
            Some(decoded.claims),
            None,
            "Posture binding fields malformed",
        );
    }
    checks.push(CheckResult::pass(
        "posture_binding_shape",
        "Binding claim shape",
        "module_id non-empty and pcr3 is 48-byte SHA-384 digest",
    ));

    let age_ms = signed_age(now_ms, decoded.claims.timestamp_ms);
    let future_bad = decoded.claims.timestamp_ms > now_ms.saturating_add(policy.max_clock_skew_ms);
    if future_bad {
        checks.push(CheckResult::fail(
            "posture_freshness",
            "Posture timestamp & TTL window",
            format!(
                "posture timestamp {} is in future relative to now {} beyond skew {}ms",
                decoded.claims.timestamp_ms, now_ms, policy.max_clock_skew_ms
            ),
        ));
        return make_posture_report(
            &trust_anchor,
            checks,
            false,
            false,
            Some(PostureFailureClass::UnverifiablePosture),
            Some(decoded.claims),
            Some(age_ms),
            "Posture timestamp lies too far in the future",
        );
    }

    let effective_max_age = policy.max_posture_age_ms.min(decoded.claims.valid_for_ms);
    if age_ms > effective_max_age as i64 {
        checks.push(CheckResult::fail("posture_freshness", "Posture timestamp & TTL window", format!(
            "posture age {}ms exceeds effective freshness bound {}ms (policy max {}ms, token TTL {}ms)",
            age_ms, effective_max_age, policy.max_posture_age_ms, decoded.claims.valid_for_ms
        )));
        return make_posture_report(
            &trust_anchor,
            checks,
            true,
            true,
            Some(PostureFailureClass::StalePosture),
            Some(decoded.claims),
            Some(age_ms),
            format!("Stale posture ({age_ms}ms old > {effective_max_age}ms freshness bound)"),
        );
    }

    checks.push(CheckResult::pass(
        "posture_freshness",
        "Posture timestamp & TTL window",
        format!(
            "posture age {}ms within effective bound {}ms (skew {}ms)",
            age_ms.max(0),
            effective_max_age,
            policy.max_clock_skew_ms
        ),
    ));

    let c = &decoded.claims;
    let reason = format!(
        "Posture verified ({} exposure, {} CVEs / {} KEV, IAM {}, toxic combination: {})",
        c.network_exposure.as_cbor_str(),
        c.vulnerabilities.len(),
        c.kev_count(),
        c.iam_privilege.as_cbor_str(),
        if c.is_toxic_combination() {
            "YES"
        } else {
            "no"
        }
    );
    let claims = Some(decoded.claims);
    make_posture_report(
        &trust_anchor,
        checks,
        true,
        false,
        None,
        claims,
        Some(age_ms),
        reason,
    )
}

fn make_quote_report(
    trust_anchor: &TrustAnchorKind,
    checks: Vec<CheckResult>,
    hard_ok: bool,
    stale: bool,
    class: Option<QuoteFailureClass>,
    decoded: Option<DecodedQuoteView>,
    reason: impl Into<String>,
) -> QuoteVerificationReport {
    QuoteVerificationReport {
        hard_gates_ok: hard_ok,
        ok: hard_ok && !stale,
        stale_tcb: stale,
        failure_class: class,
        checks,
        trust_anchor: (*trust_anchor).clone(),
        decoded,
        summary_reason: reason.into(),
    }
}

fn make_posture_report(
    trust_anchor: &TrustAnchorKind,
    checks: Vec<CheckResult>,
    hard_ok: bool,
    stale: bool,
    class: Option<PostureFailureClass>,
    claims: Option<PostureClaims>,
    age_ms: Option<i64>,
    reason: impl Into<String>,
) -> PostureVerificationReport {
    PostureVerificationReport {
        hard_gates_ok: hard_ok,
        ok: hard_ok && !stale,
        stale_posture: stale,
        failure_class: class,
        checks,
        claims,
        age_ms,
        trust_anchor: (*trust_anchor).clone(),
        summary_reason: reason.into(),
    }
}

/// Check posture token is bound to the exact environment in the verified quote.
pub fn verify_environment_binding(
    quote: &DecodedQuoteView,
    claims: &PostureClaims,
) -> Result<(), AttestError> {
    if quote.module_id != claims.module_id {
        return Err(AttestError::BindingMismatch("module_id"));
    }
    let quote_pcr3_hex = quote
        .pcrs_hex
        .get("PCR3")
        .ok_or(AttestError::BindingMismatch("missing PCR3 in quote"))?;
    if !quote_pcr3_hex.eq_ignore_ascii_case(&hex_encode(&claims.pcr3)) {
        return Err(AttestError::BindingMismatch(
            "pcr3 (host IAM role measurement)",
        ));
    }
    Ok(())
}

/// Public-key binding helper: confirm quote `public_key` is a valid P-384 point.
pub fn quote_enclave_verifying_key(
    quote: &DecodedQuoteView,
) -> Result<p384::ecdsa::VerifyingKey, AttestError> {
    let bytes = hex_decode(&quote.public_key_hex).map_err(AttestError::InvalidParam)?;
    verifying_key_from_public_bytes(&bytes)
}
