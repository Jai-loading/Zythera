//! X.509 certificate parsing and chain verification to a pinned root fingerprint.
//!
//! Trust root is strictly `pinned_root_der` (which must hash to `pinned_root_sha384`).
//! Certificates inside `cabundle` (including any root-like cert an attacker appends)
//! are candidate *intermediates* only and never become a trust anchor.

use crate::error::AttestError;
use crate::types::CheckResult;
use crate::util::sha384_fingerprint_hex;
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

pub const ECDSA_WITH_SHA384_OID: &str = "1.2.840.10045.4.3.3";
pub const ID_EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
pub const SECP384R1_OID: &str = "1.3.132.0.34";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub is_ca: bool,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub sha384_fingerprint: String,
    pub fingerprint_pretty: String,
}

#[derive(Debug)]
pub struct ParsedCertOwned {
    pub der: Vec<u8>,
    pub summary: CertSummary,
}

fn pretty_fp(sha_hex: &str) -> String {
    sha_hex
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
        .collect::<Vec<_>>()
        .join(":")
}

pub fn cert_summary(der: &[u8]) -> Result<CertSummary, AttestError> {
    let (rem, cert) =
        X509Certificate::from_der(der).map_err(|e| AttestError::X509(e.to_string()))?;
    if !rem.is_empty() {
        return Err(AttestError::X509(
            "trailing bytes after X.509 certificate DER".into(),
        ));
    }
    let is_ca = cert
        .tbs_certificate
        .basic_constraints()
        .ok()
        .flatten()
        .map(|b| b.value.ca)
        .unwrap_or(false);
    let nb_ms = cert
        .tbs_certificate
        .validity
        .not_before
        .timestamp()
        .saturating_mul(1000);
    let na_ms = cert
        .tbs_certificate
        .validity
        .not_after
        .timestamp()
        .saturating_mul(1000);
    let fp = sha384_fingerprint_hex(der);
    Ok(CertSummary {
        subject: cert.tbs_certificate.subject.to_string(),
        issuer: cert.tbs_certificate.issuer.to_string(),
        serial: cert.tbs_certificate.serial.to_string(),
        is_ca,
        not_before_ms: nb_ms,
        not_after_ms: na_ms,
        fingerprint_pretty: pretty_fp(&fp),
        sha384_fingerprint: fp,
    })
}

pub fn verifying_key_from_cert(der: &[u8]) -> Result<VerifyingKey, AttestError> {
    let (rem, cert) =
        X509Certificate::from_der(der).map_err(|e| AttestError::X509(e.to_string()))?;
    if !rem.is_empty() {
        return Err(AttestError::X509("trailing bytes after X.509 DER".into()));
    }
    let spki = cert.tbs_certificate.public_key();
    let alg_oid = spki.algorithm.oid().to_string();
    if alg_oid != ID_EC_PUBLIC_KEY_OID {
        return Err(AttestError::UnsupportedKey(
            "public key algorithm is not id-ecPublicKey",
        ));
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.data.as_ref())
        .map_err(|_| AttestError::UnsupportedKey("invalid uncompressed P-384 public key point"))
}

pub fn verifying_key_from_public_bytes(bytes: &[u8]) -> Result<VerifyingKey, AttestError> {
    VerifyingKey::from_sec1_bytes(bytes)
        .map_err(|_| AttestError::UnsupportedKey("public_key field is not a valid P-384 point"))
}

fn verify_child_by_issuer(child_der: &[u8], issuer_vk: &VerifyingKey) -> Result<(), AttestError> {
    let (rem, child) =
        X509Certificate::from_der(child_der).map_err(|e| AttestError::X509(e.to_string()))?;
    if !rem.is_empty() {
        return Err(AttestError::X509("trailing bytes after X.509 DER".into()));
    }
    if child.signature_algorithm.oid().to_string() != ECDSA_WITH_SHA384_OID {
        return Err(AttestError::Chain(format!(
            "unsupported certificate signature algorithm OID {}",
            child.signature_algorithm.oid()
        )));
    }
    let sig = Signature::from_der(child.signature_value.data.as_ref())
        .map_err(|_| AttestError::InvalidSignature)?;
    issuer_vk
        .verify(child.tbs_certificate.as_ref(), &sig)
        .map_err(|_| AttestError::InvalidSignature)
}

fn ca_status(der: &[u8]) -> Result<(bool, Option<bool>, i64, i64, String), AttestError> {
    let (rem, cert) =
        X509Certificate::from_der(der).map_err(|e| AttestError::X509(e.to_string()))?;
    if !rem.is_empty() {
        return Err(AttestError::X509("trailing bytes after X.509 DER".into()));
    }
    let is_ca = cert
        .tbs_certificate
        .basic_constraints()
        .ok()
        .flatten()
        .map(|b| b.value.ca)
        .unwrap_or(false);
    let ku_sign = cert
        .tbs_certificate
        .key_usage()
        .ok()
        .flatten()
        .map(|k| k.value.key_cert_sign());
    let nb = cert
        .tbs_certificate
        .validity
        .not_before
        .timestamp()
        .saturating_mul(1000);
    let na = cert
        .tbs_certificate
        .validity
        .not_after
        .timestamp()
        .saturating_mul(1000);
    Ok((
        is_ca,
        ku_sign,
        nb,
        na,
        cert.tbs_certificate.issuer.to_string(),
    ))
}

#[derive(Debug)]
pub struct ChainOutcome {
    pub ok: bool,
    pub checks: Vec<CheckResult>,
    pub failure_reason: Option<String>,
    pub ordered_chain_der: Vec<Vec<u8>>,
    pub summaries: Vec<CertSummary>,
    pub leaf_key: Option<VerifyingKey>,
}

/// Build and verify a certificate path: leaf -> intermediates (from cabundle) -> pinned root.
/// Performs DFS over candidate intermediates so extra/unrelated certs in `cabundle` don't break
/// legitimate paths, and bounds path length to prevent loops.
pub fn verify_x509_chain(
    leaf_der: &[u8],
    cabundle: &[Vec<u8>],
    pinned_root_der: &[u8],
    expected_root_sha384_hex: &str,
    now_ms: u64,
) -> ChainOutcome {
    let mut checks = Vec::new();
    let root_fp = sha384_fingerprint_hex(pinned_root_der);

    // 1. Pinned root self-consistency (config sanity)
    if root_fp != expected_root_sha384_hex {
        return ChainOutcome {
            ok: false,
            checks: vec![CheckResult::fail(
                "root_pin",
                "Pinned root consistency",
                format!(
                    "policy pinned_root_sha384 does not match SHA-384(pinned_root_der): {root_fp}"
                ),
            )],
            failure_reason: Some(
                "policy root pin fingerprint inconsistent with pinned_root_der".into(),
            ),
            ordered_chain_der: vec![],
            summaries: vec![],
            leaf_key: None,
        };
    }

    // Verify pinned root is a valid self-consistent CA cert
    let root_summary = match cert_summary(pinned_root_der) {
        Ok(s) => s,
        Err(e) => {
            return ChainOutcome {
                ok: false,
                checks: vec![CheckResult::fail(
                    "root_parse",
                    "Pinned root certificate",
                    format!("cannot parse pinned root: {e}"),
                )],
                failure_reason: Some(format!("invalid pinned root DER: {e}")),
                ordered_chain_der: vec![],
                summaries: vec![],
                leaf_key: None,
            };
        }
    };

    // 2. Leaf parse & non-CA leaf check
    let leaf_sum = match cert_summary(leaf_der) {
        Ok(s) => s,
        Err(e) => {
            return ChainOutcome {
                ok: false,
                checks: vec![CheckResult::fail(
                    "leaf_parse",
                    "Leaf certificate parse",
                    format!("{e}"),
                )],
                failure_reason: Some(format!("leaf certificate unparseable: {e}")),
                ordered_chain_der: vec![],
                summaries: vec![],
                leaf_key: None,
            };
        }
    };
    checks.push(CheckResult::pass(
        "leaf_parse",
        "Leaf certificate parse",
        format!(
            "subject '{}' (serial {}), is_ca={}",
            leaf_sum.subject, leaf_sum.serial, leaf_sum.is_ca
        ),
    ));

    // 3. Build candidate path to pinned root via DFS over cabundle intermediates
    let mut candidate_pool: Vec<Vec<u8>> = Vec::new();
    let root_subject_str = root_summary.subject.clone();
    for c in cabundle {
        // Skip certs that claim to BE the pinned root subject (never trust cabundle roots),
        // and deduplicate by exact bytes.
        if let Ok(s) = cert_summary(c) {
            if s.subject == root_subject_str {
                continue;
            }
        }
        if !candidate_pool.iter().any(|x| x == c) {
            candidate_pool.push(c.clone());
        }
    }

    fn dfs(
        current_der: &[u8],
        pinned_root_der: &[u8],
        pinned_root_vk: &VerifyingKey,
        root_subject: &str,
        pool: &[Vec<u8>],
        depth: usize,
        path: &mut Vec<Vec<u8>>,
        visited: &mut Vec<String>,
    ) -> bool {
        if depth > 6 {
            return false;
        }
        let current_issuer = match ca_status(current_der) {
            Ok(t) => t.4,
            Err(_) => return false,
        };
        if current_issuer == root_subject
            && verify_child_by_issuer(current_der, pinned_root_vk).is_ok()
        {
            return true;
        }
        // Direct signature by pinned root failed; continue searching other intermediates below.
        for cand in pool {
            let cand_sum = match cert_summary(cand) {
                Ok(s) => s,
                Err(_) => continue,
            };
            if cand_sum.subject != current_issuer {
                continue;
            }
            let fp = cand_sum.sha384_fingerprint.clone();
            if visited.contains(&fp) {
                continue;
            }
            // Candidate intermediate must verify current_der's signature
            let cand_vk = match verifying_key_from_cert(cand) {
                Ok(vk) => vk,
                Err(_) => continue,
            };
            if verify_child_by_issuer(current_der, &cand_vk).is_err() {
                continue;
            }
            visited.push(fp);
            path.push(cand.clone());
            if dfs(
                cand,
                pinned_root_der,
                pinned_root_vk,
                root_subject,
                pool,
                depth + 1,
                path,
                visited,
            ) {
                return true;
            }
            path.pop();
            visited.pop();
        }
        false
    }

    let pinned_root_vk = match verifying_key_from_cert(pinned_root_der) {
        Ok(vk) => vk,
        Err(e) => {
            return ChainOutcome {
                ok: false,
                checks: vec![CheckResult::fail(
                    "root_key",
                    "Pinned root public key",
                    format!("{e}"),
                )],
                failure_reason: Some("pinned root has invalid P-384 public key".into()),
                ordered_chain_der: vec![],
                summaries: vec![root_summary],
                leaf_key: None,
            };
        }
    };

    let mut path = vec![leaf_der.to_vec()];
    let mut visited = vec![leaf_sum.sha384_fingerprint.clone()];
    let found = dfs(
        leaf_der,
        pinned_root_der,
        &pinned_root_vk,
        &root_subject_str,
        &candidate_pool,
        1,
        &mut path,
        &mut visited,
    );
    path.push(pinned_root_der.to_vec());

    if !found {
        checks.push(CheckResult::fail(
            "cert_chain_linkage",
            "Certificate chain to pinned root",
            "no cryptographically valid certificate path from leaf to pinned root (cabundle may contain only rogue roots or unrelated certs)",
        ));
        return ChainOutcome {
            ok: false,
            checks,
            failure_reason: Some("certificate chain does not link to pinned root".into()),
            ordered_chain_der: vec![],
            summaries: vec![root_summary],
            leaf_key: None,
        };
    }

    // 4. Per-link cryptographic & CA policy verification along found path
    let mut summaries = Vec::with_capacity(path.len());
    for (i, der) in path.iter().enumerate() {
        summaries.push(cert_summary(der).unwrap());
        let (is_ca, ku_sign, nb, na, _) = ca_status(der).unwrap();
        let link_ok = if i == 0 {
            // Leaf must be an end-entity cert (not a CA)
            !is_ca
        } else {
            // Every issuer (intermediates and root) must be a CA with keyCertSign
            is_ca && ku_sign.unwrap_or(true)
        };
        let role = if i == 0 {
            "end-entity leaf (CA=false)".to_string()
        } else {
            format!("CA issuer #{} (CA=true, keyCertSign)", i)
        };
        if !link_ok {
            checks.push(CheckResult::fail(
                "cert_basic_constraints",
                "BasicConstraints / KeyUsage",
                format!("{role} check failed on {}", summaries[i].subject),
            ));
            return ChainOutcome {
                ok: false,
                checks,
                failure_reason: Some(format!(
                    "certificate {} fails CA/KeyUsage policy",
                    summaries[i].subject
                )),
                ordered_chain_der: path,
                summaries,
                leaf_key: None,
            };
        }

        // Validity window check
        let now_i = now_ms.min(i64::MAX as u64) as i64;
        let validity_ok = nb <= now_i && now_i <= na;
        let _ = (nb, na);
        checks.push(CheckResult {
            id: (if i == 0 {
                "cert_validity_leaf"
            } else if i + 1 == path.len() {
                "cert_validity_root"
            } else {
                "cert_validity_intermediate"
            })
            .to_string(),
            label: format!("Validity window ({role})"),
            passed: validity_ok,
            detail: format!(
                "{}: notBefore={}ms, notAfter={}ms, now={}ms",
                summaries[i].subject, summaries[i].not_before_ms, summaries[i].not_after_ms, now_ms
            ),
        });
        if !validity_ok {
            return ChainOutcome {
                ok: false,
                checks,
                failure_reason: Some(format!(
                    "certificate expired or not yet valid: {}",
                    summaries[i].subject
                )),
                ordered_chain_der: path,
                summaries,
                leaf_key: None,
            };
        }

        if i + 1 < path.len() {
            let issuer_der = &path[i + 1];
            let issuer_vk = verifying_key_from_cert(issuer_der).unwrap();
            if let Err(e) = verify_child_by_issuer(der, &issuer_vk) {
                checks.push(CheckResult::fail(
                    "cert_link_signature",
                    "Certificate signature",
                    format!(
                        "link {} -> {} failed: {}",
                        summaries[i].subject,
                        summaries[i + 1].subject,
                        e
                    ),
                ));
                return ChainOutcome {
                    ok: false,
                    checks,
                    failure_reason: Some(format!(
                        "invalid certificate signature on {}",
                        summaries[i].subject
                    )),
                    ordered_chain_der: path,
                    summaries,
                    leaf_key: None,
                };
            }
        }
    }

    checks.push(CheckResult::pass(
        "cert_chain_linkage",
        "Certificate chain to pinned root",
        format!(
            "{}-certificate chain verified to pinned root ({}); {} link signatures valid",
            path.len(),
            root_summary.fingerprint_pretty[..23].to_string() + "...",
            path.len() - 1
        ),
    ));

    let leaf_key = verifying_key_from_cert(leaf_der).ok();
    ChainOutcome {
        ok: leaf_key.is_some(),
        checks,
        failure_reason: None,
        ordered_chain_der: path,
        summaries,
        leaf_key,
    }
}
