//! Simulated enclave runtime (component C1 in prototype).
//!
//! Enforces the enclave-side invariants of Thread A:
//! - Ephemeral P-384 private key `secret` never leaves this struct (never `Serialize`, never printed in Debug).
//! - Keys from the broker are unsealed only with `self.secret` against the authenticated inner envelope.
//! - Non-release decisions (`defer`, `refuse`, `revoke`) never install key material. `revoke` purges local key.
//! - Monotonic `key_revision` rejects rollback to older, higher-privilege envelopes replayed by a hostile host.
//! - Local key TTL self-expiry: even if a hostile host drops `revoke` messages or blocks re-attestation,
//!   keys expire locally at `expires_at_ms` and are purged on use attempt.
//! - Scope enforcement BEFORE decrypting dataset for unauthorized operations: `AggregateOnly` key
//!   refuses `FullRows` (`ScopeViolation`) and only computes aggregates.
//! - Every emitted result bundle is signed with the quote-certified enclave key, binding scope, job,
//!   session, nonce, compute time, key-release time and expiry.

use crate::dataset::{compute_aggregate_only, compute_full_raw, PayrollRow};
use crate::nsm::SimNsm;
use attest::bundle::{
    sign_result_bundle, AttestationBundle, DECISION_RELEASE, DECISION_RELEASE_SCOPED,
    SCOPE_FULL_RAW,
};
use attest::util::{hex_decode, hex_encode, sha384_digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use trust_broker::broker::BrokerResponse;
use trust_broker::kms::{unseal_key_envelope, UnsealedKeyEnvelope};
use trust_broker::types::{Decision, Scope};
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum EnclaveError {
    #[error("no held decryption key for session '{0}' inside enclave")]
    NoKeyForSession(String),
    #[error("held key envelope expired at {expires_at_ms}ms (now {now_ms}ms); purged locally")]
    KeyExpired { now_ms: u64, expires_at_ms: u64 },
    #[error(
        "ScopeViolation: key granted with scope '{granted}' cannot perform operation '{requested}'"
    )]
    ScopeViolation { granted: String, requested: String },
    #[error("key envelope unseal failed (wrong recipient, tampered ciphertext, or expired): {0}")]
    UnsealFailed(String),
    #[error("key envelope rollback rejected: held key_revision {held} > incoming {incoming} (host replayed older envelope)")]
    KeyRollbackRejected { held: u64, incoming: u64 },
    #[error("broker response missing session_id on key release")]
    MissingSessionId,
    #[error("broker response missing wrapped_key on release decision")]
    MissingEnvelope,
    #[error("vault dataset ciphertext malformed or AES-GCM tag mismatch")]
    DatasetDecryptFailed,
    #[error("decrypted dataset JSON parse failed: {0}")]
    DatasetParseFailed(String),
    #[error("hex decode failed on bundle field: {0}")]
    BadHex(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComputeOperation {
    FullRows,
    Aggregates,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyIngestOutcome {
    pub action: String,
    pub session_id: Option<String>,
    pub scope: Option<Scope>,
    pub key_revision: u64,
    pub expires_at_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldKeyView {
    pub session_id: String,
    pub job_id: String,
    pub scope: Scope,
    pub key_revision: u64,
    pub key_released_at_ms: u64,
    pub expires_at_ms: u64,
    pub expired_at_view_time: bool,
    pub key_commitment_sha384_prefix: String,
    pub trust_mode: String,
}

struct HeldKeyRecord {
    envelope: UnsealedKeyEnvelope,
    quote_cose_hex: String,
    nonce_hex: String,
    posture_summary: Option<String>,
}

pub struct EnclaveInstance {
    secret: p384::SecretKey,
    pub module_id: String,
    pub pcrs: BTreeMap<u32, Vec<u8>>,
    held: BTreeMap<String, HeldKeyRecord>,
}

impl std::fmt::Debug for EnclaveInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnclaveInstance")
            .field("secret", &"<redacted ephemeral P-384 private key>")
            .field("module_id", &self.module_id)
            .field("held_sessions", &self.held.len())
            .finish()
    }
}

impl EnclaveInstance {
    pub fn new(module_id: &str, secret: p384::SecretKey, pcrs: BTreeMap<u32, Vec<u8>>) -> Self {
        Self {
            secret,
            module_id: module_id.to_string(),
            pcrs,
            held: BTreeMap::new(),
        }
    }

    pub fn public_key_sec1(&self) -> Vec<u8> {
        self.secret.public_key().to_sec1_bytes().to_vec()
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(self.public_key_sec1())
    }

    pub fn request_quote(&self, nsm: &SimNsm, nonce: &[u8], timestamp_ms: u64) -> Vec<u8> {
        nsm.issue_quote(&self.pcrs, &self.public_key_sec1(), nonce, timestamp_ms)
    }

    pub fn held_key_views(&self, now_ms: u64) -> Vec<HeldKeyView> {
        self.held
            .values()
            .map(|rec| HeldKeyView {
                session_id: rec.envelope.session_id.clone(),
                job_id: rec.envelope.job_id.clone(),
                scope: rec.envelope.scope,
                key_revision: rec.envelope.key_revision,
                key_released_at_ms: rec.envelope.issued_at_ms,
                expires_at_ms: rec.envelope.expires_at_ms,
                expired_at_view_time: now_ms >= rec.envelope.expires_at_ms,
                key_commitment_sha384_prefix: hex_encode(sha384_digest(&rec.envelope.dek))[..16]
                    .to_string(),
                trust_mode: rec.envelope.trust_mode.clone(),
            })
            .collect()
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    pub fn clear_all_keys(&mut self) {
        self.held.clear(); // Drop zeroizes DEKs
    }

    pub fn ingest_broker_response(
        &mut self,
        resp: &BrokerResponse,
        now_ms: u64,
    ) -> Result<KeyIngestOutcome, EnclaveError> {
        match resp.decision {
            Decision::Revoke => {
                let mut removed = false;
                if let Some(sid) = &resp.session_id {
                    removed = self.held.remove(sid).is_some();
                }
                Ok(KeyIngestOutcome {
                    action: if removed {
                        "cleared_revoked_key".to_string()
                    } else {
                        "revoke_no_local_key".to_string()
                    },
                    session_id: resp.session_id.clone(),
                    scope: None,
                    key_revision: 0,
                    expires_at_ms: None,
                    detail: if removed {
                        "Session revoked by broker: enclave purged and zeroized local key envelope"
                            .to_string()
                    } else {
                        "Session revoked (no local key resident or already purged)".to_string()
                    },
                })
            }
            Decision::Defer | Decision::Refuse => {
                // Hard invariant: non-release decisions NEVER cause key installation, even if a
                // buggy/malicious intermediary attached an unsolicited `wrapped_key` field.
                Ok(KeyIngestOutcome {
                    action: "no_key_material_released".to_string(),
                    session_id: resp.session_id.clone(),
                    scope: None,
                    key_revision: 0,
                    expires_at_ms: None,
                    detail: format!(
                        "Broker decision '{}' releases no key; enclave ignores any unsolicited envelope",
                        resp.decision.as_str()
                    ),
                })
            }
            Decision::Release | Decision::ReleaseScoped => {
                let sid = resp
                    .session_id
                    .clone()
                    .ok_or(EnclaveError::MissingSessionId)?;
                let env = resp
                    .wrapped_key
                    .as_ref()
                    .ok_or(EnclaveError::MissingEnvelope)?;
                let nonce_bytes = hex_decode(&resp.nonce_hex).map_err(EnclaveError::BadHex)?;
                let unsealed = unseal_key_envelope(
                    &self.secret,
                    env,
                    &nonce_bytes,
                    now_ms,
                    &sid,
                    &resp.job_id,
                )
                .map_err(|e| EnclaveError::UnsealFailed(e.to_string()))?;

                if let Some(existing) = self.held.get(&sid) {
                    if unsealed.key_revision < existing.envelope.key_revision {
                        // `unsealed` dropped here -> Drop impl zeroizes its dek; existing held key untouched
                        return Err(EnclaveError::KeyRollbackRejected {
                            held: existing.envelope.key_revision,
                            incoming: unsealed.key_revision,
                        });
                    }
                }

                let scope = unsealed.scope;
                let rev = unsealed.key_revision;
                let exp = unsealed.expires_at_ms;
                let replaced = self
                    .held
                    .insert(
                        sid.clone(),
                        HeldKeyRecord {
                            envelope: unsealed,
                            quote_cose_hex: resp.quote_cose_hex.clone(),
                            nonce_hex: resp.nonce_hex.clone(),
                            posture_summary: Some(resp.posture_report.summary_reason.clone()),
                        },
                    )
                    .is_some();

                Ok(KeyIngestOutcome {
                    action: if replaced { "replaced_previous_key".to_string() } else { "installed_new_key".to_string() },
                    session_id: Some(sid),
                    scope: Some(scope),
                    key_revision: rev,
                    expires_at_ms: Some(exp),
                    detail: format!(
                        "Unsealed and installed KMS-authenticated key envelope (scope={}, key_revision={}); previous key zeroized on overwrite",
                        scope.as_str(), rev
                    ),
                })
            }
        }
    }

    pub fn compute(
        &mut self,
        encrypted_vault_dataset: &[u8],
        op: ComputeOperation,
        session_id: &str,
        now_ms: u64,
    ) -> Result<AttestationBundle, EnclaveError> {
        let rec = self
            .held
            .get(session_id)
            .ok_or_else(|| EnclaveError::NoKeyForSession(session_id.to_string()))?;

        if now_ms >= rec.envelope.expires_at_ms {
            let exp = rec.envelope.expires_at_ms;
            self.held.remove(session_id); // purge & zeroize expired key
            return Err(EnclaveError::KeyExpired {
                now_ms,
                expires_at_ms: exp,
            });
        }

        // Scope check BEFORE decrypting dataset for FullRows: unauthorized operations never touch plaintext rows.
        if op == ComputeOperation::FullRows && rec.envelope.scope != Scope::FullRaw {
            return Err(EnclaveError::ScopeViolation {
                granted: rec.envelope.scope.as_str().to_string(),
                requested: SCOPE_FULL_RAW.to_string(),
            });
        }

        if encrypted_vault_dataset.len() < 12 {
            return Err(EnclaveError::DatasetDecryptFailed);
        }
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce,
        };
        let cipher = Aes256Gcm::new_from_slice(&rec.envelope.dek)
            .map_err(|_| EnclaveError::DatasetDecryptFailed)?;
        let mut plaintext_buf = cipher
            .decrypt(
                <&Nonce<aes_gcm::aead::consts::U12>>::try_from(&encrypted_vault_dataset[..12])
                    .map_err(|_| EnclaveError::DatasetDecryptFailed)?,
                &encrypted_vault_dataset[12..],
            )
            .map_err(|_| EnclaveError::DatasetDecryptFailed)?;

        let rows: Result<Vec<PayrollRow>, _> = serde_json::from_slice(&plaintext_buf);
        plaintext_buf.zeroize();
        let rows = rows.map_err(|e| EnclaveError::DatasetParseFailed(e.to_string()))?;

        let result_json = match op {
            ComputeOperation::FullRows => compute_full_raw(&rows),
            ComputeOperation::Aggregates => {
                let mut v = compute_aggregate_only(&rows);
                v["operation"] = serde_json::Value::String("Aggregates".to_string());
                v["scope"] = serde_json::Value::String(rec.envelope.scope.as_str().to_string());
                v
            }
        };

        let quote_bytes = hex_decode(&rec.quote_cose_hex).map_err(EnclaveError::BadHex)?;
        let nonce_bytes = hex_decode(&rec.nonce_hex).map_err(EnclaveError::BadHex)?;
        let decision_label = match rec.envelope.scope {
            Scope::FullRaw => DECISION_RELEASE,
            Scope::AggregateOnly => DECISION_RELEASE_SCOPED,
        };

        let bundle = sign_result_bundle(
            &self.secret,
            &quote_bytes,
            &nonce_bytes,
            &rec.envelope.trust_mode,
            decision_label,
            rec.envelope.scope.as_str(),
            &rec.envelope.job_id,
            &rec.envelope.session_id,
            now_ms,
            rec.envelope.issued_at_ms,
            rec.envelope.expires_at_ms,
            rec.envelope.posture_used,
            rec.posture_summary.clone(),
            &result_json,
        );
        Ok(bundle)
    }
}
