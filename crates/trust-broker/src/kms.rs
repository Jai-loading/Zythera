//! Attestation-gated key-envelope wrapping and unsealing (C4 KMS primitive).
//!
//! Two-phase HPKE-style composition:
//! 1. `shared = ECDH-P384(eph_sk_sender, recipient_pub)` (48-byte P-384 x-coordinate).
//! 2. `wrap_key = HKDF-SHA384(ikm=shared, salt=nonce_challenge, info=wrap_info)` where
//!    `wrap_info` binds ONLY public values known to both parties before decryption:
//!    domain tag + length-prefixed `session_id` + recipient `public_key` SEC1 bytes.
//! 3. `dek`, `scope`, `issued_at_ms`, `expires_at_ms`, `session_id`, `job_id`, `key_revision`,
//!    `trust_mode` and `posture_used` all live inside the **AES-256-GCM authenticated ciphertext**,
//!    with `job_id` additionally bound as AEAD AAD. GCM tag verification runs before plaintext
//!    is released — so every field the enclave later signs into result bundles is KMS-authenticated,
//!    never taken from untrusted outer response labels. `scope_label_untrusted` on the wire is
//!    strictly a display hint.

use crate::types::Scope;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use attest::util::{hex_decode, hex_encode};
use hkdf::Hkdf;
use p384::elliptic_curve::Generate;
use p384::{PublicKey, SecretKey};
use rand_core::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum KmsError {
    #[error("invalid recipient or KMS public key encoding")]
    InvalidPublicKey,
    #[error("HKDF key expansion failed")]
    KdfFailed,
    #[error(
        "AES-256-GCM authenticated decryption failed (tampered envelope or wrong key/context)"
    )]
    DecryptionFailed,
    #[error("envelope inner encoding invalid: {0}")]
    InvalidPlaintext(String),
    #[error("envelope session/job binding mismatch")]
    SessionJobMismatch,
    #[error("key envelope expired at {expires_at_ms}ms (now {now_ms}ms)")]
    KeyExpired { now_ms: u64, expires_at_ms: u64 },
    #[error("unknown scope label '{0}'")]
    UnknownScope(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKeyEnvelope {
    pub kem: String,
    pub kdf: String,
    pub aead: String,
    pub eph_public_key_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    /// Display-only label for UI rendering. Authenticated inner scope governs.
    pub scope_label_untrusted: String,
}

pub struct WrapRequest<'a> {
    pub dek: &'a [u8; 32],
    pub recipient_public_key_sec1: &'a [u8],
    pub challenge_nonce: &'a [u8],
    pub scope: Scope,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub session_id: &'a str,
    pub job_id: &'a str,
    pub key_revision: u64,
    pub trust_mode: &'a str,
    pub posture_used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InnerKeyEnvelope {
    dek_hex: String,
    scope: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
    session_id: String,
    job_id: String,
    key_revision: u64,
    trust_mode: String,
    posture_used: bool,
}

/// In-memory key material held inside the enclave boundary. Zeroized on drop; never serialized.
pub struct UnsealedKeyEnvelope {
    pub dek: [u8; 32],
    pub scope: Scope,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub session_id: String,
    pub job_id: String,
    pub key_revision: u64,
    pub trust_mode: String,
    pub posture_used: bool,
}

impl Drop for UnsealedKeyEnvelope {
    fn drop(&mut self) {
        self.dek.zeroize();
    }
}

impl std::fmt::Debug for UnsealedKeyEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsealedKeyEnvelope")
            .field("dek", &"<redacted 32-byte DEK>")
            .field("scope", &self.scope)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("session_id", &self.session_id)
            .field("job_id", &self.job_id)
            .field("key_revision", &self.key_revision)
            .field("trust_mode", &self.trust_mode)
            .field("posture_used", &self.posture_used)
            .finish()
    }
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn derive_wrap_key(
    shared_x: &[u8],
    challenge_nonce: &[u8],
    session_id: &str,
    enclave_pubkey_sec1: &[u8],
) -> Result<[u8; 32], KmsError> {
    let mut info = Vec::with_capacity(64 + session_id.len() + enclave_pubkey_sec1.len());
    info.extend_from_slice(b"private-compute/key-wrap/v1\0");
    lp(&mut info, session_id.as_bytes());
    lp(&mut info, enclave_pubkey_sec1);
    let hk = Hkdf::<sha2::Sha384>::new(Some(challenge_nonce), shared_x);
    let mut key_bytes = [0u8; 32];
    hk.expand(&info, &mut key_bytes)
        .map_err(|_| KmsError::KdfFailed)?;
    Ok(key_bytes)
}

fn aad_bytes(job_id: &str) -> Vec<u8> {
    let mut aad = b"private-compute/key-wrap-aad/v1\0".to_vec();
    lp(&mut aad, job_id.as_bytes());
    aad
}

pub fn wrap_key_envelope<R: Rng + CryptoRng + ?Sized>(
    rng: &mut R,
    req: &WrapRequest<'_>,
) -> Result<WrappedKeyEnvelope, KmsError> {
    let recipient_pk = PublicKey::from_sec1_bytes(req.recipient_public_key_sec1)
        .map_err(|_| KmsError::InvalidPublicKey)?;
    let kms_eph_sk = SecretKey::generate_from_rng(rng);
    let kms_eph_pub = kms_eph_sk.public_key().to_sec1_bytes().to_vec();

    let shared = kms_eph_sk.diffie_hellman(&recipient_pk);
    let mut wrap_key_bytes = derive_wrap_key(
        shared.raw_secret_bytes(),
        req.challenge_nonce,
        req.session_id,
        req.recipient_public_key_sec1,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&wrap_key_bytes).map_err(|_| KmsError::KdfFailed)?;

    let inner = InnerKeyEnvelope {
        dek_hex: hex_encode(req.dek),
        scope: req.scope.as_str().to_string(),
        issued_at_ms: req.issued_at_ms,
        expires_at_ms: req.expires_at_ms,
        session_id: req.session_id.to_string(),
        job_id: req.job_id.to_string(),
        key_revision: req.key_revision,
        trust_mode: req.trust_mode.to_string(),
        posture_used: req.posture_used,
    };
    let plaintext =
        serde_json::to_vec(&inner).map_err(|e| KmsError::InvalidPlaintext(e.to_string()))?;

    let mut nonce12 = [0u8; 12];
    rng.fill_bytes(&mut nonce12);
    let ct = cipher
        .encrypt(
            <&Nonce<aes_gcm::aead::consts::U12>>::try_from(nonce12.as_slice())
                .map_err(|_| KmsError::DecryptionFailed)?,
            Payload {
                msg: &plaintext,
                aad: &aad_bytes(req.job_id),
            },
        )
        .map_err(|_| KmsError::DecryptionFailed)?;

    wrap_key_bytes.zeroize();

    Ok(WrappedKeyEnvelope {
        kem: "ECDH-P384".to_string(),
        kdf: "HKDF-SHA384".to_string(),
        aead: "AES-256-GCM".to_string(),
        eph_public_key_hex: hex_encode(kms_eph_pub),
        nonce_hex: hex_encode(nonce12),
        ciphertext_hex: hex_encode(ct),
        scope_label_untrusted: req.scope.as_str().to_string(),
    })
}

pub fn unseal_key_envelope(
    enclave_secret: &SecretKey,
    envelope: &WrappedKeyEnvelope,
    challenge_nonce: &[u8],
    now_ms: u64,
    expected_session_id: &str,
    expected_job_id: &str,
) -> Result<UnsealedKeyEnvelope, KmsError> {
    let eph_bytes =
        hex_decode(&envelope.eph_public_key_hex).map_err(|_| KmsError::InvalidPublicKey)?;
    let kms_eph_pk =
        PublicKey::from_sec1_bytes(&eph_bytes).map_err(|_| KmsError::InvalidPublicKey)?;
    let nonce12 = hex_decode(&envelope.nonce_hex).map_err(|_| KmsError::DecryptionFailed)?;
    if nonce12.len() != 12 {
        return Err(KmsError::DecryptionFailed);
    }
    let ct = hex_decode(&envelope.ciphertext_hex).map_err(|_| KmsError::DecryptionFailed)?;

    let enclave_pub_sec1 = enclave_secret.public_key().to_sec1_bytes().to_vec();
    let shared = enclave_secret.diffie_hellman(&kms_eph_pk);
    let mut wrap_key_bytes = derive_wrap_key(
        shared.raw_secret_bytes(),
        challenge_nonce,
        expected_session_id,
        &enclave_pub_sec1,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&wrap_key_bytes).map_err(|_| KmsError::KdfFailed)?;

    let pt = cipher
        .decrypt(
            <&Nonce<aes_gcm::aead::consts::U12>>::try_from(nonce12.as_slice())
                .map_err(|_| KmsError::DecryptionFailed)?,
            Payload {
                msg: &ct,
                aad: &aad_bytes(expected_job_id),
            },
        )
        .map_err(|_| KmsError::DecryptionFailed)?;
    wrap_key_bytes.zeroize();

    let inner: InnerKeyEnvelope =
        serde_json::from_slice(&pt).map_err(|e| KmsError::InvalidPlaintext(e.to_string()))?;
    if inner.session_id != expected_session_id || inner.job_id != expected_job_id {
        return Err(KmsError::SessionJobMismatch);
    }
    let scope =
        Scope::parse(&inner.scope).ok_or_else(|| KmsError::UnknownScope(inner.scope.clone()))?;
    let dek_vec = hex_decode(&inner.dek_hex).map_err(KmsError::InvalidPlaintext)?;
    if dek_vec.len() != 32 {
        return Err(KmsError::InvalidPlaintext(
            "DEK must be 32 bytes".to_string(),
        ));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&dek_vec);

    if now_ms >= inner.expires_at_ms {
        dek.zeroize();
        return Err(KmsError::KeyExpired {
            now_ms,
            expires_at_ms: inner.expires_at_ms,
        });
    }

    Ok(UnsealedKeyEnvelope {
        dek,
        scope,
        issued_at_ms: inner.issued_at_ms,
        expires_at_ms: inner.expires_at_ms,
        session_id: inner.session_id,
        job_id: inner.job_id,
        key_revision: inner.key_revision,
        trust_mode: inner.trust_mode,
        posture_used: inner.posture_used,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn key(seed: u8) -> SecretKey {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        SecretKey::generate_from_rng(&mut rng)
    }

    #[test]
    fn wrap_unseal_roundtrip_and_scope_integrity() {
        let enc_sk = key(1);
        let atk_sk = key(2);
        let mut rng = ChaCha20Rng::from_seed([55u8; 32]);
        let dek = [0xABu8; 32];
        let nonce = b"challenge-nonce-kms1";
        let now = 1_000_000u64;

        for scope in [Scope::FullRaw, Scope::AggregateOnly] {
            let req = WrapRequest {
                dek: &dek,
                recipient_public_key_sec1: &enc_sk.public_key().to_sec1_bytes(),
                challenge_nonce: nonce,
                scope,
                issued_at_ms: now,
                expires_at_ms: now + 60_000,
                session_id: "sess-1",
                job_id: "job-1",
                key_revision: 1,
                trust_mode: "context-aware",
                posture_used: true,
            };
            let mut env = wrap_key_envelope(&mut rng, &req).unwrap();
            let js = serde_json::to_string(&env).unwrap();
            assert!(!js.contains(&hex_encode(dek)));

            let u =
                unseal_key_envelope(&enc_sk, &env, nonce, now + 100, "sess-1", "job-1").unwrap();
            assert_eq!(u.dek, dek);
            assert_eq!(u.scope, scope);
            assert_eq!(u.trust_mode, "context-aware");

            env.scope_label_untrusted = if scope == Scope::FullRaw {
                "AggregateOnly".into()
            } else {
                "FullRaw".into()
            };
            let u2 =
                unseal_key_envelope(&enc_sk, &env, nonce, now + 100, "sess-1", "job-1").unwrap();
            assert_eq!(u2.scope, scope);

            assert!(
                unseal_key_envelope(&atk_sk, &env, nonce, now + 100, "sess-1", "job-1").is_err()
            );
        }
    }

    #[test]
    fn tampered_ciphertext_aad_and_expiry_fail() {
        let enc_sk = key(3);
        let mut rng = ChaCha20Rng::from_seed([56u8; 32]);
        let dek = [0x11u8; 32];
        let nonce = b"challenge-nonce-kms2";
        let mut req = WrapRequest {
            dek: &dek,
            recipient_public_key_sec1: &enc_sk.public_key().to_sec1_bytes(),
            challenge_nonce: nonce,
            scope: Scope::AggregateOnly,
            issued_at_ms: 1000,
            expires_at_ms: 61_000,
            session_id: "s",
            job_id: "job-A",
            key_revision: 1,
            trust_mode: "context-aware",
            posture_used: true,
        };
        let mut env = wrap_key_envelope(&mut rng, &req).unwrap();
        let mut raw_ct = hex_decode(&env.ciphertext_hex).unwrap();
        raw_ct[0] ^= 1;
        env.ciphertext_hex = hex_encode(raw_ct);
        assert!(matches!(
            unseal_key_envelope(&enc_sk, &env, nonce, 2000, "s", "job-A"),
            Err(KmsError::DecryptionFailed)
        ));

        req.scope = Scope::FullRaw;
        let env_clean = wrap_key_envelope(&mut rng, &req).unwrap();
        assert!(matches!(
            unseal_key_envelope(&enc_sk, &env_clean, nonce, 2000, "s", "job-B"),
            Err(KmsError::DecryptionFailed)
        ));
        assert!(matches!(
            unseal_key_envelope(&enc_sk, &env_clean, nonce, 61_000, "s", "job-A"),
            Err(KmsError::KeyExpired { .. })
        ));
    }
}
