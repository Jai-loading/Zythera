//! # trust-broker (component C4)
//!
//! Context-aware continuous attestation trust broker and key-envelope KMS:
//! - `policy`: pure `policy-v1` decision engine (`evaluate_policy`) and context score (`score_posture`).
//! - `kms`: ECDH (P-384) -> HKDF-SHA384 -> AES-256-GCM key envelope wrapping bound to quote `public_key`.
//! - `broker`: stateful trust broker with single-use challenge ledger, active session table,
//!   continuous re-attestation, down-scoping, and revocation.
//!
//! Depends only on `attest` (cryptographic verification). Simulator NSM, posture emitter, and
//! enclave runtime live in `dev-nsm` which depends on `trust-broker` (acyclic layers).

pub mod broker;
pub mod kms;
pub mod policy;
pub mod types;

pub use policy::{evaluate_policy, score_posture};

pub use types::{
    Decision, PolicyConfig, PolicyDecision, PolicyInput, Scope, ScoreBreakdown, ThreatModelMode,
};
