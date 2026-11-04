//! # attest (components C2 and C3)
//!
//! Nitro-format attestation document parsing and offline cryptographic verification:
//! - CBOR `COSE_Sign1` ES384 (RFC 9052) signature verification over exact wire bytes.
//! - X.509 certificate chain verification up to a **pinned root fingerprint** (roots
//!   supplied inside an untrusted `cabundle` are never treated as trust anchors).
//! - PCR measurement pins, TCB patch-floor classification, nonce and timestamp freshness.
//! - Signed posture attestation verification (separate root) and result bundle verification.
//!
//! v0 uses a **simulated trust root** (see `dev-nsm`), clearly labeled in every report.
//! All cryptographic operations are real (`P-384` / `SHA-384` / X.509 DER / CBOR).

pub mod bundle;
pub mod cose;
pub mod error;
pub mod payload;
pub mod posture;
pub mod types;
pub mod util;
pub mod verify;
pub mod x509;

pub use error::AttestError;
pub use types::{CheckResult, NitroPayload, PcrValue, TrustAnchorKind};
pub use util::{hex_decode, hex_encode, sha384_digest};
