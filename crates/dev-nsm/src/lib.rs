//! # dev-nsm — simulator-only Nitro Security Module, posture emitter & enclave runtime
//!
//! SECURITY LABELING: every root of trust generated here is a **local prototype Root CA**,
//! never an AWS hardware root. Cryptography (X.509, COSE_Sign1, ES384, ECDH/HKDF/AES-GCM) is real.

pub mod dataset;
pub mod enclave;
pub mod measurement;
pub mod nsm;
pub mod pki;
pub mod posture;
pub mod vectors;

pub use measurement::{
    default_good_pcrs, default_stale_kernel_pcrs, extend_pcr, hash_measurement, MeasurementLabels,
};
