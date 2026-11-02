use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type PcrValue = [u8; 48];

/// Trust anchor provenance label carried in verification reports so a simulator
/// run is never confused with genuine AWS hardware attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchorKind {
    pub kind: String,
    pub label: String,
    pub root_sha384: String,
}

impl TrustAnchorKind {
    pub fn simulated_nsm(root_sha384: &str) -> Self {
        Self {
            kind: "simulated-dev-root".to_string(),
            label: "Simulated NSM Root CA (local prototype PKI, NOT AWS hardware)".to_string(),
            root_sha384: root_sha384.to_string(),
        }
    }

    pub fn simulated_posture(root_sha384: &str) -> Self {
        Self {
            kind: "simulated-posture-root".to_string(),
            label: "Simulated Posture Root CA (independent prototype root)".to_string(),
            root_sha384: root_sha384.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

impl CheckResult {
    pub fn pass(
        id: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            passed: true,
            detail: detail.into(),
        }
    }

    pub fn fail(
        id: impl Into<String>,
        label: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            passed: false,
            detail: detail.into(),
        }
    }
}

/// Nitro-shaped attestation payload as specified in docs/low-level.md Step 3.
/// Fields match AWS Nitro Enclaves attestation document keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NitroPayload {
    pub module_id: String,
    pub timestamp_ms: u64,
    pub digest: String,
    pub pcrs: BTreeMap<u32, Vec<u8>>,
    pub certificate: Vec<u8>,
    pub cabundle: Vec<Vec<u8>>,
    pub public_key: Vec<u8>,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
}

impl NitroPayload {
    pub fn pcr(&self, index: u32) -> Option<[u8; 48]> {
        let v = self.pcrs.get(&index)?;
        if v.len() != 48 {
            return None;
        }
        let mut out = [0u8; 48];
        out.copy_from_slice(v);
        Some(out)
    }
}
