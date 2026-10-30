//! Signed posture attestation schema (Wiz/CNAPP-inspired environmental signals).
//!
//! Posture tokens are CBOR `COSE_Sign1` (ES384) messages signed by a posture signer
//! certificate chaining to a **separate pinned Posture Root CA** (independent of NSM root).
//! Each token asserts the `(module_id, pcr3)` of the environment it scanned so the trust
//! broker can bind it cryptographically to the enclave quote.

use crate::error::AttestError;
use minicbor::{Decoder, Encoder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkExposure {
    Private,
    Internal,
    Public,
}

impl NetworkExposure {
    pub fn as_cbor_str(&self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Internal => "internal",
            Self::Public => "public",
        }
    }

    pub fn from_cbor_str(s: &str) -> Result<Self, AttestError> {
        match s {
            "private" => Ok(Self::Private),
            "internal" => Ok(Self::Internal),
            "public" => Ok(Self::Public),
            _ => Err(AttestError::CoseStructure("unknown network_exposure value")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IamPrivilege {
    #[serde(rename = "least_priv")]
    LeastPrivilege,
    #[serde(rename = "broad")]
    Broad,
    #[serde(rename = "admin")]
    Admin,
}

impl IamPrivilege {
    pub fn as_cbor_str(&self) -> &'static str {
        match self {
            Self::LeastPrivilege => "least_priv",
            Self::Broad => "broad",
            Self::Admin => "admin",
        }
    }

    pub fn from_cbor_str(s: &str) -> Result<Self, AttestError> {
        match s {
            "least_priv" => Ok(Self::LeastPrivilege),
            "broad" => Ok(Self::Broad),
            "admin" => Ok(Self::Admin),
            _ => Err(AttestError::CoseStructure("unknown iam_privilege value")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vulnerability {
    pub id: String,
    pub cvss: f64,
    pub kev: bool,
    pub fix: bool,
}

impl Vulnerability {
    pub fn new(id: &str, cvss: f64, kev: bool, fix: bool) -> Self {
        Self {
            id: id.to_string(),
            cvss,
            kev,
            fix,
        }
    }

    pub fn is_critical_kev(&self) -> bool {
        self.kev && self.cvss >= 9.0
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureClaims {
    pub version: u32,
    pub issuer: String,
    pub instance_id: String,
    pub module_id: String,
    pub pcr3: Vec<u8>,
    pub timestamp_ms: u64,
    pub valid_for_ms: u64,
    pub network_exposure: NetworkExposure,
    pub open_ports: Vec<u32>,
    pub vulnerabilities: Vec<Vulnerability>,
    pub iam_privilege: IamPrivilege,
    pub unencrypted_egress: bool,
    pub co_tenant_alerts: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToxicLegs {
    pub internet_exposed: bool,
    pub critical_kev: bool,
    pub admin_iam: bool,
}

impl PostureClaims {
    pub fn toxic_legs(&self) -> ToxicLegs {
        ToxicLegs {
            internet_exposed: self.network_exposure == NetworkExposure::Public,
            critical_kev: self.vulnerabilities.iter().any(|v| v.is_critical_kev()),
            admin_iam: self.iam_privilege == IamPrivilege::Admin,
        }
    }

    pub fn is_toxic_combination(&self) -> bool {
        let l = self.toxic_legs();
        l.internet_exposed && l.critical_kev && l.admin_iam
    }

    pub fn kev_count(&self) -> usize {
        self.vulnerabilities.iter().filter(|v| v.kev).count()
    }

    pub fn max_cvss(&self) -> f64 {
        self.vulnerabilities
            .iter()
            .map(|v| v.cvss)
            .fold(0.0_f64, f64::max)
    }

    pub fn high_risk_ports(&self) -> Vec<u32> {
        const RISKY: &[u32] = &[22, 445, 3389, 2375, 5985, 9200, 27017];
        let present: BTreeSet<u32> = self.open_ports.iter().copied().collect();
        RISKY
            .iter()
            .copied()
            .filter(|p| present.contains(p))
            .collect()
    }

    pub fn clean(module_id: &str, instance_id: &str, pcr3: &[u8], timestamp_ms: u64) -> Self {
        Self {
            version: 1,
            issuer: DEFAULT_POSTURE_ISSUER.to_string(),
            instance_id: instance_id.to_string(),
            module_id: module_id.to_string(),
            pcr3: pcr3.to_vec(),
            timestamp_ms,
            valid_for_ms: 120_000,
            network_exposure: NetworkExposure::Private,
            open_ports: vec![],
            vulnerabilities: vec![],
            iam_privilege: IamPrivilege::LeastPrivilege,
            unencrypted_egress: false,
            co_tenant_alerts: 0,
        }
    }

    pub fn public_ip_only(
        module_id: &str,
        instance_id: &str,
        pcr3: &[u8],
        timestamp_ms: u64,
    ) -> Self {
        Self {
            network_exposure: NetworkExposure::Public,
            open_ports: vec![443],
            ..Self::clean(module_id, instance_id, pcr3, timestamp_ms)
        }
    }

    pub fn kev_not_exposed(
        module_id: &str,
        instance_id: &str,
        pcr3: &[u8],
        timestamp_ms: u64,
    ) -> Self {
        Self {
            open_ports: vec![8080],
            vulnerabilities: vec![Vulnerability::new("CVE-2026-21881", 9.8, true, true)],
            ..Self::clean(module_id, instance_id, pcr3, timestamp_ms)
        }
    }

    pub fn overprivileged_iam(
        module_id: &str,
        instance_id: &str,
        pcr3: &[u8],
        timestamp_ms: u64,
    ) -> Self {
        Self {
            iam_privilege: IamPrivilege::Admin,
            ..Self::clean(module_id, instance_id, pcr3, timestamp_ms)
        }
    }

    pub fn moderate_risk(
        module_id: &str,
        instance_id: &str,
        pcr3: &[u8],
        timestamp_ms: u64,
    ) -> Self {
        Self {
            network_exposure: NetworkExposure::Internal,
            open_ports: vec![22, 8080],
            vulnerabilities: vec![Vulnerability::new("CVE-2026-10421", 7.5, false, true)],
            iam_privilege: IamPrivilege::Broad,
            ..Self::clean(module_id, instance_id, pcr3, timestamp_ms)
        }
    }

    pub fn toxic_combo(module_id: &str, instance_id: &str, pcr3: &[u8], timestamp_ms: u64) -> Self {
        Self {
            network_exposure: NetworkExposure::Public,
            open_ports: vec![22, 443],
            vulnerabilities: vec![Vulnerability::new("CVE-2026-21881", 9.8, true, true)],
            iam_privilege: IamPrivilege::Admin,
            unencrypted_egress: true,
            ..Self::clean(module_id, instance_id, pcr3, timestamp_ms)
        }
    }
}

pub const DEFAULT_POSTURE_ISSUER: &str = "posture-emitter.dev.local";

/// Posture CBOR map plus the signing certificate chain inside the signed payload
/// (same self-contained evidence pattern as Nitro's `certificate` + `cabundle`).
#[derive(Debug, Clone, PartialEq)]
pub struct SignedPosturePayload {
    pub claims: PostureClaims,
    pub certificate: Vec<u8>,
    pub cabundle: Vec<Vec<u8>>,
}

const POSTURE_MAP_FIELDS: u64 = 15;

pub fn encode_posture_payload(p: &SignedPosturePayload) -> Vec<u8> {
    let c = &p.claims;
    let mut out = Vec::with_capacity(768);
    let mut e = Encoder::new(&mut out);
    e.map(POSTURE_MAP_FIELDS).expect("infallible");
    e.str("version").unwrap().u32(c.version).unwrap();
    e.str("issuer").unwrap().str(&c.issuer).unwrap();
    e.str("instance_id").unwrap().str(&c.instance_id).unwrap();
    e.str("module_id").unwrap().str(&c.module_id).unwrap();
    e.str("pcr3").unwrap().bytes(&c.pcr3).unwrap();
    e.str("timestamp_ms").unwrap().u64(c.timestamp_ms).unwrap();
    e.str("valid_for_ms").unwrap().u64(c.valid_for_ms).unwrap();
    e.str("network_exposure")
        .unwrap()
        .str(c.network_exposure.as_cbor_str())
        .unwrap();
    e.str("open_ports")
        .unwrap()
        .array(c.open_ports.len() as u64)
        .unwrap();
    for port in &c.open_ports {
        e.u32(*port).unwrap();
    }
    e.str("vulnerabilities")
        .unwrap()
        .array(c.vulnerabilities.len() as u64)
        .unwrap();
    for v in &c.vulnerabilities {
        e.map(4).unwrap();
        e.str("id").unwrap().str(&v.id).unwrap();
        e.str("cvss").unwrap().f64(v.cvss).unwrap();
        e.str("kev").unwrap().bool(v.kev).unwrap();
        e.str("fix").unwrap().bool(v.fix).unwrap();
    }
    e.str("iam_privilege")
        .unwrap()
        .str(c.iam_privilege.as_cbor_str())
        .unwrap();
    e.str("unencrypted_egress")
        .unwrap()
        .bool(c.unencrypted_egress)
        .unwrap();
    e.str("co_tenant_alerts")
        .unwrap()
        .u32(c.co_tenant_alerts)
        .unwrap();
    e.str("certificate").unwrap().bytes(&p.certificate).unwrap();
    e.str("cabundle")
        .unwrap()
        .array(p.cabundle.len() as u64)
        .unwrap();
    for cert in &p.cabundle {
        e.bytes(cert).unwrap();
    }
    out
}

pub fn decode_posture_payload(bytes: &[u8]) -> Result<SignedPosturePayload, AttestError> {
    let mut d = Decoder::new(bytes);
    let len = d.map()?.ok_or(AttestError::CoseStructure(
        "posture payload must be a CBOR map",
    ))?;

    // Decode key-by-key with explicit types and strict trailing-byte checks.
    let mut version = None;
    let mut issuer = None;
    let mut instance_id = None;
    let mut module_id = None;
    let mut pcr3 = None;
    let mut timestamp_ms = None;
    let mut valid_for_ms = None;
    let mut network_exposure = None;
    let mut open_ports = Vec::new();
    let mut vulnerabilities = Vec::new();
    let mut iam_privilege = None;
    let mut unencrypted_egress = None;
    let mut co_tenant_alerts = None;
    let mut certificate = None;
    let mut cabundle = Vec::new();

    for _ in 0..len {
        let k = d.str()?;
        match k {
            "version" => version = Some(d.u32()?),
            "issuer" => issuer = Some(d.str()?.to_string()),
            "instance_id" => instance_id = Some(d.str()?.to_string()),
            "module_id" => module_id = Some(d.str()?.to_string()),
            "pcr3" => pcr3 = Some(d.bytes()?.to_vec()),
            "timestamp_ms" => timestamp_ms = Some(d.u64()?),
            "valid_for_ms" => valid_for_ms = Some(d.u64()?),
            "network_exposure" => {
                network_exposure = Some(NetworkExposure::from_cbor_str(d.str()?)?)
            }
            "open_ports" => {
                let n = d
                    .array()?
                    .ok_or(AttestError::CoseStructure("open_ports must be array"))?;
                for _ in 0..n {
                    open_ports.push(d.u32()?);
                }
            }
            "vulnerabilities" => {
                let n = d
                    .array()?
                    .ok_or(AttestError::CoseStructure("vulnerabilities must be array"))?;
                for _ in 0..n {
                    let vlen = d.map()?.ok_or(AttestError::CoseStructure(
                        "vulnerability entry must be map",
                    ))?;
                    let mut id = None;
                    let mut cvss = None;
                    let mut kev = None;
                    let mut fix = None;
                    for _ in 0..vlen {
                        match d.str()? {
                            "id" => id = Some(d.str()?.to_string()),
                            "cvss" => cvss = Some(d.f64()?),
                            "kev" => kev = Some(d.bool()?),
                            "fix" => fix = Some(d.bool()?),
                            _ => {
                                d.skip()?;
                            }
                        }
                    }
                    vulnerabilities.push(Vulnerability {
                        id: id.ok_or(AttestError::CoseStructure("vulnerability missing id"))?,
                        cvss: cvss
                            .ok_or(AttestError::CoseStructure("vulnerability missing cvss"))?,
                        kev: kev.ok_or(AttestError::CoseStructure("vulnerability missing kev"))?,
                        fix: fix.ok_or(AttestError::CoseStructure("vulnerability missing fix"))?,
                    });
                }
            }
            "iam_privilege" => iam_privilege = Some(IamPrivilege::from_cbor_str(d.str()?)?),
            "unencrypted_egress" => unencrypted_egress = Some(d.bool()?),
            "co_tenant_alerts" => co_tenant_alerts = Some(d.u32()?),
            "certificate" => certificate = Some(d.bytes()?.to_vec()),
            "cabundle" => {
                let n = d
                    .array()?
                    .ok_or(AttestError::CoseStructure("cabundle must be array"))?;
                for _ in 0..n {
                    cabundle.push(d.bytes()?.to_vec());
                }
            }
            _ => {
                d.skip()?;
            }
        }
    }

    if d.position() != bytes.len() {
        return Err(AttestError::CoseStructure(
            "trailing bytes after posture payload map",
        ));
    }

    Ok(SignedPosturePayload {
        claims: PostureClaims {
            version: version.ok_or(AttestError::CoseStructure("missing version"))?,
            issuer: issuer.ok_or(AttestError::CoseStructure("missing issuer"))?,
            instance_id: instance_id.ok_or(AttestError::CoseStructure("missing instance_id"))?,
            module_id: module_id.ok_or(AttestError::CoseStructure("missing module_id"))?,
            pcr3: pcr3.ok_or(AttestError::CoseStructure("missing pcr3"))?,
            timestamp_ms: timestamp_ms.ok_or(AttestError::CoseStructure("missing timestamp_ms"))?,
            valid_for_ms: valid_for_ms.ok_or(AttestError::CoseStructure("missing valid_for_ms"))?,
            network_exposure: network_exposure
                .ok_or(AttestError::CoseStructure("missing network_exposure"))?,
            open_ports,
            vulnerabilities,
            iam_privilege: iam_privilege
                .ok_or(AttestError::CoseStructure("missing iam_privilege"))?,
            unencrypted_egress: unencrypted_egress
                .ok_or(AttestError::CoseStructure("missing unencrypted_egress"))?,
            co_tenant_alerts: co_tenant_alerts
                .ok_or(AttestError::CoseStructure("missing co_tenant_alerts"))?,
        },
        certificate: certificate.ok_or(AttestError::CoseStructure("missing certificate"))?,
        cabundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posture_roundtrip_and_toxic_rules() {
        let clean = PostureClaims::clean("m-1", "i-1", &[3u8; 48], 1000);
        let clean_bytes = encode_posture_payload(&SignedPosturePayload {
            claims: clean.clone(),
            certificate: vec![1, 2],
            cabundle: vec![vec![3]],
        });
        let dec = decode_posture_payload(&clean_bytes).unwrap();
        assert_eq!(dec.claims, clean);
        assert!(!dec.claims.is_toxic_combination());

        let p_only = PostureClaims::public_ip_only("m-1", "i-1", &[3u8; 48], 1000);
        let kev_only = PostureClaims::kev_not_exposed("m-1", "i-1", &[3u8; 48], 1000);
        let iam_only = PostureClaims::overprivileged_iam("m-1", "i-1", &[3u8; 48], 1000);
        assert!(!p_only.is_toxic_combination());
        assert!(!kev_only.is_toxic_combination());
        assert!(!iam_only.is_toxic_combination());

        let tox = PostureClaims::toxic_combo("m-1", "i-1", &[3u8; 48], 1000);
        let b = encode_posture_payload(&SignedPosturePayload {
            claims: tox.clone(),
            certificate: vec![4],
            cabundle: vec![],
        });
        let dec2 = decode_posture_payload(&b).unwrap();
        assert_eq!(dec2.claims, tox);
        assert!(dec2.claims.is_toxic_combination());
        assert_eq!(dec2.claims.high_risk_ports(), vec![22]);
    }
}
