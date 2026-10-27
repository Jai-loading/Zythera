use attest::sha384_digest;
use std::collections::BTreeMap;

pub const PCR_SIZE: usize = 48;
pub const PCR_DIGEST_NAME: &str = "SHA384";
pub const PCR0_EIF: u32 = 0;
pub const PCR1_KERNEL: u32 = 1;
pub const PCR2_APP: u32 = 2;
pub const PCR3_IAM_ROLE: u32 = 3;

/// Domain-separated measurement hash for prototype image/kernel/role labels.
pub fn hash_measurement(domain: &str, label: &str) -> [u8; 48] {
    let mut buf = Vec::with_capacity(domain.len() + label.len() + 32);
    buf.extend_from_slice(b"private-compute/measurement/v1\0");
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0);
    buf.extend_from_slice(label.as_bytes());
    sha384_digest(&buf)
}

/// TPM / NSM PCR extend operation: new = SHA-384(old || measurement). Order matters.
pub fn extend_pcr(current: &[u8; PCR_SIZE], measurement: &[u8]) -> [u8; PCR_SIZE] {
    let mut buf = Vec::with_capacity(PCR_SIZE + measurement.len());
    buf.extend_from_slice(current);
    buf.extend_from_slice(measurement);
    sha384_digest(&buf)
}

#[derive(Debug, Clone)]
pub struct MeasurementLabels {
    pub eif_image: &'static str,
    pub kernel: &'static str,
    pub app_config: &'static str,
    pub iam_role: &'static str,
}

impl MeasurementLabels {
    pub fn to_pcrs(&self) -> BTreeMap<u32, Vec<u8>> {
        // Initialize PCR slots from zero and extend the boot measurement into each slot,
        // mirroring the real PCR extend semantics in docs/glossary.md section 3.
        let zero = [0u8; PCR_SIZE];
        let eif = extend_pcr(&zero, &hash_measurement("eif", &self.eif_image));
        let kernel = extend_pcr(&zero, &hash_measurement("kernel", &self.kernel));
        let app = extend_pcr(&zero, &hash_measurement("app", &self.app_config));
        let iam = extend_pcr(&zero, &hash_measurement("iam-role", &self.iam_role));
        BTreeMap::from([
            (PCR0_EIF, eif.to_vec()),
            (PCR1_KERNEL, kernel.to_vec()),
            (PCR2_APP, app.to_vec()),
            (PCR3_IAM_ROLE, iam.to_vec()),
        ])
    }
}

pub const GOOD_LABELS: MeasurementLabels = MeasurementLabels {
    eif_image: "enclave-payroll:v1.0.0:sha256-a1b2c3",
    kernel: "nitro-linux:6.1.112-patched",
    app_config: "payroll-aggregate+raw:v1",
    iam_role: "arn:aws:iam::111122223333:role/EnclaveParentLeastPriv",
};

pub const STALE_KERNEL_LABELS: MeasurementLabels = MeasurementLabels {
    kernel: "nitro-linux:5.15.90-deprecated-kev",
    ..GOOD_LABELS
};

pub fn default_good_pcrs() -> BTreeMap<u32, Vec<u8>> {
    GOOD_LABELS.to_pcrs()
}

pub fn default_stale_kernel_pcrs() -> BTreeMap<u32, Vec<u8>> {
    STALE_KERNEL_LABELS.to_pcrs()
}

pub fn default_approved_pcr1() -> Vec<[u8; 48]> {
    vec![extend_pcr(
        &[0u8; 48],
        &hash_measurement("kernel", GOOD_LABELS.kernel),
    )]
}

pub fn default_deprecated_pcr1() -> Vec<[u8; 48]> {
    vec![extend_pcr(
        &[0u8; 48],
        &hash_measurement("kernel", STALE_KERNEL_LABELS.kernel),
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcr_extend_is_order_sensitive() {
        let m1 = hash_measurement("eif", "image-a");
        let m2 = hash_measurement("eif", "image-b");
        let zero = [0u8; 48];
        assert_ne!(
            extend_pcr(&extend_pcr(&zero, &m1), &m2),
            extend_pcr(&extend_pcr(&zero, &m2), &m1)
        );
    }

    #[test]
    fn stale_kernel_only_changes_pcr1() {
        let good = default_good_pcrs();
        let stale = default_stale_kernel_pcrs();
        assert_eq!(good[&PCR0_EIF], stale[&PCR0_EIF]);
        assert_eq!(good[&PCR2_APP], stale[&PCR2_APP]);
        assert_eq!(good[&PCR3_IAM_ROLE], stale[&PCR3_IAM_ROLE]);
        assert_ne!(good[&PCR1_KERNEL], stale[&PCR1_KERNEL]);
        assert_eq!(
            &stale[&PCR1_KERNEL][..],
            default_deprecated_pcr1()[0].as_slice()
        );
        assert_eq!(
            &good[&PCR1_KERNEL][..],
            default_approved_pcr1()[0].as_slice()
        );
    }
}
